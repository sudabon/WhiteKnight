package sqli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/sudabon/whiteknight/internal/config"
)

type injectContext string

const (
	contextString  injectContext = "string"
	contextNumeric injectContext = "numeric"
)

type probeRole string

const (
	roleBaseline  probeRole = "baseline"
	roleBoolTrue  probeRole = "boolean_true"
	roleBoolFalse probeRole = "boolean_false"
	roleTimeDelay probeRole = "time_delay"
)

// ViolationKind categorizes why an injected SQL fragment was rejected by the
// allowlist payload validator.
type ViolationKind string

const (
	ViolationStatementSeparator ViolationKind = "statement_separator"
	ViolationCommentSyntax      ViolationKind = "comment_syntax"
	ViolationForbiddenKeyword   ViolationKind = "forbidden_keyword"
	ViolationTableOrCatalogRef  ViolationKind = "table_or_catalog_ref"
	ViolationDisallowedToken    ViolationKind = "disallowed_token"
	ViolationDelayInNonTiming   ViolationKind = "delay_in_non_timing_probe"
	ViolationMultipleDelayCalls ViolationKind = "multiple_delay_calls"
	ViolationMissingDelayCall   ViolationKind = "missing_delay_call"
	ViolationInvalidDelayArg    ViolationKind = "invalid_delay_argument"
	ViolationDelayMismatch      ViolationKind = "delay_seconds_mismatch"
	ViolationDelayDialect       ViolationKind = "delay_dialect_mismatch"
)

// PayloadViolation describes a single safety-rule failure in an injected fragment.
type PayloadViolation struct {
	Kind   ViolationKind
	Detail string
}

func (v *PayloadViolation) Error() string {
	return fmt.Sprintf("payload safety violation (%s): %s", v.Kind, v.Detail)
}

// buildFragment returns the built-in fixed SQL fragment to append to a base
// value for the given role, injection context, SQL dialect, and delay seconds.
// No external strings are ever interpolated into a template.
func buildFragment(role probeRole, ctx injectContext, dialect string, delaySeconds int) (string, error) {
	switch role {
	case roleBaseline:
		return "", nil
	case roleBoolTrue:
		switch ctx {
		case contextString:
			return "' AND '1'='1", nil
		case contextNumeric:
			return " AND 1=1", nil
		default:
			return "", fmt.Errorf("unknown injection context %q", ctx)
		}
	case roleBoolFalse:
		switch ctx {
		case contextString:
			return "' AND '1'='2", nil
		case contextNumeric:
			return " AND 1=2", nil
		default:
			return "", fmt.Errorf("unknown injection context %q", ctx)
		}
	case roleTimeDelay:
		if delaySeconds < config.MinSQLiTimeDelaySeconds || delaySeconds > config.MaxSQLiTimeDelaySeconds {
			return "", fmt.Errorf("delay seconds %d out of range [%d,%d]",
				delaySeconds, config.MinSQLiTimeDelaySeconds, config.MaxSQLiTimeDelaySeconds)
		}
		var subq string
		switch dialect {
		case config.SQLiDialectPostgreSQL:
			subq = fmt.Sprintf("(SELECT 1 FROM pg_sleep(%d)) IS NOT NULL", delaySeconds)
		case config.SQLiDialectMySQL:
			subq = fmt.Sprintf("(SELECT SLEEP(%d)) IS NOT NULL", delaySeconds)
		default:
			return "", fmt.Errorf("unknown SQL dialect %q", dialect)
		}
		switch ctx {
		case contextString:
			return "' AND " + subq + " AND '1'='1", nil
		case contextNumeric:
			return " AND " + subq, nil
		default:
			return "", fmt.Errorf("unknown injection context %q", ctx)
		}
	default:
		return "", fmt.Errorf("unknown probe role %q", role)
	}
}

type tokenKind int

const (
	tokNumber tokenKind = iota
	tokQuotedAlnum
	tokEquals
	tokLParen
	tokRParen
	tokComma
	tokKeyword
	tokDelayFunc
)

type sqlToken struct {
	kind  tokenKind
	value string
}

var allowedKeywords = map[string]bool{
	"AND":    true,
	"IS":     true,
	"NOT":    true,
	"NULL":   true,
	"SELECT": true,
	"FROM":   true,
}

var forbiddenKeywords = map[string]bool{
	"INSERT":   true,
	"UPDATE":   true,
	"DELETE":   true,
	"CREATE":   true,
	"ALTER":    true,
	"DROP":     true,
	"TRUNCATE": true,
	"GRANT":    true,
	"REVOKE":   true,
	"MERGE":    true,
	"REPLACE":  true,
	"EXEC":     true,
	"EXECUTE":  true,
	"CALL":     true,
	"COPY":     true,
	"LOAD":     true,
	"UNION":    true,
	"INTO":     true,
	"OR":       true,
	"SET":      true,
}

var delayFunctions = map[string]string{
	"PG_SLEEP": config.SQLiDialectPostgreSQL,
	"SLEEP":    config.SQLiDialectMySQL,
}

// validateFragment checks an injected SQL fragment against the strict token
// allowlist and safety rules. Baseline probes must have an empty fragment.
func validateFragment(fragment string, role probeRole, ctx injectContext, dialect string, delaySeconds int) *PayloadViolation {
	if role == roleBaseline {
		if fragment != "" {
			return &PayloadViolation{
				Kind:   ViolationDisallowedToken,
				Detail: "baseline probe must not carry an injected fragment",
			}
		}
		return nil
	}

	if fragment == "" {
		return &PayloadViolation{
			Kind:   ViolationDisallowedToken,
			Detail: "non-baseline probe must have a non-empty fragment",
		}
	}

	// Fast structural rejection of statement separators and comments anywhere
	// in the raw fragment (including inside quotes).
	if strings.Contains(fragment, ";") {
		return &PayloadViolation{
			Kind:   ViolationStatementSeparator,
			Detail: "fragment contains statement separator ';'",
		}
	}
	if strings.Contains(fragment, "--") || strings.Contains(fragment, "/*") ||
		strings.Contains(fragment, "*/") || strings.Contains(fragment, "#") {
		return &PayloadViolation{
			Kind:   ViolationCommentSyntax,
			Detail: "fragment contains SQL comment syntax",
		}
	}

	// In string context, the fragment is spliced between the host query's
	// opening quote (after base value) and closing quote: `'x` + fragment + `'`.
	toLex := fragment
	if ctx == contextString {
		if !strings.HasPrefix(fragment, "'") {
			return &PayloadViolation{
				Kind:   ViolationDisallowedToken,
				Detail: "string-context fragment must begin with a closing single quote",
			}
		}
		toLex = "'x" + fragment + "'"
	}

	tokens, viol := tokenizeAllowlist(toLex)
	if viol != nil {
		return viol
	}

	// Verify balanced parentheses and delay function constraints.
	depth := 0
	delayCalls := 0
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok.kind {
		case tokLParen:
			depth++
		case tokRParen:
			depth--
			if depth < 0 {
				return &PayloadViolation{
					Kind:   ViolationDisallowedToken,
					Detail: "unbalanced closing parenthesis",
				}
			}
		case tokKeyword:
			if tok.value == "FROM" {
				// FROM may only be followed by an allowlisted delay function
				// call, never a table, view, or system catalog name.
				if i+1 >= len(tokens) || tokens[i+1].kind != tokDelayFunc {
					return &PayloadViolation{
						Kind:   ViolationTableOrCatalogRef,
						Detail: "FROM must only reference a delay function",
					}
				}
			}
		case tokDelayFunc:
			if role != roleTimeDelay {
				return &PayloadViolation{
					Kind:   ViolationDelayInNonTiming,
					Detail: fmt.Sprintf("delay function %s is not permitted in %s probe", tok.value, role),
				}
			}
			delayCalls++
			if delayCalls > 1 {
				return &PayloadViolation{
					Kind:   ViolationMultipleDelayCalls,
					Detail: "multiple delay function calls in a single fragment",
				}
			}
			fnDialect := delayFunctions[tok.value]
			if dialect != "" && fnDialect != dialect {
				return &PayloadViolation{
					Kind:   ViolationDelayDialect,
					Detail: fmt.Sprintf("delay function %s does not match dialect %s", tok.value, dialect),
				}
			}
			if i+3 >= len(tokens) ||
				tokens[i+1].kind != tokLParen ||
				tokens[i+2].kind != tokNumber ||
				tokens[i+3].kind != tokRParen {
				return &PayloadViolation{
					Kind:   ViolationInvalidDelayArg,
					Detail: fmt.Sprintf("delay function %s must take a single integer literal argument", tok.value),
				}
			}
			argVal, err := strconv.Atoi(tokens[i+2].value)
			if err != nil || argVal != delaySeconds {
				return &PayloadViolation{
					Kind:   ViolationDelayMismatch,
					Detail: fmt.Sprintf("delay argument %q does not match configured delay %d", tokens[i+2].value, delaySeconds),
				}
			}
		}
	}
	if depth != 0 {
		return &PayloadViolation{
			Kind:   ViolationDisallowedToken,
			Detail: "unbalanced opening parenthesis",
		}
	}
	if role == roleTimeDelay && delayCalls == 0 {
		return &PayloadViolation{
			Kind:   ViolationMissingDelayCall,
			Detail: "time-delay probe must contain exactly one delay function call",
		}
	}
	return nil
}

func tokenizeAllowlist(src string) ([]sqlToken, *PayloadViolation) {
	var tokens []sqlToken
	i := 0
	for i < len(src) {
		ch := src[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		switch ch {
		case '=':
			tokens = append(tokens, sqlToken{kind: tokEquals, value: "="})
			i++
		case '(':
			tokens = append(tokens, sqlToken{kind: tokLParen, value: "("})
			i++
		case ')':
			tokens = append(tokens, sqlToken{kind: tokRParen, value: ")"})
			i++
		case ',':
			tokens = append(tokens, sqlToken{kind: tokComma, value: ","})
			i++
		case '\'':
			end := i + 1
			for end < len(src) && src[end] != '\'' {
				if !isASCIIAlnum(src[end]) {
					return nil, &PayloadViolation{
						Kind:   ViolationDisallowedToken,
						Detail: fmt.Sprintf("quoted literal contains non-alphanumeric byte %q", src[end]),
					}
				}
				end++
			}
			if end >= len(src) || end == i+1 {
				return nil, &PayloadViolation{
					Kind:   ViolationDisallowedToken,
					Detail: "unterminated or empty single-quoted literal",
				}
			}
			tokens = append(tokens, sqlToken{kind: tokQuotedAlnum, value: src[i : end+1]})
			i = end + 1
		default:
			if isASCIIDigit(ch) {
				start := i
				for i < len(src) && isASCIIDigit(src[i]) {
					i++
				}
				if i < len(src) && (isASCIIAlpha(src[i]) || src[i] == '_' || src[i] == '.') {
					return nil, &PayloadViolation{
						Kind:   ViolationDisallowedToken,
						Detail: fmt.Sprintf("invalid numeric token starting at %q", src[start:i+1]),
					}
				}
				tokens = append(tokens, sqlToken{kind: tokNumber, value: src[start:i]})
				continue
			}
			if isASCIIAlpha(ch) || ch == '_' {
				start := i
				for i < len(src) && (isASCIIAlnum(src[i]) || src[i] == '_' || src[i] == '.') {
					i++
				}
				word := src[start:i]
				upper := strings.ToUpper(word)
				if forbiddenKeywords[upper] {
					return nil, &PayloadViolation{
						Kind:   ViolationForbiddenKeyword,
						Detail: fmt.Sprintf("forbidden SQL keyword %q", word),
					}
				}
				if allowedKeywords[upper] {
					tokens = append(tokens, sqlToken{kind: tokKeyword, value: upper})
					continue
				}
				if _, ok := delayFunctions[upper]; ok {
					tokens = append(tokens, sqlToken{kind: tokDelayFunc, value: upper})
					continue
				}
				return nil, &PayloadViolation{
					Kind:   ViolationTableOrCatalogRef,
					Detail: fmt.Sprintf("disallowed identifier or table/catalog reference %q", word),
				}
			}
			return nil, &PayloadViolation{
				Kind:   ViolationDisallowedToken,
				Detail: fmt.Sprintf("disallowed character %q", ch),
			}
		}
	}
	return tokens, nil
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIAlnum(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b)
}
