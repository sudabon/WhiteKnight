package static

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// fileCache caches staged source file contents in memory for fast offset slicing.
type fileCache struct {
	root  string
	files map[string][]byte
}

func newFileCache(root string) *fileCache {
	return &fileCache{
		root:  root,
		files: make(map[string][]byte),
	}
}

// ReadBytes returns the raw bytes of a relative slash path under root.
func (c *fileCache) ReadBytes(relPath string) ([]byte, error) {
	if data, ok := c.files[relPath]; ok {
		return data, nil
	}
	full := filepath.Join(c.root, filepath.FromSlash(relPath))
	data, err := os.ReadFile(full) // #nosec G304 -- Path is relative to private staging root.
	if err != nil {
		return nil, err
	}
	c.files[relPath] = data
	return data, nil
}

// Slice extracts [startOffset:endOffset] from relPath.
func (c *fileCache) Slice(relPath string, startOffset, endOffset int) (string, error) {
	data, err := c.ReadBytes(relPath)
	if err != nil {
		return "", err
	}
	if startOffset < 0 || endOffset < startOffset || endOffset > len(data) {
		return "", fmt.Errorf("offset range [%d:%d] out of bounds for %s (len %d)", startOffset, endOffset, relPath, len(data))
	}
	return string(data[startOffset:endOffset]), nil
}

// RelativePath normalizes a Semgrep output path (which may be absolute under
// srcRoot or already relative) to a clean project-relative slash path.
func RelativePath(srcRoot, p string) (string, error) {
	cleaned := filepath.Clean(p)
	if filepath.IsAbs(cleaned) {
		rel, err := filepath.Rel(srcRoot, cleaned)
		if err != nil {
			return "", err
		}
		cleaned = rel
	}
	slash := filepath.ToSlash(cleaned)
	slash = strings.TrimPrefix(slash, "./")
	if slash == "" || slash == "." || strings.HasPrefix(slash, "/") || strings.HasPrefix(slash, "../") || slash == ".." {
		return "", fmt.Errorf("path %q escapes source root", p)
	}
	return slash, nil
}

// DecodeStringLiteral decodes a single static string literal for lang ("go", "js", "ts", "python").
// Dynamic expressions (concatenation, variables, JS ${} templates, Python f-strings) return ("", false).
func DecodeStringLiteral(lang, raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	switch strings.ToLower(lang) {
	case "go":
		return decodeGoString(s)
	case "js", "ts", "javascript", "typescript", "express":
		return decodeJSString(s)
	case "py", "python", "fastapi", "flask":
		return decodePythonString(s)
	default:
		return "", false
	}
}

func decodeGoString(s string) (string, bool) {
	if len(s) < 2 {
		return "", false
	}
	if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '`' && s[len(s)-1] == '`') {
		v, err := strconv.Unquote(s)
		if err != nil {
			return "", false
		}
		return v, true
	}
	return "", false
}

func decodeJSString(s string) (string, bool) {
	if len(s) < 2 {
		return "", false
	}
	quote := s[0]
	if (quote != '\'' && quote != '"' && quote != '`') || s[len(s)-1] != quote {
		return "", false
	}
	body := s[1 : len(s)-1]
	if quote == '`' {
		// Reject template literals with ${...} interpolation.
		if hasUnescapedTemplateExpr(body) {
			return "", false
		}
	}
	return unescapeQuoted(body, quote)
}

func hasUnescapedTemplateExpr(body string) bool {
	escaped := false
	for i := 0; i < len(body); i++ {
		if escaped {
			escaped = false
			continue
		}
		if body[i] == '\\' {
			escaped = true
			continue
		}
		if body[i] == '$' && i+1 < len(body) && body[i+1] == '{' {
			return true
		}
	}
	return false
}

func decodePythonString(s string) (string, bool) {
	// Parse optional prefix (r, R, u, U); reject f, F, b, B.
	rawMode := false
	i := 0
	for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
		switch s[i] {
		case 'r', 'R':
			rawMode = true
		case 'u', 'U':
		default:
			// Reject f-strings (f/F) and bytes (b/B) or unknown prefixes.
			return "", false
		}
		i++
	}
	if i > 2 || i >= len(s) {
		return "", false
	}
	rest := s[i:]
	var quote string
	switch {
	case strings.HasPrefix(rest, `"""`) && strings.HasSuffix(rest, `"""`) && len(rest) >= 6:
		quote = `"""`
	case strings.HasPrefix(rest, `'''`) && strings.HasSuffix(rest, `'''`) && len(rest) >= 6:
		quote = `'''`
	case len(rest) >= 2 && (rest[0] == '"' || rest[0] == '\'') && rest[len(rest)-1] == rest[0]:
		quote = rest[:1]
	default:
		return "", false
	}
	body := rest[len(quote) : len(rest)-len(quote)]
	if len(quote) == 3 {
		// Reject embedded closing triple quote (would indicate concatenated strings).
		if strings.Contains(body, quote) {
			return "", false
		}
		if rawMode {
			return body, true
		}
		return unescapeQuoted(body, 0)
	}
	if rawMode {
		// Reject unescaped quote inside single-quoted raw string (e.g. r'a' + r'b').
		for j := 0; j < len(body); j++ {
			if body[j] == '\\' && j+1 < len(body) {
				j++
				continue
			}
			if body[j] == quote[0] {
				return "", false
			}
		}
		return body, true
	}
	return unescapeQuoted(body, quote[0])
}

func unescapeQuoted(body string, delim byte) (string, bool) {
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); i++ {
		ch := body[i]
		if delim != 0 && ch == delim {
			// Unescaped delimiter in the middle -> likely string concatenation ("a" + "b").
			return "", false
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		if i+1 >= len(body) {
			return "", false
		}
		i++
		switch body[i] {
		case '\\', '\'', '"', '`':
			b.WriteByte(body[i])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '0':
			b.WriteByte(0)
		case 'x':
			if i+2 >= len(body) {
				return "", false
			}
			v, err := strconv.ParseUint(body[i+1:i+3], 16, 8)
			if err != nil {
				return "", false
			}
			b.WriteByte(byte(v))
			i += 2
		case 'u':
			if i+1 < len(body) && body[i+1] == '{' {
				end := strings.IndexByte(body[i+2:], '}')
				if end <= 0 {
					return "", false
				}
				v, err := strconv.ParseUint(body[i+2:i+2+end], 16, 32)
				if err != nil || v > utf8.MaxRune || !utf8.ValidRune(rune(v)) {
					return "", false
				}
				b.WriteRune(rune(v))
				i += 2 + end
			} else if i+4 < len(body) {
				v, err := strconv.ParseUint(body[i+1:i+5], 16, 16)
				if err != nil {
					return "", false
				}
				b.WriteRune(rune(v))
				i += 4
			} else {
				return "", false
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(body[i])
		}
	}
	return b.String(), true
}

// DecodePythonMethodList parses a static list/tuple/set of HTTP method string
// literals (e.g. ["GET", "POST"]). Returns (nil, false) if dynamic or malformed.
func DecodePythonMethodList(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 {
		return nil, false
	}
	open, closeCh := s[0], s[len(s)-1]
	validPair := (open == '[' && closeCh == ']') || (open == '(' && closeCh == ')') || (open == '{' && closeCh == '}')
	if !validPair {
		return nil, false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, false
	}
	parts := splitTopLevelCSV(inner)
	methods := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue // trailing comma in tuple/list
		}
		v, ok := DecodeStringLiteral("python", p)
		if !ok {
			return nil, false
		}
		m := strings.ToUpper(strings.TrimSpace(v))
		if !isHTTPMethod(m) {
			return nil, false
		}
		methods = append(methods, m)
	}
	if len(methods) == 0 {
		return nil, false
	}
	return methods, true
}

func splitTopLevelCSV(s string) []string {
	var parts []string
	start := 0
	var inQuote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			inQuote = ch
		case ',':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func isHTTPMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE":
		return true
	default:
		return false
	}
}
