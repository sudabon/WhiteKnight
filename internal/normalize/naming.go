package normalize

import (
	"strings"
	"unicode"
)

// irregularSingulars maps irregular plurals to their singular.
var irregularSingulars = map[string]string{
	"people":   "person",
	"children": "child",
	"data":     "data",
}

// kindName normalizes a path segment or schema name into an object kind:
// words split at "-", "_" and camelCase boundaries, lowercase snake_case, and
// the last word made singular (order-items and OrderItems become order_item).
// #9 and #12 match kinds by this name.
func kindName(s string) string {
	words := splitWords(s)
	if len(words) == 0 {
		return ""
	}
	words[len(words)-1] = singular(words[len(words)-1])
	return strings.Join(words, "_")
}

// splitWords splits s into lowercase words at separators, non-alphanumerics
// and camelCase boundaries ("HTTPServer" is http, server).
func splitWords(s string) []string {
	var (
		words []string
		cur   []rune
	)
	flush := func() {
		if len(cur) > 0 {
			words = append(words, string(cur))
			cur = cur[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, unicode.ToLower(r))
	}
	flush()
	return words
}

// singular applies the singularization rules: the irregular table, then
// ies→y, sses→ss, uses→us, xes/ches/shes→drop es, and a final s (not ss) dropped.
func singular(w string) string {
	if s, ok := irregularSingulars[w]; ok {
		return s
	}
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 3:
		return w[:len(w)-3] + "y"
	case strings.HasSuffix(w, "sses"), strings.HasSuffix(w, "uses"),
		strings.HasSuffix(w, "xes"), strings.HasSuffix(w, "ches"), strings.HasSuffix(w, "shes"):
		return w[:len(w)-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && len(w) > 1:
		return w[:len(w)-1]
	}
	return w
}

// lowerCamel converts a snake_case kind into lowerCamelCase (order_item is orderItem).
func lowerCamel(kind string) string {
	words := strings.Split(kind, "_")
	for i := 1; i < len(words); i++ {
		if words[i] != "" {
			words[i] = strings.ToUpper(words[i][:1]) + words[i][1:]
		}
	}
	return strings.Join(words, "")
}
