package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
)

// Match configures JSON Pointer (RFC 6901) filtering for body comparisons.
type Match struct {
	Ignore []string
	Only   []string
}

// Comparison is the result of comparing two Observations.
type Comparison struct {
	Equal      bool
	Comparable bool
	Reason     string
}

type ignoredSentinel struct{}

// EqualBody compares the bodies of a and b.
// When both bodies parse as valid JSON, they are compared semantically ignoring
// key order and whitespace, with Match.Ignore and Match.Only applied.
// Otherwise, bodies are compared byte-for-byte.
// Truncated or missing observations are never comparable.
func EqualBody(a, b Observation, m Match) Comparison {
	if a.Missing || b.Missing {
		return Comparison{Equal: false, Comparable: false, Reason: "missing response"}
	}
	if a.Truncated || b.Truncated {
		return Comparison{Equal: false, Comparable: false, Reason: "response body truncated"}
	}

	va, okA := parseJSON(a.Body)
	vb, okB := parseJSON(b.Body)
	if !okA || !okB {
		if bytes.Equal(a.Body, b.Body) {
			return Comparison{Equal: true, Comparable: true, Reason: "raw bodies match"}
		}
		return Comparison{Equal: false, Comparable: true, Reason: "raw bodies differ"}
	}

	if len(m.Ignore) > 0 {
		va = cloneJSON(va)
		vb = cloneJSON(vb)
		for _, ptr := range m.Ignore {
			tokens, valid := parseJSONPointer(ptr)
			if !valid {
				continue
			}
			va = removeAtPointer(va, tokens)
			vb = removeAtPointer(vb, tokens)
		}
	}

	if len(m.Only) > 0 {
		for _, ptr := range m.Only {
			tokens, valid := parseJSONPointer(ptr)
			if !valid {
				return Comparison{Equal: false, Comparable: true, Reason: fmt.Sprintf("invalid pointer %q", ptr)}
			}
			subA, foundA := resolvePointer(va, tokens)
			subB, foundB := resolvePointer(vb, tokens)
			if !foundA || !foundB {
				return Comparison{Equal: false, Comparable: true, Reason: fmt.Sprintf("pointer %q missing", ptr)}
			}
			if !jsonEqual(subA, subB) {
				return Comparison{Equal: false, Comparable: true, Reason: fmt.Sprintf("value at %q differs", ptr)}
			}
		}
		return Comparison{Equal: true, Comparable: true, Reason: "selected JSON fields match"}
	}

	if jsonEqual(va, vb) {
		return Comparison{Equal: true, Comparable: true, Reason: "JSON bodies match"}
	}
	return Comparison{Equal: false, Comparable: true, Reason: "JSON bodies differ"}
}

// EqualResponse compares both HTTP status code and body equivalence of a and b.
func EqualResponse(a, b Observation, m Match) Comparison {
	if a.Missing || b.Missing {
		return Comparison{Equal: false, Comparable: false, Reason: "missing response"}
	}
	if a.Truncated || b.Truncated {
		return Comparison{Equal: false, Comparable: false, Reason: "response body truncated"}
	}
	if a.Status != b.Status {
		return Comparison{
			Equal:      false,
			Comparable: true,
			Reason:     fmt.Sprintf("status codes differ (%d vs %d)", a.Status, b.Status),
		}
	}
	return EqualBody(a, b, m)
}

func parseJSON(data []byte) (any, bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return v, true
}

// parseJSONPointer parses an RFC 6901 JSON Pointer into unescaped reference tokens.
func parseJSONPointer(ptr string) ([]string, bool) {
	if ptr == "" {
		return nil, true
	}
	if ptr[0] != '/' {
		return nil, false
	}
	parts := strings.Split(ptr[1:], "/")
	tokens := make([]string, len(parts))
	for i, part := range parts {
		// Check for invalid escape sequences (~ not followed by 0 or 1).
		for j := 0; j < len(part); j++ {
			if part[j] == '~' {
				if j+1 >= len(part) || (part[j+1] != '0' && part[j+1] != '1') {
					return nil, false
				}
				j++
			}
		}
		t := strings.ReplaceAll(part, "~1", "/")
		t = strings.ReplaceAll(t, "~0", "~")
		tokens[i] = t
	}
	return tokens, true
}

func resolvePointer(v any, tokens []string) (any, bool) {
	cur := v
	for _, tok := range tokens {
		switch x := cur.(type) {
		case map[string]any:
			next, ok := x[tok]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			idx, ok := parseArrayIndex(tok, len(x))
			if !ok {
				return nil, false
			}
			cur = x[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func removeAtPointer(v any, tokens []string) any {
	if len(tokens) == 0 {
		return ignoredSentinel{}
	}
	switch x := v.(type) {
	case map[string]any:
		key := tokens[0]
		if len(tokens) == 1 {
			delete(x, key)
			return x
		}
		if child, ok := x[key]; ok {
			x[key] = removeAtPointer(child, tokens[1:])
		}
		return x
	case []any:
		idx, ok := parseArrayIndex(tokens[0], len(x))
		if !ok {
			return x
		}
		if len(tokens) == 1 {
			x[idx] = ignoredSentinel{}
			return x
		}
		x[idx] = removeAtPointer(x[idx], tokens[1:])
		return x
	default:
		return v
	}
}

func parseArrayIndex(tok string, length int) (int, bool) {
	if tok == "" || (len(tok) > 1 && tok[0] == '0') {
		return 0, false
	}
	idx, err := strconv.Atoi(tok)
	if err != nil || idx < 0 || idx >= length {
		return 0, false
	}
	return idx, true
}

func cloneJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			cp[k] = cloneJSON(val)
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, val := range x {
			cp[i] = cloneJSON(val)
		}
		return cp
	default:
		return v
	}
}

func jsonEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	switch xa := a.(type) {
	case ignoredSentinel:
		_, ok := b.(ignoredSentinel)
		return ok
	case bool:
		xb, ok := b.(bool)
		return ok && xa == xb
	case string:
		xb, ok := b.(string)
		return ok && xa == xb
	case json.Number:
		xb, ok := b.(json.Number)
		if !ok {
			return false
		}
		return jsonNumberEqual(xa, xb)
	case []any:
		xb, ok := b.([]any)
		if !ok || len(xa) != len(xb) {
			return false
		}
		for i := range xa {
			if !jsonEqual(xa[i], xb[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		xb, ok := b.(map[string]any)
		if !ok || len(xa) != len(xb) {
			return false
		}
		for k, va := range xa {
			vb, exists := xb[k]
			if !exists || !jsonEqual(va, vb) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func jsonNumberEqual(a, b json.Number) bool {
	if a == b {
		return true
	}
	ra, okA := new(big.Rat).SetString(string(a))
	rb, okB := new(big.Rat).SetString(string(b))
	if okA && okB {
		return ra.Cmp(rb) == 0
	}
	fa, errA := a.Float64()
	fb, errB := b.Float64()
	return errA == nil && errB == nil && fa == fb
}
