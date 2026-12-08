package normalize

import (
	"strconv"
	"strings"
)

// pointer builds a JSON Pointer prefixed with "#" from unescaped tokens.
func pointer(tokens ...string) string {
	var sb strings.Builder
	sb.WriteByte('#')
	for _, t := range tokens {
		sb.WriteByte('/')
		sb.WriteString(escapeToken(t))
	}
	return sb.String()
}

// child appends unescaped tokens to a JSON Pointer.
func child(ptr string, tokens ...string) string {
	var sb strings.Builder
	sb.WriteString(ptr)
	for _, t := range tokens {
		sb.WriteByte('/')
		sb.WriteString(escapeToken(t))
	}
	return sb.String()
}

func childIndex(ptr string, i int) string {
	return ptr + "/" + strconv.Itoa(i)
}

// escapeToken applies the RFC 6901 escapes (~ as ~0, / as ~1).
func escapeToken(t string) string {
	if !strings.ContainsAny(t, "~/") {
		return t
	}
	return strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1")
}

// parseLocalRef splits a local reference ("#/a/b") into unescaped tokens. It
// percent-decodes the fragment first, as URI fragments may be encoded.
func parseLocalRef(ref string) ([]string, bool) {
	frag, ok := strings.CutPrefix(ref, "#")
	if !ok {
		return nil, false
	}
	frag, ok = percentDecode(frag)
	if !ok {
		return nil, false
	}
	if frag == "" {
		return []string{}, true
	}
	rest, ok := strings.CutPrefix(frag, "/")
	if !ok {
		// "#name" is a plain-name fragment ($anchor), which is not supported.
		return nil, false
	}
	tokens := strings.Split(rest, "/")
	for i, t := range tokens {
		if strings.Contains(t, "~") {
			t, ok = unescapeToken(t)
			if !ok {
				return nil, false
			}
			tokens[i] = t
		}
	}
	return tokens, true
}

func unescapeToken(t string) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(t); i++ {
		if t[i] != '~' {
			sb.WriteByte(t[i])
			continue
		}
		if i+1 >= len(t) {
			return "", false
		}
		switch t[i+1] {
		case '0':
			sb.WriteByte('~')
		case '1':
			sb.WriteByte('/')
		default:
			return "", false
		}
		i++
	}
	return sb.String(), true
}

func percentDecode(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, true
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			sb.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", false
		}
		sb.WriteByte(byte(v))
		i += 2
	}
	return sb.String(), true
}

// refOf returns the $ref value of a reference object.
func refOf(n *node) (string, bool) {
	v := n.get("$ref")
	if v == nil || v.kind != scalarNode {
		return "", false
	}
	return v.value, true
}

// lookup resolves a local reference against the document root and returns
// the target and its canonical pointer.
func (b *builder) lookup(ref string) (*node, string, bool) {
	tokens, ok := parseLocalRef(ref)
	if !ok {
		return nil, "", false
	}
	cur := b.root
	for _, t := range tokens {
		switch cur.kind {
		case mappingNode:
			cur = cur.get(t)
		case sequenceNode:
			i, err := strconv.Atoi(t)
			if err != nil || i < 0 || i >= len(cur.items) || (len(t) > 1 && t[0] == '0') {
				return nil, "", false
			}
			cur = cur.items[i]
		default:
			cur = nil
		}
		if cur == nil {
			return nil, "", false
		}
	}
	return cur, pointer(tokens...), true
}

// deref follows the reference chain of a non-schema element (parameter,
// request body, response, path item, security scheme, example) and returns
// the element with its pointer. A failed reference is recorded as a warning
// at ptr, and the caller excludes the element.
func (b *builder) deref(n *node, ptr string) (*node, string, bool) {
	seen := make(map[string]bool)
	from := ptr
	for hops := 0; ; hops++ {
		ref, isRef := refOf(n)
		if !isRef {
			return n, ptr, true
		}
		if !strings.HasPrefix(ref, "#") {
			b.warn(WarnExternalRefUnresolved, from, "external reference %s is not resolved", quote(ref))
			return nil, "", false
		}
		if hops >= b.lim.MaxRefChain {
			b.warn(WarnRefUnresolved, from, "reference %s exceeds the chain limit of %d", quote(ref), b.lim.MaxRefChain)
			return nil, "", false
		}
		target, targetPtr, ok := b.lookup(ref)
		if !ok {
			b.warn(WarnRefUnresolved, from, "reference %s has no target", quote(ref))
			return nil, "", false
		}
		if seen[targetPtr] {
			b.warn(WarnRefUnresolved, from, "reference %s is circular", quote(ref))
			return nil, "", false
		}
		seen[targetPtr] = true
		n, ptr = target, targetPtr
	}
}
