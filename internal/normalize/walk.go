package normalize

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ctxCheckInterval is the number of node visits between context checks.
const ctxCheckInterval = 1024

// mergeIndexThreshold is the mapping size above which key lookups are indexed.
const mergeIndexThreshold = 16

type nodeKind uint8

const (
	scalarNode nodeKind = iota + 1
	mappingNode
	sequenceNode
)

// node is a parsed YAML/JSON value with aliases resolved and merge keys
// applied. Nodes reached through an alias are shared, so memory stays
// proportional to the document.
type node struct {
	kind nodeKind
	// tag is the resolved short tag of a scalar (for example !!str or !!int).
	tag   string
	value string
	line  int
	keys  []string
	vals  []*node
	items []*node
	index map[string]int
	// size is the node count with aliases expanded; height the collection nesting.
	size   int64
	height int
}

// get returns the value of key in a mapping, or nil.
func (n *node) get(key string) *node {
	if n == nil || n.kind != mappingNode {
		return nil
	}
	if n.index != nil {
		if i, ok := n.index[key]; ok {
			return n.vals[i]
		}
		return nil
	}
	for i, k := range n.keys {
		if k == key {
			return n.vals[i]
		}
	}
	return nil
}

// field returns the value of key like get, but treats an explicit null
// (a key written without a value) as absent.
func (n *node) field(key string) *node {
	if v := n.get(key); v != nil && !isNull(v) {
		return v
	}
	return nil
}

// str returns the value of a scalar child, or "" when absent or not a scalar.
func (n *node) str(key string) string {
	if v := n.get(key); v != nil && v.kind == scalarNode && v.tag != "!!null" {
		return v.value
	}
	return ""
}

// isTrue reports whether the child key is the boolean true.
func (n *node) isTrue(key string) bool {
	v, ok := n.boolean(key)
	return ok && v
}

// boolean returns the boolean value of the child key.
func (n *node) boolean(key string) (value, ok bool) {
	v := n.get(key)
	if v == nil || v.kind != scalarNode || v.tag != "!!bool" {
		return false, false
	}
	b, err := strconv.ParseBool(v.value)
	return b, err == nil
}

func (n *node) isMapping() bool  { return n != nil && n.kind == mappingNode }
func (n *node) isSequence() bool { return n != nil && n.kind == sequenceNode }

// stringList returns the scalar items of a sequence child.
func (n *node) stringList(key string) []string {
	v := n.get(key)
	if !v.isSequence() {
		return nil
	}
	var out []string
	for _, item := range v.items {
		if item.kind == scalarNode && item.tag != "!!null" {
			out = append(out, item.value)
		}
	}
	return out
}

var yamlErrorLine = regexp.MustCompile(`^yaml: line ([0-9]+): `)

// parseDocument parses doc as a single YAML (or JSON) document. It rejects
// empty input and additional documents. Aliases stay unexpanded.
func parseDocument(ctx context.Context, doc []byte) (*yaml.Node, error) {
	doc = bytes.TrimPrefix(doc, []byte{0xef, 0xbb, 0xbf})
	dec := yaml.NewDecoder(contextReader{ctx, bytes.NewReader(doc)})
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, newError(CodeParseError, "", "the document is empty")
		}
		return nil, yamlError(ctx, err)
	}
	var extra yaml.Node
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, yamlError(ctx, err)
	default:
		return nil, newError(CodeParseError, lineLocation(extra.Line), "the document must contain a single YAML document")
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return nil, newError(CodeParseError, "", "the document is empty")
	}
	return root.Content[0], nil
}

func yamlError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	msg, location := strings.TrimPrefix(err.Error(), "yaml: "), ""
	if m := yamlErrorLine.FindStringSubmatch(err.Error()); m != nil {
		msg, location = err.Error()[len(m[0]):], "line:"+m[1]
	}
	if strings.HasPrefix(msg, "exceeded max depth") {
		return newError(CodeLimitExceeded, location, "the nesting depth exceeds the parser limit")
	}
	return newError(CodeParseError, location, "%s", fragment(msg))
}

func lineLocation(line int) string {
	if line <= 0 {
		return ""
	}
	return "line:" + strconv.Itoa(line)
}

// contextReader stops reading once ctx is done.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// budget counts node visits against the limit and checks ctx periodically.
type budget struct {
	ctx      context.Context
	max      int64
	visits   int64
	nextTick int64
}

func newBudget(ctx context.Context, maxNodes int64) *budget {
	return &budget{ctx: ctx, max: maxNodes, nextTick: ctxCheckInterval}
}

// spend adds n visits and fails once the limit is passed or ctx is done.
func (b *budget) spend(n int64) error {
	if n > b.max-b.visits {
		b.visits = b.max + 1
		return newError(CodeLimitExceeded, "", "the document expands to more than %d nodes", b.max)
	}
	b.visits += n
	if b.visits >= b.nextTick {
		b.nextTick = b.visits - b.visits%ctxCheckInterval + ctxCheckInterval
		if err := b.ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// walker converts a yaml.Node tree into nodes, enforcing the visit budget and
// the nesting limit with aliases and merge keys expanded, and rejecting
// duplicate keys.
type walker struct {
	budget   *budget
	maxDepth int
	memo     map[*yaml.Node]*node
	active   map[*yaml.Node]bool
}

func walk(root *yaml.Node, b *budget, maxDepth int) (*node, error) {
	w := &walker{budget: b, maxDepth: maxDepth, memo: make(map[*yaml.Node]*node), active: make(map[*yaml.Node]bool)}
	return w.convert(root, 0)
}

func (w *walker) depthError(line int) error {
	return newError(CodeLimitExceeded, lineLocation(line), "the nesting depth exceeds %d", w.maxDepth)
}

// convert returns the node of y, which sits below depth enclosing collections.
func (w *walker) convert(y *yaml.Node, depth int) (*node, error) {
	if y.Kind == yaml.AliasNode {
		return w.alias(y, depth)
	}
	if n, ok := w.memo[y]; ok {
		// An anchored node converted before (an alias resolved ahead of it).
		if err := w.budget.spend(n.size); err != nil {
			return nil, err
		}
		if depth+n.height > w.maxDepth {
			return nil, w.depthError(y.Line)
		}
		return n, nil
	}
	if err := w.budget.spend(1); err != nil {
		return nil, err
	}
	var (
		n   *node
		err error
	)
	switch y.Kind {
	case yaml.ScalarNode:
		n = &node{kind: scalarNode, tag: y.ShortTag(), value: y.Value, line: y.Line, size: 1}
	case yaml.SequenceNode, yaml.MappingNode:
		if depth+1 > w.maxDepth {
			return nil, w.depthError(y.Line)
		}
		w.active[y] = true
		if y.Kind == yaml.SequenceNode {
			n, err = w.sequence(y, depth+1)
		} else {
			n, err = w.mapping(y, depth+1)
		}
		delete(w.active, y)
		if err != nil {
			return nil, err
		}
	default:
		return nil, newError(CodeParseError, lineLocation(y.Line), "unexpected YAML node")
	}
	if y.Anchor != "" {
		w.memo[y] = n
	}
	return n, nil
}

// alias returns the shared node of an alias and charges its expanded size.
func (w *walker) alias(y *yaml.Node, depth int) (*node, error) {
	target := y.Alias
	if target == nil {
		return nil, newError(CodeParseError, lineLocation(y.Line), "unknown alias")
	}
	if w.active[target] {
		return nil, newError(CodeParseError, lineLocation(y.Line), "alias %s refers to a node that contains it", quote(y.Value))
	}
	if n, ok := w.memo[target]; ok {
		if err := w.budget.spend(n.size); err != nil {
			return nil, err
		}
		if depth+n.height > w.maxDepth {
			return nil, w.depthError(y.Line)
		}
		return n, nil
	}
	n, err := w.convert(target, depth)
	if err != nil {
		return nil, err
	}
	w.memo[target] = n
	return n, nil
}

func (w *walker) sequence(y *yaml.Node, depth int) (*node, error) {
	n := &node{kind: sequenceNode, line: y.Line, items: make([]*node, 0, len(y.Content)), size: 1, height: 1}
	for _, c := range y.Content {
		item, err := w.convert(c, depth)
		if err != nil {
			return nil, err
		}
		n.items = append(n.items, item)
		n.size = addSize(n.size, item.size)
		n.height = max(n.height, item.height+1)
	}
	return n, nil
}

func (w *walker) mapping(y *yaml.Node, depth int) (*node, error) {
	n := &node{kind: mappingNode, line: y.Line, size: 1, height: 1}
	seen := make(map[string]bool, len(y.Content)/2)
	var merged []*node
	for i := 0; i+1 < len(y.Content); i += 2 {
		keyNode := y.Content[i]
		key, err := w.key(keyNode)
		if err != nil {
			return nil, err
		}
		value, err := w.convert(y.Content[i+1], depth)
		if err != nil {
			return nil, err
		}
		if key == "<<" && isMergeKey(keyNode) {
			sources, err := mergeSources(value, keyNode.Line)
			if err != nil {
				return nil, err
			}
			merged = append(merged, sources...)
			continue
		}
		if seen[key] {
			return nil, newError(CodeParseError, lineLocation(keyNode.Line), "duplicate mapping key %s", quote(key))
		}
		seen[key] = true
		n.add(key, value)
	}
	// Explicit keys override merged ones; earlier merge sources override later ones.
	for _, src := range merged {
		if err := w.budget.spend(int64(len(src.keys))); err != nil {
			return nil, err
		}
		for j, key := range src.keys {
			if !seen[key] {
				seen[key] = true
				n.add(key, src.vals[j])
			}
		}
	}
	if len(n.keys) > mergeIndexThreshold {
		n.index = make(map[string]int, len(n.keys))
		for i, k := range n.keys {
			n.index[k] = i
		}
	}
	return n, nil
}

func (n *node) add(key string, value *node) {
	n.keys = append(n.keys, key)
	n.vals = append(n.vals, value)
	n.size = addSize(n.size, value.size)
	n.height = max(n.height, value.height+1)
}

// key returns the scalar value of a mapping key.
func (w *walker) key(y *yaml.Node) (string, error) {
	k := y
	if k.Kind == yaml.AliasNode && k.Alias != nil {
		k = k.Alias
	}
	if k.Kind != yaml.ScalarNode {
		return "", newError(CodeParseError, lineLocation(y.Line), "mapping keys must be scalars")
	}
	if err := w.budget.spend(1); err != nil {
		return "", err
	}
	return k.Value, nil
}

func isMergeKey(y *yaml.Node) bool {
	return y.Kind == yaml.ScalarNode && y.ShortTag() == "!!merge"
}

// mergeSources returns the mappings merged by a "<<" key: a mapping or a
// sequence of mappings.
func mergeSources(v *node, line int) ([]*node, error) {
	switch v.kind {
	case mappingNode:
		return []*node{v}, nil
	case sequenceNode:
		for _, item := range v.items {
			if item.kind != mappingNode {
				return nil, newError(CodeParseError, lineLocation(line), "a merge key must refer to mappings")
			}
		}
		return v.items, nil
	}
	return nil, newError(CodeParseError, lineLocation(line), "a merge key must refer to mappings")
}

// addSize adds sizes without overflowing; the budget rejects any sum this large.
func addSize(a, b int64) int64 {
	const ceiling = int64(1) << 62
	if a > ceiling-b {
		return ceiling
	}
	return a + b
}
