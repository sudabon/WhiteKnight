package static

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/model"
)

//go:embed rules/*.yaml
var embeddedBuiltinRules embed.FS

// RuleFile holds a single YAML rule document (top-level "rules" key only).
type RuleFile struct {
	Name    string
	Content []byte
}

// RuleProvider is optionally implemented by a Check to contribute class-specific
// Semgrep rules to static hotspot analysis.
type RuleProvider interface {
	StaticRules() []RuleFile
}

// ProviderRules associates a Check's vulnerability class with its StaticRules.
type ProviderRules struct {
	Class model.VulnClass
	Files []RuleFile
}

// ClassCheck is the minimal interface used to extract RuleProviders from a
// list of Check registrations without importing internal/checks.
type ClassCheck interface {
	Class() model.VulnClass
}

// CollectProviderRules inspects checks for optional RuleProvider implementations
// and returns their declared rules grouped by class.
func CollectProviderRules[T ClassCheck](checks []T) []ProviderRules {
	var out []ProviderRules
	for _, c := range checks {
		rp, ok := any(c).(RuleProvider)
		if !ok || rp == nil {
			continue
		}
		files := rp.StaticRules()
		if len(files) == 0 {
			continue
		}
		out = append(out, ProviderRules{
			Class: c.Class(),
			Files: files,
		})
	}
	return out
}

// BuiltinRuleFiles returns the engine-bundled route/function extraction rules.
func BuiltinRuleFiles() ([]RuleFile, error) {
	entries, err := fs.ReadDir(embeddedBuiltinRules, "rules")
	if err != nil {
		return nil, fmt.Errorf("read embedded builtin rules: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)

	files := make([]RuleFile, 0, len(names))
	for _, name := range names {
		data, err := embeddedBuiltinRules.ReadFile("rules/" + name)
		if err != nil {
			return nil, fmt.Errorf("read embedded rule %q: %w", name, err)
		}
		files = append(files, RuleFile{Name: name, Content: data})
	}
	return files, nil
}

// CompiledRules holds deterministically aggregated, validated rule YAML files
// ready to be written to a run workspace.
type CompiledRules struct {
	BuiltinYAML []byte
	CheckYAML   []byte
	Digest      string
	BuiltinIDs  []string
	CheckIDs    []string
}

// WriteTo writes builtin.yaml and checks.yaml into dir with mode 0600.
func (c *CompiledRules) WriteTo(dir string) (builtinPath, checksPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create rules dir: %w", err)
	}
	builtinPath = filepath.Join(dir, "builtin.yaml")
	checksPath = filepath.Join(dir, "checks.yaml")
	if err := os.WriteFile(builtinPath, c.BuiltinYAML, 0o600); err != nil {
		return "", "", fmt.Errorf("write builtin rules: %w", err)
	}
	if err := os.WriteFile(checksPath, c.CheckYAML, 0o600); err != nil {
		return "", "", fmt.Errorf("write check rules: %w", err)
	}
	return builtinPath, checksPath, nil
}

var allowedRuleKeys = map[string]bool{
	"id":                      true,
	"message":                 true,
	"severity":                true,
	"languages":               true,
	"metadata":                true,
	"mode":                    true,
	"options":                 true,
	"paths":                   true,
	"pattern":                 true,
	"patterns":                true,
	"pattern-either":          true,
	"pattern-not":             true,
	"pattern-inside":          true,
	"pattern-not-inside":      true,
	"pattern-regex":           true,
	"pattern-not-regex":       true,
	"metavariable-regex":      true,
	"metavariable-pattern":    true,
	"metavariable-comparison": true,
	"focus-metavariable":      true,
	"pattern-sources":         true,
	"pattern-sinks":           true,
	"pattern-sanitizers":      true,
	"pattern-propagators":     true,
}

var allowedLanguages = map[string]bool{
	"go":         true,
	"javascript": true,
	"js":         true,
	"typescript": true,
	"ts":         true,
	"python":     true,
}

var allowedModes = map[string]bool{
	"search": true,
	"taint":  true,
}

var ruleIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

type parsedRule struct {
	id   string
	data map[string]any
}

// CompileBuiltinAndProviders validates the engine's embedded builtin rules
// together with all provider rules and returns deterministically serialized YAML.
func CompileBuiltinAndProviders(providers []ProviderRules) (*CompiledRules, error) {
	builtinFiles, err := BuiltinRuleFiles()
	if err != nil {
		return nil, err
	}
	return ValidateAndCompileRules(builtinFiles, providers)
}

// ValidateAndCompileRules validates builtin and Check-provided rules per D5,
// injects metadata.whiteknight.rule_id, sorts rules deterministically by ID,
// and computes the SHA-256 digest of the combined rule set.
func ValidateAndCompileRules(builtinFiles []RuleFile, providers []ProviderRules) (*CompiledRules, error) {
	seenIDs := make(map[string]string) // ruleID -> source label

	builtinParsed, err := parseAndValidateGroup(builtinFiles, "", true, seenIDs)
	if err != nil {
		return nil, err
	}

	var checkParsed []parsedRule
	for _, prov := range providers {
		if !prov.Class.Valid() {
			return nil, fmt.Errorf("invalid rule provider class %q", prov.Class)
		}
		rules, pErr := parseAndValidateGroup(prov.Files, prov.Class, false, seenIDs)
		if pErr != nil {
			return nil, pErr
		}
		checkParsed = append(checkParsed, rules...)
	}

	slices.SortFunc(builtinParsed, func(a, b parsedRule) int { return cmp.Compare(a.id, b.id) })
	slices.SortFunc(checkParsed, func(a, b parsedRule) int { return cmp.Compare(a.id, b.id) })

	builtinYAML, err := marshalRulesYAML(builtinParsed)
	if err != nil {
		return nil, fmt.Errorf("marshal builtin rules: %w", err)
	}
	checkYAML, err := marshalRulesYAML(checkParsed)
	if err != nil {
		return nil, fmt.Errorf("marshal check rules: %w", err)
	}

	h := sha256.New()
	_, _ = h.Write(builtinYAML)
	_, _ = h.Write([]byte("\n---\n"))
	_, _ = h.Write(checkYAML)
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))

	builtinIDs := make([]string, len(builtinParsed))
	for i, r := range builtinParsed {
		builtinIDs[i] = r.id
	}
	checkIDs := make([]string, len(checkParsed))
	for i, r := range checkParsed {
		checkIDs[i] = r.id
	}

	return &CompiledRules{
		BuiltinYAML: builtinYAML,
		CheckYAML:   checkYAML,
		Digest:      digest,
		BuiltinIDs:  builtinIDs,
		CheckIDs:    checkIDs,
	}, nil
}

func parseAndValidateGroup(files []RuleFile, class model.VulnClass, isBuiltin bool, seenIDs map[string]string) ([]parsedRule, error) {
	owner := "builtin"
	if !isBuiltin {
		owner = fmt.Sprintf("check %q", class)
	}

	var out []parsedRule
	for _, f := range files {
		var doc yaml.Node
		if err := yaml.Unmarshal(f.Content, &doc); err != nil {
			return nil, fmt.Errorf("%s rule file %q: invalid YAML: %w", owner, f.Name, err)
		}
		if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
			return nil, fmt.Errorf("%s rule file %q: empty YAML document", owner, f.Name)
		}
		root := doc.Content[0]
		if root.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s rule file %q: top-level must be a mapping containing only 'rules'", owner, f.Name)
		}

		var rulesSeq *yaml.Node
		for i := 0; i < len(root.Content); i += 2 {
			k := root.Content[i].Value
			v := root.Content[i+1]
			if k != "rules" {
				return nil, fmt.Errorf("%s rule file %q: forbidden top-level key %q (only 'rules' is allowed)", owner, f.Name, k)
			}
			rulesSeq = v
		}
		if rulesSeq == nil {
			return nil, fmt.Errorf("%s rule file %q: missing required top-level 'rules' key", owner, f.Name)
		}
		if rulesSeq.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s rule file %q: 'rules' must be a list of rule mappings", owner, f.Name)
		}

		for idx, item := range rulesSeq.Content {
			if item.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%s rule file %q rule[%d]: rule entry must be a mapping (got %q)", owner, f.Name, idx, item.Value)
			}
			var ruleMap map[string]any
			if err := item.Decode(&ruleMap); err != nil {
				return nil, fmt.Errorf("%s rule file %q rule[%d]: decode rule: %w", owner, f.Name, idx, err)
			}
			pr, err := validateSingleRule(ruleMap, owner, class, isBuiltin, f.Name, idx, seenIDs)
			if err != nil {
				return nil, err
			}
			out = append(out, pr)
		}
	}
	return out, nil
}

func validateSingleRule(ruleMap map[string]any, owner string, class model.VulnClass, isBuiltin bool, fileName string, idx int, seenIDs map[string]string) (parsedRule, error) {
	rawID, _ := ruleMap["id"].(string)
	ruleLabel := fmt.Sprintf("rule[%d]", idx)
	if rawID != "" {
		ruleLabel = fmt.Sprintf("rule %q", rawID)
	}

	if !ruleIDPattern.MatchString(rawID) {
		return parsedRule{}, fmt.Errorf("%s (%s %s): invalid or missing rule id %q", owner, fileName, ruleLabel, rawID)
	}
	if prevOwner, dup := seenIDs[rawID]; dup {
		return parsedRule{}, fmt.Errorf("%s (%s): duplicate rule id %q (already defined in %s)", owner, fileName, rawID, prevOwner)
	}

	// Verify all keys are in the strict allowlist (blocks fix, fix-regex, include, extends, etc.).
	for k := range ruleMap {
		if !allowedRuleKeys[k] {
			return parsedRule{}, fmt.Errorf("%s (%s %s): forbidden rule key %q", owner, fileName, ruleLabel, k)
		}
	}

	// Verify no remote URLs or external paths in `paths` if present.
	if pathsVal, ok := ruleMap["paths"]; ok {
		if err := validateRulePaths(pathsVal); err != nil {
			return parsedRule{}, fmt.Errorf("%s (%s %s): %w", owner, fileName, ruleLabel, err)
		}
	}

	// Verify languages.
	langs, err := extractStringList(ruleMap["languages"])
	if err != nil || len(langs) == 0 {
		return parsedRule{}, fmt.Errorf("%s (%s %s): 'languages' must be a non-empty list of strings", owner, fileName, ruleLabel)
	}
	for _, lang := range langs {
		if !allowedLanguages[strings.ToLower(lang)] {
			return parsedRule{}, fmt.Errorf("%s (%s %s): unsupported language %q", owner, fileName, ruleLabel, lang)
		}
	}

	// Verify mode (optional, defaults to "search").
	if rawMode, exists := ruleMap["mode"]; exists {
		modeStr, ok := rawMode.(string)
		if !ok || !allowedModes[modeStr] {
			return parsedRule{}, fmt.Errorf("%s (%s %s): unsupported mode %v (must be search or taint)", owner, fileName, ruleLabel, rawMode)
		}
	}

	// Verify/inject metadata.whiteknight.
	meta := ensureMap(ruleMap, "metadata")
	wk := ensureMap(meta, "whiteknight")
	if !isBuiltin {
		ruleClass, _ := wk["class"].(string)
		if ruleClass == "" {
			return parsedRule{}, fmt.Errorf("%s (%s %s): missing metadata.whiteknight.class", owner, fileName, ruleLabel)
		}
		if model.VulnClass(ruleClass) != class {
			return parsedRule{}, fmt.Errorf("%s (%s %s): metadata.whiteknight.class %q does not match Check class %q", owner, fileName, ruleLabel, ruleClass, class)
		}
	}
	wk["rule_id"] = rawID
	meta["whiteknight"] = wk
	ruleMap["metadata"] = meta

	seenIDs[rawID] = owner
	return parsedRule{id: rawID, data: ruleMap}, nil
}

func validateRulePaths(v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return errors.New("'paths' must be a mapping")
	}
	for key, val := range m {
		if key != "include" && key != "exclude" {
			return fmt.Errorf("unsupported paths key %q", key)
		}
		items, err := extractStringList(val)
		if err != nil {
			return fmt.Errorf("paths.%s must be a list of strings", key)
		}
		for _, p := range items {
			if strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.Contains(p, "://") {
				return fmt.Errorf("paths.%s contains forbidden path %q", key, p)
			}
		}
	}
	return nil
}

func extractStringList(v any) ([]string, error) {
	slice, ok := v.([]any)
	if !ok {
		return nil, errors.New("not a list")
	}
	out := make([]string, 0, len(slice))
	for _, item := range slice {
		s, ok := item.(string)
		if !ok {
			return nil, errors.New("list element is not a string")
		}
		out = append(out, s)
	}
	return out, nil
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok {
		return existing
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

func marshalRulesYAML(rules []parsedRule) ([]byte, error) {
	items := make([]map[string]any, len(rules))
	for i, r := range rules {
		items[i] = r.data
	}
	doc := map[string]any{"rules": items}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
