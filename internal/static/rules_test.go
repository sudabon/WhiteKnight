package static_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

func TestValidateRules(t *testing.T) {
	builtinFiles, err := static.BuiltinRuleFiles()
	if err != nil {
		t.Fatalf("BuiltinRuleFiles: %v", err)
	}
	if len(builtinFiles) == 0 {
		t.Fatal("expected embedded builtin rules")
	}

	validBolaRule := static.RuleFile{
		Name: "bola.yaml",
		Content: []byte(`rules:
  - id: wk-bola-test
    mode: search
    languages: [go]
    severity: WARNING
    message: test bola
    metadata:
      whiteknight:
        class: bola
    pattern: $DB.First($X, $ID)
`),
	}

	t.Run("valid_provider_rule", func(t *testing.T) {
		compiled, err := static.ValidateAndCompileRules(builtinFiles, []static.ProviderRules{
			{Class: model.ClassBOLA, Files: []static.RuleFile{validBolaRule}},
		})
		if err != nil {
			t.Fatalf("ValidateAndCompileRules unexpected error: %v", err)
		}
		if !bytes.Contains(compiled.CheckYAML, []byte("rule_id: wk-bola-test")) {
			t.Errorf("expected rule_id injection in CheckYAML:\n%s", compiled.CheckYAML)
		}
	})

	cases := []struct {
		name      string
		providers []static.ProviderRules
		wantSubs  []string
	}{
		{
			name: "class_mismatch",
			providers: []static.ProviderRules{{
				Class: model.ClassBOLA,
				Files: []static.RuleFile{{
					Name: "mismatch.yaml",
					Content: []byte(`rules:
  - id: bad-class-rule
    languages: [go]
    severity: ERROR
    message: x
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: foo()
`),
				}},
			}},
			wantSubs: []string{"bola", "bad-class-rule"},
		},
		{
			name: "duplicate_with_builtin",
			providers: []static.ProviderRules{{
				Class: model.ClassBOLA,
				Files: []static.RuleFile{{
					Name: "dup.yaml",
					Content: []byte(`rules:
  - id: wk-go-funcdef
    languages: [go]
    severity: ERROR
    message: x
    metadata:
      whiteknight:
        class: bola
    pattern: foo()
`),
				}},
			}},
			wantSubs: []string{"bola", "wk-go-funcdef"},
		},
		{
			name: "duplicate_across_providers",
			providers: []static.ProviderRules{
				{
					Class: model.ClassBOLA,
					Files: []static.RuleFile{{
						Name: "r1.yaml",
						Content: []byte(`rules:
  - id: shared-rule-id
    languages: [go]
    severity: ERROR
    message: x
    metadata:
      whiteknight:
        class: bola
    pattern: foo()
`),
					}},
				},
				{
					Class: model.ClassInjection,
					Files: []static.RuleFile{{
						Name: "r2.yaml",
						Content: []byte(`rules:
  - id: shared-rule-id
    languages: [go]
    severity: ERROR
    message: x
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: bar()
`),
					}},
				},
			},
			wantSubs: []string{"injection_sqli", "shared-rule-id"},
		},
		{
			name: "bare_registry_string",
			providers: []static.ProviderRules{{
				Class: model.ClassBOLA,
				Files: []static.RuleFile{{
					Name:    "registry.yaml",
					Content: []byte("rules:\n  - p/default\n"),
				}},
			}},
			wantSubs: []string{"bola", "p/default"},
		},
		{
			name: "top_level_include",
			providers: []static.ProviderRules{{
				Class: model.ClassBOLA,
				Files: []static.RuleFile{{
					Name: "inc.yaml",
					Content: []byte(`include:
  - https://example.com/rules.yaml
rules: []
`),
				}},
			}},
			wantSubs: []string{"bola", "include"},
		},
		{
			name: "forbidden_fix_key",
			providers: []static.ProviderRules{{
				Class: model.ClassInjection,
				Files: []static.RuleFile{{
					Name: "fix.yaml",
					Content: []byte(`rules:
  - id: sqli-with-fix
    languages: [go]
    severity: ERROR
    message: x
    fix: safe()
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: unsafe()
`),
				}},
			}},
			wantSubs: []string{"injection_sqli", "sqli-with-fix", "fix"},
		},
		{
			name: "unsupported_language",
			providers: []static.ProviderRules{{
				Class: model.ClassInjection,
				Files: []static.RuleFile{{
					Name: "lang.yaml",
					Content: []byte(`rules:
  - id: sqli-rust
    languages: [rust]
    severity: ERROR
    message: x
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: unsafe()
`),
				}},
			}},
			wantSubs: []string{"injection_sqli", "sqli-rust", "rust"},
		},
		{
			name: "unsupported_mode",
			providers: []static.ProviderRules{{
				Class: model.ClassInjection,
				Files: []static.RuleFile{{
					Name: "mode.yaml",
					Content: []byte(`rules:
  - id: sqli-join
    mode: join
    languages: [go]
    severity: ERROR
    message: x
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: unsafe()
`),
				}},
			}},
			wantSubs: []string{"injection_sqli", "sqli-join", "join"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := static.ValidateAndCompileRules(builtinFiles, tc.providers)
			if err == nil {
				t.Fatalf("expected validation error for case %s", tc.name)
			}
			for _, sub := range tc.wantSubs {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestAggregateRulesDeterministic(t *testing.T) {
	ruleA := static.RuleFile{
		Name: "a.yaml",
		Content: []byte(`rules:
  - id: z-rule
    languages: [go]
    severity: WARNING
    message: z
    metadata:
      whiteknight:
        class: bola
    pattern: z()
`),
	}
	ruleB := static.RuleFile{
		Name: "b.yaml",
		Content: []byte(`rules:
  - id: a-rule
    languages: [python]
    severity: ERROR
    message: a
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: a()
`),
	}

	c1, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassBOLA, Files: []static.RuleFile{ruleA}},
		{Class: model.ClassInjection, Files: []static.RuleFile{ruleB}},
	})
	if err != nil {
		t.Fatalf("compile 1: %v", err)
	}
	c2, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassInjection, Files: []static.RuleFile{ruleB}},
		{Class: model.ClassBOLA, Files: []static.RuleFile{ruleA}},
	})
	if err != nil {
		t.Fatalf("compile 2: %v", err)
	}

	if c1.Digest != c2.Digest {
		t.Errorf("digest mismatch: %s vs %s", c1.Digest, c2.Digest)
	}
	if !bytes.Equal(c1.BuiltinYAML, c2.BuiltinYAML) {
		t.Errorf("BuiltinYAML differs between runs")
	}
	if !bytes.Equal(c1.CheckYAML, c2.CheckYAML) {
		t.Errorf("CheckYAML differs between runs")
	}
}
