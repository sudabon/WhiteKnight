// Package statictest provides test helpers for Check authors to validate
// Semgrep rules and run isolated static hotspot extraction against sample sources.
package statictest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// RequireSemgrep returns the Semgrep binary path to use in tests.
// If Semgrep is unavailable and WK_REQUIRE_SEMGREP=1 is set, the test fails;
// otherwise the test is skipped.
func RequireSemgrep(t testing.TB) string {
	t.Helper()
	bin := os.Getenv("WK_SEMGREP_PATH")
	if bin == "" {
		bin = config.DefaultSemgrepPath
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		if os.Getenv("WK_REQUIRE_SEMGREP") == "1" {
			t.Fatalf("WK_REQUIRE_SEMGREP=1 is set, but semgrep (%q) is not available: %v", bin, err)
		}
		t.Skipf("semgrep (%q) not found; set WK_REQUIRE_SEMGREP=1 to require it", bin)
	}
	return resolved
}

// ValidateWithSemgrep validates rules using WhiteKnight's Go rule validator
// (D5) and then runs Semgrep's offline strict rule validation under identical
// process isolation.
func ValidateWithSemgrep(t testing.TB, rules []static.RuleFile) error {
	t.Helper()
	bin := RequireSemgrep(t)

	providers, err := groupRulesByClass(rules)
	if err != nil {
		return err
	}
	compiled, err := static.CompileBuiltinAndProviders(providers)
	if err != nil {
		return err
	}

	workDir := t.TempDir()
	_, checksPath, err := compiled.WriteTo(filepath.Join(workDir, "rules"))
	if err != nil {
		return err
	}

	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	runner := semgrep.NewRunner(cfg, semgrep.NoopAuditor{})
	return runner.Validate(t.Context(), workDir, checksPath)
}

// ValidateBuiltinWithSemgrep validates the engine's embedded builtin rules with Semgrep.
func ValidateBuiltinWithSemgrep(t testing.TB) error {
	t.Helper()
	bin := RequireSemgrep(t)

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		return err
	}
	workDir := t.TempDir()
	builtinPath, _, err := compiled.WriteTo(filepath.Join(workDir, "rules"))
	if err != nil {
		return err
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	runner := semgrep.NewRunner(cfg, semgrep.NoopAuditor{})
	return runner.Validate(t.Context(), workDir, builtinPath)
}

// Run executes static hotspot analysis on srcDir with the provided check rules
// (and an optional CanonicalModel) under isolated Semgrep execution, returning
// the generated DataFlows.
func Run(t testing.TB, rules []static.RuleFile, srcDir string, baseModel ...*model.CanonicalModel) []model.DataFlow {
	t.Helper()
	bin := RequireSemgrep(t)

	providers, err := groupRulesByClass(rules)
	if err != nil {
		t.Fatalf("group rules: %v", err)
	}
	compiled, err := static.CompileBuiltinAndProviders(providers)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}

	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	runner := semgrep.NewRunner(cfg, semgrep.NoopAuditor{})
	analyzer := static.NewAnalyzer(cfg, runner, compiled)

	var m *model.CanonicalModel
	if len(baseModel) > 0 {
		m = baseModel[0]
	}
	res, err := analyzer.Analyze(t.Context(), uuid.New(), srcDir, m)
	if err != nil {
		t.Fatalf("static.Analyze: %v", err)
	}
	return res.Model.DataFlows
}

// groupRulesByClass inspects each rule's metadata.whiteknight.class so callers
// can pass RuleFiles directly to ValidateWithSemgrep / Run.
func groupRulesByClass(files []static.RuleFile) ([]static.ProviderRules, error) {
	var providers []static.ProviderRules
	for _, rf := range files {
		var parsed struct {
			Rules []struct {
				Metadata struct {
					WhiteKnight struct {
						Class string `yaml:"class"`
					} `yaml:"whiteknight"`
				} `yaml:"metadata"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(rf.Content, &parsed); err != nil {
			return nil, fmt.Errorf("parse rule file %q: %w", rf.Name, err)
		}
		class := model.VulnClass("")
		for _, r := range parsed.Rules {
			if r.Metadata.WhiteKnight.Class != "" {
				class = model.VulnClass(r.Metadata.WhiteKnight.Class)
				break
			}
		}
		if class == "" {
			class = model.ClassInjection // let ValidateAndCompileRules report missing class
		}
		providers = append(providers, static.ProviderRules{
			Class: class,
			Files: []static.RuleFile{rf},
		})
	}
	return providers, nil
}
