// Package sqli implements the built-in Check for SQL injection (injection_sqli).
//
// The Check proposes candidates from static hotspots where untrusted input
// enters a SQL string without parameterization, builds deterministic
// non-destructive verification plans (boolean differential and bounded
// time-delay probes), validates every injected fragment with a token allowlist,
// and determines the verdict solely through deterministic oracles without any
// LLM calls.
package sqli

import (
	"embed"
	"io/fs"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

//go:embed rules/*.yaml
var embeddedRules embed.FS

// Check is the built-in SQL injection Check.
type Check struct {
	cfg config.SQLi
	// fragmentBuilder defaults to buildFragment and can be overridden in
	// package-internal tests to exercise safety-validator rejection in Plan.
	fragmentBuilder func(role probeRole, ctx injectContext, dialect string, delaySeconds int) (string, error)
}

var (
	_ checks.Check        = (*Check)(nil)
	_ static.RuleProvider = (*Check)(nil)
)

// New validates cfg and returns a configured SQLi Check.
func New(cfg config.SQLi) (*Check, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	dialects, err := config.CanonicalSQLiDialects(cfg.Dialects)
	if err != nil {
		return nil, err
	}
	cfg.Dialects = dialects
	return &Check{cfg: cfg}, nil
}

// Class returns the vulnerability class injection_sqli.
func (*Check) Class() model.VulnClass { return model.ClassInjection }

// Destructive reports false: the Check only sends read-only GET probes.
func (*Check) Destructive() bool { return false }

// StaticRules returns the embedded Semgrep rules in file name order.
func (*Check) StaticRules() []static.RuleFile {
	entries, err := fs.ReadDir(embeddedRules, "rules")
	if err != nil {
		panic("sqli: embedded rules are missing: " + err.Error())
	}
	files := make([]static.RuleFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		data, err := embeddedRules.ReadFile("rules/" + entry.Name())
		if err != nil {
			panic("sqli: read embedded rule " + entry.Name() + ": " + err.Error())
		}
		files = append(files, static.RuleFile{Name: entry.Name(), Content: data})
	}
	slices.SortFunc(files, func(a, b static.RuleFile) int { return strings.Compare(a.Name, b.Name) })
	return files
}
