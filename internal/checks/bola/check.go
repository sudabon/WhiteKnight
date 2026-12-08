// Package bola implements the built-in Check for broken object level
// authorization (BOLA / IDOR).
//
// The Check proposes candidates from static hotspots where a path parameter
// reaches a DB fetch without an owner or tenant check, plans non-destructive
// requests for the same object under several authentication contexts, and
// judges the responses against the owner's own baseline. It never uses an LLM.
package bola

import (
	"embed"
	"io/fs"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

//go:embed rules/*.yaml
var embeddedRules embed.FS

// Check is the BOLA Check. Its zero value is ready to use.
type Check struct{}

var (
	_ checks.Check        = Check{}
	_ static.RuleProvider = Check{}
)

// New returns the BOLA Check.
func New() Check { return Check{} }

// Class returns the vulnerability class bola.
func (Check) Class() model.VulnClass { return model.ClassBOLA }

// Destructive reports false: the Check only sends GET or HEAD requests without a body.
func (Check) Destructive() bool { return false }

// StaticRules returns the embedded Semgrep rules in file name order.
func (Check) StaticRules() []static.RuleFile {
	entries, err := fs.ReadDir(embeddedRules, "rules")
	if err != nil {
		panic("bola: embedded rules are missing: " + err.Error())
	}
	files := make([]static.RuleFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		data, err := embeddedRules.ReadFile("rules/" + entry.Name())
		if err != nil {
			panic("bola: read embedded rule " + entry.Name() + ": " + err.Error())
		}
		files = append(files, static.RuleFile{Name: entry.Name(), Content: data})
	}
	slices.SortFunc(files, func(a, b static.RuleFile) int { return strings.Compare(a.Name, b.Name) })
	return files
}
