package investigation_test

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoTransportDependency ensures that none of the investigation or static
// analysis packages depend on internal/transport (even transitively).
func TestNoTransportDependency(t *testing.T) {
	pkgs := []string{
		"github.com/sudabon/whiteknight/internal/investigation",
		"github.com/sudabon/whiteknight/internal/static",
		"github.com/sudabon/whiteknight/internal/tools/semgrep",
	}
	const forbidden = "github.com/sudabon/whiteknight/internal/transport"

	for _, pkg := range pkgs {
		out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", pkg).Output() // #nosec G204 -- Fixed module package names.
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		for _, dep := range strings.Fields(string(out)) {
			if dep == forbidden || strings.HasPrefix(dep, forbidden+"/") {
				t.Errorf("package %s transitively depends on forbidden %s", pkg, dep)
			}
		}
	}
}
