package bola_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const modulePath = "github.com/sudabon/whiteknight"

// TestImportDirection pins the import direction bola → checks, model, static
// and verify/oracle: the package must not depend on the built-in list (which
// imports it), on the Scope Gate (a Check sends only through its Sender), or on
// the LLM gateway (spec: proposal, planning and judgment never use an LLM, so
// they work, with zero LLM calls, when the LLM is disabled).
func TestImportDirection(t *testing.T) {
	deps := goList(t, "-deps", modulePath+"/internal/checks/bola")
	for _, forbidden := range []string{
		modulePath + "/internal/checks/builtin",
		modulePath + "/internal/transport",
		modulePath + "/internal/llm",
	} {
		if slices.Contains(deps, forbidden) {
			t.Errorf("internal/checks/bola depends on %s", forbidden)
		}
	}

	allowed := []string{
		modulePath + "/internal/checks",
		modulePath + "/internal/model",
		modulePath + "/internal/static",
		modulePath + "/internal/verify/oracle",
	}
	for _, imp := range goList(t, "-f", "{{join .Imports \"\\n\"}}", modulePath+"/internal/checks/bola") {
		if strings.HasPrefix(imp, modulePath+"/") && !slices.Contains(allowed, imp) {
			t.Errorf("internal/checks/bola imports %s; allowed internal imports are %v", imp, allowed)
		}
	}
}

func goList(t *testing.T, args ...string) []string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", append([]string{"list"}, args...)...) // #nosec G204 -- Fixed go list arguments.
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v: %v", args, err)
	}
	return strings.Fields(string(out))
}
