package sqli_test

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const modulePath = "github.com/sudabon/whiteknight"

// TestImportDirection pins the import direction sqli -> checks, config, model,
// static, and verify/oracle: the package must not depend on the built-in list
// (which imports it), on the Scope Gate (a Check sends only through its Sender
// and relies on verify.Observer for retry disabling and timing), or on the LLM
// gateway (verdicts are determined solely by deterministic oracles).
func TestImportDirection(t *testing.T) {
	deps := goList(t, "-deps", modulePath+"/internal/checks/sqli")
	for _, forbidden := range []string{
		modulePath + "/internal/checks/builtin",
		modulePath + "/internal/transport",
		modulePath + "/internal/llm",
	} {
		if slices.Contains(deps, forbidden) {
			t.Errorf("internal/checks/sqli depends on %s", forbidden)
		}
	}

	allowed := []string{
		modulePath + "/internal/checks",
		modulePath + "/internal/config",
		modulePath + "/internal/model",
		modulePath + "/internal/static",
		modulePath + "/internal/verify/oracle",
	}
	for _, imp := range goList(t, "-f", "{{join .Imports \"\\n\"}}", modulePath+"/internal/checks/sqli") {
		if strings.HasPrefix(imp, modulePath+"/") && !slices.Contains(allowed, imp) {
			t.Errorf("internal/checks/sqli imports %s; allowed internal imports are %v", imp, allowed)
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
