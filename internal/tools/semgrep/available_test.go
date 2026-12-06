package semgrep_test

import (
	"os"
	"os/exec"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// TestSemgrepAvailable verifies that a suitable Semgrep binary is available
// when WK_REQUIRE_SEMGREP=1 is set (as in CI). Without WK_REQUIRE_SEMGREP=1,
// it skips cleanly if semgrep is not installed locally.
func TestSemgrepAvailable(t *testing.T) {
	bin := os.Getenv("WK_SEMGREP_PATH")
	if bin == "" {
		bin = config.DefaultSemgrepPath
	}
	if _, err := exec.LookPath(bin); err != nil {
		if os.Getenv("WK_REQUIRE_SEMGREP") == "1" {
			t.Fatalf("WK_REQUIRE_SEMGREP=1 is set, but semgrep (%q) is not available: %v", bin, err)
		}
		t.Skipf("semgrep (%q) not found; set WK_REQUIRE_SEMGREP=1 to require it", bin)
	}

	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	runner := semgrep.NewRunner(cfg, semgrep.NoopAuditor{})
	ver, err := runner.CheckVersion(t.Context(), uuid.New(), t.TempDir())
	if err != nil {
		t.Fatalf("CheckVersion failed: %v", err)
	}
	if ver == "" {
		t.Fatal("CheckVersion returned empty version")
	}
}
