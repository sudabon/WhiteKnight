//go:build conformance

package conformance

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// These tests need the runnable targets published on 127.0.0.1; run them with
// `make -C testdata/targets conformance`.

var update = flag.Bool("update", false, "rewrite the golden files in testdata/golden")

// selectedTargets returns the runnable targets, narrowed by WK_TARGETS
// (comma-separated target IDs) when it is set.
func selectedTargets(t *testing.T, m *Manifest) []Target {
	t.Helper()
	runnable := m.Runnable()
	filter := strings.TrimSpace(os.Getenv("WK_TARGETS"))
	if filter == "" {
		return runnable
	}
	var out []Target
	for _, id := range strings.Split(filter, ",") {
		id = strings.TrimSpace(id)
		i := slices.IndexFunc(runnable, func(t Target) bool { return t.ID == id })
		if i < 0 {
			t.Fatalf("WK_TARGETS names %q, which is not a runnable target of the manifest", id)
		}
		out = append(out, runnable[i])
	}
	return out
}

func TestConformance(t *testing.T) {
	m := loadManifest(t)
	targets := selectedTargets(t, m)
	if len(targets) == 0 {
		t.Fatal("the manifest has no runnable targets")
	}
	checker := NewChecker(m)
	for _, target := range targets {
		t.Run(target.ID, func(t *testing.T) {
			report, err := checker.Check(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			for _, mm := range report.Mismatches {
				t.Error(mm)
			}
			compareGolden(t, target.ID, report.Bodies)
		})
	}
}

// compareGolden compares each body byte for byte with
// testdata/golden/<target>/<case>.json, or rewrites the directory with -update.
func compareGolden(t *testing.T, target string, bodies map[string][]byte) {
	t.Helper()
	dir := filepath.Join("testdata", "golden", target)
	if *update {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, body := range bodies {
			if err := os.WriteFile(filepath.Join(dir, name+".json"), body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%v (run `make -C testdata/targets conformance PKG=. ARGS=-update` to create the golden files)", err)
	}
	var stored []string
	for _, e := range entries {
		stored = append(stored, strings.TrimSuffix(e.Name(), ".json"))
	}
	if got := slices.Sorted(maps.Keys(bodies)); !slices.Equal(got, stored) {
		t.Errorf("%s: golden cases %v, observed %v", target, stored, got)
	}
	for _, name := range slices.Sorted(maps.Keys(bodies)) {
		want, err := os.ReadFile(filepath.Join(dir, name+".json")) // #nosec G304 -- Paths under this module's testdata.
		if err != nil {
			continue
		}
		if !bytes.Equal(want, bodies[name]) {
			t.Errorf("%s: %s differs from the golden file: want %q, got %q", target, name, want, bodies[name])
		}
	}
}

// TestConformanceResilience runs last: it waits for the database statement
// timeout and stops and restarts the database.
func TestConformanceResilience(t *testing.T) {
	m := loadManifest(t)
	targets := selectedTargets(t, m)
	client := LoopbackClient()
	get := func(t *testing.T, tg Target, path, query string) (Response, error) {
		k := &check{c: &Checker{Manifest: m, Client: client}, ctx: t.Context(), target: tg, report: &Report{Bodies: map[string][]byte{}}}
		return k.get(path, query, "")
	}

	t.Run("statement timeout", func(t *testing.T) {
		for _, tg := range targets {
			if f, _ := tg.ExpectedFinding(ClassSQLi); f.Verdict != VerdictVulnerable {
				continue
			}
			t.Run(tg.ID, func(t *testing.T) {
				t.Parallel()
				r, err := get(t, tg, "/products/search", searchQuery(PayloadLongSleep))
				if err != nil {
					t.Fatal(err)
				}
				if r.Status != http.StatusInternalServerError || !jsonEqual(r.Body, []byte(`{"error":"internal"}`)) || r.Elapsed >= 20*time.Second {
					t.Errorf("%s: %s with pg_sleep(20): expected 500 {\"error\":\"internal\"} within 20s, got %s in %s", tg.ID, epSearch, r, r.Elapsed)
				}
			})
		}
	})

	t.Run("database outage", func(t *testing.T) {
		restarted := false
		t.Cleanup(func() {
			if !restarted {
				_ = compose(t, "start", "targets-db")
			}
		})
		if err := compose(t, "stop", "targets-db"); err != nil {
			t.Fatal(err)
		}
		for _, tg := range targets {
			waitHealth(t, tg, get, http.StatusServiceUnavailable, 15*time.Second)
		}
		if err := compose(t, "start", "targets-db"); err != nil {
			t.Fatal(err)
		}
		restarted = true
		for _, tg := range targets {
			waitHealth(t, tg, get, http.StatusOK, 90*time.Second)
		}
	})
}

// compose runs a docker compose command on the targets project.
func compose(t *testing.T, args ...string) error {
	t.Helper()
	full := append([]string{"compose", "-p", "wk-targets", "-f", "compose.yaml", "-f", "compose.loopback.yaml"}, args...)
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), "docker", full...)
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker %s: %w\n%s", strings.Join(full, " "), err, out)
	}
	return nil
}

// waitHealth polls /healthz until it answers status.
func waitHealth(t *testing.T, tg Target, get func(*testing.T, Target, string, string) (Response, error), status int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	var last string
	for time.Now().Before(deadline) {
		r, err := get(t, tg, "/healthz", "")
		if err == nil && r.Status == status {
			return
		}
		last = fmt.Sprint(r, err)
		time.Sleep(500 * time.Millisecond)
	}
	t.Errorf("%s: %s: expected %d within %s, last got %s", tg.ID, epHealthz, status, within, last)
}
