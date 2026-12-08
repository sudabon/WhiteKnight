//go:build linux || darwin

package preflight

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func checkFixture(t *testing.T) (dataConfig, systemChecks) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dataConfig{
		root: root, blobDir: filepath.Join(root, "blobs"),
		sourcesDir: filepath.Join(root, "nested", "sources"), tmpDir: filepath.Join(root, "tmp"),
		minFreeBytes: defaultMinFreeBytes,
	}, systemChecks{
		uid: os.Geteuid(),
		mounts: func() ([]mount, error) {
			return []mount{{path: "/", noexec: true}}, nil
		},
		freeBytes: func(string) (uint64, error) { return defaultMinFreeBytes, nil },
	}
}

func TestCheck_failures(t *testing.T) {
	const secret = "test-only-dummy-key"
	t.Setenv("WK_KEKS", secret)
	tests := []struct {
		code  string
		setup func(*testing.T, *dataConfig, *systemChecks)
	}{
		{"data_root_missing", func(_ *testing.T, cfg *dataConfig, _ *systemChecks) {
			cfg.root = filepath.Join(cfg.root, "missing")
		}},
		{"data_root_not_writable", func(t *testing.T, cfg *dataConfig, _ *systemChecks) {
			changeMode(t, cfg.root, 0500)
		}},
		{"data_root_not_directory", func(t *testing.T, cfg *dataConfig, _ *systemChecks) {
			cfg.root = filepath.Join(cfg.root, "file")
			writeFile(t, cfg.root)
		}},
		{"data_root_bad_owner", func(_ *testing.T, _ *dataConfig, system *systemChecks) {
			system.uid++
		}},
		{"data_root_too_permissive", func(t *testing.T, cfg *dataConfig, _ *systemChecks) {
			changeMode(t, cfg.root, 0720)
		}},
		{"data_root_exec_allowed", func(_ *testing.T, _ *dataConfig, system *systemChecks) {
			system.mounts = func() ([]mount, error) { return []mount{{path: "/"}}, nil }
		}},
		{"data_root_low_space", func(_ *testing.T, _ *dataConfig, system *systemChecks) {
			system.freeBytes = func(string) (uint64, error) { return defaultMinFreeBytes - 1, nil }
		}},
		{"path_outside_data_root", func(_ *testing.T, cfg *dataConfig, _ *systemChecks) {
			cfg.blobDir = cfg.root + "-other"
		}},
		{"symlink", func(t *testing.T, cfg *dataConfig, _ *systemChecks) {
			if err := os.Symlink(t.TempDir(), cfg.blobDir); err != nil {
				t.Fatal(err)
			}
		}},
		{"overlap", func(_ *testing.T, cfg *dataConfig, _ *systemChecks) {
			cfg.tmpDir = filepath.Dir(cfg.sourcesDir)
		}},
		{"nested_exec", func(_ *testing.T, cfg *dataConfig, system *systemChecks) {
			system.mounts = func() ([]mount, error) {
				return []mount{{path: "/", noexec: true}, {path: cfg.blobDir}}, nil
			}
		}},
		{"mount_error", func(_ *testing.T, _ *dataConfig, system *systemChecks) {
			system.mounts = func() ([]mount, error) { return nil, errors.New(secret) }
		}},
		{"space_error", func(_ *testing.T, _ *dataConfig, system *systemChecks) {
			system.freeBytes = func(string) (uint64, error) { return 0, errors.New(secret) }
		}},
	}
	alternateCodes := map[string]string{
		"symlink": "path_outside_data_root", "overlap": "path_overlap",
		"nested_exec": "data_root_exec_allowed", "mount_error": "data_root_mount_unavailable",
		"space_error": "data_root_space_unavailable",
	}
	for _, test := range tests {
		t.Run(test.code, func(t *testing.T) {
			cfg, system := checkFixture(t)
			test.setup(t, &cfg, &system)
			want := test.code
			if code, ok := alternateCodes[want]; ok {
				want = code
			}
			err := cfg.check(system, func(err error) { t.Fatalf("unexpected warning: %v", err) })
			if err == nil || !strings.HasPrefix(err.Error(), want+" ") || strings.Contains(err.Error(), secret) {
				t.Fatalf("check = %v, want redacted %s", err, want)
			}
		})
	}
}

func TestCheck_createsPrivatePathsAndCleansTmp(t *testing.T) {
	cfg, system := checkFixture(t)
	system.mounts = func() ([]mount, error) { return []mount{{path: "/"}}, nil }
	cfg.allowExec = true
	if err := os.MkdirAll(filepath.Join(cfg.tmpDir, "stale"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(cfg.tmpDir, "stale", "file"))
	outside := filepath.Join(t.TempDir(), "keep")
	writeFile(t, outside)
	if err := os.Symlink(outside, filepath.Join(cfg.tmpDir, "symlink")); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	if err := cfg.check(system, func(err error) { warnings = append(warnings, err.Error()) }); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || warnings[0] != "data_root_exec_allowed "+strconv.Quote(cfg.root) {
		t.Fatalf("warnings = %v", warnings)
	}
	for _, path := range []string{cfg.blobDir, filepath.Dir(cfg.sourcesDir), cfg.sourcesDir, cfg.tmpDir} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatalf("%s: mode = %v", path, info.Mode())
		}
	}
	if files, err := os.ReadDir(cfg.tmpDir); err != nil || len(files) != 0 {
		t.Fatalf("TMPDIR entries = %v, error = %v", files, err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal(err)
	}
}

func changeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, 0700); err != nil { //nolint:gosec // Restore the test directory before cleanup.
			t.Error(err)
		}
	})
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestStatfsAvailableBytes(t *testing.T) {
	tests := []struct {
		name      string
		blockSize int64
		blocks    uint64
		want      uint64
		wantErr   bool
	}{
		{name: "negative block size", blockSize: -4096, blocks: 10, wantErr: true},
		{name: "zero block size", blockSize: 0, blocks: 10, wantErr: true},
		{name: "normal", blockSize: 4096, blocks: 1024, want: 4096 * 1024},
		{name: "overflow clamps to max uint64", blockSize: 4096, blocks: math.MaxUint64, want: math.MaxUint64},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := statfsAvailableBytes(tc.blockSize, tc.blocks)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("statfsAvailableBytes(%d, %d) = %d, want error", tc.blockSize, tc.blocks, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("statfsAvailableBytes(%d, %d) unexpected error: %v", tc.blockSize, tc.blocks, err)
			}
			if got != tc.want {
				t.Fatalf("statfsAvailableBytes(%d, %d) = %d, want %d", tc.blockSize, tc.blocks, got, tc.want)
			}
		})
	}
}
