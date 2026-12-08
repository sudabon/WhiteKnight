package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebDirConfig(t *testing.T) {
	valid := t.TempDir()
	if err := os.WriteFile(filepath.Join(valid, "index.html"), []byte("<!doctype html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	directoryIndex := t.TempDir()
	if err := os.Mkdir(filepath.Join(directoryIndex, "index.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	outsideIndex := t.TempDir()
	if err := os.Symlink(filepath.Join(valid, "index.html"), filepath.Join(outsideIndex, "index.html")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		dir     string
		wantErr bool
	}{
		{name: "unset"},
		{name: "valid", dir: valid},
		{name: "absent directory", dir: filepath.Join(t.TempDir(), "missing"), wantErr: true},
		{name: "absent index", dir: t.TempDir(), wantErr: true},
		{name: "directory index", dir: directoryIndex, wantErr: true},
		{name: "outside index", dir: outsideIndex, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnvMap()
			if tc.dir != "" {
				env["WK_WEB_DIR"] = tc.dir
			}
			cfg, err := LoadFrom(mapLookup(env))
			if err != nil {
				t.Fatal(err)
			}

			root, err := cfg.OpenWebDir()
			if root != nil {
				t.Cleanup(func() { _ = root.Close() })
			}
			if tc.wantErr {
				if root != nil || err == nil || !strings.Contains(err.Error(), "WK_WEB_DIR") {
					t.Fatalf("OpenWebDir() = %v, %v, want WK_WEB_DIR error", root, err)
				}
				return
			}
			if err != nil || (root == nil) != (tc.dir == "") {
				t.Errorf("OpenWebDir() = %v, %v for WK_WEB_DIR %q", root, err, tc.dir)
			}
		})
	}
}
