package static_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/static"
)

func TestStageSources(t *testing.T) {
	srcRoot := t.TempDir()

	write := func(rel, content string, mode os.FileMode) {
		t.Helper()
		full := filepath.Join(srcRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}

	// Eligible files (including executable bit on source to verify 0600 staging).
	write("main.go", "package main\nfunc main() {}\n", 0o755)
	write("src/app.ts", "export const x = 1;\n", 0o644)
	write("src/index.mjs", "export default {};\n", 0o644)
	write("app.py", "def ok(): pass\n", 0o644)

	// Excluded directories.
	write("node_modules/pkg/index.js", "app.get('/bad', fn)\n", 0o644)
	write("vendor/lib/routes.go", "package lib\n", 0o644)
	write("tests/routes.py", "def test_r(): pass\n", 0o644)
	write("__tests__/app.ts", "test('x', () => {})\n", 0o644)
	write(".git/hooks/pre-commit.py", "print(1)\n", 0o644)
	write("dist/bundle.js", "console.log(1)\n", 0o644)

	// Excluded files & ignore files.
	write("main_test.go", "package main\n", 0o644)
	write("test_orders.py", "def test_x(): pass\n", 0o644)
	write("orders_test.py", "def test_y(): pass\n", 0o644)
	write("conftest.py", "import pytest\n", 0o644)
	write("src/app.test.ts", "export {};\n", 0o644)
	write("src/app.spec.js", "module.exports = {};\n", 0o644)
	write("src/types.d.ts", "export type T = string;\n", 0o644)
	write(".semgrepignore", "main.go\n", 0o644)
	write(".gitignore", "app.py\n", 0o644)
	write("README.md", "# hello\n", 0o644)

	// Oversized file.
	write("big.go", "package main\n// "+strings.Repeat("x", 2048)+"\n", 0o644)

	// Symlink (must be ignored).
	if err := os.Symlink(filepath.Join(srcRoot, "main.go"), filepath.Join(srcRoot, "link.go")); err != nil {
		t.Fatal(err)
	}

	staged, err := static.StageSources(srcRoot, 1024)
	if err != nil {
		t.Fatalf("StageSources: %v", err)
	}

	wantFiles := []string{"app.py", "main.go", "src/app.ts", "src/index.mjs"}
	if !slices.Equal(staged.Files, wantFiles) {
		t.Errorf("staged.Files = %v, want %v", staged.Files, wantFiles)
	}
	if staged.ScannedCount != len(wantFiles) {
		t.Errorf("ScannedCount = %d, want %d", staged.ScannedCount, len(wantFiles))
	}

	// Verify permissions are 0600 (no execute bit).
	for _, rel := range wantFiles {
		fi, err := os.Stat(filepath.Join(staged.SourceDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("stat staged %s: %v", rel, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("staged %s mode = %o, want 0600", rel, fi.Mode().Perm())
		}
	}

	// Verify excluded files and ignore files were not copied.
	for _, excluded := range []string{
		"node_modules/pkg/index.js",
		"vendor/lib/routes.go",
		"tests/routes.py",
		"main_test.go",
		".semgrepignore",
		".gitignore",
		"big.go",
		"link.go",
	} {
		if _, err := os.Lstat(filepath.Join(staged.SourceDir, filepath.FromSlash(excluded))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("excluded file %s was copied to staging", excluded)
		}
	}

	// Verify file_too_large warning for big.go.
	if len(staged.Warnings) != 1 {
		t.Fatalf("warnings = %+v, want 1 file_too_large warning", staged.Warnings)
	}
	if staged.Warnings[0].Code != static.WarnFileTooLarge || staged.Warnings[0].File != "big.go" {
		t.Errorf("warning = %+v, want code=file_too_large file=big.go", staged.Warnings[0])
	}

	// Verify Cleanup removes the temporary workspace completely.
	workDir := staged.WorkDir
	if err := staged.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(workDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("staging workspace %s still exists after Cleanup", workDir)
	}
}
