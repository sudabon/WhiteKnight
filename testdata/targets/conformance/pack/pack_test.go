package pack

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wktarget/conformance"
)

func loadManifest(t *testing.T) *conformance.Manifest {
	t.Helper()
	m, err := conformance.LoadManifest(filepath.Join("..", conformance.DefaultManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func packAll(t *testing.T, m *conformance.Manifest) string {
	t.Helper()
	out := t.TempDir()
	if err := All(m, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func readZip(t *testing.T, file string) *zip.Reader {
	t.Helper()
	data, err := os.ReadFile(file) // #nosec G304 -- Files written by this test.
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxZipBytes {
		t.Errorf("%s is %d bytes, over %d", file, len(data), MaxZipBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func TestPackDeterministic(t *testing.T) {
	m := loadManifest(t)
	first, second := packAll(t, m), packAll(t, m)
	for _, tg := range m.Targets {
		dir := tg.Lang + "-" + tg.Variant
		var sums [2][32]byte
		for i, out := range []string{first, second} {
			data, err := os.ReadFile(filepath.Join(out, dir, "source.zip"))
			if err != nil {
				t.Fatal(err)
			}
			sums[i] = sha256.Sum256(data)
		}
		if sums[0] != sums[1] {
			t.Errorf("%s: the zips differ between runs", dir)
		}
		openapi, err := os.ReadFile(filepath.Join(first, dir, "openapi.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		original, err := os.ReadFile(filepath.Join(m.Root, tg.OpenAPI))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(openapi, original) {
			t.Errorf("%s: openapi.yaml is not a copy of %s", dir, tg.OpenAPI)
		}
	}
}

func TestPackEntries(t *testing.T) {
	m := loadManifest(t)
	out := packAll(t, m)
	for _, tg := range m.Targets {
		zr := readZip(t, filepath.Join(out, tg.Lang+"-"+tg.Variant, "source.zip"))
		var names []string
		for _, f := range zr.File {
			names = append(names, f.Name)
			if path.IsAbs(f.Name) || strings.Contains(f.Name, "\\") || path.Clean(f.Name) != f.Name || strings.HasPrefix(f.Name, "../") {
				t.Errorf("%s: entry %q is not a clean relative path", tg.ID, f.Name)
			}
			if !f.Mode().IsRegular() || f.Mode().Perm() != 0o644 {
				t.Errorf("%s: entry %s has mode %v, want a regular file with 0644", tg.ID, f.Name, f.Mode())
			}
			if !f.Modified.Equal(Epoch) {
				t.Errorf("%s: entry %s modified %v", tg.ID, f.Name, f.Modified)
			}
			for _, part := range strings.Split(f.Name, "/") {
				if slices.Contains(ExcludedDirs, part) || slices.Contains(ExcludedFiles, part) || part == "README.md" {
					t.Errorf("%s: entry %s must be excluded", tg.ID, f.Name)
				}
			}
		}
		if !slices.IsSorted(names) {
			t.Errorf("%s: entries are not sorted: %v", tg.ID, names)
		}
		if !slices.Contains(names, "openapi.yaml") {
			t.Errorf("%s: no openapi.yaml entry in %v", tg.ID, names)
		}
	}
}

func TestPackContainsManifestFiles(t *testing.T) {
	m := loadManifest(t)
	out := packAll(t, m)
	for _, tg := range m.Targets {
		zr := readZip(t, filepath.Join(out, tg.Lang+"-"+tg.Variant, "source.zip"))
		names := map[string]bool{}
		for _, f := range zr.File {
			names[f.Name] = true
		}
		var files []string
		for _, e := range tg.Endpoints {
			files = append(files, e.Handler.File)
		}
		for _, f := range tg.Expected {
			if f.Sink != nil {
				files = append(files, f.Sink.File)
			}
		}
		if len(files) == 0 {
			t.Errorf("%s: no files in the manifest", tg.ID)
		}
		for _, f := range files {
			if !names[f] {
				t.Errorf("%s: manifest file %s is not a zip entry", tg.ID, f)
			}
		}
	}
}

func TestPackRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "hosts")); err != nil {
		t.Fatal(err)
	}
	if _, err := Zip(dir); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("Zip = %v, want a symbolic link error", err)
	}
}

func TestPackExcludesAndLimits(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"app.py":                     "print(1)\n",
		"node_modules/pkg/index.js":  "x",
		"__pycache__/app.pyc":        "x",
		"dist/server.js":             "x",
		"sub/manifest.yaml":          "answer",
		"sub/keep.txt":               "keep",
		"bin/ordersapi":              "x",
		".venv/lib/site-packages/xx": "x",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := Zip(dir)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if !slices.Equal(names, []string{"app.py", "sub/keep.txt"}) {
		t.Errorf("entries = %v", names)
	}

	big := make([]byte, 2<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "big.bin"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Zip(dir); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("Zip = %v, want a size error", err)
	}
}
