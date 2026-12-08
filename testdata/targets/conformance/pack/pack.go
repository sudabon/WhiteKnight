// Package pack writes deterministic source zips of the validation targets.
package pack

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wktarget/conformance"
)

// MaxZipBytes bounds a source zip.
const MaxZipBytes = 1 << 20

// Epoch is the modification time of every entry.
var Epoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// ExcludedDirs are dependency, build and tool directories that never enter a zip.
var ExcludedDirs = []string{".git", ".mypy_cache", ".pytest_cache", ".venv", "__pycache__", "bin", "dist", "node_modules", "venv"}

// ExcludedFiles are file names that never enter a zip; the answer manifest
// above all.
var ExcludedFiles = []string{".DS_Store", "manifest.yaml"}

// Zip returns a zip of the regular files below dir, with slash-separated
// relative names in byte order, mode 0644 and a fixed modification time. A
// symbolic link or another non-regular file is an error, as is a zip over
// MaxZipBytes.
func Zip(dir string) ([]byte, error) {
	var names []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("pack: %s is a symbolic link", path)
		case d.IsDir():
			if slices.Contains(ExcludedDirs, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			return fmt.Errorf("pack: %s is not a regular file", path)
		case slices.Contains(ExcludedFiles, d.Name()):
			return nil
		}
		names = append(names, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") || strings.Contains(name, "/../") {
			return nil, fmt.Errorf("pack: %s leaves the directory", name)
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) // #nosec G304 -- Regular files found below dir.
		if err != nil {
			return nil, err
		}
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: Epoch}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
		if buf.Len() > MaxZipBytes {
			return nil, fmt.Errorf("pack: %s exceeds %d bytes", dir, MaxZipBytes)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxZipBytes {
		return nil, fmt.Errorf("pack: %s exceeds %d bytes", dir, MaxZipBytes)
	}
	return buf.Bytes(), nil
}

// All writes <out>/<lang>-<variant>/source.zip and openapi.yaml for every
// target of the manifest.
func All(m *conformance.Manifest, out string) error {
	if len(m.Targets) == 0 {
		return errors.New("pack: the manifest has no targets")
	}
	for _, t := range m.Targets {
		data, err := Zip(filepath.Join(m.Root, t.Dir))
		if err != nil {
			return fmt.Errorf("%s: %w", t.ID, err)
		}
		openapi, err := os.ReadFile(filepath.Join(m.Root, t.OpenAPI))
		if err != nil {
			return fmt.Errorf("%s: %w", t.ID, err)
		}
		dir := filepath.Join(out, t.Lang+"-"+t.Variant)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "source.zip"), data, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "openapi.yaml"), openapi, 0o600); err != nil {
			return err
		}
	}
	return nil
}
