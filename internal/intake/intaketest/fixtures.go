// Package intaketest provides valid source archives for integration tests.
package intaketest

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"testing"
)

// Zip builds a ZIP in memory. Entries have executable metadata for mode tests.
func Zip(t testing.TB, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		header := zip.FileHeader{Name: name, Method: zip.Store}
		header.SetMode(0o755)
		entry, err := w.CreateHeader(&header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// LifecycleFiles returns benign fixtures whose only action is creating a test
// marker. The files exercise intake's prohibition on executing uploaded content.
func LifecycleFiles(markerPrefix string) map[string]string {
	postinstall, err := json.Marshal(map[string]any{
		"name": "intake-fixture", "version": "1.0.0",
		"scripts": map[string]string{"postinstall": fmt.Sprintf("touch '%s.install'", markerPrefix)},
	})
	if err != nil {
		panic(err)
	}
	return map[string]string{
		"repo-main/Makefile":                 fmt.Sprintf("all:\n\ttouch '%s.make'\n", markerPrefix),
		"repo-main/package.json":             string(postinstall),
		"repo-main/.git/hooks/post-checkout": fmt.Sprintf("#!/bin/sh\ntouch '%s.git'\n", markerPrefix),
	}
}
