package intake

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/intake/intaketest"
	"github.com/sudabon/whiteknight/internal/intake/internal/ziptest"
)

const minimalOpenAPI = "openapi: 3.0.3\n"

func TestValidateEntryName(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxPathBytes, cfg.MaxSegmentBytes, cfg.MaxDepth = 13, 6, 3
	for _, tc := range []struct{ name, want string }{
		{"./a//b/./c", "a/b/c"}, {"日本", "日本"}, {"a/.git", "a/.git"}, {"a/..txt", "a/..txt"},
		{"", ""}, {".", ""}, {"../file", ""}, {"a/../f", ""}, {"/abs", ""}, {"C:any", ""}, {"./C:any", ""},
		{`a\b`, ""}, {"a\x00b", ""}, {"a\x1fb", ""}, {"a\x7fb", ""}, {"a\xffb", ""},
		{"abcdef/abcdef/a", ""}, {"abcdefg", ""}, {"a/b/c/d", ""},
	} {
		actual, err := validateEntryName(tc.name, cfg)
		if tc.want == "" {
			_ = assertCode(t, err, zipUnsafe)
		} else if err != nil || actual != tc.want {
			t.Errorf("normalize %q = %q, %v, want %q", tc.name, actual, err, tc.want)
		}
	}
}

func FuzzValidateEntryName(f *testing.F) {
	for _, seed := range []string{"src/main.go", "./a//b/./c", "../outside", "src/../file", "C:data", "name\x00", "name\xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		cfg := testConfig(t)
		clean, err := validateEntryName(name, cfg)
		if err != nil {
			return
		}
		if !filepath.IsLocal(filepath.FromSlash(clean)) || clean == "." {
			t.Fatalf("accepted non-local path %q from %q", clean, name)
		}
		for segment := range strings.SplitSeq(clean, "/") {
			if segment == ".." {
				t.Fatalf("accepted parent segment in %q", clean)
			}
		}
	})
}

func TestPrecheck(t *testing.T) {
	for _, tc := range ziptest.Rejections() {
		t.Run(tc.Name, func(t *testing.T) {
			cfg := testConfig(t)
			svc := testService(t, cfg)
			u := stagedUpload(t, svc, ziptest.Build(t, tc.Entries...), minimalOpenAPI)
			data, err := os.ReadFile(filepath.Join(u.stage.dir, zipName)) // #nosec G304 -- Fixed test staging path.
			if err != nil {
				t.Fatal(err)
			}
			var count int
			_, err = precheck(t.Context(), cfg, bytes.NewReader(data), int64(len(data)), &count)
			_ = assertCode(t, err, tc.Failure)
			if _, err := os.Stat(filepath.Join(u.stage.dir, treeName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected tree: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		limit       string
		file, total int64
	}{
		{"single file bytes", 3, 10}, {"total extracted bytes", 4, 7},
	} {
		cfg := testConfig(t)
		cfg.MaxFileBytes, cfg.MaxTotalBytes = tc.file, tc.total
		data := ziptest.Build(t, ziptest.Entry{Name: "a", Data: "data"}, ziptest.Entry{Name: "b", Data: "data"})
		var count int
		_, err := precheck(t.Context(), cfg, bytes.NewReader(data), int64(len(data)), &count)
		if e := assertCode(t, err, zipLimit); e.Limit != tc.limit {
			t.Errorf("limit = %q, want %q", e.Limit, tc.limit)
		}
	}
	t.Run("aggregate ratio of individually small compressed entries", func(t *testing.T) {
		cfg := testConfig(t)
		data := ziptest.Build(t,
			ziptest.Entry{Name: "a", Data: strings.Repeat("a", 1<<20), Method: 8},
			ziptest.Entry{Name: "b", Data: strings.Repeat("b", 1<<20), Method: 8},
		)
		var count int
		_, err := precheck(t.Context(), cfg, bytes.NewReader(data), int64(len(data)), &count)
		if e := assertCode(t, err, zipLimit); e.Limit != "archive compression ratio" {
			t.Fatalf("limit = %q", e.Limit)
		}
	})
}

func TestExtract(t *testing.T) {
	t.Run("preserves tree and removes permissions", func(t *testing.T) {
		cfg := testConfig(t)
		svc := testService(t, cfg)
		before := treePaths(t, filepath.Dir(cfg.SourcesDir))
		entries := ziptest.Normal(t)
		u := stagedUpload(t, svc, ziptest.Build(t, entries...), minimalOpenAPI)
		prepared, err := svc.prepare(t.Context(), u)
		if err != nil {
			t.Fatal(err)
		}
		tree := filepath.Join(u.stage.dir, treeName)
		assertMode(t, tree, dirMode)
		assertMode(t, filepath.Join(tree, "repo-main/src"), dirMode)
		assertMode(t, filepath.Join(tree, "repo-main/vendor"), dirMode)
		var wantBytes int64
		for _, entry := range entries {
			file := filepath.Join(tree, filepath.FromSlash(path.Clean(entry.Name)))
			if entry.Mode.IsDir() {
				assertMode(t, file, dirMode)
				continue
			}
			assertMode(t, file, fileMode)
			data, err := os.ReadFile(file) // #nosec G304 -- Controlled test path in private staging.
			if err != nil || string(data) != entry.Data {
				t.Fatalf("wrong content for %s: %v", entry.Name, err)
			}
			wantBytes += int64(len(entry.Data))
		}
		if prepared.fileCount != 3 || prepared.extractedBytes != wantBytes {
			t.Fatalf("extracted %d files and %d bytes, want 3 files and %d bytes", prepared.fileCount, prepared.extractedBytes, wantBytes)
		}
		u.Discard()
		if after := treePaths(t, filepath.Dir(cfg.SourcesDir)); !reflect.DeepEqual(before, after) {
			t.Fatalf("paths changed outside staging: %v → %v", before, after)
		}
	})
	for _, tc := range ziptest.ContentRejections() {
		t.Run(tc.Name, func(t *testing.T) {
			svc := testService(t, testConfig(t))
			u := stagedUpload(t, svc, ziptest.Build(t, tc.Entries...), minimalOpenAPI)
			_, err := svc.prepare(t.Context(), u)
			_ = assertCode(t, err, tc.Failure)
			assertEmptyStaging(t, svc)
		})
	}
}

func TestPrepareTimeout(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timeout, cfg.MaxEntries = time.Millisecond, 10_000
	svc := testService(t, cfg)
	entries := make([]ziptest.Entry, 10_000)
	for i := range entries {
		entries[i] = ziptest.Entry{Name: fmt.Sprintf("src/file-%d", i), Data: "fixture"}
	}
	u := stagedUpload(t, svc, ziptest.Build(t, entries...), minimalOpenAPI)
	_, err := svc.prepare(t.Context(), u)
	e := assertCode(t, err, zipLimit)
	if e.LimitValue != int64(time.Millisecond) || !strings.Contains(e.Message, "1ms") {
		t.Fatalf("unexpected timeout error %+v", e)
	}
	assertEmptyStaging(t, svc)
}

func TestErrorMessage(t *testing.T) {
	cfg := testConfig(t)
	svc := testService(t, cfg)
	u := stagedUpload(t, svc, ziptest.Build(t, ziptest.Entry{Name: "../../evil.txt", Data: ziptest.FileMarker}), minimalOpenAPI)
	_, err := svc.prepare(t.Context(), u)
	e := assertCode(t, err, zipUnsafe)
	if !strings.Contains(e.Message, `"../../evil.txt"`) || !strings.Contains(e.Message, "parent directory") || strings.Contains(e.Message, ziptest.FileMarker) {
		t.Fatalf("unexpected error message %q", e.Message)
	}
	_, err = validateEntryName(strings.Repeat("日", 400)+"\n", cfg)
	e = assertCode(t, err, zipUnsafe)
	if len(e.Entry) > 256 || !utf8.ValidString(e.Entry) || strings.Contains(e.Entry, "\n") {
		t.Fatalf("entry has unsafe display form %q", e.Entry)
	}
	cfg.MaxEntries = 1
	data := ziptest.Build(t, ziptest.Entry{Name: "first"}, ziptest.Entry{Name: "second"})
	var count int
	_, err = precheck(t.Context(), cfg, bytes.NewReader(data), int64(len(data)), &count)
	e = assertCode(t, err, zipLimit)
	if e.LimitValue != 1 || !strings.Contains(e.Message, "zip entries") || !strings.Contains(e.Message, "1") {
		t.Fatalf("unexpected limit message %q", e.Message)
	}
}

func FuzzPrepareZip(f *testing.F) {
	for _, tc := range append(ziptest.Rejections(), ziptest.ContentRejections()...) {
		f.Add(ziptest.Build(f, tc.Entries...))
	}
	f.Add(ziptest.Build(f, ziptest.Normal(f)...))
	f.Add(intaketest.Zip(f, intaketest.LifecycleFiles(filepath.Join(f.TempDir(), "marker"))))
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 32 << 10
		if len(data) > limit {
			return
		}
		cfg := testConfig(t)
		cfg.MaxZipBytes, cfg.MaxFileBytes, cfg.MaxTotalBytes = limit, limit, limit
		cfg.MaxEntries, cfg.MaxDepth, cfg.MaxPathBytes = 16, 12, 256
		svc := testService(t, cfg)
		root := filepath.Dir(cfg.SourcesDir)
		before := treePaths(t, root)
		u := stagedUpload(t, svc, data, minimalOpenAPI)
		if _, err := svc.prepare(t.Context(), u); err != nil {
			assertEmptyStaging(t, svc)
		} else {
			u.Discard()
		}
		if after := treePaths(t, root); !reflect.DeepEqual(before, after) {
			t.Fatalf("paths changed outside staging: %v → %v", before, after)
		}
	})
}

func stagedUpload(t *testing.T, svc *Service, data []byte, openAPI string) *upload {
	t.Helper()
	req := uploadRequest(t, requestPart{"source_zip", "", string(data)}, requestPart{"openapi_yaml", "", openAPI})
	up, err := svc.Receive(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	u := up.(*upload) //nolint:errcheck // Receive always returns *upload on success.
	t.Cleanup(u.Discard)
	return u
}
