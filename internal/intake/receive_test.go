package intake

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/config"
)

func testConfig(t *testing.T) config.Intake {
	t.Helper()
	return config.Intake{
		SourcesDir: filepath.Join(t.TempDir(), "sources"), MaxZipBytes: 4 << 20, MaxOpenAPIBytes: 2 << 20,
		MaxEntries: 100, MaxTotalBytes: 4 << 20, MaxFileBytes: 2 << 20, MaxCompressionRatio: 100,
		MaxPathBytes: 1024, MaxSegmentBytes: 255, MaxDepth: 64, Timeout: time.Second, MaxConcurrent: 2,
	}
}

func testService(t *testing.T, cfg config.Intake) *Service {
	t.Helper()
	svc, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestStaging(t *testing.T) {
	svc, err := New(testConfig(t), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for range 32 {
		stage, err := newStaging(svc.config.SourcesDir)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(stage.dir)
		random, err := hex.DecodeString(name)
		if err != nil || len(random) != 16 || seen[name] {
			t.Fatalf("unexpected staging directory name %q", name)
		}
		seen[name] = true
		assertMode(t, stage.dir, dirMode)
		if err := stage.Cleanup(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(stage.dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("staging still exists: %v", err)
		}
	}
	assertEmptyStaging(t, svc)
}

func TestReceive(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxZipBytes, cfg.MaxOpenAPIBytes = 5, 4
	svc, err := New(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	zip := requestPart{"source_zip", "../../outside-sentinel.txt", "12345"}
	api := requestPart{"openapi_yaml", "", "1234"}
	t.Run("raw originals at exact limit", func(t *testing.T) {
		before := treePaths(t, filepath.Dir(cfg.SourcesDir))
		req := uploadRequest(t, zip, api, requestPart{"label", "", "one"}, requestPart{"label", "", "two"})
		up, err := svc.Receive(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		u := up.(*upload) //nolint:errcheck // The service returns its own upload implementation.
		defer u.Discard()
		if !reflect.DeepEqual(u.Fields()["label"], []string{"one", "two"}) {
			t.Fatalf("fields = %v", u.Fields())
		}
		for _, part := range []struct {
			name, data string
			got        original
		}{{zipName, zip.data, u.zip}, {openAPIName, api.data, u.openAPI}} {
			path := filepath.Join(u.stage.dir, part.name)
			assertMode(t, path, fileMode)
			data, err := os.ReadFile(path) // #nosec G304 -- Path is inside the test's temporary directory.
			if err != nil || string(data) != part.data || part.got.size != int64(len(data)) || part.got.sha256 != sha256.Sum256(data) {
				t.Fatalf("original %s: data %q, metadata %+v, error %v", part.name, data, part.got, err)
			}
		}
		u.Discard()
		if after := treePaths(t, filepath.Dir(cfg.SourcesDir)); !reflect.DeepEqual(before, after) {
			t.Fatalf("paths changed: %v → %v", before, after)
		}
	})
	t.Run("rejection cleans staging", func(t *testing.T) {
		many := []requestPart{zip, api}
		for range maxParts - 1 {
			many = append(many, requestPart{"field", "", ""})
		}
		for _, tc := range []struct {
			name, code string
			parts      []requestPart
		}{
			{"missing zip", "source_zip_missing", []requestPart{api}},
			{"missing OpenAPI", "openapi_missing", []requestPart{zip}},
			{"duplicate zip", "duplicate_part", []requestPart{zip, zip, api}},
			{"duplicate OpenAPI", "duplicate_part", []requestPart{zip, api, api}},
			{"unexpected file", "unexpected_file_part", []requestPart{zip, api, {"other", "other.txt", "x"}}},
			{"large zip", "source_zip_too_large", []requestPart{{zip.name, "", zip.data + "6"}, api}},
			{"large OpenAPI", "openapi_too_large", []requestPart{zip, {api.name, "", api.data + "5"}}},
			{"too many parts", "request_too_large", many},
			{"field bytes", "request_too_large", []requestPart{zip, api, {"field", "", strings.Repeat("a", maxFieldBytes/2)}, {"field", "", strings.Repeat("b", maxFieldBytes/2+1)}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := uploadRequest(t, tc.parts...)
				// Leave room for multipart headers so this test reaches the field limit.
				if tc.name == "field bytes" {
					cfg.MaxZipBytes = 4096
					largeService, err := New(cfg, nil, nil)
					if err != nil {
						t.Fatal(err)
					}
					_, err = largeService.Receive(t.Context(), req)
					_ = assertCode(t, err, tc.code)
				} else {
					_, err := svc.Receive(t.Context(), req)
					_ = assertCode(t, err, tc.code)
				}
				assertEmptyStaging(t, svc)
			})
		}
	})
	t.Run("streamed body exceeds request limit", func(t *testing.T) {
		req := uploadRequest(t, zip, api)
		req.Body = io.NopCloser(io.MultiReader(req.Body, strings.NewReader(strings.Repeat(" ", maxFieldBytes))))
		req.ContentLength = -1
		_, err := svc.Receive(t.Context(), req)
		_ = assertCode(t, err, "request_too_large")
		assertEmptyStaging(t, svc)
	})
	t.Run("malformed multipart", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/projects", strings.NewReader("truncated"))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=broken")
		_, err := svc.Receive(t.Context(), req)
		_ = assertCode(t, err, "invalid_request")
		assertEmptyStaging(t, svc)
	})
	t.Run("excess byte is never written", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "original")
		_, err := receiveFile(t.Context(), strings.NewReader("123456"), path, 5, "source_zip_too_large", "source_zip")
		_ = assertCode(t, err, "source_zip_too_large")
		data, err := os.ReadFile(path) // #nosec G304 -- Path is inside the test's temporary directory.
		if err != nil || string(data) != "12345" {
			t.Fatalf("wrote %q, %v", data, err)
		}
	})
}

type requestPart struct{ name, file, data string }

func uploadRequest(t *testing.T, parts ...requestPart) *http.Request {
	t.Helper()
	var buffer bytes.Buffer
	w := multipart.NewWriter(&buffer)
	for _, part := range parts {
		disposition := `form-data; name="` + part.name + `"`
		if part.file != "" {
			disposition += `; filename="` + part.file + `"`
		}
		p, err := w.CreatePart(textproto.MIMEHeader{
			"Content-Disposition": {disposition}, "Content-Type": {"text/plain"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(p, part.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/projects", &buffer)
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func assertCode(t *testing.T, err error, code string) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
	return e
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode() &^ os.ModeType; mode != want {
		t.Fatalf("%s mode = %v, want %v", path, mode, want)
	}
}

func assertEmptyStaging(t *testing.T, svc *Service) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(svc.config.SourcesDir, stagingName))
	if err != nil || len(entries) != 0 {
		t.Fatalf("staging entries = %v, %v", entries, err)
	}
}

func treePaths(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(root, func(path string, _ os.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return paths
}
