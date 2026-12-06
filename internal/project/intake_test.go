package project_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/intake"
	"github.com/sudabon/whiteknight/internal/intake/intaketest"
	"github.com/sudabon/whiteknight/internal/project"
)

const (
	intakeMetadata = `{"name":"intake","start_url":"https://api.example.test/","allowed_api_domains":["api.example.test"]}`
	intakeOpenAPI  = "openapi: 3.0.3\ninfo: unique_openapi_fixture_text\n"
)

func TestCreateProjectIntake(t *testing.T) {
	pool, _ := testSuite.NewDB(t)
	h := newIntakeHarness(t, 2, false)
	e := newTestServer(t, pool, project.NewService(pool), h.service)
	data := intaketest.Zip(t, map[string]string{"repo-main/a": "test", "repo-main/b": "content"})
	zipField := uploadPart{"source_zip", "../../fixture-filename.zip", string(data)}
	apiField := uploadPart{"openapi_yaml", "api.txt", intakeOpenAPI}
	meta := uploadPart{"metadata", "", intakeMetadata}
	valid := []uploadPart{meta, zipField, apiField}
	recorder := httptest.NewRecorder()
	e.ServeHTTP(recorder, postIntake(t, apiAliceToken, valid...))
	created := assertCreated(t, recorder)
	if source, err := h.service.Sources(pool).Get(t.Context(), created.ID.String()); err != nil || source.FileCount != 2 {
		t.Fatalf("created project's source = %+v, %v", source, err)
	}
	beforeSources, beforeBlobs := intakePaths(t, h.cfg.SourcesDir), intakePaths(t, h.blobDir)
	beforeProjects := countProjects(t, e)
	if beforeProjects != 1 {
		t.Fatalf("GET /projects returned %d items", beforeProjects)
	}
	assertIntakeUnchanged := func(t *testing.T) {
		t.Helper()
		if n := countProjects(t, e); n != beforeProjects {
			t.Errorf("project count = %d, want %d", n, beforeProjects)
		}
		if paths := intakePaths(t, h.cfg.SourcesDir); !slices.Equal(paths, beforeSources) {
			t.Errorf("sources changed: %v → %v", beforeSources, paths)
		}
		if paths := intakePaths(t, h.blobDir); !slices.Equal(paths, beforeBlobs) {
			t.Errorf("blobs changed: %v → %v", beforeBlobs, paths)
		}
	}
	for _, token := range []string{"", "invalid-token"} {
		req := postIntake(t, token, valid...)
		body := observeBody(req)
		recorder = httptest.NewRecorder()
		e.ServeHTTP(recorder, req)
		assertAPIError(t, recorder, http.StatusUnauthorized, apierr.CodeUnauthorized)
		select {
		case <-body.firstRead:
			t.Fatal("unauthenticated request body was read")
		default:
		}
		assertIntakeUnchanged(t)
	}
	many := slices.Clone(valid)
	for range 30 {
		many = append(many, uploadPart{"field", "", ""})
	}
	unsafeArchive := intaketest.Zip(t, map[string]string{"../../fixture.txt": "reject"})
	tooManyEntries := intaketest.Zip(t, map[string]string{"1": "", "2": "", "3": "", "4": "", "5": ""})
	for _, tc := range []struct {
		name, code string
		parts      []uploadPart
	}{
		{"missing zip", "source_zip_missing", []uploadPart{meta, apiField}},
		{"missing OpenAPI", "openapi_missing", []uploadPart{meta, zipField}},
		{"duplicate file", "duplicate_part", []uploadPart{meta, zipField, apiField, zipField}},
		{"unexpected file", "unexpected_file_part", []uploadPart{meta, zipField, apiField, {"extra", "extra.txt", "x"}}},
		{"too many parts", "request_too_large", many},
		{"too many field bytes", "request_too_large", []uploadPart{meta, zipField, apiField, {"field", "", strings.Repeat("x", (1<<20)+1)}}},
		{"zip too large", "source_zip_too_large", []uploadPart{meta, {"source_zip", "", strings.Repeat("x", int(h.cfg.MaxZipBytes)+1)}, apiField}},
		{"OpenAPI too large", "openapi_too_large", []uploadPart{meta, zipField, {"openapi_yaml", "", strings.Repeat("x", int(h.cfg.MaxOpenAPIBytes)+1)}}},
		{"invalid ZIP", "source_zip_invalid", []uploadPart{meta, {"source_zip", "", "plain text"}, apiField}},
		{"unsafe ZIP", "source_zip_unsafe_entry", []uploadPart{meta, {"source_zip", "", string(unsafeArchive)}, apiField}},
		{"ZIP limit", "source_zip_limit_exceeded", []uploadPart{meta, {"source_zip", "", string(tooManyEntries)}, apiField}},
		{"invalid OpenAPI", "openapi_invalid", []uploadPart{meta, zipField, {"openapi_yaml", "", "swagger: 2.0"}}},
		{"invalid metadata", "invalid_request", []uploadPart{{"metadata", "", `{"name":""}`}, zipField, apiField}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, postIntake(t, apiAliceToken, tc.parts...))
			assertAPIError(t, rec, http.StatusUnprocessableEntity, tc.code)
			assertIntakeUnchanged(t)
		})
	}
	t.Run("Put failure cleans up", func(t *testing.T) {
		failure := newIntakeHarness(t, 2, true)
		server := newTestServer(t, pool, project.NewService(pool), failure.service)
		wantSources, wantBlobs := intakePaths(t, failure.cfg.SourcesDir), intakePaths(t, failure.blobDir)
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, postIntake(t, apiAliceToken, valid...))
		assertAPIError(t, rec, http.StatusInternalServerError, apierr.CodeInternalError)
		if n := countProjects(t, server); n != beforeProjects {
			t.Errorf("project count = %d, want %d", n, beforeProjects)
		}
		if paths := intakePaths(t, failure.cfg.SourcesDir); !slices.Equal(paths, wantSources) {
			t.Errorf("sources changed: %v → %v", wantSources, paths)
		}
		if paths := intakePaths(t, failure.blobDir); !slices.Equal(paths, wantBlobs) {
			t.Errorf("blobs changed: %v → %v", wantBlobs, paths)
		}
		assertIntakeUnchanged(t)
	})
}

func TestCreateProjectIntakeConcurrency(t *testing.T) {
	pool, _ := testSuite.NewDB(t)
	h := newIntakeHarness(t, 1, false)
	gate := &gatedIntake{Service: h.service, entered: make(chan struct{}), proceed: make(chan struct{})}
	release := sync.OnceFunc(func() { close(gate.proceed) })
	t.Cleanup(release)
	e := newTestServer(t, pool, project.NewService(pool), gate)
	data := intaketest.Zip(t, map[string]string{"source.txt": "test"})
	first := serveAsync(e, standardIntake(t, data))
	awaitIntakeSignal(t, gate.entered)

	secondReq := standardIntake(t, data)
	secondBody := observeBody(secondReq)
	second := serveAsync(e, secondReq)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	disconnectedReq := standardIntake(t, data).WithContext(ctx)
	disconnectedBody := observeBody(disconnectedReq)
	disconnected := serveAsync(e, disconnectedReq)

	select {
	case <-secondBody.firstRead:
		t.Fatal("second request read its body while the first was preparing")
	case <-disconnectedBody.firstRead:
		t.Fatal("waiting request read its body")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	_ = awaitIntakeResponse(t, disconnected)
	select {
	case <-disconnectedBody.firstRead:
		t.Fatal("cancelled request read its body")
	default:
	}
	stage, err := os.ReadDir(filepath.Join(h.cfg.SourcesDir, ".staging"))
	if err != nil || len(stage) != 1 {
		t.Fatalf("expected only the first staging directory, got %v, %v", stage, err)
	}
	release()
	firstProject := assertCreated(t, awaitIntakeResponse(t, first))
	secondProject := assertCreated(t, awaitIntakeResponse(t, second))
	if firstProject.ID == secondProject.ID {
		t.Fatal("projects share a source directory")
	}
	for _, p := range []createdIntakeProject{firstProject, secondProject} {
		if _, err := os.Stat(filepath.Join(h.cfg.SourcesDir, p.ID.String(), "source.txt")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCreateProjectIntakeLogging(t *testing.T) {
	pool, _ := testSuite.NewDB(t)
	h := newIntakeHarness(t, 2, false)
	e := newTestServer(t, pool, project.NewService(pool), h.service)
	const private = "private_zip_fixture_payload"
	for _, name := range []string{"fixture.txt", "../fixture.txt"} {
		d := intaketest.Zip(t, map[string]string{name: private})
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, standardIntake(t, d))
		if strings.Contains(rec.Body.String(), private) || strings.Contains(rec.Body.String(), "unique_openapi_fixture_text") {
			t.Fatal("response included input contents")
		}
	}
	logText := h.logs.String()
	for _, want := range []string{`"operator_id":"alice"`, `"result_code":"created"`, `"result_code":"source_zip_unsafe_entry"`, `"entry_count":1`, `"source_zip_sha256":`, `"openapi_sha256":`} {
		if !strings.Contains(logText, want) {
			t.Errorf("intake log missing %s: %s", want, logText)
		}
	}
	if strings.Contains(logText, private) || strings.Contains(logText, "unique_openapi_fixture_text") {
		t.Fatal("intake log included input contents")
	}
}

func TestCreateProjectIntakeDoesNotExecute(t *testing.T) {
	pool, _ := testSuite.NewDB(t)
	h := newIntakeHarness(t, 2, false)
	e := newTestServer(t, pool, project.NewService(pool), h.service)
	marker := filepath.Join(t.TempDir(), "marker")
	files := intaketest.LifecycleFiles(marker)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, standardIntake(t, intaketest.Zip(t, files)))
	p := assertCreated(t, rec)
	for _, suffix := range []string{".make", ".install", ".git"} {
		if _, err := os.Lstat(marker + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("unexpected execution marker %s: %v", suffix, err)
		}
	}
	for name := range files {
		info, err := os.Lstat(filepath.Join(h.cfg.SourcesDir, p.ID.String(), filepath.FromSlash(name)))
		if err != nil || info.Mode() != 0o600 {
			t.Fatalf("entry %s does not have mode 0600: %v, %v", name, info, err)
		}
	}
}

type intakeHarness struct {
	service *intake.Service
	cfg     config.Intake
	blobDir string
	logs    *bytes.Buffer
}

func newIntakeHarness(t *testing.T, concurrency int, failPut bool) intakeHarness {
	t.Helper()
	root := t.TempDir()
	blobDir := filepath.Join(root, "blobs")
	local, err := blob.NewLocalFS(blobDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = local.Close() })
	var store blob.Store = local
	if failPut {
		store = intakePutFailure{local}
	}
	cfg := config.Intake{
		SourcesDir: filepath.Join(root, "sources"), MaxZipBytes: 1 << 20, MaxOpenAPIBytes: 1024,
		MaxEntries: 4, MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxCompressionRatio: 100,
		MaxPathBytes: 1024, MaxSegmentBytes: 255, MaxDepth: 64, MaxConcurrent: concurrency, Timeout: 5 * time.Second,
	}
	logs := new(bytes.Buffer)
	svc, err := intake.New(cfg, store, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return intakeHarness{service: svc, cfg: cfg, blobDir: blobDir, logs: logs}
}

type intakePutFailure struct{ *blob.LocalFS }

func (f intakePutFailure) Put(ctx context.Context, key string, r io.Reader) (blob.Info, error) {
	if strings.Contains(key, "/openapi.") {
		return blob.Info{}, errors.New("injected upload persistence failure")
	}
	return f.LocalFS.Put(ctx, key, r)
}

type uploadPart struct{ name, filename, data string }

func postIntake(t *testing.T, token string, parts ...uploadPart) *http.Request {
	t.Helper()
	var buffer bytes.Buffer
	w := multipart.NewWriter(&buffer)
	for _, part := range parts {
		if part.filename == "" {
			if err := w.WriteField(part.name, part.data); err != nil {
				t.Fatal(err)
			}
			continue
		}
		out, err := w.CreateFormFile(part.name, part.filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, writeErr := io.WriteString(out, part.data); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects", &buffer)
	request.Header.Set("Content-Type", w.FormDataContentType())
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	return request
}

func standardIntake(t *testing.T, source []byte) *http.Request {
	t.Helper()
	return postIntake(t, apiAliceToken, uploadPart{"metadata", "", intakeMetadata},
		uploadPart{"source_zip", "source.zip", string(source)}, uploadPart{"openapi_yaml", "openapi.yaml", intakeOpenAPI})
}

type createdIntakeProject struct {
	ID    uuid.UUID     `json:"id"`
	State project.State `json:"state"`
}

func assertCreated(t *testing.T, rec *httptest.ResponseRecorder) createdIntakeProject {
	t.Helper()
	var p createdIntakeProject
	if rec.Code != http.StatusCreated {
		t.Fatalf("create response: %d %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.ID == uuid.Nil || p.State != project.StateCreated {
		t.Fatalf("create result: %s, %v", rec.Body, err)
	}
	return p
}

func assertAPIError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var response apierr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Error == nil || rec.Code != status || response.Error.Code != code {
		t.Fatalf("response %d %s, want %d %s", rec.Code, rec.Body, status, code)
	}
}

func countProjects(t *testing.T, e http.Handler) int {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/projects", nil)
	request.Header.Set("Authorization", "Bearer "+apiAliceToken)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, request)
	var result struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /projects: %d %s, %v", rec.Code, rec.Body, err)
	}
	return len(result.Items)
}

func intakePaths(t *testing.T, path string) []string {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(path, func(name string, _ os.DirEntry, err error) error {
		paths = append(paths, name)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return paths
}

type gatedIntake struct {
	*intake.Service
	enterOnce sync.Once
	entered   chan struct{}
	proceed   chan struct{}
}

func (g *gatedIntake) Prepare(ctx context.Context, upload project.Upload) (project.Staged, error) {
	g.enterOnce.Do(func() { close(g.entered) })
	select {
	case <-g.proceed:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return g.Service.Prepare(ctx, upload)
}

type observedBody struct {
	io.ReadCloser
	firstRead chan struct{}
	once      sync.Once
}

func observeBody(req *http.Request) *observedBody {
	body := &observedBody{ReadCloser: req.Body, firstRead: make(chan struct{})}
	req.Body = body
	return body
}

func (b *observedBody) Read(dst []byte) (int, error) {
	b.once.Do(func() { close(b.firstRead) })
	return b.ReadCloser.Read(dst)
}

func serveAsync(e http.Handler, req *http.Request) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		done <- rec
	}()
	return done
}

func awaitIntakeResponse(t *testing.T, done <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case rec := <-done:
		return rec
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for intake response")
		return nil
	}
}

func awaitIntakeSignal(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for intake signal")
	}
}
