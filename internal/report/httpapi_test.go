package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

const testAPIToken = "report-http-api-token-0123456789abcdefghijklm"

func newTestHTTPApp(t *testing.T, bs blob.Store, secrets mask.SecretSource) (*echo.Echo, *project.Service, *Service, *Store) {
	t.Helper()
	pool, _ := startDBSuite(t)
	env := newTestEnvelope(t)
	projSvc := project.NewService(pool)

	collector := NewCollector(CollectorDeps{
		EngineVersion: "0.1.0",
		Findings: fakeFindingsSource{
			items: []FindingInput{
				{
					CandidateID:       "bola-1",
					Class:             "bola",
					EndpointID:        "GET /orders/{id}",
					Source:            &SourceLocation{File: "handler.go", Line: 42},
					Verdict:           VerdictVulnerable,
					Reasoning:         "userB read userA order",
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:         1,
							AuthContext: "userB",
							StartedAt:   project.Timestamp(time.Date(2026, 12, 4, 8, 20, 0, 0, time.UTC)),
							DurationMS:  12,
							Request:     &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/orders/2"},
							Response:    &RawHTTPResponse{Status: 200, Body: []byte(`{"id":2}`)},
						},
					},
				},
			},
		},
		Secrets: secrets,
	})

	store := NewStore(pool, bs, env)
	svc := NewService(ServiceDeps{
		Pool:      pool,
		Projects:  projSvc,
		Collector: collector,
		Store:     store,
		LLM:       llm.Disabled(),
		Config:    config.Report{MaxBodyBytes: 16 << 10, LLMBudget: 10 * time.Second, LLMMaxOutputTokens: 800},
	})
	handler := NewHandler(svc)

	tokenHash := sha256.Sum256([]byte(testAPIToken))
	authenticator, err := auth.NewAuthenticator([]config.Operator{
		{ID: "alice", TokenSHA256: tokenHash},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	e := server.New(server.Deps{
		Logger: server.NewLogger(io.Discard, 0),
		Auth:   authenticator,
		DB:     pool,
		RegisterRoutes: []func(*echo.Group){
			handler.RegisterRoutes,
		},
	})
	return e, projSvc, svc, store
}

func doAuthRequest(t *testing.T, e *echo.Echo, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, path, r)
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestReportAPIPost(t *testing.T) {
	localFS, err := blob.NewLocalFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = localFS.Close() })
	failStore := &failingPutBlobStore{Store: localFS}

	e, projSvc, svc, _ := newTestHTTPApp(t, failStore, mask.NoSecrets{})

	t.Run("reporting_first_generation_and_done_regeneration", func(t *testing.T) {
		proj := seedProjectInState(t, svc.pool, projSvc, project.StateReporting)

		rec := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST #1 status = %d, body = %s, want 201", rec.Code, rec.Body.String())
		}
		var res1 GenerateResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res1); err != nil {
			t.Fatalf("unmarshal res1: %v", err)
		}
		if res1.ProjectID != proj.ID || res1.Generation != 1 || res1.GeneratedBy != "alice" || res1.State != project.StateDone {
			t.Errorf("res1 = %+v", res1)
		}
		if len(res1.Formats) != 3 || res1.Counts.Vulnerable != 1 {
			t.Errorf("res1 formats/counts = %+v / %+v", res1.Formats, res1.Counts)
		}

		updated, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		lastTr := updated.Transitions[len(updated.Transitions)-1]
		if lastTr.From == nil || *lastTr.From != project.StateReporting || lastTr.To != project.StateDone || lastTr.Actor != "alice" {
			t.Errorf("last transition = %+v", lastTr)
		}
		trCountAfterFirst := len(updated.Transitions)

		// Regenerate in done with json only.
		rec2 := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", `{"formats":["json"]}`)
		if rec2.Code != http.StatusCreated {
			t.Fatalf("POST #2 status = %d, body = %s, want 201", rec2.Code, rec2.Body.String())
		}
		var res2 GenerateResult
		if unmarshalErr := json.Unmarshal(rec2.Body.Bytes(), &res2); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		if res2.Generation != 2 || res2.State != project.StateDone || len(res2.Formats) != 1 || res2.Formats[0] != FormatJSON {
			t.Errorf("res2 = %+v", res2)
		}
		updated2, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(updated2.Transitions) != trCountAfterFirst {
			t.Errorf("transitions grew on done regeneration")
		}
	})

	t.Run("invalid_state_includes_current_state", func(t *testing.T) {
		proj := seedProjectInState(t, svc.pool, projSvc, project.StateAwaitingApproval)
		rec := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
		var errResp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatal(err)
		}
		if errResp.Error.Code != apierr.CodeInvalidState || !strings.Contains(errResp.Error.Message, string(project.StateAwaitingApproval)) {
			t.Errorf("error = %+v, want invalid_state mentioning awaiting_approval", errResp.Error)
		}
	})

	t.Run("invalid_request_422_patterns", func(t *testing.T) {
		proj := seedProjectInState(t, svc.pool, projSvc, project.StateReporting)
		badBodies := []string{
			`{"formats":["pdf"]}`,
			`{"formats":[]}`,
			`{"formats":["json","json"]}`,
			`{"format":"json"}`,
		}
		for _, body := range badBodies {
			rec := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", body)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("body %s -> status %d, want 422 (%s)", body, rec.Code, rec.Body.String())
				continue
			}
			var errResp apierr.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatal(err)
			}
			if errResp.Error.Code != apierr.CodeInvalidRequest || len(errResp.Error.Details) == 0 {
				t.Errorf("body %s -> error = %+v, want invalid_request with details", body, errResp.Error)
			}
		}
		// State must still be reporting and nothing generated.
		after, err := projSvc.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.State != project.StateReporting {
			t.Errorf("state changed to %s after 422 requests", after.State)
		}
	})

	t.Run("not_found_404", func(t *testing.T) {
		rec := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+uuid.NewString()+"/report", "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
		var errResp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatal(err)
		}
		if errResp.Error.Code != apierr.CodeNotFound {
			t.Errorf("code = %q, want not_found", errResp.Error.Code)
		}
	})

	t.Run("concurrent_report_in_progress_409", func(t *testing.T) {
		proj := seedProjectInState(t, svc.pool, projSvc, project.StateReporting)
		started := make(chan struct{})
		release := make(chan struct{})
		svc.beforeCommit = func(context.Context) {
			close(started)
			<-release
		}
		t.Cleanup(func() { svc.beforeCommit = nil })

		var rec1 *httptest.ResponseRecorder
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec1 = doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		}()

		<-started
		rec2 := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		close(release)
		wg.Wait()

		if rec1.Code != http.StatusCreated {
			t.Fatalf("first status = %d, want 201", rec1.Code)
		}
		if rec2.Code != http.StatusConflict {
			t.Fatalf("second status = %d, want 409", rec2.Code)
		}
		var errResp apierr.Response
		if err := json.Unmarshal(rec2.Body.Bytes(), &errResp); err != nil {
			t.Fatal(err)
		}
		if errResp.Error.Code != apierr.CodeReportInProgress {
			t.Errorf("code = %q, want %q", errResp.Error.Code, apierr.CodeReportInProgress)
		}
	})

	t.Run("internal_error_500_hides_internals_and_allows_retry", func(t *testing.T) {
		proj := seedProjectInState(t, svc.pool, projSvc, project.StateReporting)
		failStore.mu.Lock()
		failStore.failPut = true
		failStore.mu.Unlock()
		t.Cleanup(func() {
			failStore.mu.Lock()
			failStore.failPut = false
			failStore.mu.Unlock()
		})

		rec := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "simulated blob store write failure") {
			t.Errorf("500 response leaked internal error message: %s", rec.Body.String())
		}
		var errResp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatal(err)
		}
		if errResp.Error.Code != apierr.CodeInternalError {
			t.Errorf("code = %q, want internal_error", errResp.Error.Code)
		}

		// GET returns 404 and retry succeeds as generation 1.
		getRec := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/json", "")
		if getRec.Code != http.StatusNotFound {
			t.Errorf("GET after failed POST = %d, want 404", getRec.Code)
		}

		failStore.mu.Lock()
		failStore.failPut = false
		failStore.mu.Unlock()

		retryRec := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		if retryRec.Code != http.StatusCreated {
			t.Fatalf("retry status = %d, want 201 (%s)", retryRec.Code, retryRec.Body.String())
		}
		var retryRes GenerateResult
		if err := json.Unmarshal(retryRec.Body.Bytes(), &retryRes); err != nil {
			t.Fatal(err)
		}
		if retryRes.Generation != 1 {
			t.Errorf("retry generation = %d, want 1", retryRes.Generation)
		}
	})

	t.Run("secret_source_error_returns_500_without_persisting", func(t *testing.T) {
		localFS2, err := blob.NewLocalFS(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = localFS2.Close() })
		e2, projSvc2, svc2, _ := newTestHTTPApp(t, localFS2, staticSecretSource{err: errors.New("secret vault unreachable")})
		proj := seedProjectInState(t, svc2.pool, projSvc2, project.StateReporting)

		rec := doAuthRequest(t, e2, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "secret vault unreachable") {
			t.Errorf("500 leaked internal secret error: %s", rec.Body.String())
		}
		after, err := projSvc2.Get(t.Context(), proj.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.State != project.StateReporting {
			t.Errorf("state changed to %s on secret source error", after.State)
		}
	})
}

func TestReportAPIGet(t *testing.T) {
	localFS, err := blob.NewLocalFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = localFS.Close() })

	e, projSvc, svc, store := newTestHTTPApp(t, localFS, mask.NoSecrets{})
	proj := seedProjectInState(t, svc.pool, projSvc, project.StateReporting)

	// Scenario 1: Not yet generated -> 404.
	recUnbuilt := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/json", "")
	if recUnbuilt.Code != http.StatusNotFound {
		t.Fatalf("unbuilt GET status = %d, want 404", recUnbuilt.Code)
	}

	// Scenario 2: Undefined format -> 404.
	recPDF := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/pdf", "")
	if recPDF.Code != http.StatusNotFound {
		t.Fatalf("pdf GET status = %d, want 404", recPDF.Code)
	}

	// Generate gen 1 with all 3 formats.
	post1 := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
	if post1.Code != http.StatusCreated {
		t.Fatalf("POST #1 status = %d: %s", post1.Code, post1.Body.String())
	}

	// Scenario 3: Verify headers and SHA-256 match for all 3 formats.
	for _, f := range AllFormats() {
		rec := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/"+string(f), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", f, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != f.ContentType() {
			t.Errorf("%s Content-Type = %q, want %q", f, ct, f.ContentType())
		}
		if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Errorf("%s X-Content-Type-Options = %q", f, nosniff)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q", f, cc)
		}
		wantDisp := `attachment; filename="whiteknight-report-` + proj.ID.String() + `-g1.` + f.Ext() + `"`
		if cd := rec.Header().Get("Content-Disposition"); cd != wantDisp {
			t.Errorf("%s Content-Disposition = %q, want %q", f, cd, wantDisp)
		}
		if f == FormatHTML {
			csp := rec.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "sandbox") || strings.Contains(csp, "script-src") {
				t.Errorf("HTML CSP header = %q", csp)
			}
		}

		// Compare SHA-256 of response body with stored SHA-256.
		stored, err := store.GetLatestArtifact(t.Context(), proj.ID, f)
		if err != nil {
			t.Fatalf("GetLatestArtifact(%s): %v", f, err)
		}
		gotSum := sha256.Sum256(rec.Body.Bytes())
		if !bytes.Equal(gotSum[:], stored.SHA256) {
			t.Errorf("%s response SHA-256 mismatch", f)
		}
	}

	// Scenario 4: Regenerate gen 2 with json only -> GET markdown MUST return 404 (never fall back to gen 1).
	post2 := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", `{"formats":["json"]}`)
	if post2.Code != http.StatusCreated {
		t.Fatalf("POST #2 status = %d: %s", post2.Code, post2.Body.String())
	}
	recOldMD := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/markdown", "")
	if recOldMD.Code != http.StatusNotFound {
		t.Errorf("GET markdown after json-only gen 2 = %d, want 404", recOldMD.Code)
	}
	recNewJSON := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/json", "")
	if recNewJSON.Code != http.StatusOK {
		t.Fatalf("GET json gen 2 = %d, want 200", recNewJSON.Code)
	}
	wantDispG2 := `attachment; filename="whiteknight-report-` + proj.ID.String() + `-g2.json"`
	if cd := recNewJSON.Header().Get("Content-Disposition"); cd != wantDispG2 {
		t.Errorf("gen 2 Content-Disposition = %q, want %q", cd, wantDispG2)
	}
}
