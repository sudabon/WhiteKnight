package authctx_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

const testOpToken = "alice-authctx-test-token-0123456789abcdef"

type apiFixture struct {
	*serviceFixture
	echo   *echo.Echo
	logBuf *bytes.Buffer
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	sf := newServiceFixture(t)
	var logBuf bytes.Buffer
	logger := server.NewLogger(&logBuf, slog.LevelDebug)
	authn, err := auth.NewAuthenticator([]config.Operator{{
		ID:          "alice",
		TokenSHA256: sha256.Sum256([]byte(testOpToken)),
	}})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	h := authctx.NewHandler(sf.svc)
	e := server.New(server.Deps{
		Logger:         logger,
		Auth:           authn,
		DB:             sf.pool,
		RegisterRoutes: []func(*echo.Group){h.RegisterRoutes},
	})
	return &apiFixture{
		serviceFixture: sf,
		echo:           e,
		logBuf:         &logBuf,
	}
}

func (f *apiFixture) do(method, target, body string, authenticated bool) *httptest.ResponseRecorder {
	var reader *bytes.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequestWithContext(context.Background(), method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+testOpToken)
	}
	rec := httptest.NewRecorder()
	f.echo.ServeHTTP(rec, req)
	return rec
}

func authContextsPath(pid uuid.UUID) string {
	return "/api/v1/projects/" + pid.String() + "/auth-contexts"
}

func decodeAPIError(t *testing.T, body []byte) apierr.Error {
	t.Helper()
	var env apierr.Response
	if err := json.Unmarshal(body, &env); err != nil || env.Error == nil {
		t.Fatalf("decode error envelope: %v (body=%s)", err, body)
	}
	return *env.Error
}

func TestAPI_RegisterListAndDeleteScenarios(t *testing.T) {
	f := newAPIFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	// 1. Register bearer userA.
	const tokA = "tok-userA-001"
	rec := f.do(http.MethodPost, authContextsPath(pid), `{
		"name":"userA",
		"kind":"bearer",
		"secret":"`+tokA+`",
		"known_object_ids":{"order":["1001","1002"]}
	}`, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST bearer = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), tokA) {
		t.Fatalf("POST bearer response leaked secret: %s", rec.Body.String())
	}
	var gotA map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &gotA); err != nil {
		t.Fatal(err)
	}
	if gotA["name"] != "userA" || gotA["kind"] != "bearer" || gotA["secret"] != "****" || gotA["created_by"] != "alice" {
		t.Fatalf("bearer response = %+v", gotA)
	}
	if _, hasHeader := gotA["header_name"]; hasHeader {
		t.Fatalf("bearer response unexpectedly includes header_name: %+v", gotA)
	}

	// 2. Register apikey svc.
	rec = f.do(http.MethodPost, authContextsPath(pid), `{
		"name":"svc",
		"kind":"apikey",
		"header_name":"X-API-Key",
		"secret":"key-svc-0001"
	}`, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST apikey = %d %s", rec.Code, rec.Body.String())
	}
	var gotSvc struct {
		Name              string                  `json:"name"`
		HeaderName        string                  `json:"header_name"`
		Secret            string                  `json:"secret"`
		CredentialHeaders []string                `json:"credential_headers"`
		CredentialPreview []authctx.HeaderPreview `json:"credential_preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gotSvc); err != nil {
		t.Fatal(err)
	}
	if gotSvc.HeaderName != "X-API-Key" || gotSvc.Secret != "****" {
		t.Fatalf("apikey response = %+v", gotSvc)
	}
	if diff := cmp.Diff([]string{"X-API-Key"}, gotSvc.CredentialHeaders); diff != "" {
		t.Fatalf("apikey credential_headers mismatch:\n%s", diff)
	}
	if diff := cmp.Diff([]authctx.HeaderPreview{{Name: "X-API-Key", Value: "{{auth:svc}}"}}, gotSvc.CredentialPreview); diff != "" {
		t.Fatalf("apikey credential_preview mismatch:\n%s", diff)
	}

	// 3. Register cookie userB.
	rec = f.do(http.MethodPost, authContextsPath(pid), `{
		"name":"userB",
		"kind":"cookie",
		"cookie_name":"sid",
		"secret":"sess-userB-0001"
	}`, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST cookie = %d %s", rec.Code, rec.Body.String())
	}
	var gotB struct {
		CookieName        string                  `json:"cookie_name"`
		CredentialHeaders []string                `json:"credential_headers"`
		CredentialPreview []authctx.HeaderPreview `json:"credential_preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gotB); err != nil {
		t.Fatal(err)
	}
	if gotB.CookieName != "sid" {
		t.Fatalf("cookie_name = %q", gotB.CookieName)
	}
	if diff := cmp.Diff([]string{"Cookie"}, gotB.CredentialHeaders); diff != "" {
		t.Fatalf("cookie credential_headers mismatch:\n%s", diff)
	}
	if diff := cmp.Diff([]authctx.HeaderPreview{{Name: "Cookie", Value: "sid={{auth:userB}}"}}, gotB.CredentialPreview); diff != "" {
		t.Fatalf("cookie credential_preview mismatch:\n%s", diff)
	}

	// 4. Delete userB -> 204; deleting ghost -> 404; deleting anonymous -> 422.
	if delRec := f.do(http.MethodDelete, authContextsPath(pid)+"/userB", "", true); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE userB = %d %s, want 204", delRec.Code, delRec.Body.String())
	}
	if delRec := f.do(http.MethodDelete, authContextsPath(pid)+"/ghost", "", true); delRec.Code != http.StatusNotFound {
		t.Fatalf("DELETE ghost = %d %s, want 404", delRec.Code, delRec.Body.String())
	}
	if delRec := f.do(http.MethodDelete, authContextsPath(pid)+"/anonymous", "", true); delRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("DELETE anonymous = %d %s, want 422", delRec.Code, delRec.Body.String())
	}

	// 5. GET list returns svc then userA, masked and with expected previews.
	rec = f.do(http.MethodGet, authContextsPath(pid), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET list = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), tokA) {
		t.Fatalf("GET list leaked tokA: %s", rec.Body.String())
	}
	var list struct {
		AuthContexts []struct {
			Name              string                  `json:"name"`
			Secret            string                  `json:"secret"`
			CredentialPreview []authctx.HeaderPreview `json:"credential_preview"`
		} `json:"auth_contexts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.AuthContexts) != 2 || list.AuthContexts[0].Name != "svc" || list.AuthContexts[1].Name != "userA" {
		t.Fatalf("list order = %+v, want [svc, userA]", list.AuthContexts)
	}
	if list.AuthContexts[0].Secret != "****" || list.AuthContexts[1].Secret != "****" {
		t.Fatalf("secrets not masked: %+v", list.AuthContexts)
	}
	if diff := cmp.Diff([]authctx.HeaderPreview{{Name: "Authorization", Value: "Bearer {{auth:userA}}"}}, list.AuthContexts[1].CredentialPreview); diff != "" {
		t.Fatalf("userA preview mismatch:\n%s", diff)
	}

	// 6. Unauthenticated GET returns 401.
	if unauthRec := f.do(http.MethodGet, authContextsPath(pid), "", false); unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET = %d, want 401", unauthRec.Code)
	}

	// 7. Nonexistent project returns 404 for POST/GET/DELETE.
	missingID := uuid.New()
	if missRec := f.do(http.MethodGet, authContextsPath(missingID), "", true); missRec.Code != http.StatusNotFound {
		t.Fatalf("GET missing project = %d, want 404", missRec.Code)
	}
	if missRec := f.do(http.MethodPost, authContextsPath(missingID), `{"name":"x","kind":"bearer","secret":"12345678"}`, true); missRec.Code != http.StatusNotFound {
		t.Fatalf("POST missing project = %d, want 404", missRec.Code)
	}
	if missRec := f.do(http.MethodDelete, authContextsPath(missingID)+"/x", "", true); missRec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing project = %d, want 404", missRec.Code)
	}

	// 8. Transition project to done; GET still returns 200.
	transitionProject(t, f.projectSvc, pid,
		project.StateInvestigating,
		project.StateAwaitingApproval,
		project.StateVerifying,
		project.StateReporting,
		project.StateDone,
	)
	if doneRec := f.do(http.MethodGet, authContextsPath(pid), "", true); doneRec.Code != http.StatusOK {
		t.Fatalf("GET list in done state = %d %s, want 200", doneRec.Code, doneRec.Body.String())
	}

	// 9. POST in done state returns 409 invalid_state with current state in message.
	rec = f.do(http.MethodPost, authContextsPath(pid), `{"name":"late","kind":"bearer","secret":"tok-late-0001"}`, true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST in done = %d %s, want 409", rec.Code, rec.Body.String())
	}
	ae := decodeAPIError(t, rec.Body.Bytes())
	if ae.Code != apierr.CodeInvalidState || !strings.Contains(ae.Message, "done") {
		t.Fatalf("409 error = %+v, want invalid_state mentioning done", ae)
	}
}

func TestAPI_ErrorPrecedence(t *testing.T) {
	f := newAPIFixture(t)

	// 404 beats 422 (nonexistent project + malformed body).
	rec := f.do(http.MethodPost, authContextsPath(uuid.New()), `{not-json`, true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing project + bad JSON = %d %s, want 404", rec.Code, rec.Body.String())
	}
	if ae := decodeAPIError(t, rec.Body.Bytes()); ae.Code != apierr.CodeNotFound {
		t.Fatalf("code = %q, want not_found", ae.Code)
	}

	// 409 beats 422 (verifying project + malformed JSON and verifying + >64 KiB body).
	pid := seedProject(t, f.pool, f.projectSvc)
	transitionProject(t, f.projectSvc, pid,
		project.StateInvestigating,
		project.StateAwaitingApproval,
		project.StateVerifying,
	)

	rec = f.do(http.MethodPost, authContextsPath(pid), `{"name":"1bad","kind":"login_flow"}`, true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("verifying + invalid body = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if ae := decodeAPIError(t, rec.Body.Bytes()); ae.Code != apierr.CodeInvalidState || !strings.Contains(ae.Message, "verifying") {
		t.Fatalf("verifying 409 error = %+v", ae)
	}

	oversize := strings.Repeat("a", authctx.MaxRequestBytes+100)
	rec = f.do(http.MethodPost, authContextsPath(pid), oversize, true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("verifying + oversize body = %d %s, want 409", rec.Code, rec.Body.String())
	}

	// DELETE verifying + anonymous -> 409 beats 422.
	rec = f.do(http.MethodDelete, authContextsPath(pid)+"/anonymous", "", true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE anonymous in verifying = %d %s, want 409", rec.Code, rec.Body.String())
	}
}

func TestAPI_ConcurrentRegisterAndTransition(t *testing.T) {
	ctx := context.Background()
	f := newAPIFixture(t)

	const iterations = 50
	var createdBefore, rejectedAfter int

	for i := range iterations {
		pid := seedProject(t, f.pool, f.projectSvc)
		transitionProject(t, f.projectSvc, pid,
			project.StateInvestigating,
			project.StateAwaitingApproval,
		)

		start := make(chan struct{})
		var (
			wg       sync.WaitGroup
			regCode  int
			regBody  string
			transErr error
		)
		wg.Add(2)

		go func() {
			defer wg.Done()
			<-start
			rec := f.do(http.MethodPost, authContextsPath(pid), fmt.Sprintf(`{
				"name":"raceUser",
				"kind":"bearer",
				"secret":"tok-race-%03d-secret"
			}`, i), true)
			regCode = rec.Code
			regBody = rec.Body.String()
		}()

		go func() {
			defer wg.Done()
			<-start
			_, transErr = f.projectSvc.Transition(ctx, project.TransitionRequest{
				ProjectID: pid,
				From:      []project.State{project.StateAwaitingApproval},
				To:        project.StateVerifying,
				Actor:     "alice",
			})
		}()

		close(start)
		wg.Wait()

		if transErr != nil {
			t.Fatalf("iter %d: Transition failed: %v", i, transErr)
		}

		active, err := f.svc.List(ctx, pid)
		if err != nil {
			t.Fatalf("iter %d: List: %v", i, err)
		}
		events, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{
			ProjectID: pid,
			Types:     []audit.EventType{audit.TypeAuthContextChange},
			Limit:     10,
		})
		if err != nil {
			t.Fatalf("iter %d: audit List: %v", i, err)
		}

		switch regCode {
		case http.StatusCreated:
			createdBefore++
			if len(active) != 1 || len(events) != 1 {
				t.Fatalf("iter %d: 201 but active=%d events=%d", i, len(active), len(events))
			}
		case http.StatusConflict:
			rejectedAfter++
			ae := decodeAPIError(t, []byte(regBody))
			if ae.Code != apierr.CodeInvalidState {
				t.Fatalf("iter %d: 409 code = %q, want invalid_state", i, ae.Code)
			}
			if len(active) != 0 || len(events) != 0 {
				t.Fatalf("iter %d: 409 but active=%d events=%d", i, len(active), len(events))
			}
		default:
			t.Fatalf("iter %d: unexpected status %d: %s", i, regCode, regBody)
		}
	}

	t.Logf("concurrent register vs transition: 201=%d, 409=%d (total=%d)", createdBefore, rejectedAfter, iterations)
}

func TestAPI_NoSecretInResponsesOrLogs(t *testing.T) {
	f := newAPIFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	const (
		markerValid = "MARKER-VALID-SECRET-ALPHA-001"
		markerLong  = "MARKER-OVERSIZE-SECRET-BETA-"
	)
	oversizeSecret := markerLong + strings.Repeat("Z", 4100)

	// 1. Valid registration.
	rec := f.do(http.MethodPost, authContextsPath(pid), `{"name":"userA","kind":"bearer","secret":"`+markerValid+`"}`, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid POST = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), markerValid) {
		t.Fatalf("valid POST response leaked marker")
	}

	// 2. Oversize secret -> 422.
	rec = f.do(http.MethodPost, authContextsPath(pid), `{"name":"userLong","kind":"bearer","secret":"`+oversizeSecret+`"}`, true)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("oversize POST = %d %s, want 422", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), markerLong) {
		t.Fatalf("oversize 422 response leaked marker")
	}

	// 3. Duplicate credential -> 422.
	rec = f.do(http.MethodPost, authContextsPath(pid), `{"name":"userDup","kind":"bearer","secret":"`+markerValid+`"}`, true)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate POST = %d %s, want 422", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), markerValid) {
		t.Fatalf("duplicate 422 response leaked marker")
	}

	// 4. List GET.
	rec = f.do(http.MethodGet, authContextsPath(pid), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), markerValid) {
		t.Fatalf("GET response leaked marker")
	}

	// 5. Delete DELETE.
	rec = f.do(http.MethodDelete, authContextsPath(pid)+"/userA", "", true)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), markerValid) {
		t.Fatalf("DELETE response leaked marker")
	}

	// 6. Trigger an internal 500 via failing auditor on a fresh request with another marker.
	const markerErr = "MARKER-500-ERROR-SECRET-GAMMA"
	f.svc.SetAuditor(failingAuditor{err: errors.New("audit store unavailable")})
	rec = f.do(http.MethodPost, authContextsPath(pid), `{"name":"userErr","kind":"bearer","secret":"`+markerErr+`"}`, true)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("audit failure POST = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), markerErr) {
		t.Fatalf("500 response leaked marker")
	}

	// Check slog output across all operations.
	logs := f.logBuf.String()
	for _, marker := range []string{markerValid, markerLong, markerErr} {
		if strings.Contains(logs, marker) {
			t.Fatalf("server logs leaked secret marker %q:\n%s", marker, logs)
		}
	}
}
