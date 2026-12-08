package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestWiring_AuthContexts(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "authctx-wiring-test-token-0123456789abcdefgh"
	ops, _ := writeOperatorsFile(t, "alice", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     ops,
		"WK_KEKS":               "k1:" + makeTestKEKB64(13),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}

	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})
	if application.authContexts == nil {
		t.Fatal("bootApp did not wire authContexts service")
	}

	ctx := t.Context()
	var proj *project.Project
	if txErr := db.WithTx(ctx, application.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var createErr error
		proj, createErr = application.projects.CreateTx(txCtx, tx, project.Metadata{
			Name:                  "authctx-wiring",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "alice", nil)
		return createErr
	}); txErr != nil {
		t.Fatalf("seed project: %v", txErr)
	}

	path := "/api/v1/projects/" + proj.ID.String() + "/auth-contexts"

	// Unauthenticated GET must return 401.
	unauthReq := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	unauthRec := httptest.NewRecorder()
	application.echo.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET %s = %d, want 401", path, unauthRec.Code)
	}

	// Register an auth context via HTTP and confirm audit masking uses the wired SecretSource.
	const secretVal = "tok-userA-wiring-001"
	postReq := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewBufferString(`{
		"name":"userA",
		"kind":"bearer",
		"secret":"`+secretVal+`"
	}`))
	postReq.Header.Set("Authorization", "Bearer "+token)
	postReq.Header.Set("Content-Type", "application/json")
	postRec := httptest.NewRecorder()
	application.echo.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST %s = %d %s, want 201", path, postRec.Code, postRec.Body.String())
	}

	// Record an exchange whose response body echoes secretVal.
	decID, err := application.recorder.RecordScopeDecision(ctx, application.pool, audit.ScopeDecisionInput{
		ProjectID: proj.ID,
		Actor:     audit.System(),
		Allowed:   true,
		Method:    http.MethodGet,
		Host:      "api.example.com",
		Hop:       1,
		Attempt:   1,
		URL:       "https://api.example.com/me",
	})
	if err != nil {
		t.Fatalf("RecordScopeDecision: %v", err)
	}
	if _, err := application.recorder.RecordExchange(ctx, application.pool, audit.ExchangeInput{
		ProjectID:       proj.ID,
		Actor:           audit.System(),
		ScopeDecisionID: decID,
		Hop:             1,
		Attempt:         1,
		Request: audit.ExchangeRequest{
			Method: http.MethodGet,
			URL:    "https://api.example.com/me",
		},
		Response: &audit.ExchangeResponse{
			Status: http.StatusOK,
			Body:   []byte(`{"echo":"` + secretVal + `"}`),
		},
	}); err != nil {
		t.Fatalf("RecordExchange: %v", err)
	}

	auditReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/audit?type=http_exchange", nil)
	auditReq.Header.Set("Authorization", "Bearer "+token)
	auditRec := httptest.NewRecorder()
	application.echo.ServeHTTP(auditRec, auditReq)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET audit = %d %s", auditRec.Code, auditRec.Body.String())
	}
	if strings.Contains(auditRec.Body.String(), secretVal) {
		t.Fatalf("audit API leaked registered secret: %s", auditRec.Body.String())
	}
	var page struct {
		Events []struct {
			Detail struct {
				Response struct {
					Body string `json:"body"`
				} `json:"response"`
			} `json:"detail"`
		} `json:"events"`
	}
	if err := json.Unmarshal(auditRec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 1 || page.Events[0].Detail.Response.Body != `{"echo":"****"}` {
		t.Fatalf("masked exchange body = %+v", page.Events)
	}
}
