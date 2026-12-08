package authctx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/transport"
)

type recordingSender struct {
	reqs []*http.Request
	body [][]byte
}

func (r *recordingSender) Do(_ context.Context, req *http.Request) (*http.Response, error) {
	var b []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		b, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
	}
	r.reqs = append(r.reqs, req)
	r.body = append(r.body, b)
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ok")),
		Request:    req,
	}, nil
}

func TestHarness_InjectionRejectionAndImmutability(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)
	pid := seedProject(t, f.pool, f.projectSvc)

	const (
		tokA   = "tok-userA-001"
		sessB  = "sess-userB-002"
		apiKey = "key-svc-0003"
	)

	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString(tokA),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:       "userB",
		Kind:       authctx.KindCookie,
		CookieName: "sid",
		Secret:     authctx.NewSecretString(sessB),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:       "svc",
		Kind:       authctx.KindAPIKey,
		HeaderName: "X-API-Key",
		Secret:     authctx.NewSecretString(apiKey),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "removedUser",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-removed-004"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Delete(ctx, pid, "alice", "removedUser"); err != nil {
		t.Fatal(err)
	}

	next := &recordingSender{}
	h, err := f.svc.NewHarness(ctx, pid, next)
	if err != nil {
		t.Fatalf("NewHarness: %v", err)
	}

	sendPlanned := func(t *testing.T, pr checks.PlannedRequest) (*http.Request, *http.Response, error) {
		t.Helper()
		req, reqErr := checks.NewRequest(ctx, pr)
		if reqErr != nil {
			t.Fatalf("checks.NewRequest: %v", reqErr)
		}
		resp, doErr := h.Do(ctx, req)
		return req, resp, doErr
	}

	t.Run("bearer_attached_and_caller_request_unmodified", func(t *testing.T) {
		origReq, resp, err := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders/1",
			Headers: map[string]string{"Accept": "application/json"},
			Note:    "bearer check",
		})
		if err != nil {
			t.Fatalf("Do(userA): %v", err)
		}
		_ = resp.Body.Close()

		got := next.reqs[len(next.reqs)-1]
		if got.Header.Get("Authorization") != "Bearer "+tokA {
			t.Fatalf("Authorization = %q, want %q", got.Header.Get("Authorization"), "Bearer "+tokA)
		}
		if origReq.Header.Get("Authorization") != "" {
			t.Fatalf("caller req.Header was mutated: %v", origReq.Header)
		}
	})

	t.Run("cookie_attached", func(t *testing.T) {
		_, resp, err := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "userB",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders/1",
			Note:    "cookie check",
		})
		if err != nil {
			t.Fatalf("Do(userB): %v", err)
		}
		_ = resp.Body.Close()

		got := next.reqs[len(next.reqs)-1]
		if got.Header.Get("Cookie") != "sid="+sessB {
			t.Fatalf("Cookie = %q, want %q", got.Header.Get("Cookie"), "sid="+sessB)
		}
	})

	t.Run("apikey_attached", func(t *testing.T) {
		_, resp, err := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "svc",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders/1",
			Note:    "apikey check",
		})
		if err != nil {
			t.Fatalf("Do(svc): %v", err)
		}
		_ = resp.Body.Close()

		got := next.reqs[len(next.reqs)-1]
		if got.Header.Get("X-API-Key") != apiKey {
			t.Fatalf("X-API-Key = %q, want %q", got.Header.Get("X-API-Key"), apiKey)
		}
	})

	t.Run("anonymous_passes_without_credential_headers", func(t *testing.T) {
		_, resp, err := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/public",
			Note:    "anon check",
		})
		if err != nil {
			t.Fatalf("Do(anonymous): %v", err)
		}
		_ = resp.Body.Close()

		got := next.reqs[len(next.reqs)-1]
		for _, hdr := range []string{"Authorization", "Cookie", "X-API-Key"} {
			if got.Header.Get(hdr) != "" {
				t.Fatalf("anonymous unexpectedly got header %s=%q", hdr, got.Header.Get(hdr))
			}
		}
	})

	t.Run("placeholder_in_body_is_not_substituted", func(t *testing.T) {
		const rawBody = `{"note":"{{auth:userA}}"}`
		_, resp, err := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "userB",
			Method:  http.MethodPost,
			URL:     "https://api.example.com/echo",
			Body:    []byte(rawBody),
			Note:    "placeholder check",
		})
		if err != nil {
			t.Fatalf("Do(placeholder): %v", err)
		}
		_ = resp.Body.Close()

		gotBody := string(next.body[len(next.body)-1])
		if gotBody != rawBody {
			t.Fatalf("body = %q, want untouched %q", gotBody, rawBody)
		}
		if strings.Contains(gotBody, tokA) {
			t.Fatalf("body substituted tokA: %q", gotBody)
		}
	})

	t.Run("rejects_missing_unknown_deleted_and_forged_headers_without_calling_next", func(t *testing.T) {
		before := len(next.reqs)

		// 1. Missing auth context on plain *http.Request.
		plainReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.example.com/orders", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, doErr := h.Do(ctx, plainReq); !errors.Is(doErr, authctx.ErrNoAuthContext) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("no authctx err = %v, want ErrNoAuthContext", doErr)
		} else if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}

		// 2. Unregistered name "admin".
		if _, resp, doErr := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "admin",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders",
			Note:    "unknown",
		}); !errors.Is(doErr, authctx.ErrUnknownAuthContext) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("unknown name err = %v, want ErrUnknownAuthContext", doErr)
		} else if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}

		// 3. Soft-deleted name "removedUser".
		if _, resp, doErr := sendPlanned(t, checks.PlannedRequest{
			AuthCtx: "removedUser",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders",
			Note:    "deleted",
		}); !errors.Is(doErr, authctx.ErrUnknownAuthContext) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("deleted name err = %v, want ErrUnknownAuthContext", doErr)
		} else if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}

		// 4. Forged Cookie header on anonymous request.
		forgedReq, err := checks.NewRequest(ctx, checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders",
			Note:    "forged cookie",
		})
		if err != nil {
			t.Fatal(err)
		}
		forgedReq.Header.Set("Cookie", "sid=forged")
		if resp, doErr := h.Do(ctx, forgedReq); !errors.Is(doErr, authctx.ErrCredentialHeaderPresent) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("forged Cookie err = %v, want ErrCredentialHeaderPresent", doErr)
		} else if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}

		// 5. Forged project-specific apikey header (X-API-Key).
		forgedAPIKey, err := checks.NewRequest(ctx, checks.PlannedRequest{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders",
			Note:    "forged apikey",
		})
		if err != nil {
			t.Fatal(err)
		}
		forgedAPIKey.Header.Set("x-api-key", "forged-key")
		if resp, doErr := h.Do(ctx, forgedAPIKey); !errors.Is(doErr, authctx.ErrCredentialHeaderPresent) {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("forged X-API-Key err = %v, want ErrCredentialHeaderPresent", doErr)
		} else if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}

		if len(next.reqs) != before {
			t.Fatalf("next.Do was called %d times on rejected requests, want 0", len(next.reqs)-before)
		}
	})

	t.Run("tampered_ciphertext_fails_NewHarness", func(t *testing.T) {
		if _, err := f.pool.Exec(ctx, `
			UPDATE auth_contexts
			SET secret_ciphertext = overlay(
				secret_ciphertext
				PLACING decode(lpad(to_hex(get_byte(secret_ciphertext, length(secret_ciphertext) - 1) # 255), 2, '0'), 'hex')
				FROM length(secret_ciphertext) FOR 1
			)
			WHERE project_id = $1 AND name = 'userA' AND deleted_at IS NULL`, pid,
		); err != nil {
			t.Fatalf("tamper ciphertext: %v", err)
		}
		if _, err := f.svc.NewHarness(ctx, pid, next); err == nil {
			t.Fatal("NewHarness succeeded with tampered ciphertext, want error")
		}
	})
}

type stubVerifyCheck struct {
	plan []checks.PlannedRequest
}

func (stubVerifyCheck) Class() model.VulnClass { return model.ClassBOLA }
func (stubVerifyCheck) Destructive() bool      { return false }
func (stubVerifyCheck) Propose(context.Context, *model.CanonicalModel) ([]checks.Candidate, error) {
	return nil, nil
}
func (s stubVerifyCheck) Plan(context.Context, checks.Candidate, *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	return s.plan, nil
}
func (s stubVerifyCheck) Verify(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	for _, pr := range s.plan {
		req, err := checks.NewRequest(ctx, pr)
		if err != nil {
			return checks.VerdictInconclusive, checks.Evidence{}, err
		}
		resp, err := send.Do(ctx, req)
		if err != nil {
			return checks.VerdictInconclusive, checks.Evidence{Reasoning: err.Error()}, nil
		}
		_ = resp.Body.Close()
	}
	return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "checked"}, nil
}

func TestHarness_ThroughGate(t *testing.T) {
	ctx := context.Background()
	f := newServiceFixture(t)

	const tokA = "tok-userA-001"
	var (
		receivedAuth atomic.Value
		hitCount     atomic.Int32
	)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		receivedAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(targetSrv.Close)

	baseURL, err := url.Parse(targetSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	pid := seedProject(t, f.pool, f.projectSvc, project.Metadata{
		Name:                  "gate-integration",
		StartURL:              targetSrv.URL + "/",
		AllowedAPIDomains:     []string{"127.0.0.1"},
		AllowedInternalCIDRs:  []string{"127.0.0.1/32"},
		RateLimitRPS:          50,
		MaxConcurrency:        4,
		RequestTimeoutSeconds: 10,
	})

	if _, regErr := f.svc.Register(ctx, pid, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString(tokA),
	}); regErr != nil {
		t.Fatalf("Register userA: %v", regErr)
	}

	gate := transport.NewGate(f.projectSvc.Repository(), f.recorder, f.pool)
	t.Cleanup(gate.CloseIdleConnections)
	gateSender, err := gate.ForProject(ctx, pid)
	if err != nil {
		t.Fatalf("gate.ForProject: %v", err)
	}

	harness, err := f.svc.NewHarness(ctx, pid, gateSender)
	if err != nil {
		t.Fatalf("NewHarness: %v", err)
	}

	t.Run("unknown_auth_context_never_reaches_gate_or_target", func(t *testing.T) {
		plan := []checks.PlannedRequest{{
			AuthCtx: "admin",
			Method:  http.MethodGet,
			URL:     targetSrv.URL + "/orders/1",
			Note:    "unknown principal",
		}}
		cand := checks.Candidate{
			ID:       "cand-unknown",
			Class:    model.ClassBOLA,
			Endpoint: model.EndpointRef{ID: "ep-1"},
		}
		res, err := checks.RunVerify(ctx, stubVerifyCheck{plan: plan}, cand, &checks.TargetEnv{BaseURL: baseURL}, plan, harness)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if len(res.Evidence.Exchanges) != 1 || !errors.Is(res.Evidence.Exchanges[0].Err, authctx.ErrUnknownAuthContext) {
			t.Fatalf("exchanges = %+v, want ErrUnknownAuthContext", res.Evidence.Exchanges)
		}
		if hitCount.Load() != 0 {
			t.Fatalf("target hitCount = %d, want 0", hitCount.Load())
		}
		decisions, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{
			ProjectID: pid,
			Types:     []audit.EventType{audit.TypeScopeDecision},
			Limit:     100,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(decisions) != 0 {
			t.Fatalf("scope_decision events = %d, want 0", len(decisions))
		}
	})

	t.Run("authorized_request_reaches_target_masked_in_audit_and_absent_in_evidence", func(t *testing.T) {
		plan := []checks.PlannedRequest{{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     targetSrv.URL + "/orders/1",
			Headers: map[string]string{"Accept": "application/json"},
			Note:    "userA order read",
		}}
		cand := checks.Candidate{
			ID:       "cand-userA",
			Class:    model.ClassBOLA,
			Endpoint: model.EndpointRef{ID: "ep-1"},
		}
		env := &checks.TargetEnv{
			BaseURL: baseURL,
			AuthContexts: []checks.AuthContextInfo{{
				Name:              "userA",
				CredentialHeaders: []string{"Authorization"},
			}},
		}
		res, err := checks.RunVerify(ctx, stubVerifyCheck{plan: plan}, cand, env, plan, harness)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if hitCount.Load() != 1 {
			t.Fatalf("target hitCount = %d, want 1", hitCount.Load())
		}
		if gotAuth, _ := receivedAuth.Load().(string); gotAuth != "Bearer "+tokA {
			t.Fatalf("target received Authorization = %q, want %q", gotAuth, "Bearer "+tokA)
		}

		// RunVerify Evidence must not contain Authorization header or tokA.
		if len(res.Evidence.Exchanges) != 1 {
			t.Fatalf("exchanges = %d, want 1", len(res.Evidence.Exchanges))
		}
		ex := res.Evidence.Exchanges[0]
		if ex.RequestHeaders.Get("Authorization") != "" {
			t.Fatalf("Evidence RequestHeaders unexpectedly contains Authorization: %v", ex.RequestHeaders)
		}
		evJSON, err := json.Marshal(res.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(evJSON, []byte(tokA)) {
			t.Fatalf("Evidence JSON leaked tokA: %s", evJSON)
		}

		// Audit http_exchange must record Authorization as "****" and never contain tokA.
		exchanges, err := f.auditStore.List(ctx, f.pool, audit.ListFilter{
			ProjectID: pid,
			Types:     []audit.EventType{audit.TypeHTTPExchange},
			Limit:     100,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(exchanges) != 1 {
			t.Fatalf("http_exchange events = %d, want 1", len(exchanges))
		}
		auditEv := exchanges[0]
		if strings.Contains(string(auditEv.Summary), tokA) || strings.Contains(string(auditEv.Detail), tokA) {
			t.Fatalf("audit http_exchange leaked tokA: summary=%s detail=%s", auditEv.Summary, auditEv.Detail)
		}
		var detail struct {
			Request struct {
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
		}
		if err := json.Unmarshal(auditEv.Detail, &detail); err != nil {
			t.Fatal(err)
		}
		if authVals := detail.Request.Headers["Authorization"]; len(authVals) != 1 || authVals[0] != "****" {
			t.Fatalf("audit http_exchange Authorization = %v, want [****]", authVals)
		}
	})
}
