package llm_test

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/project"
)

type storedUsage struct {
	ProjectID     uuid.UUID
	Stage         string
	Purpose       string
	Model         string
	ResponseModel *string
	InputTokens   int64
	OutputTokens  int64
	TokenSource   string
	DurationMS    int64
	Outcome       string
	HTTPStatus    *int
}

func storedUsages(t *testing.T, pool *pgxpool.Pool) []storedUsage {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT project_id, stage, purpose, model, response_model, input_tokens, output_tokens,
		       token_source, duration_ms, outcome, http_status
		FROM llm_usage_records ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []storedUsage
	for rows.Next() {
		var u storedUsage
		if err := rows.Scan(&u.ProjectID, &u.Stage, &u.Purpose, &u.Model, &u.ResponseModel, &u.InputTokens,
			&u.OutputTokens, &u.TokenSource, &u.DurationMS, &u.Outcome, &u.HTTPStatus); err != nil {
			t.Fatal(err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

type dbHarness struct {
	pool      *pgxpool.Pool
	dbURL     string
	projectID uuid.UUID
	masker    *fakeMasker
	logs      *syncBuffer
}

func newDBHarness(t *testing.T) *dbHarness {
	t.Helper()
	pool, dbURL := dbSuite(t).NewDB(t)
	return &dbHarness{pool: pool, dbURL: dbURL, projectID: seedProject(t, pool), masker: &fakeMasker{}, logs: &syncBuffer{}}
}

// gateway builds a DB-backed gateway for baseURL.
func (h *dbHarness) gateway(t *testing.T, baseURL string, mutate func(*llm.Config)) llm.Gateway {
	t.Helper()
	return h.gatewayWithUsage(t, baseURL, mutate, llm.NewUsageRepo(h.pool))
}

func (h *dbHarness) gatewayWithUsage(t *testing.T, baseURL string, mutate func(*llm.Config), usage llm.UsageRecorder) llm.Gateway {
	t.Helper()
	cfg := enabledConfig(t, baseURL)
	if mutate != nil {
		mutate(&cfg)
	}
	gw, err := llm.New(cfg, llm.Deps{
		Projects: project.NewRepository(h.pool),
		Masker:   h.masker,
		Usage:    usage,
		Logger:   slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

func (h *dbHarness) request(stage llm.Stage, purpose string, contents ...string) llm.Request {
	req := llm.Request{ProjectID: h.projectID, Stage: stage, Purpose: purpose}
	for _, c := range contents {
		req.Messages = append(req.Messages, llm.Message{Role: llm.RoleUser, Content: c})
	}
	return req
}

func closedAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestGateway_Metering(t *testing.T) {
	ctx := context.Background()
	h := newDBHarness(t)
	fake := newFake(t)
	gw := h.gateway(t, fake.BaseURL(), func(c *llm.Config) { c.Timeout = time.Second })
	hello := []llm.Message{{Role: llm.RoleUser, Content: "hello"}}
	helloInput := llm.EstimateInput(hello)

	expectLast := func(t *testing.T, want storedUsage, check func(storedUsage)) {
		t.Helper()
		rows := storedUsages(t, h.pool)
		if len(rows) == 0 {
			t.Fatal("no usage record")
		}
		got := rows[len(rows)-1]
		if got.ProjectID != h.projectID || got.Stage != want.Stage || got.Purpose != want.Purpose || got.Model != "local-model" ||
			got.TokenSource != want.TokenSource || got.Outcome != want.Outcome || got.DurationMS < 0 {
			t.Errorf("record = %+v, want %+v", got, want)
		}
		if check != nil {
			check(got)
		}
	}

	t.Run("success with reported usage", func(t *testing.T) {
		fake.SetScenario(llmtest.Scenario{Content: "ok", Model: "served-model", Usage: &llmtest.Usage{PromptTokens: 120, CompletionTokens: 30}})
		if _, err := gw.Complete(ctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "hello")); err != nil {
			t.Fatal(err)
		}
		expectLast(t, storedUsage{Stage: "investigating", Purpose: "normalize.auth_inference", TokenSource: "reported", Outcome: "success"}, func(u storedUsage) {
			if u.InputTokens != 120 || u.OutputTokens != 30 || u.ResponseModel == nil || *u.ResponseModel != "served-model" ||
				u.HTTPStatus == nil || *u.HTTPStatus != 200 {
				t.Errorf("record = %+v", u)
			}
		})
	})

	t.Run("missing usage is estimated deterministically", func(t *testing.T) {
		fake.SetScenario(llmtest.Scenario{Content: "an answer without usage"})
		var tokens [2][2]int64
		for i := range 2 {
			resp, err := gw.Complete(ctx, h.request(llm.StageVerifying, "oracle.inconclusive_note", "hello"))
			if err != nil {
				t.Fatal(err)
			}
			if resp.Usage.Source != llm.TokenSourceEstimated {
				t.Errorf("response usage = %+v", resp.Usage)
			}
			expectLast(t, storedUsage{Stage: "verifying", Purpose: "oracle.inconclusive_note", TokenSource: "estimated", Outcome: "success"}, func(u storedUsage) {
				if u.InputTokens < 1 || u.OutputTokens < 1 {
					t.Errorf("estimated tokens = %d/%d, want >= 1", u.InputTokens, u.OutputTokens)
				}
				tokens[i] = [2]int64{u.InputTokens, u.OutputTokens}
			})
		}
		if tokens[0] != tokens[1] {
			t.Errorf("estimates differ: %v vs %v", tokens[0], tokens[1])
		}
	})

	t.Run("timeout records the input estimate", func(t *testing.T) {
		fake.SetScenario(llmtest.Scenario{Content: "late", Delay: 3 * time.Second})
		_, err := gw.Complete(ctx, h.request(llm.StageReporting, "report.fix_guidance", "hello"))
		wantKind(t, err, llm.ErrTimeout)
		expectLast(t, storedUsage{Stage: "reporting", Purpose: "report.fix_guidance", TokenSource: "estimated", Outcome: "timeout"}, func(u storedUsage) {
			if u.InputTokens != helloInput || u.OutputTokens != 0 || u.HTTPStatus != nil || u.ResponseModel != nil {
				t.Errorf("record = %+v, want input %d, output 0, no status", u, helloInput)
			}
		})
	})

	t.Run("canceled while awaiting the response is recorded", func(t *testing.T) {
		fake.SetScenario(llmtest.Scenario{Content: "late", Delay: 3 * time.Second})
		cctx, cancel := context.WithCancel(ctx)
		time.AfterFunc(200*time.Millisecond, cancel)
		_, err := gw.Complete(cctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "hello"))
		wantKind(t, err, llm.ErrCanceled)
		expectLast(t, storedUsage{Stage: "investigating", Purpose: "normalize.auth_inference", TokenSource: "estimated", Outcome: "canceled"}, func(u storedUsage) {
			if u.OutputTokens != 0 {
				t.Errorf("record = %+v", u)
			}
		})
	})

	t.Run("upstream error status is recorded", func(t *testing.T) {
		fake.SetScenario(llmtest.Scenario{Status: 503})
		_, err := gw.Complete(ctx, h.request(llm.StageVerifying, "oracle.inconclusive_note", "hello"))
		wantKind(t, err, llm.ErrUpstreamError)
		expectLast(t, storedUsage{Stage: "verifying", Purpose: "oracle.inconclusive_note", TokenSource: "estimated", Outcome: "upstream_error"}, func(u storedUsage) {
			if u.HTTPStatus == nil || *u.HTTPStatus != 503 || u.InputTokens != helloInput || u.OutputTokens != 0 {
				t.Errorf("record = %+v", u)
			}
		})
	})

	t.Run("invalid response is recorded", func(t *testing.T) {
		fake.SetScenario(llmtest.Scenario{InvalidJSON: true})
		_, err := gw.Complete(ctx, h.request(llm.StageVerifying, "oracle.inconclusive_note", "hello"))
		wantKind(t, err, llm.ErrInvalidResponse)
		expectLast(t, storedUsage{Stage: "verifying", Purpose: "oracle.inconclusive_note", TokenSource: "estimated", Outcome: "invalid_response"}, nil)
	})

	t.Run("connection refused records zero tokens", func(t *testing.T) {
		refused := h.gateway(t, "http://"+closedAddr(t)+"/v1", nil)
		_, err := refused.Complete(ctx, h.request(llm.StageReporting, "report.fix_guidance", "hello"))
		wantKind(t, err, llm.ErrUpstreamError)
		expectLast(t, storedUsage{Stage: "reporting", Purpose: "report.fix_guidance", TokenSource: "estimated", Outcome: "upstream_error"}, func(u storedUsage) {
			if u.InputTokens != 0 || u.OutputTokens != 0 || u.HTTPStatus != nil {
				t.Errorf("record = %+v, want 0/0 and no status", u)
			}
		})
	})

	t.Run("calls that were not sent are not recorded", func(t *testing.T) {
		before := len(storedUsages(t, h.pool))
		sentBefore := fake.RequestCount()

		disabled, err := llm.New(llm.DefaultConfig(), llm.Deps{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = disabled.Complete(ctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "hello"))
		wantKind(t, err, llm.ErrUnavailable)

		_, err = gw.Complete(ctx, h.request("planning", "normalize.auth_inference", "hello"))
		wantKind(t, err, llm.ErrInvalidRequest)
		unknown := h.request(llm.StageInvestigating, "normalize.auth_inference", "hello")
		unknown.ProjectID = uuid.New()
		_, err = gw.Complete(ctx, unknown)
		wantKind(t, err, llm.ErrInvalidRequest)

		h.masker.err = context.DeadlineExceeded
		_, err = gw.Complete(ctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "hello"))
		wantKind(t, err, llm.ErrMaskingFailed)
		h.masker.err = nil

		// One slot, held by a slow call; the second call gives up while waiting.
		single := h.gateway(t, fake.BaseURL(), func(c *llm.Config) { c.MaxConcurrency = 1 })
		fake.SetScenario(llmtest.Scenario{Content: "slow", Delay: 500 * time.Millisecond})
		done := make(chan error, 1)
		go func() {
			_, firstErr := single.Complete(ctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "first"))
			done <- firstErr
		}()
		waitFor(t, func() bool { return fake.RequestCount() == sentBefore+1 })
		wctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		_, err = single.Complete(wctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "second"))
		wantKind(t, err, llm.ErrCanceled)
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		if got := len(storedUsages(t, h.pool)); got != before+1 {
			t.Errorf("records = %d, want %d (only the slow call)", got, before+1)
		}
		if got := fake.RequestCount(); got != sentBefore+1 {
			t.Errorf("fake received %d new requests, want 1", got-sentBefore)
		}
	})
}

func TestGateway_MeteringFailure(t *testing.T) {
	ctx := context.Background()
	h := newDBHarness(t)
	const promptMarker, answerMarker = "PROMPT-MARKER-7f3a", "ANSWER-MARKER-9c1e"
	fake := newFake(t)
	fake.SetScenario(llmtest.Scenario{Content: "answer " + answerMarker, Usage: &llmtest.Usage{PromptTokens: 10, CompletionTokens: 2}})

	// A real repository whose connection pool is already closed: every INSERT fails.
	closed, err := db.OpenPool(ctx, h.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	gw := h.gatewayWithUsage(t, fake.BaseURL(), nil, llm.NewUsageRepo(closed))

	resp, err := gw.Complete(ctx, h.request(llm.StageReporting, "report.fix_guidance", "explain "+promptMarker))
	wantKind(t, err, llm.ErrMeteringFailed)
	if resp != (llm.Response{}) || resp.Content != "" {
		t.Errorf("response = %+v, want empty", resp)
	}
	if n := fake.RequestCount(); n != 1 {
		t.Errorf("fake received %d requests, want 1", n)
	}
	if n := countUsageRecords(t, h.pool); n != 0 {
		t.Errorf("usage records = %d, want 0", n)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, `"level":"ERROR"`) || !strings.Contains(logs, "llm usage record failed") {
		t.Errorf("no error log for the failed record: %s", logs)
	}
	for _, marker := range []string{promptMarker, answerMarker} {
		if strings.Contains(logs, marker) || strings.Contains(err.Error(), marker) {
			t.Errorf("log or error contains body marker %q: %s / %v", marker, logs, err)
		}
	}
}

func TestGateway_NoBodyPersisted(t *testing.T) {
	ctx := context.Background()
	h := newDBHarness(t)
	const marker = "UNIQUE-BODY-MARKER-5b2d8e"
	fake := newFake(t)
	gw := h.gateway(t, fake.BaseURL(), func(c *llm.Config) { c.APIKey = llm.NewAPIKey(testAPIKey) })

	scenarios := []struct {
		name     string
		scenario llmtest.Scenario
		wantErr  error
	}{
		{"success echoing the marker", llmtest.Scenario{Content: "you said " + marker, Usage: &llmtest.Usage{PromptTokens: 20, CompletionTokens: 4}}, nil},
		{"500 reflecting the marker", llmtest.Scenario{Status: 500, RawBody: []byte(`{"error":{"message":"bad prompt: ` + marker + `"}}`)}, llm.ErrUpstreamError},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			fake.SetScenario(sc.scenario)
			resp, err := gw.Complete(ctx, h.request(llm.StageInvestigating, "normalize.auth_inference", "please repeat "+marker))
			if sc.wantErr == nil {
				if err != nil || !strings.Contains(resp.Content, marker) {
					t.Fatalf("Complete = %+v, %v", resp, err)
				}
				return
			}
			wantKind(t, err, sc.wantErr)
			if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), testAPIKey) {
				t.Errorf("error leaks body or key: %v", err)
			}
		})
	}

	// The marker and key were really in play.
	for _, r := range fake.Requests() {
		if !strings.Contains(string(r.Body), marker) || r.Header.Get("Authorization") != "Bearer "+testAPIKey {
			t.Fatalf("fake request lacks marker or key: %v %s", r.Header, r.Body)
		}
	}

	rows, err := h.pool.Query(ctx, `SELECT row_to_json(r)::text FROM llm_usage_records r`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			t.Fatal(err)
		}
		n++
		if strings.Contains(text, marker) || strings.Contains(text, testAPIKey) {
			t.Errorf("usage record contains body or key: %s", text)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("usage records = %d, want 2", n)
	}

	logs := h.logs.String()
	if !strings.Contains(logs, `"msg":"llm_call"`) {
		t.Fatalf("no call logs captured: %s", logs)
	}
	if strings.Contains(logs, marker) || strings.Contains(logs, testAPIKey) {
		t.Errorf("logs contain body or key: %s", logs)
	}
}
