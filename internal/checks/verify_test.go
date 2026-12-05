package checks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

type verifyCheck struct {
	metadataCheck
	verify func(ctx context.Context, c Candidate, env *TargetEnv, send Sender) (Verdict, Evidence, error)
}

func (c *verifyCheck) Verify(ctx context.Context, cand Candidate, env *TargetEnv, send Sender) (Verdict, Evidence, error) {
	return c.verify(ctx, cand, env, send)
}

func TestRunVerify(t *testing.T) {
	env := &TargetEnv{
		BaseURL:      &url.URL{Scheme: "https", Host: "api.example.com"},
		AuthContexts: []AuthContextInfo{{Name: "userA", CredentialHeaders: []string{"Authorization"}}},
	}
	cand := Candidate{Class: model.ClassBOLA}
	plan := []PlannedRequest{
		{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/1", Note: "Own order"},
		{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/2", Note: "Other order"},
	}
	okSender := senderFunc(func(_ context.Context, r *http.Request) (*http.Response, error) {
		r.Header.Set("Authorization", "Bearer hidden-credential")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(bytes.NewReader([]byte(`{"id":"1"}`))),
		}, nil
	})

	t.Run("demotes vulnerable without sends to inconclusive", func(t *testing.T) {
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(_ context.Context, _ Candidate, _ *TargetEnv, _ Sender) (Verdict, Evidence, error) {
				return VerdictVulnerable, Evidence{Reasoning: "looks vulnerable"}, nil
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, okSender)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("Verdict = %v, want inconclusive", res.Verdict)
		}
		if !strings.Contains(res.Evidence.Reasoning, "証拠不足") {
			t.Errorf("Reasoning = %q, want demotion reason", res.Evidence.Reasoning)
		}
	})

	t.Run("demotes vulnerable when all sends error", func(t *testing.T) {
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req, reqErr := NewRequest(ctx, plan[0])
				if reqErr != nil {
					return VerdictInconclusive, Evidence{}, reqErr
				}
				resp, doErr := send.Do(ctx, req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				_ = doErr
				return VerdictVulnerable, Evidence{Reasoning: "claimed vulnerable despite error"}, nil
			},
		}
		errSender := senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return nil, errors.New("out of scope")
		})
		res, err := RunVerify(context.Background(), chk, cand, env, plan, errSender)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("Verdict = %v, want inconclusive", res.Verdict)
		}
		if len(res.Evidence.Exchanges) != 1 || res.Evidence.Exchanges[0].Error == "" {
			t.Errorf("Exchanges = %+v, want 1 error exchange", res.Evidence.Exchanges)
		}
		if res.Evidence.Exchanges[0].PlanIndex == nil || *res.Evidence.Exchanges[0].PlanIndex != 0 {
			t.Errorf("PlanIndex = %v, want 0", res.Evidence.Exchanges[0].PlanIndex)
		}
	})

	t.Run("demotes vulnerable with blank reasoning", func(t *testing.T) {
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req, _ := NewRequest(ctx, plan[0])
				resp, _ := send.Do(ctx, req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				return VerdictVulnerable, Evidence{Reasoning: "   \t\n"}, nil
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, okSender)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("Verdict = %v, want inconclusive", res.Verdict)
		}
		if !strings.Contains(res.Evidence.Reasoning, "判定根拠が空") {
			t.Errorf("Reasoning = %q, want blank reasoning note", res.Evidence.Reasoning)
		}
	})

	t.Run("forces inconclusive on unplanned send attempt even if Check returns not_vulnerable", func(t *testing.T) {
		var rejected atomic.Int32
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req1, _ := NewRequest(ctx, plan[0])
				if resp, err := send.Do(ctx, req1); err == nil {
					_ = resp.Body.Close()
				}
				unplanned, _ := NewRequest(ctx, PlannedRequest{
					AuthCtx: "userA",
					Method:  "GET",
					URL:     "https://api.example.com/orders/999",
				})
				if resp, err := send.Do(ctx, unplanned); err == nil {
					_ = resp.Body.Close()
				}
				req2, _ := NewRequest(ctx, plan[1])
				if resp, err := send.Do(ctx, req2); err == nil {
					_ = resp.Body.Close()
				}
				return VerdictNotVulnerable, Evidence{Reasoning: "safe"}, nil
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, okSender, WithOnReject(func(_ context.Context, _ *http.Request, _ error) {
			rejected.Add(1)
		}))
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("Verdict = %v, want inconclusive", res.Verdict)
		}
		if rejected.Load() != 1 || len(res.Violations) != 1 {
			t.Errorf("rejected=%d violations=%v, want 1", rejected.Load(), res.Violations)
		}
		if !strings.Contains(res.Evidence.Reasoning, "契約違反") {
			t.Errorf("Reasoning = %q, want contract violation note", res.Evidence.Reasoning)
		}
		if len(res.Evidence.Exchanges) != 3 {
			t.Fatalf("len(Exchanges) = %d, want 3", len(res.Evidence.Exchanges))
		}
		if res.Evidence.Exchanges[0].PlanIndex == nil || *res.Evidence.Exchanges[0].PlanIndex != 0 {
			t.Errorf("Exchanges[0].PlanIndex = %v, want 0", res.Evidence.Exchanges[0].PlanIndex)
		}
		if res.Evidence.Exchanges[1].PlanIndex != nil || !errors.Is(res.Evidence.Exchanges[1].Err, ErrNotPlanned) {
			t.Errorf("Exchanges[1] = (planIndex=%v, err=%v), want nil and ErrNotPlanned", res.Evidence.Exchanges[1].PlanIndex, res.Evidence.Exchanges[1].Err)
		}
		if res.Evidence.Exchanges[2].PlanIndex == nil || *res.Evidence.Exchanges[2].PlanIndex != 1 {
			t.Errorf("Exchanges[2].PlanIndex = %v, want 1", res.Evidence.Exchanges[2].PlanIndex)
		}
	})

	t.Run("confirms vulnerable with evidence and ignores fabricated exchanges", func(t *testing.T) {
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req, _ := NewRequest(ctx, plan[0])
				resp, err := send.Do(ctx, req)
				if err != nil {
					return VerdictInconclusive, Evidence{}, err
				}
				_ = resp.Body.Close()
				return VerdictVulnerable, Evidence{
					Exchanges: []HTTPExchange{{Sequence: 999, URL: "https://fabricated.example/"}},
					Reasoning: "userA read order without authorization check",
				}, nil
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, okSender)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != VerdictVulnerable {
			t.Errorf("Verdict = %v, want vulnerable", res.Verdict)
		}
		if len(res.Evidence.Exchanges) != 1 || res.Evidence.Exchanges[0].URL != plan[0].URL {
			t.Errorf("Exchanges = %+v, want only framework-recorded exchange", res.Evidence.Exchanges)
		}
		if res.Evidence.Exchanges[0].RequestHeaders.Get("Authorization") != "" {
			t.Errorf("Authorization leaked into recorded RequestHeaders")
		}
	})

	t.Run("recovers panic and preserves recorded exchanges", func(t *testing.T) {
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req, _ := NewRequest(ctx, plan[0])
				resp, _ := send.Do(ctx, req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				panic("unexpected crash")
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, okSender)
		if err == nil || !strings.Contains(err.Error(), string(model.ClassBOLA)) {
			t.Fatalf("err = %v, want error mentioning %q", err, model.ClassBOLA)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("Verdict = %v, want inconclusive", res.Verdict)
		}
		if len(res.Evidence.Exchanges) != 1 {
			t.Errorf("len(Exchanges) = %d, want 1 exchange recorded before panic", len(res.Evidence.Exchanges))
		}
	})

	t.Run("preserves recorded exchanges when Check returns error", func(t *testing.T) {
		boom := errors.New("oracle parse error")
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req, _ := NewRequest(ctx, plan[0])
				resp, _ := send.Do(ctx, req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				return VerdictVulnerable, Evidence{Reasoning: "partial"}, boom
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, okSender)
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want %v", err, boom)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("Verdict = %v, want inconclusive", res.Verdict)
		}
		if len(res.Evidence.Exchanges) != 1 {
			t.Errorf("len(Exchanges) = %d, want 1", len(res.Evidence.Exchanges))
		}
	})

	t.Run("blocks send after verify context cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var downstreamCalls atomic.Int32
		var gotErr error
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(_ context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				cancel()
				req, _ := NewRequest(context.Background(), plan[0])
				resp, err := send.Do(context.Background(), req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				gotErr = err
				return VerdictInconclusive, Evidence{Reasoning: "cancelled"}, nil
			},
		}
		res, err := RunVerify(ctx, chk, cand, env, plan, senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			downstreamCalls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}))
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if !errors.Is(gotErr, context.Canceled) {
			t.Errorf("send.Do error = %v, want context.Canceled", gotErr)
		}
		if downstreamCalls.Load() != 0 {
			t.Errorf("downstreamCalls = %d, want 0", downstreamCalls.Load())
		}
		if len(res.Violations) != 0 {
			t.Errorf("Violations = %v, want empty on cancellation", res.Violations)
		}
	})

	t.Run("does not log exchange contents", func(t *testing.T) {
		const sentinel = "SECRET_EXCHANGE_MARKER_948271"
		var logBuf bytes.Buffer
		origLogOut := log.Default().Writer()
		log.Default().SetOutput(&logBuf)
		defer log.Default().SetOutput(origLogOut)

		origSlog := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
		defer slog.SetDefault(origSlog)

		markerSender := senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader([]byte(sentinel))),
			}, nil
		})
		chk := &verifyCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			verify: func(ctx context.Context, _ Candidate, _ *TargetEnv, send Sender) (Verdict, Evidence, error) {
				req, _ := NewRequest(ctx, plan[0])
				resp, err := send.Do(ctx, req)
				if err != nil {
					return VerdictInconclusive, Evidence{}, err
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				return VerdictVulnerable, Evidence{Reasoning: "verified"}, nil
			},
		}
		res, err := RunVerify(context.Background(), chk, cand, env, plan, markerSender)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != VerdictVulnerable {
			t.Fatalf("Verdict = %v, want vulnerable", res.Verdict)
		}
		if strings.Contains(logBuf.String(), sentinel) {
			t.Errorf("log output contains exchange sentinel: %q", logBuf.String())
		}
	})
}
