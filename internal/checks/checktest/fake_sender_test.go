package checktest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

func TestFakeSender(t *testing.T) {
	t.Run("returns ErrNoScript when plan index is missing or unscripted", func(t *testing.T) {
		fs := NewFakeSender(map[int]ScriptedResponse{
			0: {StatusCode: http.StatusOK, Body: []byte("ok")},
		})

		req, err := checks.NewRequest(context.Background(), checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  "GET",
			URL:     "https://api.example.com/items/1",
		})
		if err != nil {
			t.Fatalf("NewRequest error = %v", err)
		}
		resp, err := fs.Do(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrNoScript) {
			t.Fatalf("Do without plan index error = %v, want ErrNoScript", err)
		}

		// Through RunVerify, plan index 1 has no script entry -> ErrNoScript.
		plan := []checks.PlannedRequest{
			{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/items/1", Note: "first"},
			{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/items/2", Note: "second"},
		}
		var secondErr error
		chk := &stubCheck{
			class: model.ClassBOLA,
			verify: func(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				r1, _ := checks.NewRequest(ctx, plan[0])
				resp1, err1 := send.Do(ctx, r1)
				if err1 != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err1
				}
				_, _ = io.ReadAll(resp1.Body)
				_ = resp1.Body.Close()

				r2, _ := checks.NewRequest(ctx, plan[1])
				resp2, err2 := send.Do(ctx, r2)
				if resp2 != nil {
					_ = resp2.Body.Close()
				}
				secondErr = err2
				return checks.VerdictInconclusive, checks.Evidence{Reasoning: "unscripted second"}, nil
			},
		}
		env := &checks.TargetEnv{BaseURL: &url.URL{Scheme: "https", Host: "api.example.com"}}
		_, err = checks.RunVerify(context.Background(), chk, checks.Candidate{Class: model.ClassBOLA}, env, plan, fs)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if !errors.Is(secondErr, ErrNoScript) {
			t.Fatalf("unscripted plan entry error = %v, want ErrNoScript", secondErr)
		}
	})

	t.Run("never connects to an httptest.Server even when planned URL points to it", func(t *testing.T) {
		var serverHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			serverHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		baseURL, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse error = %v", err)
		}
		plan := []checks.PlannedRequest{{
			AuthCtx: "anonymous",
			Method:  "GET",
			URL:     srv.URL + "/orders/1",
			Note:    "Check against local URL without opening sockets",
		}}
		fs := NewFakeSender(map[int]ScriptedResponse{
			0: {
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       []byte(`{"id":"1"}`),
			},
		})
		chk := &stubCheck{
			class: model.ClassBOLA,
			verify: func(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, reqErr := checks.NewRequest(ctx, plan[0])
				if reqErr != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, reqErr
				}
				resp, doErr := send.Do(ctx, req)
				if doErr != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, doErr
				}
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if readErr != nil || string(body) != `{"id":"1"}` {
					t.Errorf("body = (%q, %v), want {\"id\":\"1\"}", body, readErr)
				}
				return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "scripted response received"}, nil
			},
		}
		env := &checks.TargetEnv{BaseURL: baseURL}
		res, err := checks.RunVerify(context.Background(), chk, checks.Candidate{Class: model.ClassBOLA}, env, plan, fs)
		if err != nil {
			t.Fatalf("RunVerify error = %v", err)
		}
		if res.Verdict != checks.VerdictNotVulnerable {
			t.Errorf("Verdict = %v, want not_vulnerable", res.Verdict)
		}
		if serverHits.Load() != 0 {
			t.Errorf("httptest.Server hits = %d, want 0", serverHits.Load())
		}
		if fs.Calls() != 1 {
			t.Errorf("FakeSender calls = %d, want 1", fs.Calls())
		}
	})
}

type stubCheck struct {
	class       model.VulnClass
	destructive bool
	propose     func(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error)
	plan        func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error)
	verify      func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error)
}

func (s *stubCheck) Class() model.VulnClass { return s.class }
func (s *stubCheck) Destructive() bool      { return s.destructive }

func (s *stubCheck) Propose(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	if s.propose != nil {
		return s.propose(ctx, m)
	}
	return nil, nil
}

func (s *stubCheck) Plan(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	if s.plan != nil {
		return s.plan(ctx, c, env)
	}
	return nil, nil
}

func (s *stubCheck) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	if s.verify != nil {
		return s.verify(ctx, c, env, send)
	}
	return checks.VerdictInconclusive, checks.Evidence{}, nil
}
