package sqli_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/checktest"
	"github.com/sudabon/whiteknight/internal/checks/sqli"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

func searchTargetEnv() (*model.CanonicalModel, func() *checks.TargetEnv, checks.Candidate) {
	m := searchModel([]model.DataFlow{
		{
			ID:         "df-search",
			Class:      model.ClassInjection,
			RuleID:     "wk-sqli-go-database-sql",
			EndpointID: "GET /products/search",
			Sink:       model.SourceLocation{File: "main.go", Line: 164},
			Source:     model.DataFlowSource{Kind: model.SourceKindQuery, Name: "category"},
		},
	})
	newEnv := func() *checks.TargetEnv {
		u, _ := url.Parse("http://127.0.0.1:18081")
		return &checks.TargetEnv{
			BaseURL: u,
			Model:   m,
		}
	}
	cand := checks.Candidate{
		Class:         model.ClassInjection,
		Endpoint:      model.EndpointRef{ID: "GET /products/search"},
		SourceRef:     &model.SourceLocation{File: "main.go", Line: 164},
		Rationale:     "sql concat at main.go:164",
		Tentative:     model.SeverityHigh,
		Discriminator: "query:category",
		RuleIDs:       []string{"wk-sqli-go-database-sql"},
	}
	return m, newEnv, cand
}

func timedResponse(status int, body string, d time.Duration) checktest.ScriptedResponse {
	return checktest.ScriptedResponse{
		Handle: func(_ context.Context, req *http.Request) (*http.Response, error) {
			oracle.ReportTiming(req, d)
			return &http.Response{
				StatusCode:    status,
				Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        http.Header{"Content-Type": []string{"application/json"}},
				Body:          io.NopCloser(bytes.NewReader([]byte(body))),
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		},
	}
}

func TestVerifySequential(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	_, newEnv, cand := searchTargetEnv()
	env := newEnv()

	plan, err := checks.RunPlan(t.Context(), chk, cand, env)
	if err != nil {
		t.Fatalf("RunPlan: %v", err)
	}

	var inFlight atomic.Int32
	var maxConcurrent atomic.Int32
	script := make(map[int]checktest.ScriptedResponse, len(plan))
	for i := range plan {
		idx := i
		body := `[{"id":1,"name":"Book"}]`
		if idx < 9 && idx%3 != 0 {
			body = `[]` // true/false differ from baseline so boolean is negative and timing runs
		}
		script[idx] = checktest.ScriptedResponse{
			Handle: func(_ context.Context, req *http.Request) (*http.Response, error) {
				cur := inFlight.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer inFlight.Add(-1)
				oracle.ReportTiming(req, 50*time.Millisecond)
				return &http.Response{
					StatusCode:    http.StatusOK,
					Status:        "200 OK",
					Proto:         "HTTP/1.1",
					ProtoMajor:    1,
					ProtoMinor:    1,
					Header:        http.Header{"Content-Type": []string{"application/json"}},
					Body:          io.NopCloser(bytes.NewReader([]byte(body))),
					ContentLength: int64(len(body)),
					Request:       req,
				}, nil
			},
		}
	}

	fake := checktest.NewFakeSender(script)
	res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}
	if len(res.Violations) > 0 {
		t.Fatalf("unexpected plan violations: %v", res.Violations)
	}
	if maxConcurrent.Load() != 1 {
		t.Errorf("max concurrent sends = %d, want 1 (strictly sequential)", maxConcurrent.Load())
	}
	recorded := fake.Recorded()
	if len(recorded) != len(plan) {
		t.Fatalf("recorded sends = %d, want %d", len(recorded), len(plan))
	}
	for i, rec := range recorded {
		if !rec.HasPlan || rec.PlanIndex != i {
			t.Errorf("send[%d] plan index = %d (has=%t), want %d", i, rec.PlanIndex, rec.HasPlan, i)
		}
	}
}

func TestBooleanOracle(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	_, newEnv, cand := searchTargetEnv()
	env := newEnv()
	plan, err := checks.RunPlan(t.Context(), chk, cand, env)
	if err != nil {
		t.Fatalf("RunPlan: %v", err)
	}

	t.Run("positive_early_terminates_without_timing", func(t *testing.T) {
		script := make(map[int]checktest.ScriptedResponse, len(plan))
		for r := range 3 {
			baseIdx := r * 3
			// Semantically equivalent JSON with different key order for true condition.
			script[baseIdx] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1,"name":"Book"}]`)}
			script[baseIdx+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"name":"Book","id":1}]`)}
			script[baseIdx+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		}
		fake := checktest.NewFakeSender(script)
		res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if res.Verdict != checks.VerdictVulnerable {
			t.Errorf("verdict = %s, want vulnerable\n%s", res.Verdict, res.Evidence.Reasoning)
		}
		if fake.Calls() != 9 {
			t.Errorf("calls = %d, want 9 (timing stage must not be sent)", fake.Calls())
		}
	})

	t.Run("negative_with_negative_timing", func(t *testing.T) {
		script := make(map[int]checktest.ScriptedResponse, len(plan))
		for r := range 3 {
			baseIdx := r * 3
			script[baseIdx] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1}]`)}
			script[baseIdx+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
			script[baseIdx+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		}
		for i := 9; i < len(plan); i++ {
			script[i] = timedResponse(200, `[]`, 80*time.Millisecond)
		}
		fake := checktest.NewFakeSender(script)
		res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if res.Verdict != checks.VerdictNotVulnerable {
			t.Errorf("verdict = %s, want not_vulnerable\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("unstable_baseline_inconclusive", func(t *testing.T) {
		script := make(map[int]checktest.ScriptedResponse, len(plan))
		for r := range 3 {
			baseIdx := r * 3
			script[baseIdx] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(fmt.Sprintf(`[{"id":%d}]`, r+1))}
			script[baseIdx+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
			script[baseIdx+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		}
		for i := 9; i < len(plan); i++ {
			script[i] = timedResponse(200, `[]`, 80*time.Millisecond)
		}
		fake := checktest.NewFakeSender(script)
		res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if res.Verdict != checks.VerdictInconclusive {
			t.Errorf("verdict = %s, want inconclusive\n%s", res.Verdict, res.Evidence.Reasoning)
		}
		if !strings.Contains(res.Evidence.Reasoning, "unstable") {
			t.Errorf("reasoning should mention unstable baseline: %s", res.Evidence.Reasoning)
		}
	})
}

func TestTimingOracle(t *testing.T) {
	_, newEnv, cand := searchTargetEnv()

	runTimingCase := func(
		t *testing.T,
		cfg config.SQLi,
		baseDur []time.Duration,
		pgDur []time.Duration,
		mysqlDur []time.Duration,
		reportTiming bool,
	) checks.VerifyResult {
		t.Helper()
		chk := mustNewCheck(t, cfg)
		env := newEnv()
		plan, err := checks.RunPlan(t.Context(), chk, cand, env)
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		boolLen := cfg.BooleanRounds * 3
		script := make(map[int]checktest.ScriptedResponse, len(plan))
		for r := range cfg.BooleanRounds {
			b := r * 3
			script[b] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1}]`)}
			script[b+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
			script[b+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		}
		perTimingRound := 1 + len(cfg.Dialects)
		for r := range cfg.TimingRounds {
			bIdx := boolLen + r*perTimingRound
			if reportTiming {
				script[bIdx] = timedResponse(200, `[{"id":1}]`, baseDur[r])
			} else {
				script[bIdx] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1}]`)}
			}
			for dIdx, dialect := range cfg.Dialects {
				dur := mysqlDur[r]
				if dialect == config.SQLiDialectPostgreSQL {
					dur = pgDur[r]
				}
				if reportTiming {
					script[bIdx+1+dIdx] = timedResponse(200, `[]`, dur)
				} else {
					script[bIdx+1+dIdx] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
				}
			}
		}
		fake := checktest.NewFakeSender(script)
		res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		return res
	}

	t.Run("consistent_delay_vulnerable", func(t *testing.T) {
		res := runTimingCase(t, config.DefaultSQLi(),
			[]time.Duration{100 * time.Millisecond, 150 * time.Millisecond, 200 * time.Millisecond},
			[]time.Duration{3100 * time.Millisecond, 3150 * time.Millisecond, 3200 * time.Millisecond},
			[]time.Duration{120 * time.Millisecond, 130 * time.Millisecond, 110 * time.Millisecond},
			true,
		)
		if res.Verdict != checks.VerdictVulnerable {
			t.Errorf("verdict = %s, want vulnerable\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("no_delay_not_vulnerable", func(t *testing.T) {
		res := runTimingCase(t, config.DefaultSQLi(),
			[]time.Duration{100 * time.Millisecond, 120 * time.Millisecond, 110 * time.Millisecond},
			[]time.Duration{130 * time.Millisecond, 140 * time.Millisecond, 120 * time.Millisecond},
			[]time.Duration{110 * time.Millisecond, 100 * time.Millisecond, 115 * time.Millisecond},
			true,
		)
		if res.Verdict != checks.VerdictNotVulnerable {
			t.Errorf("verdict = %s, want not_vulnerable\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("partial_round_delay_inconclusive", func(t *testing.T) {
		res := runTimingCase(t, config.DefaultSQLi(),
			[]time.Duration{100 * time.Millisecond, 120 * time.Millisecond, 110 * time.Millisecond},
			[]time.Duration{3200 * time.Millisecond, 120 * time.Millisecond, 130 * time.Millisecond},
			[]time.Duration{110 * time.Millisecond, 120 * time.Millisecond, 115 * time.Millisecond},
			true,
		)
		if res.Verdict != checks.VerdictInconclusive {
			t.Errorf("verdict = %s, want inconclusive\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("high_baseline_jitter_inconclusive", func(t *testing.T) {
		res := runTimingCase(t, config.DefaultSQLi(),
			[]time.Duration{100 * time.Millisecond, 1000 * time.Millisecond, 2000 * time.Millisecond},
			[]time.Duration{5000 * time.Millisecond, 5100 * time.Millisecond, 5200 * time.Millisecond},
			[]time.Duration{100 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond},
			true,
		)
		if res.Verdict != checks.VerdictInconclusive {
			t.Errorf("verdict = %s, want inconclusive\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("missing_timing_measurement_inconclusive", func(t *testing.T) {
		res := runTimingCase(t, config.DefaultSQLi(),
			[]time.Duration{100 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond},
			[]time.Duration{3200 * time.Millisecond, 3200 * time.Millisecond, 3200 * time.Millisecond},
			[]time.Duration{100 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond},
			false,
		)
		if res.Verdict != checks.VerdictInconclusive {
			t.Errorf("verdict = %s, want inconclusive when timing is unavailable\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("two_timing_rounds_can_decide_both_positive_and_negative", func(t *testing.T) {
		cfg := config.DefaultSQLi()
		cfg.TimingRounds = 2
		cfg.BooleanRounds = 2

		pos := runTimingCase(t, cfg,
			[]time.Duration{100 * time.Millisecond, 150 * time.Millisecond},
			[]time.Duration{3100 * time.Millisecond, 3200 * time.Millisecond},
			[]time.Duration{120 * time.Millisecond, 130 * time.Millisecond},
			true,
		)
		if pos.Verdict != checks.VerdictVulnerable {
			t.Errorf("TimingRounds=2 positive verdict = %s, want vulnerable\n%s", pos.Verdict, pos.Evidence.Reasoning)
		}

		neg := runTimingCase(t, cfg,
			[]time.Duration{100 * time.Millisecond, 150 * time.Millisecond},
			[]time.Duration{120 * time.Millisecond, 130 * time.Millisecond},
			[]time.Duration{110 * time.Millisecond, 120 * time.Millisecond},
			true,
		)
		if neg.Verdict != checks.VerdictNotVulnerable {
			t.Errorf("TimingRounds=2 negative verdict = %s, want not_vulnerable\n%s", neg.Verdict, neg.Evidence.Reasoning)
		}
	})
}

func TestVerdictAndReasoning(t *testing.T) {
	chk := mustNewCheck(t, config.DefaultSQLi())
	_, newEnv, cand := searchTargetEnv()
	env := newEnv()
	plan, err := checks.RunPlan(t.Context(), chk, cand, env)
	if err != nil {
		t.Fatalf("RunPlan: %v", err)
	}

	const secretBodyMarker = "SUPER_SECRET_RESPONSE_BODY_TOKEN_XYZ"

	t.Run("timing_only_positive_is_vulnerable_and_hides_body", func(t *testing.T) {
		script := make(map[int]checktest.ScriptedResponse, len(plan))
		// Boolean unstable -> indeterminate.
		for r := range 3 {
			b := r * 3
			script[b] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(fmt.Sprintf(`{"secret":"%s","r":%d}`, secretBodyMarker, r))}
			script[b+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`{"secret":"` + secretBodyMarker + `"}`)}
			script[b+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		}
		// Timing PostgreSQL positive -> vulnerable.
		for r := range 3 {
			b := 9 + r*3
			script[b] = timedResponse(200, `{"secret":"`+secretBodyMarker+`"}`, 100*time.Millisecond)
			script[b+1] = timedResponse(200, `{"secret":"`+secretBodyMarker+`"}`, 3100*time.Millisecond)
			script[b+2] = timedResponse(500, `{"error":"internal"}`, 120*time.Millisecond)
		}
		fake := checktest.NewFakeSender(script)
		res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if res.Verdict != checks.VerdictVulnerable {
			t.Errorf("verdict = %s, want vulnerable\n%s", res.Verdict, res.Evidence.Reasoning)
		}
		if strings.Contains(res.Evidence.Reasoning, secretBodyMarker) {
			t.Errorf("Reasoning leaked response body text: %s", res.Evidence.Reasoning)
		}
		for _, want := range []string{"時間差オラクル", "context=string", "dialect=postgresql", "3100ms"} {
			if !strings.Contains(res.Evidence.Reasoning, want) {
				t.Errorf("Reasoning missing %q:\n%s", want, res.Evidence.Reasoning)
			}
		}
	})

	t.Run("missing_response_is_inconclusive", func(t *testing.T) {
		script := make(map[int]checktest.ScriptedResponse, len(plan))
		for r := range 3 {
			b := r * 3
			script[b] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1}]`)}
			script[b+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
			script[b+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		}
		for i := 9; i < len(plan); i++ {
			script[i] = timedResponse(200, `[]`, 100*time.Millisecond)
		}
		// Simulate timeout on one timing probe.
		script[10] = checktest.ScriptedResponse{Err: errors.New("request timeout")}

		fake := checktest.NewFakeSender(script)
		res, err := checks.RunVerify(t.Context(), chk, cand, env, plan, fake)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if res.Verdict != checks.VerdictInconclusive {
			t.Errorf("verdict = %s, want inconclusive\n%s", res.Verdict, res.Evidence.Reasoning)
		}
		if !strings.Contains(res.Evidence.Reasoning, "応答の無い要求") && !strings.Contains(res.Evidence.Reasoning, "no response") {
			t.Errorf("Reasoning should explain missing response:\n%s", res.Evidence.Reasoning)
		}
	})
}

func TestSQLiCheckContract(t *testing.T) {
	chk, err := sqli.New(config.DefaultSQLi())
	if err != nil {
		t.Fatalf("sqli.New: %v", err)
	}
	m, newEnv, _ := searchTargetEnv()

	boolPositive := make(map[int]checktest.ScriptedResponse, 18)
	for r := range 3 {
		b := r * 3
		boolPositive[b] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1,"category":"books"}]`)}
		boolPositive[b+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1,"category":"books"}]`)}
		boolPositive[b+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
	}

	timingPositive := make(map[int]checktest.ScriptedResponse, 18)
	for r := range 3 {
		b := r * 3
		timingPositive[b] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1}]`)}
		timingPositive[b+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		timingPositive[b+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
	}
	for r := range 3 {
		b := 9 + r*3
		timingPositive[b] = timedResponse(200, `[{"id":1}]`, 80*time.Millisecond)
		timingPositive[b+1] = timedResponse(200, `[{"id":1}]`, 3150*time.Millisecond)
		timingPositive[b+2] = timedResponse(500, `{"error":"internal"}`, 90*time.Millisecond)
	}

	allNegative := make(map[int]checktest.ScriptedResponse, 18)
	for r := range 3 {
		b := r * 3
		allNegative[b] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[{"id":1}]`)}
		allNegative[b+1] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
		allNegative[b+2] = checktest.ScriptedResponse{StatusCode: 200, Body: []byte(`[]`)}
	}
	for i := 9; i < 18; i++ {
		allNegative[i] = timedResponse(200, `[]`, 90*time.Millisecond)
	}

	inconclusive := make(map[int]checktest.ScriptedResponse, 18)
	for r := range 3 {
		b := r * 3
		inconclusive[b] = checktest.ScriptedResponse{StatusCode: 500, Body: []byte(`{"error":"internal"}`)}
		inconclusive[b+1] = checktest.ScriptedResponse{StatusCode: 500, Body: []byte(`{"error":"internal"}`)}
		inconclusive[b+2] = checktest.ScriptedResponse{StatusCode: 500, Body: []byte(`{"error":"internal"}`)}
	}
	for i := 9; i < 18; i++ {
		inconclusive[i] = checktest.ScriptedResponse{StatusCode: 500, Body: []byte(`{"error":"internal"}`)}
	}

	checktest.Run(t, chk, checktest.Suite{
		Model:  m,
		NewEnv: newEnv,
		Scenarios: []checktest.Scenario{
			{
				Name:            "boolean_positive",
				Responses:       boolPositive,
				ExpectedVerdict: checks.VerdictVulnerable,
			},
			{
				Name:            "timing_positive",
				Responses:       timingPositive,
				ExpectedVerdict: checks.VerdictVulnerable,
			},
			{
				Name:            "not_vulnerable",
				Responses:       allNegative,
				ExpectedVerdict: checks.VerdictNotVulnerable,
			},
			{
				Name:            "inconclusive",
				Responses:       inconclusive,
				ExpectedVerdict: checks.VerdictInconclusive,
			},
		},
	})
}
