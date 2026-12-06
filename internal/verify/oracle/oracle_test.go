package oracle_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

type stubSenderFunc func(ctx context.Context, req *http.Request) (*http.Response, error)

func (f stubSenderFunc) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	return f(ctx, req)
}

type observeCheck struct {
	observed *oracle.Observation
}

func (c *observeCheck) Class() model.VulnClass { return model.VulnClass("x_obs") }
func (c *observeCheck) Destructive() bool      { return false }
func (c *observeCheck) Propose(context.Context, *model.CanonicalModel) ([]checks.Candidate, error) {
	return nil, nil
}
func (c *observeCheck) Plan(context.Context, checks.Candidate, *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	return nil, nil
}
func (c *observeCheck) Verify(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	req, err := checks.NewRequest(ctx, checks.PlannedRequest{
		AuthCtx: "anonymous",
		Method:  http.MethodGet,
		URL:     "https://api.example.com/big",
	})
	if err != nil {
		return checks.VerdictInconclusive, checks.Evidence{}, err
	}
	resp, err := send.Do(ctx, req)
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	obs := oracle.Observe(resp, err)
	*c.observed = obs
	return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "observed"}, nil
}

func TestObserve(t *testing.T) {
	t.Run("error_returns_missing", func(t *testing.T) {
		wantErr := errors.New("boom")
		obs := oracle.Observe(nil, wantErr)
		if !obs.Missing {
			t.Fatal("expected Missing=true")
		}
		if !errors.Is(obs.Err, wantErr) {
			t.Fatalf("Err = %v, want %v", obs.Err, wantErr)
		}
	})

	t.Run("nil_resp_returns_missing", func(t *testing.T) {
		obs := oracle.Observe(nil, nil)
		if !obs.Missing {
			t.Fatal("expected Missing=true")
		}
	})

	t.Run("normal_response", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		}
		obs := oracle.Observe(resp, nil)
		if obs.Missing || obs.Truncated {
			t.Fatalf("unexpected flags: missing=%t truncated=%t", obs.Missing, obs.Truncated)
		}
		if obs.Status != http.StatusOK {
			t.Fatalf("Status = %d, want 200", obs.Status)
		}
		if string(obs.Body) != `{"ok":true}` {
			t.Fatalf("Body = %q", string(obs.Body))
		}
	})

	t.Run("truncated_via_checks_recorder", func(t *testing.T) {
		var obs oracle.Observation
		chk := &observeCheck{observed: &obs}
		plan := []checks.PlannedRequest{{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/big",
		}}
		cand := checks.Candidate{
			ID:        "c-1",
			Class:     chk.Class(),
			Endpoint:  model.EndpointRef{ID: "GET /big"},
			SourceRef: &model.SourceLocation{File: "app.go", Line: 1},
		}
		downstream := stubSenderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader([]byte("0123456789abcdef"))),
			}, nil
		})
		_, err := checks.RunVerify(
			context.Background(),
			chk,
			cand,
			&checks.TargetEnv{},
			plan,
			downstream,
			checks.WithVerifyLimits(checks.Limits{MaxPlanBodyBytes: 1024, MaxResponseBodyBytes: 8}),
		)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if obs.Missing {
			t.Fatal("expected Missing=false")
		}
		if !obs.Truncated {
			t.Fatal("expected Truncated=true via checks.BodyTruncated")
		}
		if string(obs.Body) != "01234567" {
			t.Fatalf("Body = %q, want 01234567", string(obs.Body))
		}
	})
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		obs  oracle.Observation
		want oracle.StatusClass
	}{
		{name: "200", obs: oracle.Observation{Status: 200}, want: oracle.Status2xx},
		{name: "204", obs: oracle.Observation{Status: 204}, want: oracle.Status2xx},
		{name: "302", obs: oracle.Observation{Status: 302}, want: oracle.Status3xx},
		{name: "401", obs: oracle.Observation{Status: 401}, want: oracle.StatusDenied},
		{name: "403", obs: oracle.Observation{Status: 403}, want: oracle.StatusDenied},
		{name: "404", obs: oracle.Observation{Status: 404}, want: oracle.StatusDenied},
		{name: "400", obs: oracle.Observation{Status: 400}, want: oracle.Status4xx},
		{name: "422", obs: oracle.Observation{Status: 422}, want: oracle.Status4xx},
		{name: "500", obs: oracle.Observation{Status: 500}, want: oracle.Status5xx},
		{name: "503", obs: oracle.Observation{Status: 503}, want: oracle.Status5xx},
		{name: "missing", obs: oracle.Observation{Missing: true, Status: 200}, want: oracle.StatusMissing},
		{name: "zero_status", obs: oracle.Observation{Status: 0}, want: oracle.StatusMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := oracle.Classify(tc.obs); got != tc.want {
				t.Fatalf("Classify(%+v) = %q, want %q", tc.obs, got, tc.want)
			}
		})
	}
}

func TestEqual(t *testing.T) {
	t.Run("json_key_order_and_whitespace", func(t *testing.T) {
		a := oracle.Observation{Status: 200, Body: []byte(`{"id":2001,"owner":"userB"}`)}
		b := oracle.Observation{Status: 200, Body: []byte(`{ "owner": "userB", "id": 2001 }`)}

		bc := oracle.EqualBody(a, b, oracle.Match{})
		if !bc.Comparable || !bc.Equal {
			t.Fatalf("EqualBody = %+v, want Comparable=true Equal=true", bc)
		}
		rc := oracle.EqualResponse(a, b, oracle.Match{})
		if !rc.Comparable || !rc.Equal {
			t.Fatalf("EqualResponse = %+v, want Comparable=true Equal=true", rc)
		}
	})

	t.Run("only_selected_fields", func(t *testing.T) {
		a := oracle.Observation{Status: 200, Body: []byte(`{"id":2001,"owner":"userB","fetched_at":"2026-01-01T00:00:00Z"}`)}
		b := oracle.Observation{Status: 200, Body: []byte(`{"id":2001,"owner":"userB","fetched_at":"2026-01-01T00:00:05Z"}`)}

		bc := oracle.EqualBody(a, b, oracle.Match{Only: []string{"/id", "/owner"}})
		if !bc.Comparable || !bc.Equal {
			t.Fatalf("EqualBody(Only) = %+v, want Comparable=true Equal=true", bc)
		}

		// Missing field in Only must not be equal.
		c := oracle.Observation{Status: 200, Body: []byte(`{"id":2001}`)}
		bcMissing := oracle.EqualBody(a, c, oracle.Match{Only: []string{"/id", "/owner"}})
		if !bcMissing.Comparable || bcMissing.Equal {
			t.Fatalf("EqualBody(Only missing) = %+v, want Comparable=true Equal=false", bcMissing)
		}
	})

	t.Run("ignore_fields", func(t *testing.T) {
		a := oracle.Observation{Status: 200, Body: []byte(`{"id":1,"meta":{"ts":100}}`)}
		b := oracle.Observation{Status: 200, Body: []byte(`{"id":1,"meta":{"ts":200}}`)}
		bc := oracle.EqualBody(a, b, oracle.Match{Ignore: []string{"/meta/ts"}})
		if !bc.Comparable || !bc.Equal {
			t.Fatalf("EqualBody(Ignore) = %+v, want Comparable=true Equal=true", bc)
		}
	})

	t.Run("non_json_one_byte_diff", func(t *testing.T) {
		a := oracle.Observation{Status: 200, Body: []byte("<html>hello A</html>")}
		b := oracle.Observation{Status: 200, Body: []byte("<html>hello B</html>")}

		bc := oracle.EqualBody(a, b, oracle.Match{})
		if !bc.Comparable || bc.Equal {
			t.Fatalf("EqualBody(non-JSON diff) = %+v, want Comparable=true Equal=false", bc)
		}
		same := oracle.EqualBody(a, a, oracle.Match{})
		if !same.Comparable || !same.Equal {
			t.Fatalf("EqualBody(non-JSON same) = %+v, want Comparable=true Equal=true", same)
		}
	})

	t.Run("truncated_incomparable", func(t *testing.T) {
		a := oracle.Observation{Status: 200, Body: []byte(`{"id":1}`), Truncated: true}
		b := oracle.Observation{Status: 200, Body: []byte(`{"id":1}`)}

		bc := oracle.EqualBody(a, b, oracle.Match{})
		if bc.Comparable || bc.Equal {
			t.Fatalf("EqualBody(truncated) = %+v, want Comparable=false Equal=false", bc)
		}
		rc := oracle.EqualResponse(a, b, oracle.Match{})
		if rc.Comparable || rc.Equal {
			t.Fatalf("EqualResponse(truncated) = %+v, want Comparable=false Equal=false", rc)
		}
	})
}

func TestDifferential(t *testing.T) {
	t.Run("signal_same_object", func(t *testing.T) {
		ref := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1","owner":"userB","total":10}`)}
		probe := oracle.Observation{Status: 200, Body: []byte(`{"total":10,"owner":"userB","id":"o-B1"}`)}
		res := oracle.Differential(ref, probe, oracle.Match{})
		if res.Outcome != oracle.OutcomeSignal {
			t.Fatalf("Outcome = %q (%s), want signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("no_signal_denied", func(t *testing.T) {
		ref := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1"}`)}
		probe := oracle.Observation{Status: 404, Body: []byte(`{"error":"not found"}`)}
		res := oracle.Differential(ref, probe, oracle.Match{})
		if res.Outcome != oracle.OutcomeNoSignal {
			t.Fatalf("Outcome = %q (%s), want no_signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("indeterminate_ref_500", func(t *testing.T) {
		ref := oracle.Observation{Status: 500, Body: []byte(`error`)}
		probe := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1"}`)}
		res := oracle.Differential(ref, probe, oracle.Match{})
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})

	t.Run("indeterminate_2xx_different_body", func(t *testing.T) {
		ref := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1"}`)}
		probe := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-A1"}`)}
		res := oracle.Differential(ref, probe, oracle.Match{})
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})

	t.Run("indeterminate_truncated", func(t *testing.T) {
		ref := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1"}`), Truncated: true}
		probe := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1"}`)}
		res := oracle.Differential(ref, probe, oracle.Match{})
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
		if !strings.Contains(strings.ToLower(res.Reasoning), "truncat") {
			t.Fatalf("expected truncation mention in reasoning, got %q", res.Reasoning)
		}
	})

	t.Run("indeterminate_missing", func(t *testing.T) {
		ref := oracle.Observation{Status: 200, Body: []byte(`{"id":"o-B1"}`)}
		probe := oracle.Observation{Missing: true, Err: errors.New("timeout")}
		res := oracle.Differential(ref, probe, oracle.Match{})
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})
}

func TestBoolean(t *testing.T) {
	item := oracle.Observation{Status: 200, Body: []byte(`[{"id":1}]`)}
	empty := oracle.Observation{Status: 200, Body: []byte(`[]`)}

	t.Run("signal_false_differs_consistently", func(t *testing.T) {
		rounds := []oracle.Round{
			{Baseline: item, True: item, False: empty},
			{Baseline: item, True: item, False: empty},
			{Baseline: item, True: item, False: empty},
		}
		res := oracle.Boolean(rounds, oracle.Match{})
		if res.Outcome != oracle.OutcomeSignal {
			t.Fatalf("Outcome = %q (%s), want signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("no_signal_true_does_not_reproduce_baseline", func(t *testing.T) {
		rounds := []oracle.Round{
			{Baseline: item, True: empty, False: empty},
			{Baseline: item, True: empty, False: empty},
			{Baseline: item, True: empty, False: empty},
		}
		res := oracle.Boolean(rounds, oracle.Match{})
		if res.Outcome != oracle.OutcomeNoSignal {
			t.Fatalf("Outcome = %q (%s), want no_signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("indeterminate_unstable_baseline", func(t *testing.T) {
		item2 := oracle.Observation{Status: 200, Body: []byte(`[{"id":2}]`)}
		rounds := []oracle.Round{
			{Baseline: item, True: item, False: empty},
			{Baseline: item2, True: item2, False: empty},
		}
		res := oracle.Boolean(rounds, oracle.Match{})
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
		if !strings.Contains(strings.ToLower(res.Reasoning), "unstable") {
			t.Fatalf("expected unstable mention in reasoning, got %q", res.Reasoning)
		}
	})

	t.Run("indeterminate_inconsistent_rounds", func(t *testing.T) {
		rounds := []oracle.Round{
			{Baseline: item, True: item, False: empty},
			{Baseline: item, True: empty, False: empty},
		}
		res := oracle.Boolean(rounds, oracle.Match{})
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})
}

func ms(n int) oracle.Measurement {
	return oracle.Measurement{Duration: time.Duration(n) * time.Millisecond, OK: true}
}

func TestTimeDelay(t *testing.T) {
	d := 3 * time.Second
	rule := oracle.DefaultTimingRule()
	base := []oracle.Measurement{ms(100), ms(120), ms(110)}

	t.Run("signal_consistent_delay", func(t *testing.T) {
		delayed := []oracle.Measurement{ms(3150), ms(3200), ms(3120)}
		res := oracle.TimeDelay(base, delayed, nil, d, rule)
		if res.Outcome != oracle.OutcomeSignal {
			t.Fatalf("Outcome = %q (%s), want signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("no_signal_no_delay", func(t *testing.T) {
		delayed := []oracle.Measurement{ms(125), ms(118), ms(130)}
		res := oracle.TimeDelay(base, delayed, nil, d, rule)
		if res.Outcome != oracle.OutcomeNoSignal {
			t.Fatalf("Outcome = %q (%s), want no_signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("indeterminate_partial_delay", func(t *testing.T) {
		delayed := []oracle.Measurement{ms(130), ms(115), ms(3200)}
		res := oracle.TimeDelay(base, delayed, nil, d, rule)
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})

	t.Run("indeterminate_baseline_jitter", func(t *testing.T) {
		jitteryBase := []oracle.Measurement{ms(100), ms(2000), ms(150)}
		delayed := []oracle.Measurement{ms(3150), ms(3200), ms(3120)}
		res := oracle.TimeDelay(jitteryBase, delayed, nil, d, rule)
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
		if !strings.Contains(strings.ToLower(res.Reasoning), "jitter") {
			t.Fatalf("expected jitter mention in reasoning, got %q", res.Reasoning)
		}
	})

	t.Run("indeterminate_delayed_error", func(t *testing.T) {
		delayed := []oracle.Measurement{ms(3150), ms(3200), ms(3120)}
		res := oracle.TimeDelay(base, delayed, []error{nil, errors.New("timeout"), nil}, d, rule)
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})
}

func TestMeasure(t *testing.T) {
	t.Run("without_report_timing_returns_ok_false_and_indeterminate", func(t *testing.T) {
		sender := stubSenderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/ping", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, m, err := oracle.Measure(context.Background(), sender, req)
		if err != nil {
			t.Fatalf("Measure: %v", err)
		}
		_ = resp.Body.Close()
		if m.OK {
			t.Fatalf("expected Measurement.OK=false when ReportTiming is not called")
		}

		res := oracle.TimeDelay(
			[]oracle.Measurement{m, ms(100), ms(110)},
			[]oracle.Measurement{ms(3150), ms(3200), ms(3120)},
			nil,
			3*time.Second,
			oracle.TimingRule{},
		)
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("TimeDelay with OK=false = %q, want indeterminate", res.Outcome)
		}
	})

	t.Run("with_report_timing_returns_reported_duration", func(t *testing.T) {
		want := 245 * time.Millisecond
		sender := stubSenderFunc(func(_ context.Context, req *http.Request) (*http.Response, error) {
			oracle.ReportTiming(req, want)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/ping", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, m, err := oracle.Measure(context.Background(), sender, req)
		if err != nil {
			t.Fatalf("Measure: %v", err)
		}
		_ = resp.Body.Close()
		if !m.OK || m.Duration != want {
			t.Fatalf("Measurement = %+v, want OK=true Duration=%s", m, want)
		}
	})
}

func TestStatusSchema(t *testing.T) {
	cm := &model.CanonicalModel{
		Schemas: map[string]*model.Schema{
			"User": {
				Type: model.TypeObject,
				Properties: []model.Property{
					{Name: "id", Schema: &model.Schema{Type: model.TypeInteger}},
					{Name: "name", Schema: &model.Schema{Type: model.TypeString}},
				},
			},
		},
	}
	userRef := &model.Schema{Ref: "User"}

	t.Run("unexpected_2xx_signal", func(t *testing.T) {
		obs := oracle.Observation{Status: 200, Body: []byte(`{"id":1}`)}
		res := oracle.StatusSchema(obs, []int{401, 403}, nil, nil)
		if res.Outcome != oracle.OutcomeSignal {
			t.Fatalf("Outcome = %q (%s), want signal", res.Outcome, res.Reasoning)
		}
		if !strings.Contains(res.Reasoning, "200") {
			t.Fatalf("expected status 200 in reasoning, got %q", res.Reasoning)
		}
	})

	t.Run("undeclared_property_signal_with_ref", func(t *testing.T) {
		obs := oracle.Observation{Status: 200, Body: []byte(`{"id":1,"name":"a","password_hash":"x"}`)}
		res := oracle.StatusSchema(obs, []int{200}, userRef, cm)
		if res.Outcome != oracle.OutcomeSignal {
			t.Fatalf("Outcome = %q (%s), want signal", res.Outcome, res.Reasoning)
		}
		if !strings.Contains(res.Reasoning, "password_hash") {
			t.Fatalf("expected password_hash in reasoning, got %q", res.Reasoning)
		}
	})

	t.Run("expected_response_no_signal", func(t *testing.T) {
		obs := oracle.Observation{Status: 200, Body: []byte(`{"id":1,"name":"a"}`)}
		res := oracle.StatusSchema(obs, []int{200}, userRef, cm)
		if res.Outcome != oracle.OutcomeNoSignal {
			t.Fatalf("Outcome = %q (%s), want no_signal", res.Outcome, res.Reasoning)
		}
	})

	t.Run("non_json_with_schema_indeterminate", func(t *testing.T) {
		obs := oracle.Observation{Status: 200, Body: []byte(`plain text`)}
		res := oracle.StatusSchema(obs, []int{200}, userRef, cm)
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})

	t.Run("unexpected_non_2xx_indeterminate", func(t *testing.T) {
		obs := oracle.Observation{Status: 500, Body: []byte(`err`)}
		res := oracle.StatusSchema(obs, []int{200}, nil, nil)
		if res.Outcome != oracle.OutcomeIndeterminate {
			t.Fatalf("Outcome = %q (%s), want indeterminate", res.Outcome, res.Reasoning)
		}
	})
}

func TestOracleImports(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "go", "list", "-f", `{{join .Deps "\n"}}`, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps failed: %v\n%s", err, string(out))
	}
	forbidden := []string{
		"github.com/sudabon/whiteknight/internal/verify",
		"github.com/sudabon/whiteknight/internal/transport",
		"github.com/sudabon/whiteknight/internal/checks/builtin",
	}
	for _, dep := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep = strings.TrimSpace(dep)
		for _, ban := range forbidden {
			if dep == ban {
				t.Fatalf("internal/verify/oracle must not depend on %s", ban)
			}
		}
	}
}

func TestReasoningDeterministic(t *testing.T) {
	ref := oracle.Observation{Status: 200, Body: []byte(`{"id":1,"owner":"u1"}`)}
	probe := oracle.Observation{Status: 200, Body: []byte(`{"owner":"u1","id":1}`)}
	if a, b := oracle.Differential(ref, probe, oracle.Match{}), oracle.Differential(ref, probe, oracle.Match{}); a.Reasoning != b.Reasoning {
		t.Fatalf("Differential reasoning non-deterministic: %q vs %q", a.Reasoning, b.Reasoning)
	}

	item := oracle.Observation{Status: 200, Body: []byte(`[{"id":1}]`)}
	empty := oracle.Observation{Status: 200, Body: []byte(`[]`)}
	rounds := []oracle.Round{
		{Baseline: item, True: item, False: empty},
		{Baseline: item, True: item, False: empty},
	}
	if a, b := oracle.Boolean(rounds, oracle.Match{}), oracle.Boolean(rounds, oracle.Match{}); a.Reasoning != b.Reasoning {
		t.Fatalf("Boolean reasoning non-deterministic: %q vs %q", a.Reasoning, b.Reasoning)
	}

	base := []oracle.Measurement{ms(100), ms(120), ms(110)}
	delayed := []oracle.Measurement{ms(3150), ms(3200), ms(3120)}
	if a, b := oracle.TimeDelay(base, delayed, nil, 3*time.Second, oracle.TimingRule{}),
		oracle.TimeDelay(base, delayed, nil, 3*time.Second, oracle.TimingRule{}); a.Reasoning != b.Reasoning {
		t.Fatalf("TimeDelay reasoning non-deterministic: %q vs %q", a.Reasoning, b.Reasoning)
	}

	schema := &model.Schema{
		Type: model.TypeObject,
		Properties: []model.Property{
			{Name: "id", Schema: &model.Schema{Type: model.TypeInteger}},
		},
	}
	obs := oracle.Observation{Status: 200, Body: []byte(`{"id":1,"z":1,"a":2,"m":3}`)}
	first := oracle.StatusSchema(obs, []int{200}, schema, nil).Reasoning
	for range 20 {
		if got := oracle.StatusSchema(obs, []int{200}, schema, nil).Reasoning; got != first {
			t.Fatalf("StatusSchema reasoning non-deterministic: %q vs %q", got, first)
		}
	}
}
