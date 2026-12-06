package checks

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func TestValidatePlannedRequest(t *testing.T) {
	env := &TargetEnv{
		BaseURL: &url.URL{Scheme: "https", Host: "API.Example.com:443", Path: "/api/"},
		AuthContexts: []AuthContextInfo{
			{Name: "reader"},
			{Name: "writer", CredentialHeaders: []string{"X-Service-Key"}},
		},
	}
	for _, tc := range []struct {
		name string
		edit func(*PlannedRequest)
		want string
	}{
		{"valid", func(*PlannedRequest) {}, ""},
		{"implicit anonymous", func(p *PlannedRequest) { p.AuthCtx = "anonymous" }, ""},
		{"base path itself", func(p *PlannedRequest) { p.URL = "https://api.example.com/api" }, ""},
		{"unknown context", func(p *PlannedRequest) { p.AuthCtx = "admin" }, "auth context"},
		{"unknown method", func(p *PlannedRequest) { p.Method = "TRACE" }, "method"},
		{"relative URL", func(p *PlannedRequest) { p.URL = "/api/items" }, "absolute"},
		{"another host", func(p *PlannedRequest) { p.URL = "https://elsewhere.example.test/api/items" }, "origin"},
		{"another scheme", func(p *PlannedRequest) { p.URL = "http://api.example.com/api/items" }, "origin"},
		{"another port", func(p *PlannedRequest) { p.URL = "https://api.example.com:8443/api/items" }, "origin"},
		{"sibling path", func(p *PlannedRequest) { p.URL = "https://api.example.com/apiv2/items" }, "base path"},
		{"parent path segment", func(p *PlannedRequest) { p.URL = "https://api.example.com/api/%2e%2e/items" }, "base path"},
		{"userinfo", func(p *PlannedRequest) { p.URL = "https://reader@api.example.com/api/items" }, "userinfo"},
		{"fragment", func(p *PlannedRequest) { p.URL += "#" }, "fragment"},
		{"direct credential", func(p *PlannedRequest) { p.Headers["authorization"] = "test-value" }, "authentication harness"},
		{"another credential header", func(p *PlannedRequest) { p.Headers["x-service-key"] = "test-value" }, "authentication harness"},
		{"connection header", func(p *PlannedRequest) { p.Headers["Connection"] = "close" }, "Connection"},
		{"duplicate header", func(p *PlannedRequest) { p.Headers["accept"] = "text/plain" }, "duplicate"},
		{"invalid header name", func(p *PlannedRequest) { p.Headers["Accept:"] = "text/plain" }, "header name"},
		{"newline", func(p *PlannedRequest) { p.Headers["Accept"] = "text/plain\r\nExtra: value" }, "header value"},
		{"reserved URL text", func(p *PlannedRequest) { p.URL += "?marker={{auth:example}}" }, "reserved"},
		{"reserved header text", func(p *PlannedRequest) { p.Headers["Accept"] = "{{auth:example}}" }, "reserved"},
		{"reserved body text", func(p *PlannedRequest) { p.Body = []byte("{{auth:admin}}") }, "reserved"},
		{"oversize body", func(p *PlannedRequest) { p.Body = make([]byte, 64*1024+1) }, "body size"},
		{"body at limit", func(p *PlannedRequest) { p.Body = make([]byte, 64*1024) }, ""},
		{"blank note", func(p *PlannedRequest) { p.Note = " \n\t" }, "note"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := PlannedRequest{
				AuthCtx: "reader",
				Method:  "GET",
				URL:     "https://api.example.com/api/items",
				Headers: map[string]string{"Accept": "application/json"},
				Note:    "Read item metadata",
			}
			tc.edit(&req)
			err := ValidatePlan([]PlannedRequest{req}, env, Limits{})
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ValidatePlan = %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
}

func TestValidatePlanLimitsAndWholePlan(t *testing.T) {
	env := &TargetEnv{BaseURL: &url.URL{Scheme: "https", Host: "api.example.com"}}
	req := PlannedRequest{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/items", Note: "Read metadata"}
	if err := ValidatePlan(make([]PlannedRequest, 201), env, Limits{}); err == nil || !strings.Contains(err.Error(), "request count") {
		t.Errorf("default request limit error = %v", err)
	}
	if err := ValidatePlan([]PlannedRequest{req, req}, env, Limits{MaxPlanRequests: 1}); err == nil || !strings.Contains(err.Error(), "request count") {
		t.Errorf("custom request limit error = %v", err)
	}
	invalid := req
	invalid.Note = ""
	if err := ValidatePlan([]PlannedRequest{req, invalid}, env, Limits{}); err == nil || !strings.Contains(err.Error(), "request 1") {
		t.Errorf("mixed plan error = %v, want index of the invalid request", err)
	}
	var notPlannable *NotPlannableError
	if err := ValidatePlan(nil, env, Limits{}); !errors.As(err, &notPlannable) || notPlannable.Reason != "計画リクエストが0件" {
		t.Errorf("empty plan error = %v", err)
	}
}

type planningCheck struct {
	metadataCheck
	plan func() ([]PlannedRequest, error)
}

func (c *planningCheck) Plan(_ context.Context, _ Candidate, _ *TargetEnv) ([]PlannedRequest, error) {
	return c.plan()
}

func TestRunPlan(t *testing.T) {
	env := &TargetEnv{BaseURL: &url.URL{Scheme: "https", Host: "api.example.com"}}
	candidate := Candidate{Class: model.ClassBOLA}
	validRequest := PlannedRequest{
		AuthCtx: "anonymous",
		Method:  "GET",
		URL:     "https://api.example.com/items",
		Note:    "Read metadata",
	}
	notPlannable := &NotPlannableError{Reason: "required context unavailable"}
	badRequest := validRequest
	badRequest.Note = " "
	t.Run("rejects a mismatched class before invoking Plan", func(t *testing.T) {
		check := &planningCheck{
			metadataCheck: metadataCheck{class: model.ClassInjection},
			plan: func() ([]PlannedRequest, error) {
				t.Fatal("mismatched Plan was called")
				return nil, nil
			},
		}
		got, err := RunPlan(t.Context(), check, candidate, env)
		if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "class") {
			t.Errorf("RunPlan = %v, %v, want a class mismatch error", got, err)
		}
	})
	for _, tc := range []struct {
		name string
		plan func() ([]PlannedRequest, error)
		want string
	}{
		{"too many requests", func() ([]PlannedRequest, error) { return make([]PlannedRequest, 201), nil }, "request count"},
		{"invalid entry", func() ([]PlannedRequest, error) { return []PlannedRequest{validRequest, badRequest}, nil }, "note"},
		{"panic", func() ([]PlannedRequest, error) { panic("plugin failure") }, "panic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := &planningCheck{metadataCheck: metadataCheck{class: model.ClassBOLA}, plan: tc.plan}
			got, err := RunPlan(t.Context(), check, candidate, env)
			if len(got) != 0 || err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "bola") {
				t.Errorf("RunPlan = %v, %v, want no requests and a class-qualified %q error", got, err, tc.want)
			}
		})
	}
	t.Run("preserves the exact NotPlannableError", func(t *testing.T) {
		check := &planningCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			plan:          func() ([]PlannedRequest, error) { return nil, notPlannable },
		}
		got, err := RunPlan(t.Context(), check, candidate, env)
		var reason *NotPlannableError
		if len(got) != 0 || !errors.Is(err, notPlannable) || errors.Unwrap(err) != nil || !errors.As(err, &reason) || reason.Reason != "required context unavailable" {
			t.Errorf("RunPlan = %v, %v, want original NotPlannableError", got, err)
		}
	})
	t.Run("empty plan", func(t *testing.T) {
		check := &planningCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			plan:          func() ([]PlannedRequest, error) { return nil, nil },
		}
		got, err := RunPlan(t.Context(), check, candidate, env)
		var reason *NotPlannableError
		if len(got) != 0 || !errors.As(err, &reason) || reason.Reason != "計画リクエストが0件" {
			t.Errorf("RunPlan = %v, %v, want empty-plan NotPlannableError", got, err)
		}
	})
	t.Run("returns a snapshot within custom limits", func(t *testing.T) {
		req := validRequest
		req.Body = []byte("item")
		req.Headers = map[string]string{"Accept": "application/json"}
		check := &planningCheck{
			metadataCheck: metadataCheck{class: model.ClassBOLA},
			plan:          func() ([]PlannedRequest, error) { return []PlannedRequest{req}, nil },
		}
		got, err := RunPlan(t.Context(), check, candidate, env, WithLimits(Limits{MaxPlanBodyBytes: 4}))
		if err != nil || len(got) != 1 {
			t.Fatalf("RunPlan = %v, %v, want one request", got, err)
		}
		req.Body[0] = 'I'
		req.Headers["Accept"] = "text/plain"
		if string(got[0].Body) != "item" || got[0].Headers["Accept"] != "application/json" {
			t.Errorf("validated plan changed when Check data changed: %v", got)
		}
		if got, err := RunPlan(t.Context(), check, candidate, env, WithLimits(Limits{MaxPlanBodyBytes: 3})); len(got) != 0 || err == nil || !strings.Contains(err.Error(), "body size") {
			t.Errorf("RunPlan = %v, %v, want a custom body limit error", got, err)
		}
	})
}

func TestCanonicalPlan(t *testing.T) {
	first := PlannedRequest{
		AuthCtx: "anonymous",
		Method:  "post",
		URL:     "https://API.Example.com:443/api/%69tems?z=2&a=1",
		Headers: map[string]string{"x-Zulu": "trace", "accept": "application/json"},
		Body:    []byte{0, 255},
		Note:    "Review item metadata",
	}
	second := PlannedRequest{
		AuthCtx: "reader",
		Method:  "GET",
		URL:     "http://api.example.com:80?",
		Note:    "Review root metadata",
	}
	baseline := canonicalBytes(t, first, second)
	want, err := os.ReadFile("testdata/canonical_plan.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baseline, want) {
		t.Errorf("CanonicalPlan bytes differ from golden file\ngot:  %s\nwant: %s", baseline, want)
	}
	equivalent := first
	equivalent.URL = "https://api.example.com/api/%69tems?z=2&a=1"
	equivalent.Method = "POST"
	equivalent.Headers = map[string]string{"X-Zulu": "trace", "Accept": "application/json"}
	second.Body = []byte{}
	second.Headers = map[string]string{}
	if got := canonicalBytes(t, equivalent, second); !bytes.Equal(got, baseline) {
		t.Errorf("equivalent plan encoded differently: %s", got)
	}
	for _, change := range []struct {
		name string
		edit func(*PlannedRequest)
	}{
		{"body", func(p *PlannedRequest) { p.Body = []byte{0, 254} }},
		{"auth context", func(p *PlannedRequest) { p.AuthCtx = "reader" }},
		{"note", func(p *PlannedRequest) { p.Note += " for review" }},
		{"raw path", func(p *PlannedRequest) { p.URL = strings.Replace(p.URL, "%69tems", "items", 1) }},
		{"query order", func(p *PlannedRequest) { p.URL = strings.Replace(p.URL, "z=2&a=1", "a=1&z=2", 1) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			different := first
			change.edit(&different)
			if bytes.Equal(canonicalBytes(t, different, second), baseline) {
				t.Errorf("changing %s did not affect canonical bytes", change.name)
			}
		})
	}
	if bytes.Equal(canonicalBytes(t, second, first), baseline) {
		t.Error("changing request order did not affect canonical bytes")
	}
}

func canonicalBytes(t *testing.T, plan ...PlannedRequest) []byte {
	t.Helper()
	data, err := CanonicalPlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
