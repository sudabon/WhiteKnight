package plantest_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/checktest"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
)

func TestTestCheckContract(t *testing.T) {
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{
				ID:           "GET /orders/{id}",
				Method:       model.MethodGet,
				PathTemplate: "/orders/{id}",
				Handler:      &model.SourceLocation{File: "handlers/orders.go", Line: 42},
			},
		},
	}

	newEnv := func() *checks.TargetEnv {
		base, err := url.Parse("https://api.example.com/v1")
		if err != nil {
			t.Fatalf("parse base url: %v", err)
		}
		return &checks.TargetEnv{
			BaseURL: base,
			Model:   m,
			AuthContexts: []checks.AuthContextInfo{
				{
					Name:              "userA",
					CredentialHeaders: []string{"Authorization"},
					KnownObjectIDs:    map[string][]string{"order": {"ord-1"}},
				},
			},
		}
	}

	t.Run("x_safe", func(t *testing.T) {
		chk := plantest.NewSafe()
		if chk.Destructive() {
			t.Fatalf("x_safe Destructive() = true, want false")
		}
		checktest.Run(t, chk, checktest.Suite{
			Model:  m,
			NewEnv: newEnv,
			Scenarios: []checktest.Scenario{
				{
					Name:            "vulnerable_on_200",
					Responses:       map[int]checktest.ScriptedResponse{0: {StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`)}},
					ExpectedVerdict: checks.VerdictVulnerable,
				},
				{
					Name:            "not_vulnerable_on_403",
					Responses:       map[int]checktest.ScriptedResponse{0: {StatusCode: http.StatusForbidden}},
					ExpectedVerdict: checks.VerdictNotVulnerable,
				},
			},
		})
		if len(chk.RecordedEnvs()) == 0 {
			t.Fatal("expected RecordedEnvs to be non-empty")
		}
	})

	t.Run("x_destructive", func(t *testing.T) {
		chk := plantest.NewDestructive()
		if !chk.Destructive() {
			t.Fatalf("x_destructive Destructive() = false, want true")
		}
		checktest.Run(t, chk, checktest.Suite{
			Model:  m,
			NewEnv: newEnv,
			Scenarios: []checktest.Scenario{
				{
					Name:            "vulnerable_on_200",
					Responses:       map[int]checktest.ScriptedResponse{0: {StatusCode: http.StatusOK}},
					ExpectedVerdict: checks.VerdictVulnerable,
				},
				{
					Name:            "not_vulnerable_on_403",
					Responses:       map[int]checktest.ScriptedResponse{0: {StatusCode: http.StatusForbidden}},
					ExpectedVerdict: checks.VerdictNotVulnerable,
				},
			},
		})
		if len(chk.RecordedEnvs()) == 0 {
			t.Fatal("expected RecordedEnvs to be non-empty")
		}
	})
}
