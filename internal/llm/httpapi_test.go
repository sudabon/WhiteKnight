package llm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

const apiToken = "llm-usage-api-token-0123456789abcdef"

type usageView struct {
	ProjectID     string             `json:"project_id"`
	LLMEnabled    bool               `json:"llm_enabled"`
	Model         string             `json:"model"`
	Totals        llm.UsageCounts    `json:"totals"`
	ByStage       []llm.StageUsage   `json:"by_stage"`
	HasEstimated  bool               `json:"has_estimated"`
	CostForecasts []llm.CostForecast `json:"cost_forecasts"`
}

func newUsageAPI(t *testing.T, pool *pgxpool.Pool, cfg llm.Config, pricing llm.Pricing) *echo.Echo {
	t.Helper()
	authn, err := auth.NewAuthenticator([]config.Operator{{ID: "op-1", TokenSHA256: sha256.Sum256([]byte(apiToken))}})
	if err != nil {
		t.Fatal(err)
	}
	h := llm.NewUsageHandler(llm.NewUsageRepo(pool), cfg, pricing)
	return server.New(server.Deps{
		Logger:         server.NewLogger(&bytes.Buffer{}, 0),
		Auth:           authn,
		DB:             pool,
		RegisterRoutes: []func(*echo.Group){h.RegisterRoutes},
	})
}

func getUsage(t *testing.T, e *echo.Echo, id string, authenticated bool) (int, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects/"+id+"/llm-usage", nil)
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+apiToken)
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func usageOf(t *testing.T, e *echo.Echo, id uuid.UUID) usageView {
	t.Helper()
	code, body := getUsage(t, e, id.String(), true)
	if code != http.StatusOK {
		t.Fatalf("GET llm-usage = %d %s", code, body)
	}
	var v usageView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return v
}

func stageUsage(stage llm.Stage, c llm.UsageCounts) llm.StageUsage {
	return llm.StageUsage{Stage: stage, UsageCounts: c}
}

func TestLLMUsageAPI(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	repo := llm.NewUsageRepo(pool)
	pricing := mustPricing(t, commercialA)
	enabled := enabledConfig(t, "http://llm.internal:8000/v1")
	e := newUsageAPI(t, pool, enabled, pricing)

	t.Run("unauthenticated", func(t *testing.T) {
		code, body := getUsage(t, e, uuid.NewString(), false)
		if code != http.StatusUnauthorized || !bytes.Contains(body, []byte(`"code":"unauthorized"`)) {
			t.Errorf("GET without auth = %d %s", code, body)
		}
	})

	t.Run("unknown project", func(t *testing.T) {
		for _, id := range []string{uuid.NewString(), "not-a-uuid"} {
			code, body := getUsage(t, e, id, true)
			var envelope struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(body, &envelope); err != nil || code != http.StatusNotFound ||
				envelope.Error.Code != "not_found" || envelope.Error.Message == "" {
				t.Errorf("GET %s = %d %s", id, code, body)
			}
		}
	})

	t.Run("no records", func(t *testing.T) {
		id := seedProject(t, pool)
		got := usageOf(t, e, id)
		want := usageView{
			ProjectID: id.String(), LLMEnabled: true, Model: "local-model",
			ByStage: []llm.StageUsage{
				stageUsage(llm.StageInvestigating, llm.UsageCounts{}),
				stageUsage(llm.StageVerifying, llm.UsageCounts{}),
				stageUsage(llm.StageReporting, llm.UsageCounts{}),
			},
			CostForecasts: []llm.CostForecast{{
				Pricing: "commercial-a", Currency: "USD", InputPer1M: "3.00", OutputPer1M: "15.00", Total: "0.000000",
				ByStage: llm.StageCosts{Investigating: "0.000000", Verifying: "0.000000", Reporting: "0.000000"},
			}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("usage =\n%+v\nwant\n%+v", got, want)
		}
	})

	t.Run("per stage aggregation and cancelled project", func(t *testing.T) {
		id := seedProject(t, pool)
		insertRecords(t, repo,
			usageRecord(id, llm.StageInvestigating, 100, 20, 1000, llm.TokenSourceReported, llm.OutcomeSuccess),
			usageRecord(id, llm.StageInvestigating, 200, 40, 2000, llm.TokenSourceReported, llm.OutcomeSuccess),
			usageRecord(id, llm.StageReporting, 50, 10, 1200, llm.TokenSourceReported, llm.OutcomeSuccess),
		)
		got := usageOf(t, e, id)
		wantStages := []llm.StageUsage{
			stageUsage(llm.StageInvestigating, llm.UsageCounts{Calls: 2, Succeeded: 2, InputTokens: 300, OutputTokens: 60, DurationMS: 3000}),
			stageUsage(llm.StageVerifying, llm.UsageCounts{}),
			stageUsage(llm.StageReporting, llm.UsageCounts{Calls: 1, Succeeded: 1, InputTokens: 50, OutputTokens: 10, DurationMS: 1200}),
		}
		wantTotals := llm.UsageCounts{Calls: 3, Succeeded: 3, InputTokens: 350, OutputTokens: 70, DurationMS: 4200}
		if !reflect.DeepEqual(got.ByStage, wantStages) || got.Totals != wantTotals || got.HasEstimated {
			t.Errorf("usage = %+v", got)
		}
		wantCost := llm.CostForecast{
			Pricing: "commercial-a", Currency: "USD", InputPer1M: "3.00", OutputPer1M: "15.00", Total: "0.002100",
			ByStage: llm.StageCosts{Investigating: "0.001800", Verifying: "0.000000", Reporting: "0.000300"},
		}
		if len(got.CostForecasts) != 1 || got.CostForecasts[0] != wantCost {
			t.Errorf("forecasts = %+v", got.CostForecasts)
		}

		if _, err := project.NewService(pool).Cancel(ctx, id, "op-1"); err != nil {
			t.Fatalf("cancel project: %v", err)
		}
		if after := usageOf(t, e, id); !reflect.DeepEqual(after, got) {
			t.Errorf("usage after cancel =\n%+v\nwant\n%+v", after, got)
		}
	})

	t.Run("cost forecast example", func(t *testing.T) {
		id := seedProject(t, pool)
		insertRecords(t, repo,
			usageRecord(id, llm.StageInvestigating, 600_000, 200_000, 10, llm.TokenSourceReported, llm.OutcomeSuccess),
			usageRecord(id, llm.StageVerifying, 400_000, 300_000, 10, llm.TokenSourceReported, llm.OutcomeSuccess),
		)
		code, body := getUsage(t, e, id.String(), true)
		if code != http.StatusOK || !bytes.Contains(body, []byte(`"currency":"USD"`)) || !bytes.Contains(body, []byte(`"total":10.500000`)) {
			t.Errorf("GET = %d %s, want total 10.500000 USD", code, body)
		}
	})

	t.Run("estimated records", func(t *testing.T) {
		id := seedProject(t, pool)
		insertRecords(t, repo,
			usageRecord(id, llm.StageVerifying, 10, 0, 5, llm.TokenSourceEstimated, llm.OutcomeTimeout),
			usageRecord(id, llm.StageVerifying, 10, 2, 5, llm.TokenSourceReported, llm.OutcomeSuccess),
			usageRecord(id, llm.StageReporting, 0, 0, 1, llm.TokenSourceEstimated, llm.OutcomeUpstreamError),
		)
		got := usageOf(t, e, id)
		if !got.HasEstimated || got.Totals.EstimatedCalls != 2 || got.Totals.Failed != 2 || got.Totals.Succeeded != 1 ||
			got.ByStage[1].EstimatedCalls != 1 || got.ByStage[1].Failed != 1 || got.ByStage[2].EstimatedCalls != 1 {
			t.Errorf("usage = %+v", got)
		}
	})

	t.Run("llm settings", func(t *testing.T) {
		id := seedProject(t, pool)
		disabled := enabled
		disabled.Enabled = false
		got := usageOf(t, newUsageAPI(t, pool, disabled, llm.Pricing{}), id)
		if got.LLMEnabled || got.Model != "" || got.CostForecasts == nil || len(got.CostForecasts) != 0 {
			t.Errorf("disabled usage = %+v", got)
		}
		other := enabled
		other.Model = "commercial-model"
		if got := usageOf(t, newUsageAPI(t, pool, other, pricing), id); !got.LLMEnabled || got.Model != "commercial-model" {
			t.Errorf("enabled usage = %+v", got)
		}
	})
}
