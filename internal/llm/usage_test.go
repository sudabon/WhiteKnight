package llm_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/llm"
)

func usageRecord(projectID uuid.UUID, stage llm.Stage, in, out, durationMS int64, source llm.TokenSource, outcome llm.Outcome) llm.UsageRecord {
	return llm.UsageRecord{
		ProjectID: projectID, Stage: stage, Purpose: "test.purpose", Model: "local-model",
		InputTokens: in, OutputTokens: out, TokenSource: source, DurationMS: durationMS, Outcome: outcome, HTTPStatus: 200,
	}
}

func insertRecords(t *testing.T, repo *llm.UsageRepo, recs ...llm.UsageRecord) {
	t.Helper()
	for _, rec := range recs {
		if err := repo.Insert(context.Background(), rec); err != nil {
			t.Fatalf("insert %+v: %v", rec, err)
		}
	}
}

func TestUsageRepo(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	repo := llm.NewUsageRepo(pool)
	projectID := seedProject(t, pool)
	otherID := seedProject(t, pool)

	insertRecords(t, repo,
		usageRecord(projectID, llm.StageInvestigating, 100, 20, 1000, llm.TokenSourceReported, llm.OutcomeSuccess),
		usageRecord(projectID, llm.StageInvestigating, 200, 40, 2000, llm.TokenSourceEstimated, llm.OutcomeTimeout),
		usageRecord(projectID, llm.StageReporting, 50, 10, 1200, llm.TokenSourceReported, llm.OutcomeSuccess),
		// Another project's usage must not be counted.
		usageRecord(otherID, llm.StageVerifying, 999, 999, 999, llm.TokenSourceEstimated, llm.OutcomeSuccess),
	)

	got, err := repo.Summarize(ctx, projectID)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	want := llm.UsageSummary{
		Totals: llm.UsageCounts{Calls: 3, Succeeded: 2, Failed: 1, InputTokens: 350, OutputTokens: 70, EstimatedCalls: 1, DurationMS: 4200},
		ByStage: []llm.StageUsage{
			{Stage: llm.StageInvestigating, UsageCounts: llm.UsageCounts{Calls: 2, Succeeded: 1, Failed: 1, InputTokens: 300, OutputTokens: 60, EstimatedCalls: 1, DurationMS: 3000}},
			{Stage: llm.StageVerifying},
			{Stage: llm.StageReporting, UsageCounts: llm.UsageCounts{Calls: 1, Succeeded: 1, InputTokens: 50, OutputTokens: 10, DurationMS: 1200}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Summarize =\n%+v\nwant\n%+v", got, want)
	}
	if !got.HasEstimated() {
		t.Error("HasEstimated = false, want true")
	}

	empty, err := repo.Summarize(ctx, uuid.New())
	if err != nil {
		t.Fatalf("Summarize unknown project: %v", err)
	}
	if empty.Totals != (llm.UsageCounts{}) || len(empty.ByStage) != 3 || empty.HasEstimated() {
		t.Errorf("empty summary = %+v", empty)
	}

	exists, err := repo.ProjectExists(ctx, projectID)
	if err != nil || !exists {
		t.Errorf("ProjectExists(existing) = %v, %v", exists, err)
	}
	if exists, err = repo.ProjectExists(ctx, uuid.New()); err != nil || exists {
		t.Errorf("ProjectExists(unknown) = %v, %v", exists, err)
	}

	// Nullable columns are stored as NULL when unknown.
	rec := usageRecord(projectID, llm.StageVerifying, 0, 0, 0, llm.TokenSourceEstimated, llm.OutcomeUpstreamError)
	rec.HTTPStatus = 0
	insertRecords(t, repo, rec)
	var nulls int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM llm_usage_records WHERE response_model IS NULL AND http_status IS NULL`).Scan(&nulls); err != nil || nulls != 1 {
		t.Errorf("NULL columns = %d, %v; want 1", nulls, err)
	}
}

// The repository exposes no way to change or remove records.
func TestUsageRepo_AppendOnlyAPI(t *testing.T) {
	for m := range reflect.TypeFor[*llm.UsageRepo]().Methods() {
		switch name := m.Name; name {
		case "Insert", "ProjectExists", "Summarize":
		default:
			t.Errorf("unexpected UsageRepo method %s", name)
		}
	}
}
