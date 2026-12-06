package llm

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Outcome is the recorded result of a sent call.
type Outcome string

// Recorded outcomes. Calls that were never sent are not recorded.
const (
	OutcomeSuccess         Outcome = "success"
	OutcomeTimeout         Outcome = "timeout"
	OutcomeUpstreamError   Outcome = "upstream_error"
	OutcomeInvalidResponse Outcome = "invalid_response"
	OutcomeCanceled        Outcome = "canceled"
)

// UsageRecord is one sent call. It holds no prompt, response, header, or key.
type UsageRecord struct {
	ProjectID     uuid.UUID
	Stage         Stage
	Purpose       string
	Model         string
	ResponseModel string // empty when unknown
	InputTokens   int64
	OutputTokens  int64
	TokenSource   TokenSource
	DurationMS    int64
	Outcome       Outcome
	HTTPStatus    int // 0 when no response was received
}

// UsageCounts aggregates usage records.
type UsageCounts struct {
	Calls          int64 `json:"calls"`
	Succeeded      int64 `json:"succeeded"`
	Failed         int64 `json:"failed"`
	InputTokens    int64 `json:"input_tokens"`
	OutputTokens   int64 `json:"output_tokens"`
	EstimatedCalls int64 `json:"estimated_calls"`
	DurationMS     int64 `json:"duration_ms"`
}

func (c *UsageCounts) add(o UsageCounts) {
	c.Calls += o.Calls
	c.Succeeded += o.Succeeded
	c.Failed += o.Failed
	c.InputTokens += o.InputTokens
	c.OutputTokens += o.OutputTokens
	c.EstimatedCalls += o.EstimatedCalls
	c.DurationMS += o.DurationMS
}

// StageUsage is the usage of one stage.
type StageUsage struct {
	Stage Stage `json:"stage"`
	UsageCounts
}

// UsageSummary is a project's usage: totals and every stage in Stages() order.
type UsageSummary struct {
	Totals  UsageCounts
	ByStage []StageUsage
}

// HasEstimated reports whether any record has estimated token counts.
func (s UsageSummary) HasEstimated() bool {
	return s.Totals.EstimatedCalls > 0
}

// DBTX is satisfied by *pgxpool.Pool, *pgx.Conn, and pgx.Tx.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// UsageRepo appends and aggregates usage records. It has no update or delete.
type UsageRepo struct {
	db DBTX
}

// NewUsageRepo returns a UsageRepo backed by db.
func NewUsageRepo(db DBTX) *UsageRepo {
	return &UsageRepo{db: db}
}

// Insert appends one usage record.
func (r *UsageRepo) Insert(ctx context.Context, rec UsageRecord) error {
	var responseModel *string
	if rec.ResponseModel != "" {
		responseModel = &rec.ResponseModel
	}
	var httpStatus *int
	if rec.HTTPStatus != 0 {
		httpStatus = &rec.HTTPStatus
	}
	_, err := r.db.Exec(ctx, `
		INSERT INTO llm_usage_records (
			project_id, stage, purpose, model, response_model,
			input_tokens, output_tokens, token_source, duration_ms, outcome, http_status
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		rec.ProjectID, string(rec.Stage), rec.Purpose, rec.Model, responseModel,
		rec.InputTokens, rec.OutputTokens, string(rec.TokenSource), rec.DurationMS, string(rec.Outcome), httpStatus,
	)
	if err != nil {
		return fmt.Errorf("insert llm usage record: %w", err)
	}
	return nil
}

// ProjectExists reports whether the project exists.
func (r *UsageRepo) ProjectExists(ctx context.Context, projectID uuid.UUID) (bool, error) {
	var exists bool
	if err := r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, projectID).Scan(&exists); err != nil {
		return false, fmt.Errorf("check project: %w", err)
	}
	return exists, nil
}

// Summarize aggregates a project's records per stage in one query. Stages
// without records are reported as zero.
func (r *UsageRepo) Summarize(ctx context.Context, projectID uuid.UUID) (UsageSummary, error) {
	rows, err := r.db.Query(ctx, `
		SELECT stage,
		       count(*),
		       count(*) FILTER (WHERE outcome = 'success'),
		       COALESCE(sum(input_tokens), 0)::bigint,
		       COALESCE(sum(output_tokens), 0)::bigint,
		       count(*) FILTER (WHERE token_source = 'estimated'),
		       COALESCE(sum(duration_ms), 0)::bigint
		FROM llm_usage_records
		WHERE project_id = $1
		GROUP BY stage`, projectID)
	if err != nil {
		return UsageSummary{}, fmt.Errorf("summarize llm usage: %w", err)
	}
	defer rows.Close()

	byStage := make(map[Stage]UsageCounts, 3)
	for rows.Next() {
		var stage string
		var c UsageCounts
		if err := rows.Scan(&stage, &c.Calls, &c.Succeeded, &c.InputTokens, &c.OutputTokens, &c.EstimatedCalls, &c.DurationMS); err != nil {
			return UsageSummary{}, fmt.Errorf("scan llm usage: %w", err)
		}
		c.Failed = c.Calls - c.Succeeded
		byStage[Stage(stage)] = c
	}
	if err := rows.Err(); err != nil {
		return UsageSummary{}, fmt.Errorf("summarize llm usage: %w", err)
	}

	summary := UsageSummary{ByStage: make([]StageUsage, 0, 3)}
	for _, stage := range Stages() {
		c := byStage[stage]
		summary.ByStage = append(summary.ByStage, StageUsage{Stage: stage, UsageCounts: c})
		summary.Totals.add(c)
	}
	return summary, nil
}
