package semgrep

import (
	"context"

	"github.com/sudabon/whiteknight/internal/audit"
)

// Auditor records tool_invocation audit events before launch and after exit.
type Auditor interface {
	RecordToolStarted(ctx context.Context, in audit.ToolStartedInput) error
	RecordToolFinished(ctx context.Context, in audit.ToolFinishedInput) error
}

// AuditAdapter adapts *audit.Recorder and an audit.DBTX to Auditor.
type AuditAdapter struct {
	recorder *audit.Recorder
	db       audit.DBTX
}

// NewAuditAdapter returns an Auditor backed by recorder and db.
func NewAuditAdapter(recorder *audit.Recorder, db audit.DBTX) *AuditAdapter {
	return &AuditAdapter{recorder: recorder, db: db}
}

// RecordToolStarted persists a tool_invocation "started" event synchronously.
func (a *AuditAdapter) RecordToolStarted(ctx context.Context, in audit.ToolStartedInput) error {
	_, err := a.recorder.RecordToolStarted(ctx, a.db, in)
	return err
}

// RecordToolFinished persists a tool_invocation "finished" event synchronously.
func (a *AuditAdapter) RecordToolFinished(ctx context.Context, in audit.ToolFinishedInput) error {
	_, err := a.recorder.RecordToolFinished(ctx, a.db, in)
	return err
}

// NoopAuditor discards audit events (for standalone rule-test helpers).
type NoopAuditor struct{}

// RecordToolStarted is a no-op.
func (NoopAuditor) RecordToolStarted(context.Context, audit.ToolStartedInput) error { return nil }

// RecordToolFinished is a no-op.
func (NoopAuditor) RecordToolFinished(context.Context, audit.ToolFinishedInput) error { return nil }
