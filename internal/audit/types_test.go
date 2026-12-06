package audit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
)

func validEvent() audit.Event {
	return audit.Event{
		ID:         uuid.Must(uuid.NewV7()),
		ProjectID:  uuid.New(),
		Type:       audit.TypeScopeDecision,
		OccurredAt: time.Now(),
		Actor:      audit.System(),
		Summary:    map[string]any{"decision": "allowed"},
		Detail:     map[string]any{},
	}
}

func TestEventValidation_UndefinedType(t *testing.T) {
	ev := validEvent()
	ev.Type = "custom_event"
	if err := ev.Validate(); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Fatalf("Validate() = %v, want ErrInvalidEvent", err)
	}
}

func TestEventValidation_MissingFields(t *testing.T) {
	cases := map[string]func(*audit.Event){
		"id":          func(e *audit.Event) { e.ID = uuid.Nil },
		"project_id":  func(e *audit.Event) { e.ProjectID = uuid.Nil },
		"type":        func(e *audit.Event) { e.Type = "" },
		"occurred_at": func(e *audit.Event) { e.OccurredAt = time.Time{} },
		"actor":       func(e *audit.Event) { e.Actor = audit.Actor{} },
		"operator_id": func(e *audit.Event) { e.Actor = audit.Actor{Kind: audit.ActorOperator} },
		"summary":     func(e *audit.Event) { e.Summary = nil },
		"detail":      func(e *audit.Event) { e.Detail = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			ev := validEvent()
			mutate(&ev)
			if err := ev.Validate(); !errors.Is(err, audit.ErrInvalidEvent) {
				t.Fatalf("Validate() = %v, want ErrInvalidEvent", err)
			}
		})
	}
}

func TestEventValidation_ValidEventPasses(t *testing.T) {
	for _, typ := range audit.AllTypes {
		ev := validEvent()
		ev.Type = typ
		if err := ev.Validate(); err != nil {
			t.Fatalf("Validate(%s) = %v", typ, err)
		}
	}
	ev := validEvent()
	ev.Actor = audit.Operator("op-1")
	if err := ev.Validate(); err != nil {
		t.Fatalf("operator event: %v", err)
	}
}

// Record calls with invalid input fail before touching the database, so a nil
// database handle is never reached.
func TestEventValidation_RecorderRejectsInvalidInput(t *testing.T) {
	ctx := context.Background()
	rec := audit.NewRecorder(audit.NewStore(newEnvelope(t)), nil)
	projectID := uuid.New()

	check := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, audit.ErrInvalidEvent) || !errors.Is(err, audit.ErrRecordFailed) {
			t.Fatalf("error = %v, want ErrInvalidEvent and ErrRecordFailed", err)
		}
	}

	t.Run("system_approval", func(t *testing.T) {
		_, err := rec.RecordApproval(ctx, failingDB{}, audit.ApprovalInput{
			ProjectID: projectID, Actor: audit.System(), Operation: audit.ApprovalGranted,
			Candidates: []audit.ApprovalCandidate{{ID: "c-1", PlanHash: "h1"}},
		})
		check(t, err)
	})
	t.Run("approval_without_target", func(t *testing.T) {
		_, err := rec.RecordApproval(ctx, failingDB{}, audit.ApprovalInput{
			ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: audit.ApprovalGranted,
		})
		check(t, err)
	})
	t.Run("approval_unknown_operation", func(t *testing.T) {
		_, err := rec.RecordApproval(ctx, failingDB{}, audit.ApprovalInput{
			ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: "revoked", Classes: []string{"bola"},
		})
		check(t, err)
	})
	t.Run("scope_denied_without_reason", func(t *testing.T) {
		_, err := rec.RecordScopeDecision(ctx, failingDB{}, audit.ScopeDecisionInput{
			ProjectID: projectID, Actor: audit.System(), Method: "GET", Hop: 1, Attempt: 1,
		})
		check(t, err)
	})
	t.Run("exchange_missing_decision", func(t *testing.T) {
		in := exchangeInput(projectID)
		in.ScopeDecisionID = uuid.Nil
		_, err := rec.RecordExchange(ctx, failingDB{}, in)
		check(t, err)
	})
	t.Run("exchange_without_response_or_error", func(t *testing.T) {
		in := exchangeInput(projectID)
		in.Response = nil
		_, err := rec.RecordExchange(ctx, failingDB{}, in)
		check(t, err)
	})
	t.Run("missing_actor", func(t *testing.T) {
		in := exchangeInput(projectID)
		in.Actor = audit.Actor{}
		_, err := rec.RecordExchange(ctx, failingDB{}, in)
		check(t, err)
	})
	t.Run("missing_project", func(t *testing.T) {
		_, err := rec.RecordAuthContextChange(ctx, failingDB{}, audit.AuthContextChangeInput{
			Actor: audit.Operator("op-1"), Operation: audit.AuthContextCreated, ContextName: "userA", ContextKind: "bearer",
		})
		if !errors.Is(err, audit.ErrRecordFailed) {
			t.Fatalf("error = %v, want ErrRecordFailed", err)
		}
	})
	t.Run("cancel_without_reason", func(t *testing.T) {
		_, err := rec.RecordStateTransition(ctx, failingDB{}, audit.StateTransitionInput{
			ProjectID: projectID, Actor: audit.Operator("op-1"), From: "investigating", To: "cancelled",
		})
		check(t, err)
	})
}
