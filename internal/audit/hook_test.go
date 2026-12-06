package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/project"
)

// newAuditedProjects returns a project service whose transitions are audited.
func newAuditedProjects(f *fixture) *project.Service {
	return project.NewService(f.pool, project.WithTransitionHooks(audit.NewTransitionHook(f.recorder)))
}

func seedInvestigating(t *testing.T, f *fixture, svc *project.Service) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := db.WithTx(context.Background(), f.pool, func(ctx context.Context, tx pgx.Tx) error {
		p, err := svc.CreateTx(ctx, tx, project.Metadata{
			Name:                  "audited",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "op-1", nil)
		if err != nil {
			return err
		}
		id = p.ID
		_, err = svc.TransitionTx(ctx, tx, project.TransitionRequest{
			ProjectID: p.ID, From: []project.State{project.StateCreated}, To: project.StateInvestigating, Actor: project.SystemActor,
		})
		return err
	})
	if err != nil {
		t.Fatalf("seed investigating project: %v", err)
	}
	return id
}

func lastTransition(t *testing.T, f *fixture, projectID uuid.UUID) (audit.StoredEvent, map[string]any) {
	t.Helper()
	events := f.list(t, projectID, audit.TypeStateTransition)
	if len(events) == 0 {
		t.Fatal("no state_transition events")
	}
	ev := events[len(events)-1]
	return ev, decodeJSON(t, ev.Detail)
}

func TestStateTransition_OperatorCancel(t *testing.T) {
	f := newFixture(t)
	svc := newAuditedProjects(f)
	projectID := seedInvestigating(t, f, svc)

	if _, err := svc.Cancel(context.Background(), projectID, "op-1"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}

	events := f.list(t, projectID, audit.TypeStateTransition)
	if len(events) != 3 { // null->created, created->investigating, investigating->cancelled
		t.Fatalf("got %d state_transition events, want 3", len(events))
	}
	ev, detail := lastTransition(t, f, projectID)
	if ev.Actor != audit.Operator("op-1") {
		t.Fatalf("actor = %+v", ev.Actor)
	}
	if detail["from"] != "investigating" || detail["to"] != "cancelled" || detail["reason"] != project.CancelReason {
		t.Fatalf("detail = %v", detail)
	}
	summary := decodeJSON(t, ev.Summary)
	if summary["from"] != "investigating" || summary["to"] != "cancelled" {
		t.Fatalf("summary = %v", summary)
	}
	if first := decodeJSON(t, events[0].Detail); first["from"] != nil || first["to"] != "created" {
		t.Fatalf("creation transition = %v", first)
	}
}

func TestStateTransition_JobFailureBySystem(t *testing.T) {
	f := newFixture(t)
	svc := newAuditedProjects(f)
	projectID := seedInvestigating(t, f, svc)

	runner := jobs.NewRunner(f.pool, svc, jobs.WithPollInterval(20*time.Millisecond))
	svc.SetJobCanceller(runner)
	runner.Register("investigate", func(context.Context, jobs.Job) error {
		return jobs.Failure{Code: "investigation_failed", Message: "openapi parse error"}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner.Start(ctx)
	defer func() { _ = runner.Shutdown(5 * time.Second) }()

	if err := db.WithTx(ctx, f.pool, func(txCtx context.Context, tx pgx.Tx) error {
		_, err := runner.Enqueue(txCtx, tx, projectID, "investigate", nil)
		return err
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		p, err := svc.Get(ctx, projectID)
		if err != nil {
			t.Fatal(err)
		}
		if p.State == project.StateFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("project state = %s, want failed", p.State)
		}
		time.Sleep(20 * time.Millisecond)
	}

	ev, detail := lastTransition(t, f, projectID)
	if ev.Actor != audit.System() {
		t.Fatalf("actor = %+v, want system", ev.Actor)
	}
	if detail["to"] != "failed" || detail["reason"] != "investigation_failed" {
		t.Fatalf("detail = %v", detail)
	}
	failure := as[map[string]any](t, detail["failure"])
	if failure["code"] != "investigation_failed" || failure["message"] != "openapi parse error" {
		t.Fatalf("failure = %v", failure)
	}
}

func TestStateTransition_RecordFailureKeepsState(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	svc := newAuditedProjects(f)
	projectID := seedInvestigating(t, f, svc)

	// Make every audit INSERT fail at the database.
	if _, err := f.pool.Exec(ctx, `
		CREATE FUNCTION fail_audit_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'simulated audit outage'; END; $$;
		CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_events
		FOR EACH ROW EXECUTE FUNCTION fail_audit_insert();`); err != nil {
		t.Fatalf("install failing trigger: %v", err)
	}
	before := f.countEvents(t)

	if _, err := svc.Cancel(ctx, projectID, "op-1"); err == nil {
		t.Fatal("Cancel succeeded although the audit record failed")
	}

	p, err := svc.Get(ctx, projectID)
	if err != nil {
		t.Fatal(err)
	}
	if p.State != project.StateInvestigating {
		t.Fatalf("state = %s, want investigating", p.State)
	}
	if len(p.Transitions) != 2 {
		t.Fatalf("transitions = %d, want 2", len(p.Transitions))
	}
	if after := f.countEvents(t); after != before {
		t.Fatalf("event count changed from %d to %d", before, after)
	}
}
