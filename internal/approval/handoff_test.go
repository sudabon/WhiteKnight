package approval_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestApprovedPlans(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newTestEnvelope(t)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
	authSvc.SetAuditor(recorder)

	planRepo := plan.NewRepository(pool)
	appRepo := approval.NewRepository(pool)

	pid := seedProject(t, pool, projectSvc)
	if _, err := authSvc.Register(ctx, pid, "op-1", authctx.RegisterInput{
		Name:           "userA",
		Kind:           authctx.KindBearer,
		Secret:         authctx.NewSecretString("secret-token-handoff-1"),
		KnownObjectIDs: map[string][]string{"order": {"1"}},
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: pid, To: project.StateInvestigating, Actor: "op-1",
	}); err != nil {
		t.Fatal(err)
	}

	seedCandidate(t, pool, pid, "c-1", "x_safe", "GET /orders/{id}")
	seedCandidate(t, pool, pid, "c-2", "x_safe", "GET /orders/{id}")
	seedCandidate(t, pool, pid, "c-3", "x_safe", "GET /orders/{id}")

	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{
			ID:           "GET /orders/{id}",
			Method:       model.MethodGet,
			PathTemplate: "/orders/{id}",
			Servers:      []model.Server{{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"}},
		}},
	}
	safeChk := plantest.NewSafe()
	reg, err := checks.NewRegistry(safeChk)
	if err != nil {
		t.Fatal(err)
	}
	planner := plan.NewPlanner(reg, newAllowAllTestScope("api.example.com"))
	authInfos, err := authSvc.PlanningInfo(ctx, nil, pid)
	if err != nil {
		t.Fatal(err)
	}

	var hashes [3]string
	for i, cid := range []string{"c-1", "c-2", "c-3"} {
		res, planErr := planner.PlanOne(ctx, pid, "https://api.example.com/", checks.Candidate{
			ID:        cid,
			Class:     plantest.ClassSafe,
			Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
			SourceRef: &model.SourceLocation{File: "src/app.go", Line: 10},
			Rationale: "test",
			Tentative: model.SeverityMedium,
		}, m, authInfos)
		if planErr != nil || !res.Approvable {
			t.Fatalf("PlanOne(%s): res=%+v err=%v", cid, res, planErr)
		}
		if uErr := planRepo.UpsertTx(ctx, nil, res); uErr != nil {
			t.Fatal(uErr)
		}
		hashes[i] = res.PlanHash
	}

	now := time.Now().UTC()
	// c-1: approved (active).
	if insErr := appRepo.InsertTx(ctx, nil, approval.Record{
		ID: uuid.New(), ProjectID: pid, CandidateID: "c-1",
		PlanHash: hashes[0], Via: approval.ViaCandidate, ApprovedBy: "op-1", ApprovedAt: now,
	}); insErr != nil {
		t.Fatal(insErr)
	}
	// c-2: unapproved (none).
	// c-3: invalidated.
	c3AppID := uuid.New()
	if insErr := appRepo.InsertTx(ctx, nil, approval.Record{
		ID: c3AppID, ProjectID: pid, CandidateID: "c-3",
		PlanHash: hashes[2], Via: approval.ViaCandidate, ApprovedBy: "op-1", ApprovedAt: now,
	}); insErr != nil {
		t.Fatal(insErr)
	}
	if _, invErr := appRepo.InvalidateTx(ctx, nil, c3AppID, "op-2", approval.InvalidationPlanChanged, now.Add(time.Second)); invErr != nil {
		t.Fatal(invErr)
	}

	// 1. Only c-1 is handed off.
	got, err := approval.ApprovedPlans(ctx, pool, pid)
	if err != nil {
		t.Fatalf("ApprovedPlans: %v", err)
	}
	if len(got) != 1 || got[0].Candidate.ID != "c-1" {
		t.Fatalf("ApprovedPlans = %+v, want only c-1", got)
	}
	if got[0].PlanHash != hashes[0] || got[0].Approval.By != "op-1" || got[0].Approval.Via != approval.ViaCandidate {
		t.Fatalf("unexpected ApprovedPlan metadata: %+v", got[0])
	}

	// 2. Re-running checks.RunPlan with EnvBuilder.Build reproduces the exact same plan hash.
	baseURL, err := url.Parse(got[0].BaseURL)
	if err != nil {
		t.Fatal(err)
	}
	envBuilder := plan.NewEnvBuilder(authSvc)
	targetEnv, displays, err := envBuilder.Build(ctx, pool, pid, baseURL, m)
	if err != nil {
		t.Fatalf("EnvBuilder.Build: %v", err)
	}
	rebuiltReqs, err := checks.RunPlan(ctx, safeChk, got[0].Candidate, targetEnv)
	if err != nil {
		t.Fatalf("checks.RunPlan: %v", err)
	}
	rebuiltCreds := []plan.CredBinding{{AuthCtx: "userA", Headers: displays["userA"]}}
	rebuiltHash, err := plan.Hash(rebuiltReqs, rebuiltCreds)
	if err != nil {
		t.Fatalf("plan.Hash: %v", err)
	}
	if rebuiltHash != got[0].PlanHash {
		t.Fatalf("rebuilt hash = %s, want %s", rebuiltHash, got[0].PlanHash)
	}

	// 3. Tampering with stored requests URL directly in DB is detected as *PlanIntegrityError and returns 0 plans.
	if _, execErr := pool.Exec(ctx, `
		UPDATE candidate_plans
		SET requests = jsonb_set(requests, '{0,url}', '"https://api.example.com/tampered"')
		WHERE project_id = $1 AND candidate_id = 'c-1'`,
		pid,
	); execErr != nil {
		t.Fatalf("tamper candidate_plans: %v", execErr)
	}

	tampered, err := approval.ApprovedPlans(ctx, pool, pid)
	var integErr *approval.PlanIntegrityError
	if !errors.As(err, &integErr) {
		t.Fatalf("err = %v, want *approval.PlanIntegrityError", err)
	}
	if integErr.CandidateID != "c-1" {
		t.Fatalf("PlanIntegrityError.CandidateID = %q, want c-1", integErr.CandidateID)
	}
	if len(tampered) != 0 {
		t.Fatalf("expected 0 plans on integrity failure, got %d", len(tampered))
	}
}
