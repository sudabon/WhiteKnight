package plan_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
)

func TestPlanOne(t *testing.T) {
	ctx := context.Background()
	projectID := uuid.New()
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{
				ID:           "GET /orders/{id}",
				Method:       model.MethodGet,
				PathTemplate: "/orders/{id}",
				Servers: []model.Server{
					{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"},
				},
			},
		},
	}
	authInfos := []authctx.PlanningInfo{
		{
			Info: checks.AuthContextInfo{
				Name:              "userA",
				CredentialHeaders: []string{"Authorization"},
				KnownObjectIDs:    map[string][]string{"order": {"1"}},
			},
			Preview: authctx.Preview(authctx.KindBearer, "userA", "", ""),
		},
	}

	baseCand := checks.Candidate{
		ID:        "c-1",
		Class:     plantest.ClassSafe,
		Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
		SourceRef: &model.SourceLocation{File: "app.go", Line: 10},
		Rationale: "test",
		Tentative: model.SeverityMedium,
	}

	t.Run("not_plannable_preserves_reason_verbatim", func(t *testing.T) {
		chk := plantest.NewSafe(plantest.Config{
			Mode:               plantest.ModeNotPlannable,
			NotPlannableReason: "order の ID ヒントを持つ非匿名コンテキストが2つ未満",
		})
		reg, err := checks.NewRegistry(chk)
		if err != nil {
			t.Fatal(err)
		}
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		res, err := planner.PlanOne(ctx, projectID, "https://api.example.com/", baseCand, m, authInfos)
		if err != nil {
			t.Fatalf("PlanOne error: %v", err)
		}
		if res.Approvable {
			t.Fatal("expected Approvable=false")
		}
		if res.UnapprovableCode != plan.ReasonNotPlannable {
			t.Fatalf("code = %q, want %q", res.UnapprovableCode, plan.ReasonNotPlannable)
		}
		if !strings.Contains(res.UnapprovableMessage, "order") {
			t.Fatalf("message = %q, want to contain 'order'", res.UnapprovableMessage)
		}
		if res.PlanHash != "" || len(res.Requests) != 0 {
			t.Fatalf("unapprovable plan must not carry hash or requests")
		}
	})

	t.Run("cross_host_request_is_plan_rejected", func(t *testing.T) {
		chk := plantest.NewSafe(plantest.Config{
			CustomRequests: []checks.PlannedRequest{
				{
					AuthCtx: "userA",
					Method:  "GET",
					URL:     "https://evil.example.net/orders/1",
					Note:    "cross host",
				},
			},
		})
		reg, err := checks.NewRegistry(chk)
		if err != nil {
			t.Fatal(err)
		}
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		res, err := planner.PlanOne(ctx, projectID, "https://api.example.com/", baseCand, m, authInfos)
		if err != nil {
			t.Fatalf("PlanOne error: %v", err)
		}
		if res.Approvable || res.UnapprovableCode != plan.ReasonPlanRejected {
			t.Fatalf("got approvable=%t code=%q, want plan_rejected", res.Approvable, res.UnapprovableCode)
		}
		if len(res.Requests) != 0 || res.PlanHash != "" {
			t.Fatalf("rejected plan must have zero requests and empty hash")
		}
	})

	t.Run("panic_is_recovered_as_plan_rejected", func(t *testing.T) {
		chk := plantest.NewSafe(plantest.Config{
			Mode:         plantest.ModePanic,
			PanicMessage: "boom",
		})
		reg, err := checks.NewRegistry(chk)
		if err != nil {
			t.Fatal(err)
		}
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		res, err := planner.PlanOne(ctx, projectID, "https://api.example.com/", baseCand, m, authInfos)
		if err != nil {
			t.Fatalf("PlanOne error: %v", err)
		}
		if res.Approvable || res.UnapprovableCode != plan.ReasonPlanRejected {
			t.Fatalf("got approvable=%t code=%q, want plan_rejected", res.Approvable, res.UnapprovableCode)
		}
	})

	t.Run("hanging_check_times_out_as_plan_rejected", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		chk := plantest.NewSafe(plantest.Config{
			Mode:         plantest.ModeBlock,
			BlockRelease: release,
		})
		reg, err := checks.NewRegistry(chk)
		if err != nil {
			t.Fatal(err)
		}
		planner := plan.NewPlanner(
			reg,
			newHostPatternScope(t, "api.example.com"),
			plan.WithPlanTimeout(50*time.Millisecond),
		)
		res, err := planner.PlanOne(ctx, projectID, "https://api.example.com/", baseCand, m, authInfos)
		if err != nil {
			t.Fatalf("PlanOne error: %v", err)
		}
		if res.Approvable || res.UnapprovableCode != plan.ReasonPlanRejected {
			t.Fatalf("got approvable=%t code=%q, want plan_rejected", res.Approvable, res.UnapprovableCode)
		}
	})

	t.Run("unregistered_class_is_check_unavailable", func(t *testing.T) {
		reg, err := checks.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		res, err := planner.PlanOne(ctx, projectID, "https://api.example.com/", baseCand, m, authInfos)
		if err != nil {
			t.Fatalf("PlanOne error: %v", err)
		}
		if res.Approvable || res.UnapprovableCode != plan.ReasonCheckUnavailable {
			t.Fatalf("got approvable=%t code=%q, want check_unavailable", res.Approvable, res.UnapprovableCode)
		}
	})

	t.Run("precheck_denies_planned_url_is_out_of_scope", func(t *testing.T) {
		chk := plantest.NewSafe()
		reg, err := checks.NewRegistry(chk)
		if err != nil {
			t.Fatal(err)
		}
		// Allow base URL check, deny the planned request URL path.
		scope := plan.ScopeCheckerFunc(func(_ context.Context, _ uuid.UUID, rawURL string) (bool, string, error) {
			if rawURL == "https://api.example.com" {
				return true, "", nil
			}
			return false, "host_not_allowed", nil
		})
		planner := plan.NewPlanner(reg, scope)
		res, err := planner.PlanOne(ctx, projectID, "https://api.example.com/", baseCand, m, authInfos)
		if err != nil {
			t.Fatalf("PlanOne error: %v", err)
		}
		if res.Approvable || res.UnapprovableCode != plan.ReasonOutOfScope {
			t.Fatalf("got approvable=%t code=%q, want out_of_scope", res.Approvable, res.UnapprovableCode)
		}
	})
}
