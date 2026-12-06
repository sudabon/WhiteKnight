package investigation_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/static"
)

func setupDBSuite(t *testing.T) *dbtest.Suite {
	t.Helper()
	suite, err := dbtest.NewSuite(t.Context())
	if err != nil {
		t.Fatalf("dbtest.NewSuite: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = suite.Close(cctx)
	})
	return suite
}

func TestCandidateRepository(t *testing.T) {
	ctx := t.Context()
	suite := setupDBSuite(t)
	pool, _ := suite.NewDB(t)
	repo := investigation.NewCandidateRepository(pool)

	seedProject := func(state string) uuid.UUID {
		id := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO projects (
			id, name, start_url, allowed_api_domains, rate_limit_rps, max_concurrency, request_timeout_seconds,
			state, created_by, created_at, updated_at, state_changed_at
		) VALUES ($1, 'p', 'https://api.example.test', '{}', 1, 1, 1, $2, 'tester', now(), now(), now())`, id, state)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("ordered_read_and_warnings", func(t *testing.T) {
		projID := seedProject("investigating")
		// Insert intentionally out of order.
		cands := []checks.Candidate{
			{
				ID:        "injection_sqli-1111111111111111",
				Class:     model.ClassInjection,
				Endpoint:  model.EndpointRef{ID: "GET /products/search"},
				SourceRef: &model.SourceLocation{File: "main.go", Line: 164},
				Rationale: "sqli",
				Tentative: model.SeverityHigh,
				RuleIDs:   []string{"r-sqli"},
			},
			{
				ID:        "bola-2222222222222222",
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: &model.SourceLocation{File: "b.go", Line: 20},
				Rationale: "bola b",
				Tentative: model.SeverityMedium,
			},
			{
				ID:        "bola-1111111111111111",
				Class:     model.ClassBOLA,
				Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
				SourceRef: &model.SourceLocation{File: "a.go", Line: 10},
				Rationale: "bola a",
				Tentative: model.SeverityHigh,
			},
		}
		rejected := []static.Warning{
			{
				Code:    static.WarnCandidateRejected,
				Message: "rejected test",
				Detail:  map[string]any{"class": "bola", "reason": "missing source_ref"},
			},
		}

		saved, err := repo.SaveCandidates(ctx, projID, cands, rejected)
		if err != nil || !saved {
			t.Fatalf("SaveCandidates = (%t, %v), want (true, nil)", saved, err)
		}

		got, err := repo.Candidates(ctx, projID)
		if err != nil {
			t.Fatalf("Candidates: %v", err)
		}
		if len(got) != 3 {
			t.Fatalf("Candidates len = %d, want 3", len(got))
		}
		gotOrder := []string{got[0].ID, got[1].ID, got[2].ID}
		wantOrder := []string{
			"bola-1111111111111111",
			"bola-2222222222222222",
			"injection_sqli-1111111111111111",
		}
		if !slices.Equal(gotOrder, wantOrder) {
			t.Errorf("candidate order = %v, want %v", gotOrder, wantOrder)
		}

		var warnCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM investigation_warnings WHERE project_id = $1 AND code = 'candidate_rejected'`, projID).Scan(&warnCount); err != nil || warnCount != 1 {
			t.Errorf("candidate_rejected warning count = %d, err = %v", warnCount, err)
		}
	})

	t.Run("cancelled_project_does_not_save", func(t *testing.T) {
		projID := seedProject("cancelled")
		saved, err := repo.SaveCandidates(ctx, projID, []checks.Candidate{{
			ID:        "bola-aaaaaaaaaaaaaaaa",
			Class:     model.ClassBOLA,
			Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
			SourceRef: &model.SourceLocation{File: "main.go", Line: 1},
			Rationale: "x",
			Tentative: model.SeverityLow,
		}}, nil)
		if err != nil || saved {
			t.Fatalf("SaveCandidates on cancelled = (%t, %v), want (false, nil)", saved, err)
		}
		got, err := repo.Candidates(ctx, projID)
		if err != nil || len(got) != 0 {
			t.Fatalf("Candidates on cancelled = %+v, %v; want empty", got, err)
		}
	})
}

func TestInvestigateAPI(t *testing.T) {
	ctx := t.Context()
	suite := setupDBSuite(t)
	pool, _ := suite.NewDB(t)

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	kp, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	env := crypto.NewEnvelope(kp)
	masker := mask.New(mask.NoSecrets{})
	auditStore := audit.NewStore(env)
	recorder := audit.NewRecorder(auditStore, masker)
	projSvc := project.NewService(pool, project.WithTransitionHooks(audit.NewTransitionHook(recorder)))
	runner := jobs.NewRunner(pool, projSvc)

	const opToken = "alice-investigate-api-token-0123456789abcdef"
	sum := sha256.Sum256([]byte(opToken))
	authenticator, err := auth.NewAuthenticator([]config.Operator{
		{ID: "alice", TokenSHA256: sum},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := investigation.NewHandler(pool, projSvc, runner)
	e := server.New(server.Deps{
		Auth: authenticator,
		DB:   pool,
		RegisterRoutes: []func(*echo.Group){
			h.RegisterRoutes,
		},
	})

	createProject := func() *project.Project {
		t.Helper()
		var p *project.Project
		if txRunErr := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
			var txErr error
			p, txErr = projSvc.CreateTx(txCtx, tx, project.Metadata{
				Name:                  "api-test",
				StartURL:              "https://api.example.test",
				AllowedAPIDomains:     []string{"api.example.test"},
				AllowedInternalCIDRs:  []string{},
				RateLimitRPS:          5,
				MaxConcurrency:        2,
				RequestTimeoutSeconds: 10,
			}, "alice", nil)
			return txErr
		}); txRunErr != nil {
			t.Fatal(txRunErr)
		}
		return p
	}

	// 1. Unauthenticated -> 401.
	p1 := createProject()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+p1.ID.String()+"/investigate", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}

	// 2. Non-existent project -> 404 not_found.
	req = httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+uuid.NewString()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"not_found"`) {
		t.Fatalf("missing project = %d %s, want 404 not_found", rec.Code, rec.Body.String())
	}

	// 3. Concurrent requests to the same created project -> exactly one 202 and one 409 invalid_state, 1 job, state_transition audited.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([]string, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+p1.ID.String()+"/investigate", strings.NewReader(`{"ignored":true}`))
			r.Header.Set("Authorization", "Bearer "+opToken)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			e.ServeHTTP(w, r)
			codes[idx] = w.Code
			bodies[idx] = w.Body.String()
		}(i)
	}
	wg.Wait()

	slices.Sort(codes)
	if !slices.Equal(codes, []int{http.StatusAccepted, http.StatusConflict}) {
		t.Fatalf("concurrent statuses = %v (bodies=%v), want [202 409]", codes, bodies)
	}
	hasInvalidState := false
	hasAcceptedPayload := false
	for _, b := range bodies {
		if strings.Contains(b, `"invalid_state"`) {
			hasInvalidState = true
		}
		var okBody struct {
			ProjectID string `json:"project_id"`
			State     string `json:"state"`
		}
		if json.Unmarshal([]byte(b), &okBody) == nil && okBody.ProjectID == p1.ID.String() && okBody.State == "investigating" {
			hasAcceptedPayload = true
		}
	}
	if !hasInvalidState || !hasAcceptedPayload {
		t.Fatalf("unexpected concurrent bodies: %v", bodies)
	}

	var jobCount int
	if qErr := pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE project_id = $1 AND kind = 'investigate'`, p1.ID).Scan(&jobCount); qErr != nil || jobCount != 1 {
		t.Fatalf("job count = %d (err=%v), want 1", jobCount, qErr)
	}

	// Verify state_transition created -> investigating was recorded in audit trail.
	events, err := auditStore.List(ctx, pool, audit.ListFilter{
		ProjectID: p1.ID,
		Types:     []audit.EventType{audit.TypeStateTransition},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	foundTransition := false
	for _, ev := range events {
		var summary map[string]any
		if err := json.Unmarshal(ev.Summary, &summary); err == nil {
			if summary["from"] == "created" && summary["to"] == "investigating" {
				foundTransition = true
			}
		}
	}
	if !foundTransition {
		t.Fatalf("audit trail missing created->investigating state_transition: %+v", events)
	}

	// 4. Non-created state (awaiting_approval) -> 409 invalid_state and no extra job.
	if _, err := projSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: p1.ID,
		From:      []project.State{project.StateInvestigating},
		To:        project.StateAwaitingApproval,
		Actor:     project.SystemActor,
	}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+p1.ID.String()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"invalid_state"`) {
		t.Fatalf("awaiting_approval investigate = %d %s, want 409 invalid_state", rec.Code, rec.Body.String())
	}
}
