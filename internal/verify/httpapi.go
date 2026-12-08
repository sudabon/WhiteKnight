package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/project"
)

// Handler exposes:
//   - POST /api/v1/projects/:id/verify
//   - GET  /api/v1/projects/:id/findings
//   - GET  /api/v1/projects/:id/findings/:finding_id
type Handler struct {
	pool     *pgxpool.Pool
	projects *project.Service
	runner   *jobs.Runner
	repo     *Repository
	now      func() time.Time
}

// NewHandler creates a verification HTTP Handler.
func NewHandler(pool *pgxpool.Pool, projects *project.Service, runner *jobs.Runner, repo *Repository) *Handler {
	return &Handler{
		pool:     pool,
		projects: projects,
		runner:   runner,
		repo:     repo,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// RegisterRoutes mounts the verification endpoints onto the authenticated /api/v1 group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.POST("/projects/:id/verify", h.StartVerify)
	g.GET("/projects/:id/findings", h.ListFindings)
	g.GET("/projects/:id/findings/:finding_id", h.GetFinding)
}

type startVerifyResponse struct {
	ProjectID      string `json:"project_id"`
	State          string `json:"state"`
	RunID          string `json:"run_id"`
	CandidateCount int    `json:"candidate_count"`
}

var (
	errNoApprovedCandidates  = errors.New("verify: no approved candidates")
	errPlanIntegrityMismatch = errors.New("verify: plan integrity mismatch")
)

// StartVerify handles POST /api/v1/projects/:id/verify.
// Any request body is ignored.
func (h *Handler) StartVerify(c echo.Context) error {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	var (
		runID          uuid.UUID
		candidateCount int
	)

	err = db.WithTx(ctx, h.pool, func(txCtx context.Context, tx pgx.Tx) error {
		// 1. Lock project row & transition awaiting_approval -> verifying.
		if _, txErr := h.projects.TransitionTx(txCtx, tx, project.TransitionRequest{
			ProjectID: projectID,
			From:      []project.State{project.StateAwaitingApproval},
			To:        project.StateVerifying,
			Actor:     operatorID,
		}); txErr != nil {
			return txErr
		}

		// 2. Load and verify approved plans under the same project row lock.
		approvedPlans, apErr := approval.ApprovedPlans(txCtx, tx, projectID)
		if apErr != nil {
			var integrityErr *approval.PlanIntegrityError
			if errors.As(apErr, &integrityErr) {
				return errPlanIntegrityMismatch
			}
			return apErr
		}
		if len(approvedPlans) == 0 {
			return errNoApprovedCandidates
		}

		// Order candidates deterministically by candidate_id ascending.
		slices.SortFunc(approvedPlans, func(a, b approval.ApprovedPlan) int {
			return cmp.Compare(a.Candidate.ID, b.Candidate.ID)
		})

		// 3. Snapshot verification run and items.
		runID = uuid.New()
		now := h.now().UTC()
		items := make([]Item, 0, len(approvedPlans))
		for i, ap := range approvedPlans {
			items = append(items, Item{
				RunID:            runID,
				CandidateID:      ap.Candidate.ID,
				Ord:              i,
				Class:            ap.Candidate.Class,
				ApprovedPlanHash: ap.PlanHash,
				Status:           ItemStatusPending,
			})
		}
		if createErr := h.repo.CreateRunTx(txCtx, tx, Run{
			ID:        runID,
			ProjectID: projectID,
			StartedBy: operatorID,
			StartedAt: now,
		}, items); createErr != nil {
			return createErr
		}

		// 4. Enqueue async verify job in the same transaction.
		if _, enqErr := h.runner.Enqueue(txCtx, tx, projectID, JobKindVerify, verifyJobPayload{RunID: runID}); enqErr != nil {
			return enqErr
		}

		candidateCount = len(items)
		return nil
	})
	if err != nil {
		if errors.Is(err, project.ErrNotFound) {
			return apierr.NotFound("project not found")
		}
		var invErr *project.ErrInvalidState
		if errors.As(err, &invErr) {
			return apierr.InvalidState(fmt.Sprintf("cannot start verification from current state %q", invErr.Current))
		}
		if errors.Is(err, errNoApprovedCandidates) {
			return apierr.New(http.StatusConflict, CodeNoApprovedCandidates, "at least one approved candidate is required to start verification")
		}
		if errors.Is(err, errPlanIntegrityMismatch) {
			return apierr.New(http.StatusConflict, CodePlanIntegrityMismatch, "one or more approved plans failed integrity verification")
		}
		return err
	}

	return c.JSON(http.StatusAccepted, startVerifyResponse{
		ProjectID:      projectID.String(),
		State:          string(project.StateVerifying),
		RunID:          runID.String(),
		CandidateCount: candidateCount,
	})
}

type findingsListResponse struct {
	ProjectID string        `json:"project_id"`
	State     string        `json:"state"`
	Progress  Progress      `json:"progress"`
	Summary   *Summary      `json:"summary"`
	Findings  []FindingView `json:"findings"`
}

// ListFindings handles GET /api/v1/projects/:id/findings.
// Precedence: 404 (project) -> 409 (state) -> 422 (verdict query).
func (h *Handler) ListFindings(c echo.Context) error {
	ctx := c.Request().Context()
	if _, ok := auth.OperatorID(ctx); !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	proj, err := h.projects.Get(ctx, projectID)
	if err != nil {
		if errors.Is(err, project.ErrNotFound) {
			return apierr.NotFound("project not found")
		}
		return err
	}

	switch proj.State {
	case project.StateVerifying, project.StateReporting, project.StateDone:
	default:
		return apierr.InvalidState(fmt.Sprintf("findings are not available while project is in state %q", proj.State))
	}

	verdicts, err := parseVerdictQuery(c.QueryParam("verdict"))
	if err != nil {
		return err
	}

	progress, err := h.repo.Progress(ctx, projectID)
	if err != nil {
		return err
	}

	if proj.State == project.StateVerifying {
		return c.JSON(http.StatusOK, findingsListResponse{
			ProjectID: projectID.String(),
			State:     string(proj.State),
			Progress:  progress,
			Summary:   nil,
			Findings:  nil,
		})
	}

	summary, err := h.repo.Summary(ctx, projectID)
	if err != nil {
		return err
	}
	findings, err := h.repo.ListFindings(ctx, projectID, verdicts)
	if err != nil {
		return err
	}

	return c.JSON(http.StatusOK, findingsListResponse{
		ProjectID: projectID.String(),
		State:     string(proj.State),
		Progress:  progress,
		Summary:   &summary,
		Findings:  findings,
	})
}

// GetFinding handles GET /api/v1/projects/:id/findings/:finding_id.
// Precedence: 404 (project) -> 409 (state; reporting/done only) -> 404 (finding).
func (h *Handler) GetFinding(c echo.Context) error {
	ctx := c.Request().Context()
	if _, ok := auth.OperatorID(ctx); !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	proj, err := h.projects.Get(ctx, projectID)
	if err != nil {
		if errors.Is(err, project.ErrNotFound) {
			return apierr.NotFound("project not found")
		}
		return err
	}

	if proj.State != project.StateReporting && proj.State != project.StateDone {
		return apierr.InvalidState(fmt.Sprintf("finding details are not available while project is in state %q", proj.State))
	}

	findingID, err := uuid.Parse(c.Param("finding_id"))
	if err != nil {
		return apierr.NotFound("finding not found")
	}

	detail, err := h.repo.GetFindingDetail(ctx, projectID, findingID)
	if err != nil {
		if errors.Is(err, ErrFindingNotFound) {
			return apierr.NotFound("finding not found")
		}
		return err
	}

	return c.JSON(http.StatusOK, detail)
}

func parseVerdictQuery(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(p)
		switch v {
		case "vulnerable", "not_vulnerable", "inconclusive":
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		default:
			return nil, apierr.InvalidRequest(
				"invalid query parameters",
				apierr.Detail{Field: "verdict", Reason: "must be a comma-separated list of vulnerable, not_vulnerable, inconclusive"},
			)
		}
	}
	return out, nil
}
