package investigation

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/project"
)

// Handler exposes POST /api/v1/projects/{id}/investigate.
type Handler struct {
	pool     *pgxpool.Pool
	projects *project.Service
	runner   *jobs.Runner
}

// NewHandler creates an investigation HTTP Handler.
func NewHandler(pool *pgxpool.Pool, projects *project.Service, runner *jobs.Runner) *Handler {
	return &Handler{
		pool:     pool,
		projects: projects,
		runner:   runner,
	}
}

// RegisterRoutes mounts the investigation endpoint onto the /api/v1 Echo group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.POST("/projects/:id/investigate", h.Investigate)
}

type investigateResponse struct {
	ProjectID string `json:"project_id"`
	State     string `json:"state"`
}

// Investigate handles POST /api/v1/projects/{id}/investigate.
// It transitions a created project to investigating and enqueues an async
// investigation job in the same database transaction. Any request body is ignored.
func (h *Handler) Investigate(c echo.Context) error {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	err = db.WithTx(ctx, h.pool, func(txCtx context.Context, tx pgx.Tx) error {
		if _, txErr := h.projects.TransitionTx(txCtx, tx, project.TransitionRequest{
			ProjectID: projectID,
			From:      []project.State{project.StateCreated},
			To:        project.StateInvestigating,
			Actor:     operatorID,
		}); txErr != nil {
			return txErr
		}
		_, txErr := h.runner.Enqueue(txCtx, tx, projectID, JobKindInvestigate, nil)
		return txErr
	})
	if err != nil {
		if errors.Is(err, project.ErrNotFound) {
			return apierr.NotFound("project not found")
		}
		var invErr *project.ErrInvalidState
		if errors.As(err, &invErr) {
			return apierr.InvalidState(fmt.Sprintf("cannot start investigation from current state %q", invErr.Current))
		}
		return err
	}

	return c.JSON(http.StatusAccepted, investigateResponse{
		ProjectID: projectID.String(),
		State:     string(project.StateInvestigating),
	})
}
