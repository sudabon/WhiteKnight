package project

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/db"
)

// Handler exposes the project lifecycle HTTP endpoints under /api/v1.
type Handler struct {
	svc    *Service
	intake Intake
}

// NewHandler creates a Handler for svc. If intake is nil, MetadataOnlyIntake is used.
func NewHandler(svc *Service, intake Intake) *Handler {
	if intake == nil {
		intake = MetadataOnlyIntake{}
	}
	return &Handler{
		svc:    svc,
		intake: intake,
	}
}

// RegisterRoutes mounts the project endpoints onto the /api/v1 Echo group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.POST("/projects", h.Create)
	g.GET("/projects", h.List)
	g.GET("/projects/:id", h.Get)
	g.POST("/projects/:id/cancel", h.Cancel)
}

// Create handles POST /api/v1/projects.
func (h *Handler) Create(c echo.Context) (resultErr error) {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}
	if lifecycle, ok := h.intake.(interface {
		BindRequest(http.ResponseWriter, *http.Request) (*http.Request, func(error) error)
	}); ok {
		req, finish := lifecycle.BindRequest(c.Response().Writer, c.Request())
		c.SetRequest(req)
		ctx = req.Context()
		resultErr = apierr.Internal()
		defer func() { resultErr = finish(resultErr) }()
	}

	// Step 1: Receive multipart stream outside any DB transaction.
	upload, err := h.intake.Receive(ctx, c.Request())
	if err != nil {
		return err
	}
	prepared := false
	defer func() {
		if !prepared {
			upload.Discard()
		}
	}()

	// Step 2: Validate metadata part; discard upload on error.
	metaVals := upload.Fields()["metadata"]
	if len(metaVals) == 0 {
		return apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "is required"},
		)
	}
	if len(metaVals) > 1 {
		return apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "must be provided only once"},
		)
	}
	meta, err := ParseMetadata([]byte(metaVals[0]))
	if err != nil {
		return err
	}

	// Step 3: Prepare uploaded artifacts (extraction/validation) outside any DB transaction.
	staged, err := h.intake.Prepare(ctx, upload)
	if err != nil {
		return err
	}
	prepared = true

	// Step 4: Persist project, initial transition, hooks, and staged.Commit in one DB transaction.
	committed := false
	defer func() {
		if !committed {
			staged.Abort(context.WithoutCancel(ctx))
		}
	}()
	var created *Project
	err = db.WithTx(ctx, h.svc.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var createErr error
		created, createErr = h.svc.CreateTx(txCtx, tx, meta, operatorID, staged.Commit)
		return createErr
	})
	if err != nil {
		return err
	}
	committed = true

	// Step 5: Clean up staging after commit and respond 201 with Location header.
	staged.Finalize()
	c.Response().Header().Set("Location", "/api/v1/projects/"+created.ID.String())
	return c.JSON(http.StatusCreated, created)
}

// Get handles GET /api/v1/projects/{id}.
func (h *Handler) Get(c echo.Context) error {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	p, err := h.svc.Get(c.Request().Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return apierr.NotFound("project not found")
		}
		return err
	}

	return c.JSON(http.StatusOK, p)
}

// List handles GET /api/v1/projects.
func (h *Handler) List(c echo.Context) error {
	var (
		params  ListParams
		details []apierr.Detail
	)

	if rawState := c.QueryParam("state"); rawState != "" {
		st := State(rawState)
		if !IsValidState(st) {
			details = append(details, apierr.Detail{Field: "state", Reason: "must be a valid project state"})
		} else {
			params.State = &st
		}
	}

	params.Limit = DefaultListLimit
	if rawLimit := c.QueryParam("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > MaxListLimit {
			details = append(details, apierr.Detail{
				Field:  "limit",
				Reason: fmt.Sprintf("must be an integer between 1 and %d", MaxListLimit),
			})
		} else {
			params.Limit = n
		}
	}

	if rawCursor := c.QueryParam("cursor"); rawCursor != "" {
		if _, _, err := DecodeCursor(rawCursor); err != nil {
			details = append(details, apierr.Detail{Field: "cursor", Reason: "invalid cursor"})
		} else {
			params.Cursor = rawCursor
		}
	}

	if len(details) > 0 {
		return apierr.InvalidRequest("invalid query parameters", details...)
	}

	result, err := h.svc.List(c.Request().Context(), params)
	if err != nil {
		if errors.Is(err, ErrInvalidCursor) {
			return apierr.InvalidRequest("invalid query parameters", apierr.Detail{Field: "cursor", Reason: "invalid cursor"})
		}
		return err
	}

	return c.JSON(http.StatusOK, result)
}

// Cancel handles POST /api/v1/projects/{id}/cancel.
func (h *Handler) Cancel(c echo.Context) error {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}

	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	updated, err := h.svc.Cancel(ctx, id, operatorID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return apierr.NotFound("project not found")
		}
		var invErr *ErrInvalidState
		if errors.As(err, &invErr) {
			return apierr.InvalidState(fmt.Sprintf("cannot cancel project in current state %q", invErr.Current))
		}
		return err
	}

	return c.JSON(http.StatusOK, updated)
}
