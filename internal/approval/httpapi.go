package approval

import (
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
)

// Handler exposes GET /projects/:id/candidates and POST /projects/:id/approvals under /api/v1.
type Handler struct {
	view *ViewBuilder
	svc  *Service
}

// NewHandler constructs a Handler from view and svc.
func NewHandler(view *ViewBuilder, svc *Service) *Handler {
	return &Handler{
		view: view,
		svc:  svc,
	}
}

// RegisterRoutes mounts the candidate list and approval routes on the authenticated /api/v1 group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.GET("/projects/:id/candidates", h.GetCandidates)
	g.POST("/projects/:id/approvals", h.Approve)
}

// GetCandidates handles GET /api/v1/projects/:id/candidates.
func (h *Handler) GetCandidates(c echo.Context) error {
	ctx := c.Request().Context()
	if _, ok := auth.OperatorID(ctx); !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	resp, err := h.view.Build(ctx, projectID)
	if err != nil {
		return mapError(err)
	}
	return c.JSON(http.StatusOK, resp)
}

// Approve handles POST /api/v1/projects/:id/approvals.
func (h *Handler) Approve(c echo.Context) error {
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
		parsed   ApprovalRequest
		parseErr error
	)
	limited := http.MaxBytesReader(c.Response().Writer, c.Request().Body, MaxApprovalRequestBytes)
	raw, readErr := io.ReadAll(limited)
	if readErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(readErr, &maxErr) {
			parseErr = apierr.InvalidRequest(
				"invalid approval request",
				apierr.Detail{Field: "body", Reason: "must not exceed 1048576 bytes"},
			)
		} else {
			parseErr = apierr.InvalidRequest(
				"invalid approval request",
				apierr.Detail{Field: "body", Reason: "failed to read request body"},
			)
		}
	} else {
		parsed, parseErr = ParseApprovalRequest(raw)
	}

	resp, err := h.svc.ApproveParsed(ctx, projectID, operatorID, parsed, parseErr)
	if err != nil {
		return mapError(err)
	}
	return c.JSON(http.StatusOK, resp)
}

func mapError(err error) error {
	if errors.Is(err, ErrProjectNotFound) {
		return apierr.NotFound("project not found")
	}
	var invErr *ErrInvalidState
	if errors.As(err, &invErr) {
		return apierr.InvalidState(invErr.Error())
	}
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return ae
	}
	return err
}
