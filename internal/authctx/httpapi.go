package authctx

import (
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/project"
)

// Handler exposes the authentication context HTTP endpoints under /api/v1.
type Handler struct {
	svc *Service
}

// NewHandler constructs a Handler backed by svc.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterRoutes mounts the auth-context endpoints onto the /api/v1 Echo group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.POST("/projects/:id/auth-contexts", h.Register)
	g.GET("/projects/:id/auth-contexts", h.List)
	g.DELETE("/projects/:id/auth-contexts/:name", h.Delete)
}

type contextResponse struct {
	Name              string              `json:"name"`
	Kind              Kind                `json:"kind"`
	Secret            string              `json:"secret"`
	HeaderName        string              `json:"header_name,omitempty"`
	CookieName        string              `json:"cookie_name,omitempty"`
	CredentialHeaders []string            `json:"credential_headers"`
	CredentialPreview []HeaderPreview     `json:"credential_preview"`
	KnownObjectIDs    map[string][]string `json:"known_object_ids"`
	CreatedBy         string              `json:"created_by"`
	CreatedAt         project.Timestamp   `json:"created_at"`
}

type listResponse struct {
	AuthContexts []contextResponse `json:"auth_contexts"`
}

func toContextResponse(c Context) contextResponse {
	return contextResponse{
		Name:              c.Name,
		Kind:              c.Kind,
		Secret:            MaskedSecret,
		HeaderName:        c.HeaderName,
		CookieName:        c.CookieName,
		CredentialHeaders: CredentialHeaders(c.Kind, c.HeaderName),
		CredentialPreview: Preview(c.Kind, c.Name, c.HeaderName, c.CookieName),
		KnownObjectIDs:    cloneKnownObjectIDs(c.KnownObjectIDs),
		CreatedBy:         c.CreatedBy,
		CreatedAt:         c.CreatedAt,
	}
}

// Register handles POST /api/v1/projects/:id/auth-contexts.
func (h *Handler) Register(c echo.Context) error {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	// Step 1 (design D4): Read up to 64 KiB and parse/validate without returning
	// immediately so project existence (404) and state (409) take precedence over 422.
	var (
		parsed   RegisterInput
		parseErr error
	)
	limited := http.MaxBytesReader(c.Response().Writer, c.Request().Body, MaxRequestBytes)
	raw, readErr := io.ReadAll(limited)
	if readErr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(readErr, &maxErr) {
			parseErr = apierr.InvalidRequest(
				"invalid auth context request",
				apierr.Detail{Field: "body", Reason: "must not exceed 65536 bytes"},
			)
		} else {
			parseErr = apierr.InvalidRequest(
				"invalid auth context request",
				apierr.Detail{Field: "body", Reason: "failed to read request body"},
			)
		}
	} else {
		parsed, parseErr = ParseRegisterRequest(raw)
	}

	created, err := h.svc.RegisterParsed(ctx, projectID, operatorID, parsed, parseErr)
	if err != nil {
		return mapServiceError(err)
	}
	return c.JSON(http.StatusCreated, toContextResponse(created))
}

// List handles GET /api/v1/projects/:id/auth-contexts.
func (h *Handler) List(c echo.Context) error {
	ctx := c.Request().Context()
	if _, ok := auth.OperatorID(ctx); !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	items, err := h.svc.List(ctx, projectID)
	if err != nil {
		return mapServiceError(err)
	}

	out := make([]contextResponse, 0, len(items))
	for _, item := range items {
		out = append(out, toContextResponse(item))
	}
	return c.JSON(http.StatusOK, listResponse{AuthContexts: out})
}

// Delete handles DELETE /api/v1/projects/:id/auth-contexts/:name.
func (h *Handler) Delete(c echo.Context) error {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	name := c.Param("name")
	if err := h.svc.Delete(ctx, projectID, operatorID, name); err != nil {
		return mapServiceError(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func mapServiceError(err error) error {
	if errors.Is(err, ErrProjectNotFound) {
		return apierr.NotFound("project not found")
	}
	if errors.Is(err, ErrNotFound) {
		return apierr.NotFound("auth context not found")
	}
	var invErr *ErrInvalidState
	if errors.As(err, &invErr) {
		return apierr.InvalidState(invErr.Error())
	}
	if errors.Is(err, ErrAlreadyExists) {
		return apierr.AlreadyExists("auth context already exists")
	}
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return ae
	}
	return err
}
