package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/project"
)

const maxReportRequestBytes = 4 << 10 // 4 KiB

// Handler exposes:
//   - POST /api/v1/projects/:id/report
//   - GET  /api/v1/projects/:id/report/:format
type Handler struct {
	svc *Service
}

// NewHandler constructs a report HTTP Handler.
func NewHandler(svc *Service) *Handler {
	return &Handler{svc: svc}
}

// RegisterRoutes mounts report endpoints onto the authenticated /api/v1 group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.POST("/projects/:id/report", h.Generate)
	g.GET("/projects/:id/report/:format", h.Get)
}

// Generate handles POST /api/v1/projects/:id/report.
func (h *Handler) Generate(c echo.Context) error {
	ctx := c.Request().Context()
	operatorID, ok := auth.OperatorID(ctx)
	if !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	formats, apiErr := parseGenerateRequest(c.Request())
	if apiErr != nil {
		return apiErr
	}

	res, err := h.svc.Generate(ctx, projectID, operatorID, formats)
	if err != nil {
		return mapServiceError(err)
	}
	return c.JSON(http.StatusCreated, res)
}

// Get handles GET /api/v1/projects/:id/report/:format.
func (h *Handler) Get(c echo.Context) error {
	ctx := c.Request().Context()
	if _, ok := auth.OperatorID(ctx); !ok {
		return apierr.Unauthorized("authentication required")
	}

	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}

	format := Format(c.Param("format"))
	if !format.Valid() {
		return apierr.NotFound("report format not found")
	}

	art, err := h.svc.GetLatest(ctx, projectID, format)
	if err != nil {
		return mapServiceError(err)
	}

	hdr := c.Response().Header()
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", format.Filename(projectID.String(), art.Generation)))
	if format == FormatHTML {
		hdr.Set("Content-Security-Policy", HTMLHeaderCSP())
	}
	return c.Blob(http.StatusOK, format.ContentType(), art.Content)
}

func parseGenerateRequest(req *http.Request) ([]Format, *apierr.Error) {
	if req.Body == nil {
		return AllFormats(), nil
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxReportRequestBytes+1))
	if err != nil {
		return nil, apierr.InvalidRequest("failed to read request body", apierr.Detail{
			Field:  "body",
			Reason: "unreadable request body",
		})
	}
	if len(raw) > maxReportRequestBytes {
		return nil, apierr.InvalidRequest("request body exceeds 4096 bytes", apierr.Detail{
			Field:  "body",
			Reason: "exceeds 4096 bytes",
		})
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return AllFormats(), nil
	}

	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		mediaType, _, parseErr := mime.ParseMediaType(ct)
		if parseErr != nil || mediaType != "application/json" {
			return nil, apierr.InvalidRequest("Content-Type must be application/json", apierr.Detail{
				Field:  "Content-Type",
				Reason: "expected application/json",
			})
		}
	}

	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, apierr.InvalidRequest("request body must be a JSON object", apierr.Detail{
			Field:  "body",
			Reason: "must be a valid JSON object",
		})
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, apierr.InvalidRequest("unexpected trailing JSON data", apierr.Detail{
			Field:  "body",
			Reason: "trailing content after JSON object",
		})
	}

	var details []apierr.Detail
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if k != "formats" {
			details = append(details, apierr.Detail{
				Field:  k,
				Reason: "unknown field",
			})
		}
	}

	rawFormats, hasFormats := obj["formats"]
	if !hasFormats {
		if len(details) > 0 {
			return nil, apierr.InvalidRequest("invalid report request", details...)
		}
		return AllFormats(), nil
	}

	var list []string
	if err := json.Unmarshal(rawFormats, &list); err != nil || list == nil {
		details = append(details, apierr.Detail{
			Field:  "formats",
			Reason: "must be a non-empty array of format strings",
		})
		return nil, apierr.InvalidRequest("invalid report request", details...)
	}

	if len(list) == 0 {
		details = append(details, apierr.Detail{
			Field:  "formats",
			Reason: "must contain at least one format",
		})
		return nil, apierr.InvalidRequest("invalid report request", details...)
	}

	seen := make(map[Format]struct{}, len(list))
	formats := make([]Format, 0, len(list))
	for _, item := range list {
		f := Format(item)
		if !f.Valid() {
			details = append(details, apierr.Detail{
				Field:  "formats",
				Reason: fmt.Sprintf("unsupported format %q", item),
			})
			continue
		}
		if _, dup := seen[f]; dup {
			details = append(details, apierr.Detail{
				Field:  "formats",
				Reason: fmt.Sprintf("duplicate format %q", item),
			})
			continue
		}
		seen[f] = struct{}{}
		formats = append(formats, f)
	}

	if len(details) > 0 {
		return nil, apierr.InvalidRequest("invalid report request", details...)
	}
	return formats, nil
}

func mapServiceError(err error) error {
	if errors.Is(err, project.ErrNotFound) || errors.Is(err, ErrReportNotFound) {
		return apierr.NotFound("resource not found")
	}
	var invState *ErrInvalidState
	if errors.As(err, &invState) {
		return apierr.InvalidState(invState.Error())
	}
	if errors.Is(err, ErrReportInProgress) {
		return apierr.ReportInProgress("report generation is already in progress for this project")
	}
	return err
}
