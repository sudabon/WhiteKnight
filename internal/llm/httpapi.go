package llm

import (
	"net/http"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
)

// UsageHandler serves GET /projects/{id}/llm-usage: per-stage token totals and
// cost forecasts for every pricing entry. It is read-only.
type UsageHandler struct {
	repo    *UsageRepo
	pricing Pricing
	enabled bool
	model   string
}

// NewUsageHandler reports usage from repo, priced with pricing, and the
// current LLM setting from cfg (the model is empty while the LLM is disabled).
func NewUsageHandler(repo *UsageRepo, cfg Config, pricing Pricing) *UsageHandler {
	h := &UsageHandler{repo: repo, pricing: pricing, enabled: cfg.Enabled}
	if cfg.Enabled {
		h.model = cfg.Model
	}
	return h
}

// RegisterRoutes mounts the endpoint on the authenticated /api/v1 group.
func (h *UsageHandler) RegisterRoutes(g *echo.Group) {
	g.GET("/projects/:id/llm-usage", h.Get)
}

type usageResponse struct {
	ProjectID     string         `json:"project_id"`
	LLMEnabled    bool           `json:"llm_enabled"`
	Model         string         `json:"model"`
	Totals        UsageCounts    `json:"totals"`
	ByStage       []StageUsage   `json:"by_stage"`
	HasEstimated  bool           `json:"has_estimated"`
	CostForecasts []CostForecast `json:"cost_forecasts"`
}

// Get handles GET /api/v1/projects/{id}/llm-usage for a project in any state.
func (h *UsageHandler) Get(c echo.Context) error {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}
	ctx := c.Request().Context()
	exists, err := h.repo.ProjectExists(ctx, projectID)
	if err != nil {
		return err
	}
	if !exists {
		return apierr.NotFound("project not found")
	}
	summary, err := h.repo.Summarize(ctx, projectID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, usageResponse{
		ProjectID:     projectID.String(),
		LLMEnabled:    h.enabled,
		Model:         h.model,
		Totals:        summary.Totals,
		ByStage:       summary.ByStage,
		HasEstimated:  summary.HasEstimated(),
		CostForecasts: Forecast(h.pricing, summary),
	})
}
