package audit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/mask"
)

const (
	// DefaultPageLimit is the default number of events per page.
	DefaultPageLimit = 100
	// MaxPageLimit is the largest accepted page size.
	MaxPageLimit = 500
	// DisplayBodyLimit caps each body shown by the API.
	DisplayBodyLimit = 64 << 10

	occurredAtLayout = "2006-01-02T15:04:05.000Z"
	cursorPrefix     = "seq:"
	decryptionFailed = "decryption_failed"
)

// Handler serves GET /projects/{id}/audit. It registers no update or delete routes.
//
// Events are returned in recording order (seq ascending). Pages over finished
// data never repeat or skip events; while a project is still running, an
// event committed late can appear before a cursor already passed, so re-read
// to pick it up.
type Handler struct {
	store  *Store
	db     DBTX
	masker *mask.Masker
}

// NewHandler returns a Handler that reads through store and re-masks details
// with the project's current secrets before display.
func NewHandler(store *Store, db DBTX, masker *mask.Masker) *Handler {
	return &Handler{store: store, db: db, masker: masker}
}

// RegisterRoutes mounts the read-only audit endpoint on the authenticated /api/v1 group.
func (h *Handler) RegisterRoutes(g *echo.Group) {
	g.GET("/projects/:id/audit", h.List)
}

type eventView struct {
	ID          string          `json:"id"`
	ProjectID   string          `json:"project_id"`
	Type        EventType       `json:"type"`
	OccurredAt  string          `json:"occurred_at"`
	Actor       Actor           `json:"actor"`
	Summary     json.RawMessage `json:"summary"`
	Detail      json.RawMessage `json:"detail"`
	DetailError string          `json:"detail_error,omitempty"`
}

type listResponse struct {
	Events     []eventView `json:"events"`
	NextCursor *string     `json:"next_cursor"`
}

// List handles GET /api/v1/projects/{id}/audit.
func (h *Handler) List(c echo.Context) error {
	projectID, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return apierr.NotFound("project not found")
	}
	filter, err := parseListQuery(c, projectID)
	if err != nil {
		return err
	}

	ctx := c.Request().Context()
	exists, err := h.store.ProjectExists(ctx, h.db, projectID)
	if err != nil {
		return err
	}
	if !exists {
		return apierr.NotFound("project not found")
	}
	pm, err := h.masker.ForProject(ctx, projectID)
	if err != nil {
		return err
	}

	limit := filter.Limit
	filter.Limit = limit + 1
	events, err := h.store.List(ctx, h.db, filter)
	if err != nil {
		return err
	}
	var next *string
	if len(events) > limit {
		events = events[:limit]
		cursor := encodeCursor(events[len(events)-1].Seq)
		next = &cursor
	}

	views := make([]eventView, 0, len(events))
	for _, ev := range events {
		v := eventView{
			ID:         ev.ID.String(),
			ProjectID:  ev.ProjectID.String(),
			Type:       ev.Type,
			OccurredAt: ev.OccurredAt.UTC().Format(occurredAtLayout),
			Actor:      ev.Actor,
		}
		if v.Summary, err = remaskJSON(pm, ev.Summary); err != nil {
			return err
		}
		if ev.DetailErr != nil {
			v.Detail = json.RawMessage("null")
			v.DetailError = decryptionFailed
		} else if v.Detail, err = remaskJSON(pm, ev.Detail); err != nil {
			v.Detail = json.RawMessage("null")
			v.DetailError = decryptionFailed
		}
		views = append(views, v)
	}
	return c.JSON(http.StatusOK, listResponse{Events: views, NextCursor: next})
}

func parseListQuery(c echo.Context, projectID uuid.UUID) (ListFilter, error) {
	f := ListFilter{ProjectID: projectID, Limit: DefaultPageLimit}
	var details []apierr.Detail

	if raw := c.QueryParam("type"); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			t := EventType(strings.TrimSpace(part))
			if !t.Valid() {
				details = append(details, apierr.Detail{Field: "type", Reason: "must be a comma-separated list of defined event types"})
				break
			}
			f.Types = append(f.Types, t)
		}
	}
	parseTime := func(field string) *time.Time {
		raw := c.QueryParam(field)
		if raw == "" {
			return nil
		}
		ts, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			details = append(details, apierr.Detail{Field: field, Reason: "must be an RFC 3339 timestamp"})
			return nil
		}
		return &ts
	}
	f.Since = parseTime("since")
	f.Until = parseTime("until")
	if f.Since != nil && f.Until != nil && !f.Since.Before(*f.Until) {
		details = append(details, apierr.Detail{Field: "until", Reason: "must be later than since"})
	}
	if raw := c.QueryParam("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxPageLimit {
			details = append(details, apierr.Detail{Field: "limit", Reason: fmt.Sprintf("must be an integer between 1 and %d", MaxPageLimit)})
		} else {
			f.Limit = n
		}
	}
	if raw := c.QueryParam("cursor"); raw != "" {
		seq, err := decodeCursor(raw)
		if err != nil {
			details = append(details, apierr.Detail{Field: "cursor", Reason: "invalid cursor"})
		} else {
			f.AfterSeq = seq
		}
	}
	if len(details) > 0 {
		return ListFilter{}, apierr.InvalidRequest("invalid query parameters", details...)
	}
	return f, nil
}

func encodeCursor(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursorPrefix + strconv.FormatInt(seq, 10)))
}

func decodeCursor(token string) (int64, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return 0, err
	}
	digits, ok := strings.CutPrefix(string(raw), cursorPrefix)
	if !ok {
		return 0, errors.New("audit: malformed cursor")
	}
	seq, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || seq < 1 || strconv.FormatInt(seq, 10) != digits {
		return 0, errors.New("audit: malformed cursor")
	}
	return seq, nil
}

// remaskJSON re-applies masking with the current secrets (which may include
// values registered after the event was recorded) and caps bodies for display.
func remaskJSON(pm *mask.ProjectMasker, raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("audit: decode stored json: %w", err)
	}
	out, err := json.Marshal(displayValue(pm, v))
	if err != nil {
		return nil, fmt.Errorf("audit: encode display json: %w", err)
	}
	return out, nil
}

func displayValue(pm *mask.ProjectMasker, v any) any {
	switch x := v.(type) {
	case string:
		return pm.String(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = displayValue(pm, e)
		}
		return out
	case map[string]any:
		if _, ok := x["body_encoding"]; ok {
			if body, ok := x["body"].(string); ok {
				return displayBody(pm, x, body)
			}
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[pm.String(k)] = displayValue(pm, e)
		}
		return out
	default:
		return v
	}
}

// displayBody masks a recorded body in its decoded form and cuts it to DisplayBodyLimit.
func displayBody(pm *mask.ProjectMasker, m map[string]any, body string) map[string]any {
	out := make(map[string]any, len(m))
	for k, e := range m {
		if k != "body" && k != "body_encoding" && k != "body_truncated" {
			out[pm.String(k)] = displayValue(pm, e)
		}
	}
	raw := []byte(body)
	if m["body_encoding"] == "base64" {
		decoded, err := base64.StdEncoding.DecodeString(body)
		if err == nil {
			raw = decoded
		}
	}
	raw = pm.Bytes(raw)
	truncated, _ := m["body_truncated"].(bool)
	if len(raw) > DisplayBodyLimit {
		raw = raw[:DisplayBodyLimit]
		truncated = true
	}
	text, encoding := EncodeBody(raw, truncated)
	out["body"] = text
	out["body_encoding"] = encoding
	out["body_truncated"] = truncated
	return out
}
