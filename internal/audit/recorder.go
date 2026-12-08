package audit

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/mask"
)

// ErrRecordFailed is satisfied by every error returned by the Recorder. Callers
// must abort the operation being audited (fail closed) when they see it.
var ErrRecordFailed = errors.New("audit: record failed")

// Recorder records typed audit events synchronously, inside the caller's
// transaction when given a pgx.Tx. Details are masked before encryption.
type Recorder struct {
	store        *Store
	masker       *mask.Masker
	now          func() time.Time
	maxBodyBytes int64
	logger       *slog.Logger
}

// RecorderOption customizes a Recorder.
type RecorderOption func(*Recorder)

// WithClock overrides the clock used for occurred_at.
func WithClock(now func() time.Time) RecorderOption {
	return func(r *Recorder) {
		if now != nil {
			r.now = now
		}
	}
}

// WithMaxBodyBytes caps the stored size of each (decoded) body.
func WithMaxBodyBytes(n int64) RecorderOption {
	return func(r *Recorder) {
		if n > 0 {
			r.maxBodyBytes = n
		}
	}
}

// WithLogger sets the logger used for record failures.
func WithLogger(logger *slog.Logger) RecorderOption {
	return func(r *Recorder) {
		if logger != nil {
			r.logger = logger
		}
	}
}

// NewRecorder returns a Recorder that writes through store and masks with masker.
func NewRecorder(store *Store, masker *mask.Masker, opts ...RecorderOption) *Recorder {
	r := &Recorder{
		store:        store,
		masker:       masker,
		now:          func() time.Time { return time.Now().UTC() },
		maxBodyBytes: config.DefaultAuditMaxBodyBytes,
		logger:       slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Masker returns the masker the Recorder applies before persisting.
func (r *Recorder) Masker() *mask.Masker {
	return r.masker
}

type builder func(pm *mask.ProjectMasker) (summary, detail map[string]any)

// record validates, masks, encrypts, and inserts one event. Every error wraps ErrRecordFailed.
func (r *Recorder) record(ctx context.Context, q DBTX, projectID uuid.UUID, typ EventType, actor Actor, occurredAt time.Time, validationErr error, build builder) (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.Nil, r.fail(typ, projectID, uuid.Nil, "id_generation", err)
	}
	if validationErr != nil {
		return uuid.Nil, r.fail(typ, projectID, id, "validation", validationErr)
	}
	if verr := actor.Validate(); verr != nil {
		return uuid.Nil, r.fail(typ, projectID, id, "validation", verr)
	}
	if q == nil {
		return uuid.Nil, r.fail(typ, projectID, id, "persistence", errors.New("audit: nil database handle"))
	}
	pm, err := r.masker.ForProject(ctx, projectID)
	if err != nil {
		if typ != TypeStateTransition {
			return uuid.Nil, r.fail(typ, projectID, id, "masking", err)
		}
		// State transitions carry only state names and domain failure codes;
		// allow transitioning to failed (e.g. credentials_unavailable) or
		// cancelled even when stored project secrets cannot be decrypted.
		pm = mask.WithSecrets(nil)
	}
	summary, detail := build(pm)
	if occurredAt.IsZero() {
		occurredAt = r.now()
	}
	ev := Event{
		ID:         id,
		ProjectID:  projectID,
		Type:       typ,
		OccurredAt: occurredAt,
		Actor:      actor,
		Summary:    maskMap(pm, summary),
		Detail:     maskMap(pm, detail),
	}
	if err := r.store.Insert(ctx, q, ev); err != nil {
		stage := "persistence"
		if errors.Is(err, ErrInvalidEvent) {
			stage = "validation"
		}
		return uuid.Nil, r.fail(typ, projectID, id, stage, err)
	}
	return id, nil
}

// fail logs only the event identity and failure stage (never values) and wraps err.
func (r *Recorder) fail(typ EventType, projectID, eventID uuid.UUID, stage string, err error) error {
	r.logger.Warn("audit_record_failed",
		"event_type", string(typ),
		"project_id", projectID.String(),
		"event_id", eventID.String(),
		"stage", stage,
	)
	return fmt.Errorf("%w: %w", ErrRecordFailed, err)
}

// RecordScopeDecision records a scope_decision event and returns its ID.
func (r *Recorder) RecordScopeDecision(ctx context.Context, q DBTX, in ScopeDecisionInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeScopeDecision, in.Actor, time.Time{}, in.validate(), func(pm *mask.ProjectMasker) (map[string]any, map[string]any) {
		decision := "denied"
		var reason any
		if in.Allowed {
			decision = "allowed"
		} else {
			reason = in.Reason
		}
		summary := map[string]any{
			"decision": decision,
			"reason":   reason,
			"method":   in.Method,
			"host":     in.Host,
			"hop":      in.Hop,
			"attempt":  in.Attempt,
		}
		if in.CandidateID != "" {
			summary["candidate_id"] = in.CandidateID
		}
		matched := make([]any, 0, len(in.MatchedCIDRs))
		for _, m := range in.MatchedCIDRs {
			matched = append(matched, map[string]any{"ip": m.IP, "cidr": m.CIDR})
		}
		detail := map[string]any{
			"url":                    pm.URL(in.URL),
			"resolved_ips":           nonNilStrings(in.ResolvedIPs),
			"pinned_ips":             nonNilStrings(in.PinnedIPs),
			"matched_entry":          in.MatchedEntry,
			"matched_internal_cidrs": matched,
		}
		if in.CandidateID != "" {
			detail["candidate_id"] = in.CandidateID
		}
		if in.AuthCtx != "" {
			detail["auth_ctx"] = in.AuthCtx
		}
		return summary, detail
	})
}

// RecordExchange records an http_exchange event (one send attempt) and returns its ID.
func (r *Recorder) RecordExchange(ctx context.Context, q DBTX, in ExchangeInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeHTTPExchange, in.Actor, time.Time{}, in.validate(), func(pm *mask.ProjectMasker) (map[string]any, map[string]any) {
		var status, errKind any
		if in.Response != nil {
			status = in.Response.Status
		}
		if in.ErrorKind != "" {
			errKind = in.ErrorKind
		}
		host := ""
		if u, err := url.Parse(in.Request.URL); err == nil {
			host = u.Hostname()
		}
		summary := map[string]any{
			"method":            in.Request.Method,
			"host":              host,
			"status":            status,
			"error":             errKind,
			"attempt":           in.Attempt,
			"hop":               in.Hop,
			"duration_ms":       in.Duration.Milliseconds(),
			"scope_decision_id": in.ScopeDecisionID.String(),
		}
		request := map[string]any{
			"method":  in.Request.Method,
			"url":     pm.URL(in.Request.URL),
			"headers": headerMap(pm.Header(in.Request.Header)),
		}
		r.addBody(pm, request, in.Request.Header, in.Request.Body, in.Request.BodyTruncated)
		var response any
		if in.Response != nil {
			resp := map[string]any{
				"status":  in.Response.Status,
				"headers": headerMap(pm.Header(in.Response.Header)),
			}
			r.addBody(pm, resp, in.Response.Header, in.Response.Body, in.Response.BodyTruncated)
			response = resp
		}
		detail := map[string]any{
			"request":  request,
			"response": response,
		}
		return summary, detail
	})
}

// RecordApproval records an approval event (granted or invalidated) and returns its ID.
func (r *Recorder) RecordApproval(ctx context.Context, q DBTX, in ApprovalInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeApproval, in.Actor, time.Time{}, in.validate(), func(*mask.ProjectMasker) (map[string]any, map[string]any) {
		ids := make([]string, 0, len(in.Candidates))
		candidates := make([]any, 0, len(in.Candidates))
		for _, c := range in.Candidates {
			ids = append(ids, c.ID)
			entry := map[string]any{
				"id":                    c.ID,
				"plan_hash":             c.PlanHash,
				"destructive":           c.Destructive,
				"destructive_confirmed": c.DestructiveConfirmed,
			}
			if c.Via != "" {
				entry["via"] = c.Via
			}
			if in.Operation == ApprovalInvalidated {
				entry["previous_plan_hash"] = c.PlanHash
				if c.NewPlanHash != nil {
					entry["new_plan_hash"] = *c.NewPlanHash
				} else {
					entry["new_plan_hash"] = nil
				}
			}
			candidates = append(candidates, entry)
		}
		summary := map[string]any{
			"operation":     string(in.Operation),
			"candidate_ids": ids,
			"classes":       nonNilStrings(in.Classes),
		}
		detail := map[string]any{
			"operation":  string(in.Operation),
			"candidates": candidates,
			"classes":    nonNilStrings(in.Classes),
			"reason":     in.Reason,
		}
		if len(in.RequestedCandidateIDs) > 0 || len(in.Classes) > 0 {
			detail["requested"] = map[string]any{
				"candidates": nonNilStrings(in.RequestedCandidateIDs),
				"classes":    nonNilStrings(in.Classes),
			}
		}
		if in.Trigger != nil {
			detail["trigger"] = map[string]any{
				"auth_context": in.Trigger.AuthContext,
				"operation":    in.Trigger.Operation,
			}
		}
		return summary, detail
	})
}

// RecordAuthContextChange records an auth_context_change event and returns its ID.
func (r *Recorder) RecordAuthContextChange(ctx context.Context, q DBTX, in AuthContextChangeInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeAuthContextChange, in.Actor, time.Time{}, in.validate(), func(*mask.ProjectMasker) (map[string]any, map[string]any) {
		fields := map[string]any{
			"operation":    string(in.Operation),
			"context_name": in.ContextName,
			"context_kind": in.ContextKind,
		}
		detail := make(map[string]any, len(fields))
		for k, v := range fields {
			detail[k] = v
		}
		return fields, detail
	})
}

// RecordToolStarted records the tool_invocation "started" event. The tool must
// not be started unless this returns nil.
func (r *Recorder) RecordToolStarted(ctx context.Context, q DBTX, in ToolStartedInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeToolInvocation, in.Actor, time.Time{}, in.validate(), func(*mask.ProjectMasker) (map[string]any, map[string]any) {
		summary := map[string]any{
			"phase":         "started",
			"invocation_id": in.InvocationID,
			"tool":          in.Tool,
		}
		detail := map[string]any{
			"phase":         "started",
			"invocation_id": in.InvocationID,
			"tool":          in.Tool,
			"args":          nonNilStrings(in.Args),
			"work_dir":      in.WorkDir,
			"attributes":    copyAttributes(in.Attributes),
		}
		return summary, detail
	})
}

// RecordToolFinished records the tool_invocation "finished" event.
func (r *Recorder) RecordToolFinished(ctx context.Context, q DBTX, in ToolFinishedInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeToolInvocation, in.Actor, time.Time{}, in.validate(), func(*mask.ProjectMasker) (map[string]any, map[string]any) {
		summary := map[string]any{
			"phase":         "finished",
			"invocation_id": in.InvocationID,
			"tool":          in.Tool,
			"exit_code":     in.ExitCode,
			"duration_ms":   in.Duration.Milliseconds(),
			"timed_out":     in.TimedOut,
			"killed":        in.Killed,
		}
		detail := map[string]any{
			"phase":         "finished",
			"invocation_id": in.InvocationID,
			"tool":          in.Tool,
			"exit_code":     in.ExitCode,
			"duration_ms":   in.Duration.Milliseconds(),
			"timed_out":     in.TimedOut,
			"killed":        in.Killed,
			"attributes":    copyAttributes(in.Attributes),
		}
		return summary, detail
	})
}

// RecordStateTransition records a state_transition event and returns its ID.
func (r *Recorder) RecordStateTransition(ctx context.Context, q DBTX, in StateTransitionInput) (uuid.UUID, error) {
	return r.record(ctx, q, in.ProjectID, TypeStateTransition, in.Actor, in.OccurredAt, in.validate(), func(*mask.ProjectMasker) (map[string]any, map[string]any) {
		var from, reason any
		if in.From != "" {
			from = in.From
		}
		if in.Reason != "" {
			reason = in.Reason
		}
		summary := map[string]any{
			"from":   from,
			"to":     in.To,
			"reason": reason,
		}
		var failure any
		if in.FailureCode != "" {
			failure = map[string]any{"code": in.FailureCode, "message": in.FailureMessage}
		}
		detail := map[string]any{
			"from":    from,
			"to":      in.To,
			"reason":  reason,
			"failure": failure,
		}
		return summary, detail
	})
}

// addBody stores a masked body. Compressed bodies are decoded first so secrets
// cannot hide inside the compressed form; raw compressed bytes are never stored.
func (r *Recorder) addBody(pm *mask.ProjectMasker, target map[string]any, header http.Header, body []byte, truncated bool) {
	if encoding := contentEncoding(header); encoding != "" && len(body) > 0 {
		decoded, overLimit, err := decodeBody(encoding, body, r.maxBodyBytes)
		target["content_decoded"] = encoding
		if err != nil {
			target["body_decode_error"] = true
		}
		body = decoded
		truncated = truncated || overLimit
	}
	if int64(len(body)) > r.maxBodyBytes {
		body = body[:r.maxBodyBytes]
		truncated = true
	}
	masked := pm.Bytes(body)
	text, encoding := EncodeBody(masked, truncated)
	target["body"] = text
	target["body_encoding"] = encoding
	target["body_truncated"] = truncated
}

func contentEncoding(header http.Header) string {
	v := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	switch v {
	case "gzip", "x-gzip", "deflate":
		return v
	default:
		return ""
	}
}

// decodeBody decompresses body up to limit bytes. On a decode error it returns
// whatever was decoded so far (never the compressed bytes).
func decodeBody(encoding string, body []byte, limit int64) ([]byte, bool, error) {
	var reader io.Reader
	switch encoding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false, err
		}
		defer func() { _ = zr.Close() }()
		reader = zr
	default: // deflate: zlib-wrapped per RFC 9110, raw DEFLATE as a fallback
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer func() { _ = zr.Close() }()
			reader = zr
		} else {
			fr := flate.NewReader(bytes.NewReader(body))
			defer func() { _ = fr.Close() }()
			reader = fr
		}
	}
	decoded, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if int64(len(decoded)) > limit {
		return decoded[:limit], true, nil
	}
	return decoded, false, err
}

// EncodeBody returns the body as UTF-8 text when valid, otherwise base64, with
// the matching body_encoding value. A truncated body that only ends in an
// incomplete UTF-8 sequence is trimmed and kept as text.
func EncodeBody(body []byte, truncated bool) (string, string) {
	if utf8.Valid(body) {
		return string(body), "utf8"
	}
	if truncated {
		for cut := 1; cut <= utf8.UTFMax-1 && cut <= len(body); cut++ {
			if utf8.Valid(body[:len(body)-cut]) {
				return string(body[:len(body)-cut]), "utf8"
			}
		}
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}

func headerMap(h http.Header) map[string]any {
	out := make(map[string]any, len(h))
	for k, v := range h {
		out[k] = nonNilStrings(v)
	}
	return out
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func copyAttributes(attrs map[string]any) map[string]any {
	out := make(map[string]any, len(attrs))
	for k, v := range attrs {
		out[k] = v
	}
	return out
}

// maskMap applies maskTree to every key and value of m.
func maskMap(pm *mask.ProjectMasker, m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[pm.String(k)] = maskTree(pm, v)
	}
	return out
}

// maskTree replaces registered secrets in every string of a summary or detail
// tree. Structured masking (headers, URLs, bodies) happens before this pass.
func maskTree(pm *mask.ProjectMasker, v any) any {
	switch x := v.(type) {
	case string:
		return pm.String(x)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = pm.String(s)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = maskTree(pm, e)
		}
		return out
	case map[string]any:
		return maskMap(pm, x)
	default:
		return v
	}
}
