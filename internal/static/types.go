// Package static performs safe source staging, Semgrep rule validation and
// aggregation, framework route extraction, OpenAPI endpoint matching, handler
// resolution, hotspot DataFlow attribution, and result persistence.
package static

import (
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/model"
)

// Warning codes persisted in investigation_warnings.
const (
	WarnFileTooLarge            = "file_too_large"
	WarnFileAnalysisError       = "file_analysis_error"
	WarnUnsupportedRoutePattern = "unsupported_route_pattern"
	WarnHandlerUnresolved       = "handler_unresolved"
	WarnAmbiguousRoute          = "ambiguous_route"
	WarnEndpointWithoutHandler  = "endpoint_without_handler"
	WarnRouteNotInOpenAPI       = "route_not_in_openapi"
	WarnDataFlowUnattributed    = "dataflow_unattributed"
	WarnCandidateRejected       = "candidate_rejected"
)

// MatchKind identifies how a source route matched an OpenAPI endpoint.
const (
	MatchKindExact  = "exact"
	MatchKindSuffix = "suffix"
)

// AnalysisStatus represents the final status of a static_analysis_runs row.
const (
	RunStatusSucceeded = "succeeded"
	RunStatusFailed    = "failed"
	RunStatusTimeout   = "timeout"
	RunStatusCancelled = "cancelled"
)

// Warning is a non-fatal diagnostic recorded during static analysis or candidate validation.
type Warning struct {
	Code       string         `json:"code"`
	Message    string         `json:"message"`
	File       string         `json:"file,omitempty"`
	Line       int            `json:"line,omitempty"`
	EndpointID string         `json:"endpoint_id,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
}

// Route represents a route registration extracted from source code and its
// optional OpenAPI endpoint mapping and resolved handler range.
type Route struct {
	Framework      string            `json:"framework"`
	Method         string            `json:"method"`
	RawPath        string            `json:"raw_path"`
	NormalizedPath string            `json:"normalized_path"`
	RegFile        string            `json:"reg_file"`
	RegLine        int               `json:"reg_line"`
	HandlerRef     string            `json:"handler_ref,omitempty"`
	HandlerFile    string            `json:"handler_file,omitempty"`
	HandlerLine    int               `json:"handler_line,omitempty"`
	HandlerEndLine int               `json:"handler_end_line,omitempty"`
	EndpointID     string            `json:"endpoint_id,omitempty"`
	MatchKind      string            `json:"match_kind,omitempty"`
	ParamMap       map[string]string `json:"param_map,omitempty"`
}

// AnalysisRun captures execution metadata for a static analysis run.
type AnalysisRun struct {
	ID            uuid.UUID     `json:"id"`
	ProjectID     uuid.UUID     `json:"project_id"`
	ToolVersion   string        `json:"tool_version"`
	RulesDigest   string        `json:"rules_digest"`
	ScannedFiles  int           `json:"scanned_files"`
	ExcludedFiles int           `json:"excluded_files"`
	FindingsCount int           `json:"findings_count"`
	Duration      time.Duration `json:"duration"`
	Status        string        `json:"status"`
}

// Results aggregates all deterministic outputs of static analysis for a project.
type Results struct {
	Model    *model.CanonicalModel `json:"model"`
	Run      AnalysisRun           `json:"run"`
	Routes   []Route               `json:"routes"`
	Warnings []Warning             `json:"warnings"`
}
