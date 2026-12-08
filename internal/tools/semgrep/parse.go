package semgrep

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Output is the subset of Semgrep's --json output consumed by WhiteKnight.
type Output struct {
	Version string      `json:"version,omitempty"`
	Results []Result    `json:"results"`
	Errors  []ScanError `json:"errors"`
}

// Result is a single rule match from Semgrep's JSON output.
type Result struct {
	CheckID string      `json:"check_id"`
	Path    string      `json:"path"`
	Start   Position    `json:"start"`
	End     Position    `json:"end"`
	Extra   ResultExtra `json:"extra"`
}

// Position is a 1-based line/column and 0-based byte offset in a target file.
type Position struct {
	Line   int `json:"line"`
	Col    int `json:"col"`
	Offset int `json:"offset"`
}

// Location identifies a byte/line range in a file.
type Location struct {
	Path  string   `json:"path"`
	Start Position `json:"start"`
	End   Position `json:"end"`
}

// ResultExtra carries metadata, metavariable offsets, and optional taint trace.
type ResultExtra struct {
	Message       string             `json:"message"`
	Metadata      map[string]any     `json:"metadata"`
	Severity      string             `json:"severity"`
	Metavars      map[string]Metavar `json:"metavars"`
	DataflowTrace *DataflowTrace     `json:"dataflow_trace,omitempty"`
}

// Metavar holds the matched source offsets of a bound metavariable.
// WhiteKnight reads source slices from staged files using Start.Offset..End.Offset
// rather than trusting AbstractContent or extra.lines.
type Metavar struct {
	Start           Position `json:"start"`
	End             Position `json:"end"`
	AbstractContent string   `json:"abstract_content,omitempty"`
}

// DataflowTrace holds the taint source, intermediate variables, and sink.
type DataflowTrace struct {
	TaintSource      *TaintLocation    `json:"taint_source,omitempty"`
	IntermediateVars []IntermediateVar `json:"intermediate_vars,omitempty"`
	TaintSink        *TaintLocation    `json:"taint_sink,omitempty"`
}

// IntermediateVar represents a variable along a taint propagation path.
type IntermediateVar struct {
	Location Location `json:"location"`
	Content  string   `json:"content,omitempty"`
}

// TaintLocation decodes Semgrep's tagged-tuple taint trace node:
//   - ["CliLoc", [Location, content]]
//   - ["CliCall", [[Location, content], intermediate_vars, TaintLocation]]
type TaintLocation struct {
	Kind     string
	Location Location
	Nested   *TaintLocation
}

// DeepestLocation returns the innermost source location (or Location if none).
func (t *TaintLocation) DeepestLocation() *Location {
	if t == nil {
		return nil
	}
	cur := t
	for cur.Nested != nil && cur.Nested.Location.Path != "" {
		cur = cur.Nested
	}
	if cur.Location.Path == "" {
		return nil
	}
	loc := cur.Location
	return &loc
}

// UnmarshalJSON decodes Semgrep's CliLoc / CliCall array representation.
func (t *TaintLocation) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var tuple []json.RawMessage
	if err := json.Unmarshal(trimmed, &tuple); err != nil {
		// Some versions/fixtures may encode a plain Location object directly.
		var loc Location
		if objErr := json.Unmarshal(trimmed, &loc); objErr == nil && loc.Path != "" {
			t.Kind = "CliLoc"
			t.Location = loc
			return nil
		}
		return fmt.Errorf("decode taint location: %w", err)
	}
	if len(tuple) < 2 {
		return fmt.Errorf("decode taint location: expected 2-element tuple, got %d", len(tuple))
	}
	if err := json.Unmarshal(tuple[0], &t.Kind); err != nil {
		return fmt.Errorf("decode taint location kind: %w", err)
	}

	switch t.Kind {
	case "CliLoc":
		var inner []json.RawMessage
		if err := json.Unmarshal(tuple[1], &inner); err != nil || len(inner) < 1 {
			return fmt.Errorf("decode CliLoc payload: %w", err)
		}
		if err := json.Unmarshal(inner[0], &t.Location); err != nil {
			return fmt.Errorf("decode CliLoc location: %w", err)
		}
	case "CliCall":
		var call []json.RawMessage
		if err := json.Unmarshal(tuple[1], &call); err != nil || len(call) < 1 {
			return fmt.Errorf("decode CliCall payload: %w", err)
		}
		var callSite []json.RawMessage
		if err := json.Unmarshal(call[0], &callSite); err == nil && len(callSite) >= 1 {
			_ = json.Unmarshal(callSite[0], &t.Location)
		}
		if len(call) >= 3 {
			var nested TaintLocation
			if err := json.Unmarshal(call[2], &nested); err == nil && nested.Location.Path != "" {
				t.Nested = &nested
			}
		}
	default:
		// Best-effort: ignore unknown future variants without failing the scan.
	}
	return nil
}

// ScanError represents a non-fatal per-file or engine error entry in JSON output.
type ScanError struct {
	Code    int             `json:"code"`
	Level   string          `json:"level"`
	Type    json.RawMessage `json:"type"`
	Message string          `json:"message"`
	Path    string          `json:"path"`
	Spans   []ErrorSpan     `json:"spans,omitempty"`
}

// TypeName returns a normalized string name for ScanError.Type, whether Semgrep
// encoded it as a JSON string ("Syntax error") or a tagged array (["PartialParsing", ...]).
func (e ScanError) TypeName() string {
	trimmed := bytes.TrimSpace(e.Type)
	if len(trimmed) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return s
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err == nil && len(arr) > 0 {
		if err := json.Unmarshal(arr[0], &s); err == nil {
			return s
		}
	}
	return strings.Trim(string(trimmed), `"`)
}

// ErrorSpan holds the file and line range referenced by a ScanError.
type ErrorSpan struct {
	File  string   `json:"file"`
	Start Position `json:"start"`
	End   Position `json:"end"`
}

// ParseOutput parses Semgrep's JSON stdout. Invalid JSON returns a typed
// static_analysis_failed error.
func ParseOutput(raw []byte) (*Output, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &Error{
			Code:    CodeAnalysisFailed,
			Message: "semgrep produced invalid or empty JSON output",
		}
	}
	var out Output
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, &Error{
			Code:    CodeAnalysisFailed,
			Message: "failed to parse semgrep JSON output",
			Err:     err,
		}
	}
	if out.Results == nil {
		out.Results = []Result{}
	}
	if out.Errors == nil {
		out.Errors = []ScanError{}
	}
	return &out, nil
}
