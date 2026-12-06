// Package model defines the shared representation of API structure and findings.
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
)

// VulnClass identifies a class of findings.
type VulnClass string

const (
	ClassBOLA      VulnClass = "bola"
	ClassInjection VulnClass = "injection_sqli"
)

var vulnClassPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Valid reports whether the identifier has the required form.
func (c VulnClass) Valid() bool { return vulnClassPattern.MatchString(string(c)) }

// Severity is the explicitly assigned severity of a finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Valid reports whether s is a defined severity.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

// Rank returns a comparable numeric rank for s (info=1 .. critical=5, invalid=0).
func (s Severity) Rank() int {
	switch s {
	case SeverityInfo:
		return 1
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	default:
		return 0
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	if !s.Valid() {
		return nil, fmt.Errorf("invalid severity %q", s)
	}
	return json.Marshal(string(s))
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	severity := Severity(value)
	if !severity.Valid() {
		return fmt.Errorf("invalid severity %q", severity)
	}
	*s = severity
	return nil
}

// SourceLocation is a project-relative file and a one-based line range.
type SourceLocation struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	EndLine int    `json:"end_line,omitempty"`
}

// Validate checks the source location without accessing the file system.
func (s SourceLocation) Validate() error {
	if s.File == "." || !fs.ValidPath(s.File) || strings.ContainsAny(s.File, "\\\x00") || hasDrivePrefix(s.File) {
		return errors.New("file must be a relative slash-separated path without traversal")
	}
	if s.Line < 1 {
		return errors.New("line must be at least 1")
	}
	if s.EndLine != 0 && s.EndLine < s.Line {
		return errors.New("end line must be at or after the start line")
	}
	return nil
}

func hasDrivePrefix(file string) bool {
	if len(file) < 2 || file[1] != ':' {
		return false
	}
	letter := file[0]
	return (letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z')
}

// EndpointRef refers to an endpoint in a CanonicalModel by its stable ID.
type EndpointRef struct {
	ID string `json:"id"`
}

// DataFlowSourceKind identifies where an input entering a DataFlow came from.
const (
	SourceKindPath    = "path"
	SourceKindQuery   = "query"
	SourceKindHeader  = "header"
	SourceKindCookie  = "cookie"
	SourceKindBody    = "body"
	SourceKindUnknown = "unknown"
)

// DataFlowSource describes the untrusted input entering a hotspot DataFlow.
type DataFlowSource struct {
	Kind     string          `json:"kind"`
	Name     string          `json:"name,omitempty"`
	Location *SourceLocation `json:"location,omitempty"`
}

// DataFlow represents a static-analysis hotspot linking an input source to a sink.
type DataFlow struct {
	ID         string         `json:"id,omitempty"`
	Class      VulnClass      `json:"class"`
	RuleID     string         `json:"rule_id,omitempty"`
	EndpointID string         `json:"endpoint_id,omitempty"`
	Sink       SourceLocation `json:"sink"`
	SinkKind   string         `json:"sink_kind,omitempty"`
	Source     DataFlowSource `json:"source"`
}
