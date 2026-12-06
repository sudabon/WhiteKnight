// Package oracle provides deterministic response observation, comparison,
// measurement, and generic verification oracles (differential, boolean,
// time-delay, and status/schema divergence) for Check plugins.
//
// Oracles never send network requests and never return vulnerability-class
// verdicts; they return a three-valued Outcome and deterministic reasoning.
package oracle

import (
	"fmt"
	"io"
	"net/http"

	"github.com/sudabon/whiteknight/internal/checks"
)

// Outcome is the three-valued result returned by every oracle.
type Outcome string

const (
	OutcomeSignal        Outcome = "signal"
	OutcomeNoSignal      Outcome = "no_signal"
	OutcomeIndeterminate Outcome = "indeterminate"
)

// Result is the common return value of every oracle.
type Result struct {
	Outcome   Outcome
	Reasoning string
	Details   map[string]any
}

// Observation captures an HTTP response (or its absence) for deterministic oracle evaluation.
type Observation struct {
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
	Missing   bool
	Err       error
}

// Observe reads resp into an Observation, checking checks.BodyTruncated(resp).
// If err is non-nil or resp is nil, the returned Observation has Missing=true.
func Observe(resp *http.Response, err error) Observation {
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return Observation{
			Missing: true,
			Err:     err,
		}
	}
	if resp == nil {
		return Observation{
			Missing: true,
		}
	}

	truncated := checks.BodyTruncated(resp)
	header := resp.Header.Clone()

	var body []byte
	if resp.Body != nil {
		var readErr error
		body, readErr = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return Observation{
				Status:    resp.StatusCode,
				Header:    header,
				Truncated: truncated,
				Missing:   true,
				Err:       fmt.Errorf("read response body: %w", readErr),
			}
		}
	}

	return Observation{
		Status:    resp.StatusCode,
		Header:    header,
		Body:      body,
		Truncated: truncated,
	}
}

// StatusClass classifies an Observation's HTTP status code.
type StatusClass string

const (
	Status2xx     StatusClass = "2xx"
	Status3xx     StatusClass = "3xx"
	StatusDenied  StatusClass = "denied"
	Status4xx     StatusClass = "4xx"
	Status5xx     StatusClass = "5xx"
	StatusMissing StatusClass = "missing"
)

// Classify maps an Observation to one of the six status classes:
// 2xx, 3xx, denied (401/403/404), 4xx (other 4xx), 5xx, or missing.
func Classify(o Observation) StatusClass {
	if o.Missing {
		return StatusMissing
	}
	switch {
	case o.Status >= 200 && o.Status <= 299:
		return Status2xx
	case o.Status >= 300 && o.Status <= 399:
		return Status3xx
	case o.Status == http.StatusUnauthorized || o.Status == http.StatusForbidden || o.Status == http.StatusNotFound:
		return StatusDenied
	case o.Status >= 400 && o.Status <= 499:
		return Status4xx
	case o.Status >= 500 && o.Status <= 599:
		return Status5xx
	default:
		return StatusMissing
	}
}
