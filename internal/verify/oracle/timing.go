package oracle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Doer is the minimal HTTP sender interface accepted by Measure.
type Doer interface {
	Do(ctx context.Context, req *http.Request) (*http.Response, error)
}

// Measurement holds the Scope Gate network duration (excluding rate-limit and
// concurrency waits). OK is false when the timing could not be obtained.
type Measurement struct {
	Duration time.Duration
	OK       bool
}

type timingSlotKey struct{}

type timingSlot struct {
	mu       sync.Mutex
	duration time.Duration
	ok       bool
}

// Measure attaches a timing slot to req's context without mutating request
// fields (preserving plan matching) and invokes s.Do. It never substitutes
// wall-clock elapsed time when the downstream sender does not call ReportTiming.
func Measure(ctx context.Context, s Doer, req *http.Request) (*http.Response, Measurement, error) {
	if s == nil {
		return nil, Measurement{}, errors.New("oracle: sender must not be nil")
	}
	if req == nil {
		return nil, Measurement{}, errors.New("oracle: request must not be nil")
	}
	slot := &timingSlot{}
	reqWithSlot := req.WithContext(context.WithValue(req.Context(), timingSlotKey{}, slot))
	resp, err := s.Do(ctx, reqWithSlot)
	slot.mu.Lock()
	m := Measurement{Duration: slot.duration, OK: slot.ok}
	slot.mu.Unlock()
	return resp, m, err
}

// ReportTiming records a measured network duration into the slot attached by Measure.
func ReportTiming(req *http.Request, d time.Duration) {
	if req == nil {
		return
	}
	slot, ok := req.Context().Value(timingSlotKey{}).(*timingSlot)
	if !ok || slot == nil {
		return
	}
	slot.mu.Lock()
	slot.duration = d
	slot.ok = true
	slot.mu.Unlock()
}

// TimingRule configures the relative thresholds and sample minimum for TimeDelay.
// Zero or negative values fall back to the defaults (0.5 / 0.8 / 0.5 / 3).
type TimingRule struct {
	Unstable   float64
	Positive   float64
	Negative   float64
	MinSamples int
}

const (
	defaultTimingUnstable   = 0.5
	defaultTimingPositive   = 0.8
	defaultTimingNegative   = 0.5
	defaultTimingMinSamples = 3
)

// DefaultTimingRule returns the default TimeDelay rule (0.5 / 0.8 / 0.5 / 3).
func DefaultTimingRule() TimingRule {
	return TimingRule{
		Unstable:   defaultTimingUnstable,
		Positive:   defaultTimingPositive,
		Negative:   defaultTimingNegative,
		MinSamples: defaultTimingMinSamples,
	}
}

func (r TimingRule) normalized() TimingRule {
	if r.Unstable <= 0 {
		r.Unstable = defaultTimingUnstable
	}
	if r.Positive <= 0 {
		r.Positive = defaultTimingPositive
	}
	if r.Negative <= 0 {
		r.Negative = defaultTimingNegative
	}
	if r.MinSamples <= 0 {
		r.MinSamples = defaultTimingMinSamples
	}
	return r
}

// TimeDelay evaluates whether delayed requests consistently exhibited delay d
// relative to the baseline measurements.
func TimeDelay(base, delayed []Measurement, delayErrs []error, d time.Duration, r TimingRule) Result {
	rule := r.normalized()

	if d <= 0 {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: "expected delay must be positive",
			Details:   map[string]any{"delay_ms": d.Milliseconds()},
		}
	}

	for i, err := range delayErrs {
		if err != nil {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("delayed request %d returned no response", i+1),
				Details:   map[string]any{"index": i + 1, "reason": "delayed_request_error"},
			}
		}
	}

	if len(base) < rule.MinSamples || len(delayed) < rule.MinSamples {
		return Result{
			Outcome: OutcomeIndeterminate,
			Reasoning: fmt.Sprintf(
				"insufficient timing samples (need at least %d baseline and %d delayed, got %d and %d)",
				rule.MinSamples, rule.MinSamples, len(base), len(delayed),
			),
			Details: map[string]any{
				"min_samples":  rule.MinSamples,
				"base_samples": len(base),
				"delay_count":  len(delayed),
			},
		}
	}

	for i, m := range base {
		if !m.OK {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("baseline measurement %d is unavailable", i+1),
				Details:   map[string]any{"index": i + 1, "reason": "measurement_unavailable"},
			}
		}
	}
	for i, m := range delayed {
		if !m.OK {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("delayed measurement %d is unavailable", i+1),
				Details:   map[string]any{"index": i + 1, "reason": "measurement_unavailable"},
			}
		}
	}

	minBase, maxBase := base[0].Duration, base[0].Duration
	for _, m := range base[1:] {
		if m.Duration < minBase {
			minBase = m.Duration
		}
		if m.Duration > maxBase {
			maxBase = m.Duration
		}
	}

	jitter := maxBase - minBase
	unstableThreshold := time.Duration(rule.Unstable * float64(d))
	if float64(jitter) >= rule.Unstable*float64(d) {
		return Result{
			Outcome: OutcomeIndeterminate,
			Reasoning: fmt.Sprintf(
				"baseline jitter %s exceeds instability threshold %s (min=%s max=%s delay=%s)",
				jitter, unstableThreshold, minBase, maxBase, d,
			),
			Details: map[string]any{
				"baseline_min_ms": minBase.Milliseconds(),
				"baseline_max_ms": maxBase.Milliseconds(),
				"jitter_ms":       jitter.Milliseconds(),
				"delay_ms":        d.Milliseconds(),
			},
		}
	}

	posThreshold := float64(maxBase) + rule.Positive*float64(d)
	negThreshold := float64(maxBase) + rule.Negative*float64(d)

	allPositive := true
	allNegative := true
	for _, m := range delayed {
		if float64(m.Duration) < posThreshold {
			allPositive = false
		}
		if float64(m.Duration) >= negThreshold {
			allNegative = false
		}
	}

	details := map[string]any{
		"baseline_min_ms": minBase.Milliseconds(),
		"baseline_max_ms": maxBase.Milliseconds(),
		"delay_ms":        d.Milliseconds(),
		"pos_thresh_ms":   int64(posThreshold / float64(time.Millisecond)),
		"neg_thresh_ms":   int64(negThreshold / float64(time.Millisecond)),
	}

	if allPositive {
		return Result{
			Outcome: OutcomeSignal,
			Reasoning: fmt.Sprintf(
				"all %d delayed samples reached at least %s (baseline max=%s delay=%s)",
				len(delayed), time.Duration(posThreshold), maxBase, d,
			),
			Details: details,
		}
	}
	if allNegative {
		return Result{
			Outcome: OutcomeNoSignal,
			Reasoning: fmt.Sprintf(
				"all %d delayed samples remained below %s (baseline max=%s delay=%s)",
				len(delayed), time.Duration(negThreshold), maxBase, d,
			),
			Details: details,
		}
	}
	return Result{
		Outcome: OutcomeIndeterminate,
		Reasoning: fmt.Sprintf(
			"delayed samples were inconsistent relative to thresholds [%s, %s) (baseline max=%s delay=%s)",
			time.Duration(negThreshold), time.Duration(posThreshold), maxBase, d,
		),
		Details: details,
	}
}
