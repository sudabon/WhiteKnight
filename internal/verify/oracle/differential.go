package oracle

import (
	"fmt"
)

// Differential evaluates whether probe obtained an equivalent 2xx response to
// ref (signal), was denied with 401/403/404 (no_signal), or cannot be decided
// (indeterminate).
func Differential(ref, probe Observation, m Match) Result {
	if ref.Missing {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: "reference response is missing",
			Details:   map[string]any{"reason": "reference_missing"},
		}
	}
	if probe.Missing {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: "probe response is missing",
			Details:   map[string]any{"reason": "probe_missing"},
		}
	}

	refClass := Classify(ref)
	if refClass != Status2xx {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("reference response status %d is not 2xx", ref.Status),
			Details:   map[string]any{"ref_status": ref.Status, "probe_status": probe.Status},
		}
	}

	probeClass := Classify(probe)
	switch probeClass {
	case StatusDenied:
		return Result{
			Outcome:   OutcomeNoSignal,
			Reasoning: fmt.Sprintf("probe was denied with status %d against 2xx reference %d", probe.Status, ref.Status),
			Details:   map[string]any{"ref_status": ref.Status, "probe_status": probe.Status},
		}
	case Status2xx:
		cmp := EqualBody(ref, probe, m)
		if !cmp.Comparable {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("cannot compare reference and probe bodies: %s", cmp.Reason),
				Details:   map[string]any{"ref_status": ref.Status, "probe_status": probe.Status, "reason": cmp.Reason},
			}
		}
		if cmp.Equal {
			return Result{
				Outcome:   OutcomeSignal,
				Reasoning: fmt.Sprintf("probe returned %d with body equivalent to reference %d", probe.Status, ref.Status),
				Details:   map[string]any{"ref_status": ref.Status, "probe_status": probe.Status},
			}
		}
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("probe returned %d but body differs from reference %d", probe.Status, ref.Status),
			Details:   map[string]any{"ref_status": ref.Status, "probe_status": probe.Status},
		}
	default:
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("probe returned status %d (%s) against reference %d", probe.Status, probeClass, ref.Status),
			Details:   map[string]any{"ref_status": ref.Status, "probe_status": probe.Status},
		}
	}
}

// Round holds one baseline/true/false triplet for the Boolean oracle.
type Round struct {
	Baseline Observation
	True     Observation
	False    Observation
}

const minBooleanRounds = 2

// Boolean evaluates round-based boolean-differential responses across at least 2 rounds.
func Boolean(rounds []Round, m Match) Result {
	if len(rounds) < minBooleanRounds {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("boolean oracle requires at least %d rounds (got %d)", minBooleanRounds, len(rounds)),
			Details:   map[string]any{"rounds": len(rounds)},
		}
	}

	for i, rd := range rounds {
		switch {
		case rd.Baseline.Missing:
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d baseline response is missing", i+1),
				Details:   map[string]any{"round": i + 1, "reason": "missing_response"},
			}
		case rd.True.Missing:
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d true response is missing", i+1),
				Details:   map[string]any{"round": i + 1, "reason": "missing_response"},
			}
		case rd.False.Missing:
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d false response is missing", i+1),
				Details:   map[string]any{"round": i + 1, "reason": "missing_response"},
			}
		case rd.Baseline.Truncated || rd.True.Truncated || rd.False.Truncated:
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d contains a truncated response body", i+1),
				Details:   map[string]any{"round": i + 1, "reason": "response_body_truncated"},
			}
		}
	}

	// Verify all baselines are 2xx and mutually equivalent.
	for i, rd := range rounds {
		if Classify(rd.Baseline) != Status2xx {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d baseline status %d is not 2xx", i+1, rd.Baseline.Status),
				Details:   map[string]any{"round": i + 1, "status": rd.Baseline.Status},
			}
		}
		if i > 0 {
			cmp := EqualResponse(rounds[0].Baseline, rd.Baseline, m)
			if !cmp.Comparable {
				return Result{
					Outcome:   OutcomeIndeterminate,
					Reasoning: fmt.Sprintf("baselines are not comparable in round %d: %s", i+1, cmp.Reason),
					Details:   map[string]any{"round": i + 1},
				}
			}
			if !cmp.Equal {
				return Result{
					Outcome:   OutcomeIndeterminate,
					Reasoning: fmt.Sprintf("baseline is unstable between round 1 and round %d", i+1),
					Details:   map[string]any{"round": i + 1, "reason": "baseline_unstable"},
				}
			}
		}
	}

	// Check true vs baseline across every round.
	trueAllEqual := true
	trueAllDiff := true
	for i, rd := range rounds {
		cmp := EqualResponse(rd.Baseline, rd.True, m)
		if !cmp.Comparable {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d baseline and true responses are not comparable: %s", i+1, cmp.Reason),
				Details:   map[string]any{"round": i + 1},
			}
		}
		if cmp.Equal {
			trueAllDiff = false
		} else {
			trueAllEqual = false
		}
	}

	if trueAllDiff {
		return Result{
			Outcome:   OutcomeNoSignal,
			Reasoning: fmt.Sprintf("true condition failed to reproduce baseline in all %d rounds", len(rounds)),
			Details:   map[string]any{"rounds": len(rounds)},
		}
	}

	if !trueAllEqual {
		return Result{
			Outcome:   OutcomeIndeterminate,
			Reasoning: fmt.Sprintf("true condition results are inconsistent across %d rounds", len(rounds)),
			Details:   map[string]any{"rounds": len(rounds), "reason": "inconsistent_rounds"},
		}
	}

	// True matches baseline in every round. Verify false differs from baseline in
	// every round and all false responses are mutually equivalent.
	for i, rd := range rounds {
		cmpBase := EqualResponse(rd.Baseline, rd.False, m)
		if !cmpBase.Comparable {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d baseline and false responses are not comparable: %s", i+1, cmpBase.Reason),
				Details:   map[string]any{"round": i + 1},
			}
		}
		if cmpBase.Equal {
			return Result{
				Outcome:   OutcomeIndeterminate,
				Reasoning: fmt.Sprintf("round %d false condition matched baseline", i+1),
				Details:   map[string]any{"round": i + 1, "reason": "false_matches_baseline"},
			}
		}
		if i > 0 {
			cmpFalse := EqualResponse(rounds[0].False, rd.False, m)
			if !cmpFalse.Comparable {
				return Result{
					Outcome:   OutcomeIndeterminate,
					Reasoning: fmt.Sprintf("false responses are not comparable in round %d: %s", i+1, cmpFalse.Reason),
					Details:   map[string]any{"round": i + 1},
				}
			}
			if !cmpFalse.Equal {
				return Result{
					Outcome:   OutcomeIndeterminate,
					Reasoning: fmt.Sprintf("false condition is unstable between round 1 and round %d", i+1),
					Details:   map[string]any{"round": i + 1, "reason": "false_unstable"},
				}
			}
		}
	}

	return Result{
		Outcome:   OutcomeSignal,
		Reasoning: fmt.Sprintf("true matched baseline and false consistently differed across all %d rounds", len(rounds)),
		Details:   map[string]any{"rounds": len(rounds)},
	}
}
