package sqli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

type probeOutcome struct {
	probe plannedProbe
	sent  bool
	obs   oracle.Observation
	meas  oracle.Measurement
}

type booleanEval struct {
	ctx    injectContext
	rounds []oracle.Round
	result oracle.Result
}

type timingEval struct {
	ctx      injectContext
	dialect  string
	delaySec int
	base     []oracle.Measurement
	delayed  []oracle.Measurement
	delObs   []oracle.Observation
	result   oracle.Result
}

// Verify rebuilds the plan with buildPlan, sends planned probes sequentially
// in plan order (never concurrently), evaluates the boolean oracle first with
// early termination on positive signal, and falls back to the time-delay
// oracle using network timing from oracle.Measure.
func (c *Check) Verify(ctx context.Context, cand checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	p, err := c.buildPlan(cand, env)
	if err != nil {
		return checks.VerdictInconclusive, checks.Evidence{}, fmt.Errorf("sqli: rebuild plan: %w", err)
	}

	outcomes := make([]probeOutcome, len(p.probes))
	for i, pr := range p.probes {
		outcomes[i] = probeOutcome{probe: pr}
	}

	cancelled := false
	// Stage 1: Boolean probes, sequentially in plan order.
	for i := range outcomes {
		if outcomes[i].probe.stage != stageBoolean {
			continue
		}
		if ctx.Err() != nil {
			cancelled = true
			break
		}
		outcomes[i].sent = true
		outcomes[i].obs = sendBooleanProbe(ctx, send, outcomes[i].probe.request)
	}

	boolEvals := evaluateBooleanStage(p, outcomes)
	if !cancelled {
		for _, be := range boolEvals {
			if be.result.Outcome == oracle.OutcomeSignal {
				reasoning := renderReasoning(p, boolEvals, nil, true, false, false)
				return checks.VerdictVulnerable, checks.Evidence{Reasoning: reasoning}, nil
			}
		}
	}

	// Stage 2: Time-delay probes, sequentially in plan order.
	if !cancelled {
		for i := range outcomes {
			if outcomes[i].probe.stage != stageTiming {
				continue
			}
			if ctx.Err() != nil {
				cancelled = true
				break
			}
			outcomes[i].sent = true
			obs, meas := sendTimingProbe(ctx, send, outcomes[i].probe.request)
			outcomes[i].obs = obs
			outcomes[i].meas = meas
		}
	}

	timingEvals := evaluateTimingStage(p, outcomes)

	allSentAndReceived := !cancelled
	for _, o := range outcomes {
		if !o.sent || o.obs.Missing {
			allSentAndReceived = false
			break
		}
	}

	verdict := determineVerdict(boolEvals, timingEvals, allSentAndReceived, cancelled)
	reasoning := renderReasoning(p, boolEvals, timingEvals, false, allSentAndReceived, cancelled)
	return verdict, checks.Evidence{Reasoning: reasoning}, nil
}

func sendBooleanProbe(ctx context.Context, send checks.Sender, pr checks.PlannedRequest) oracle.Observation {
	req, err := checks.NewRequest(ctx, pr)
	if err != nil {
		return oracle.Observation{Missing: true, Err: err}
	}
	return oracle.Observe(send.Do(ctx, req))
}

func sendTimingProbe(ctx context.Context, send checks.Sender, pr checks.PlannedRequest) (oracle.Observation, oracle.Measurement) {
	req, err := checks.NewRequest(ctx, pr)
	if err != nil {
		return oracle.Observation{Missing: true, Err: err}, oracle.Measurement{}
	}
	resp, meas, doErr := oracle.Measure(ctx, send, req)
	obs := oracle.Observe(resp, doErr)
	if obs.Missing {
		meas.OK = false
	}
	return obs, meas
}

func evaluateBooleanStage(p *sqliPlan, outcomes []probeOutcome) []booleanEval {
	evals := make([]booleanEval, 0, len(p.contexts))
	for _, ictx := range p.contexts {
		rounds := make([]oracle.Round, p.boolRounds)
		for r := range p.boolRounds {
			rounds[r] = oracle.Round{
				Baseline: oracle.Observation{Missing: true},
				True:     oracle.Observation{Missing: true},
				False:    oracle.Observation{Missing: true},
			}
		}
		for _, o := range outcomes {
			if o.probe.stage != stageBoolean || !o.sent {
				continue
			}
			rIdx := o.probe.round - 1
			if rIdx < 0 || rIdx >= len(rounds) {
				continue
			}
			switch o.probe.role {
			case roleBaseline:
				rounds[rIdx].Baseline = o.obs
			case roleBoolTrue:
				if o.probe.ctx == ictx {
					rounds[rIdx].True = o.obs
				}
			case roleBoolFalse:
				if o.probe.ctx == ictx {
					rounds[rIdx].False = o.obs
				}
			}
		}
		res := oracle.Boolean(rounds, oracle.Match{})
		evals = append(evals, booleanEval{
			ctx:    ictx,
			rounds: rounds,
			result: res,
		})
	}
	return evals
}

func evaluateTimingStage(p *sqliPlan, outcomes []probeOutcome) []timingEval {
	baseMeas := make([]oracle.Measurement, p.timeRounds)
	baseMissing := make([]bool, p.timeRounds)
	for r := range p.timeRounds {
		baseMissing[r] = true
	}
	for _, o := range outcomes {
		if o.probe.stage != stageTiming || o.probe.role != roleBaseline || !o.sent {
			continue
		}
		rIdx := o.probe.round - 1
		if rIdx < 0 || rIdx >= p.timeRounds {
			continue
		}
		if !o.obs.Missing {
			baseMissing[rIdx] = false
			baseMeas[rIdx] = o.meas
		}
	}

	rule := oracle.DefaultTimingRule()
	rule.MinSamples = p.timeRounds
	expectedDelay := time.Duration(p.delaySec) * time.Second

	evals := make([]timingEval, 0, len(p.contexts)*len(p.dialects))
	for _, ictx := range p.contexts {
		for _, dialect := range p.dialects {
			delMeas := make([]oracle.Measurement, p.timeRounds)
			delObs := make([]oracle.Observation, p.timeRounds)
			delErrs := make([]error, p.timeRounds)
			for r := range p.timeRounds {
				delObs[r] = oracle.Observation{Missing: true}
				delErrs[r] = errors.New("missing response")
			}
			for _, o := range outcomes {
				if o.probe.stage != stageTiming || o.probe.role != roleTimeDelay || !o.sent {
					continue
				}
				if o.probe.ctx != ictx || o.probe.dialect != dialect {
					continue
				}
				rIdx := o.probe.round - 1
				if rIdx < 0 || rIdx >= p.timeRounds {
					continue
				}
				delObs[rIdx] = o.obs
				if o.obs.Missing {
					if o.obs.Err != nil {
						delErrs[rIdx] = o.obs.Err
					} else {
						delErrs[rIdx] = errors.New("missing response")
					}
					delMeas[rIdx] = oracle.Measurement{OK: false}
				} else {
					delErrs[rIdx] = nil
					delMeas[rIdx] = o.meas
				}
			}

			res := oracle.TimeDelay(baseMeas, delMeas, delErrs, expectedDelay, rule)
			evals = append(evals, timingEval{
				ctx:      ictx,
				dialect:  dialect,
				delaySec: p.delaySec,
				base:     baseMeas,
				delayed:  delMeas,
				delObs:   delObs,
				result:   res,
			})
		}
	}
	return evals
}

func determineVerdict(boolEvals []booleanEval, timingEvals []timingEval, allSentAndReceived, cancelled bool) checks.Verdict {
	for _, be := range boolEvals {
		if be.result.Outcome == oracle.OutcomeSignal {
			return checks.VerdictVulnerable
		}
	}
	for _, te := range timingEvals {
		if te.result.Outcome == oracle.OutcomeSignal {
			return checks.VerdictVulnerable
		}
	}
	if cancelled || !allSentAndReceived {
		return checks.VerdictInconclusive
	}
	if len(boolEvals) == 0 || len(timingEvals) == 0 {
		return checks.VerdictInconclusive
	}
	for _, be := range boolEvals {
		if be.result.Outcome != oracle.OutcomeNoSignal {
			return checks.VerdictInconclusive
		}
	}
	for _, te := range timingEvals {
		if te.result.Outcome != oracle.OutcomeNoSignal {
			return checks.VerdictInconclusive
		}
	}
	return checks.VerdictNotVulnerable
}

// renderReasoning formats deterministic oracle summaries without ever
// including response body contents or credentials.
func renderReasoning(
	p *sqliPlan,
	boolEvals []booleanEval,
	timingEvals []timingEval,
	earlyBooleanStop bool,
	allSentAndReceived bool,
	cancelled bool,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SQLi 検証結果（対象: %s パラメータ %s:%s、認証: %s）:\n",
		p.endpoint.ID, p.targetParam.In, p.targetParam.Name, p.authCtx)

	for _, be := range boolEvals {
		fmt.Fprintf(&b, "- [真偽オラクル] context=%s outcome=%s (%s)\n",
			be.ctx, be.result.Outcome, be.result.Reasoning)
		for i, rd := range be.rounds {
			trueEq := formatComparison(rd.Baseline, rd.True)
			falseEq := formatComparison(rd.Baseline, rd.False)
			fmt.Fprintf(&b, "  round %d: base=%s true=%s (eq_base=%s) false=%s (eq_base=%s)\n",
				i+1,
				formatObsSummary(rd.Baseline),
				formatObsSummary(rd.True),
				trueEq,
				formatObsSummary(rd.False),
				falseEq,
			)
		}
	}

	if earlyBooleanStop {
		b.WriteString("- [時間差オラクル] 真偽オラクル陽性により早期確定（時間差段階は未送信）\n")
	} else {
		for _, te := range timingEvals {
			fmt.Fprintf(&b, "- [時間差オラクル] context=%s dialect=%s delay=%ds outcome=%s (%s)\n",
				te.ctx, te.dialect, te.delaySec, te.result.Outcome, te.result.Reasoning)
			fmt.Fprintf(&b, "  baseline=%s delayed=%s\n",
				formatTimingStats(te.base),
				formatDelayedMeasurements(te.delayed, te.delObs),
			)
		}
	}

	if cancelled {
		b.WriteString("- 検証が途中でキャンセルされたため未完了\n")
	} else if !earlyBooleanStop && !allSentAndReceived {
		b.WriteString("- 応答の無い要求があるため inconclusive\n")
	}

	return strings.TrimRight(b.String(), "\n")
}

func formatObsSummary(o oracle.Observation) string {
	if o.Missing {
		return "missing"
	}
	if o.Truncated {
		return fmt.Sprintf("status=%d len=%d(truncated)", o.Status, len(o.Body))
	}
	return fmt.Sprintf("status=%d len=%d", o.Status, len(o.Body))
}

func formatComparison(base, probe oracle.Observation) string {
	cmp := oracle.EqualResponse(base, probe, oracle.Match{})
	if !cmp.Comparable {
		return "incomparable"
	}
	if cmp.Equal {
		return "equal"
	}
	return "different"
}

func formatTimingStats(samples []oracle.Measurement) string {
	if len(samples) == 0 {
		return "none"
	}
	parts := make([]string, len(samples))
	allOK := true
	var minD, maxD time.Duration
	for i, m := range samples {
		if !m.OK {
			allOK = false
			parts[i] = "unavailable"
			continue
		}
		parts[i] = fmt.Sprintf("%dms", m.Duration.Milliseconds())
		if i == 0 || m.Duration < minD {
			minD = m.Duration
		}
		if i == 0 || m.Duration > maxD {
			maxD = m.Duration
		}
	}
	if !allOK {
		return "[" + strings.Join(parts, ",") + "]"
	}
	return fmt.Sprintf("min=%dms max=%dms jitter=%dms samples=[%s]",
		minD.Milliseconds(), maxD.Milliseconds(), (maxD - minD).Milliseconds(), strings.Join(parts, ","))
}

func formatDelayedMeasurements(samples []oracle.Measurement, obs []oracle.Observation) string {
	parts := make([]string, len(samples))
	for i, m := range samples {
		if i < len(obs) && obs[i].Missing {
			parts[i] = "missing"
			continue
		}
		if !m.OK {
			parts[i] = "unavailable"
			continue
		}
		parts[i] = fmt.Sprintf("%dms", m.Duration.Milliseconds())
	}
	return "[" + strings.Join(parts, ",") + "]"
}
