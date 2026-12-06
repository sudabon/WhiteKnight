package bola

import (
	"context"
	"fmt"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

// Verify rebuilds the plan with buildPlan and sends its requests one at a time
// in plan order. When a victim's baseline is not valid, the victim's remaining
// requests are skipped. On cancellation nothing more is sent and the verdict is
// inconclusive. Send errors make that principal's result unknown; they are
// recorded in the reasoning and are not returned as errors.
func (Check) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	p, err := buildPlan(c, env)
	if err != nil {
		return checks.VerdictInconclusive, checks.Evidence{}, fmt.Errorf("bola: rebuild plan: %w", err)
	}
	method := p.endpoint.Method

	results := make([]victimResult, 0, len(p.victims))
	cancelled := false
	for _, v := range p.victims {
		result := victimResult{name: v.name, id: v.id}
		for i, principal := range v.principals {
			ex := exchange{principal: principal}
			skip := cancelled || (i > 0 && !baselineValid(method, result.baseline))
			if !skip && ctx.Err() != nil {
				cancelled, skip = true, true
			}
			if !skip {
				ex.sent = true
				ex.obs = sendPlanned(ctx, send, p.requests[v.first+i])
			}
			if i == 0 {
				result.baseline = ex
			} else {
				result.others = append(result.others, ex)
			}
		}
		results = append(results, result)
	}

	verdict, reasoning := judge(method, p.obj, p.endpoint.AuthRequired.Status, results, cancelled)
	return verdict, checks.Evidence{Reasoning: reasoning}, nil
}

func sendPlanned(ctx context.Context, send checks.Sender, pr checks.PlannedRequest) oracle.Observation {
	req, err := checks.NewRequest(ctx, pr)
	if err != nil {
		return oracle.Observation{Missing: true, Err: err}
	}
	return oracle.Observe(send.Do(ctx, req))
}
