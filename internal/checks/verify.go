package checks

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

type verifyConfig struct {
	limits   Limits
	onReject OnRejectFunc
}

// VerifyOption configures RunVerify execution.
type VerifyOption func(*verifyConfig)

// WithVerifyLimits overrides body size limits used during RunVerify.
func WithVerifyLimits(limits Limits) VerifyOption {
	return func(cfg *verifyConfig) { cfg.limits = limits }
}

// WithOnReject registers a callback invoked when the plan guard rejects an unplanned send.
func WithOnReject(fn OnRejectFunc) VerifyOption {
	return func(cfg *verifyConfig) { cfg.onReject = fn }
}

// RunVerify runs a Check's Verify phase behind the recorder and plan guard chain
// and enforces the contract rules on the resulting Verdict and Evidence.
func RunVerify(
	ctx context.Context,
	check Check,
	candidate Candidate,
	env *TargetEnv,
	plan []PlannedRequest,
	downstream Sender,
	opts ...VerifyOption,
) (result VerifyResult, err error) {
	if check == nil {
		return VerifyResult{}, errors.New("Check must not be nil")
	}
	if downstream == nil {
		return VerifyResult{}, errors.New("downstream Sender must not be nil")
	}

	var cfg verifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.limits.MaxPlanBodyBytes < 0 || cfg.limits.MaxResponseBodyBytes < 0 {
		return VerifyResult{}, errors.New("verify limits must be nonnegative")
	}

	var (
		class    model.VulnClass
		guard    *planGuard
		recorder *exchangeRecorder
	)

	defer func() {
		if recover() != nil {
			var exchanges []HTTPExchange
			var violations []string
			if recorder != nil {
				exchanges = recorder.Exchanges()
			}
			if guard != nil {
				violations = guard.Violations()
			}
			result = VerifyResult{
				Verdict: VerdictInconclusive,
				Evidence: Evidence{
					Exchanges: exchanges,
				},
				Violations: violations,
			}
			err = fmt.Errorf("Check %q (%T): panic during Verify", class, check)
		}
	}()

	class = check.Class()
	if !class.Valid() || candidate.Class != class {
		return VerifyResult{}, fmt.Errorf("Check class %q does not match valid candidate class %q", class, candidate.Class)
	}

	guard, err = newPlanGuard(ctx, plan, downstream, cfg.onReject, cfg.limits.MaxPlanBodyBytes)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("Check %q Verify plan: %w", class, err)
	}
	recorder = newExchangeRecorder(guard, cfg.limits)

	verdict, evidence, verifyErr := check.Verify(ctx, candidate, env, recorder)
	exchanges := recorder.Exchanges()
	violations := guard.Violations()

	// Always replace Evidence.Exchanges with the framework-recorded exchanges.
	evidence.Exchanges = exchanges

	if verifyErr != nil {
		return VerifyResult{
			Verdict:    VerdictInconclusive,
			Evidence:   evidence,
			Violations: violations,
		}, fmt.Errorf("Check %q Verify: %w", class, verifyErr)
	}

	verdict, evidence.Reasoning = finalizeVerdict(verdict, evidence.Reasoning, exchanges, violations)
	return VerifyResult{
		Verdict:    verdict,
		Evidence:   evidence,
		Violations: violations,
	}, nil
}

func finalizeVerdict(verdict Verdict, reasoning string, exchanges []HTTPExchange, violations []string) (Verdict, string) {
	if verdict < 0 || int(verdict) >= len(verdictNames) {
		return VerdictInconclusive, appendReason(reasoning, "不明な判定値のため inconclusive としました")
	}

	if len(violations) > 0 {
		return VerdictInconclusive, appendReason(reasoning, "契約違反: 計画外の送信が試行されたため inconclusive としました")
	}

	if verdict == VerdictVulnerable {
		if !hasReceivedResponse(exchanges) {
			return VerdictInconclusive, appendReason(reasoning, "証拠不足により vulnerable から inconclusive に降格: 応答を受信した交信がありません")
		}
		if strings.TrimSpace(reasoning) == "" {
			return VerdictInconclusive, "証拠不足により vulnerable から inconclusive に降格: 判定根拠が空です"
		}
	}

	return verdict, reasoning
}

func hasReceivedResponse(exchanges []HTTPExchange) bool {
	for _, ex := range exchanges {
		if ex.Err == nil && ex.Error == "" {
			return true
		}
	}
	return false
}

func appendReason(existing, note string) string {
	if strings.TrimSpace(existing) == "" {
		return note
	}
	return existing + "; " + note
}
