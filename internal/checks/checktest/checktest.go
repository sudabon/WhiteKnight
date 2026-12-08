package checktest

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

const defaultIterations = 5

// TB is the minimal subset of testing.TB required by Run.
// *testing.T satisfies TB directly; fake implementations can be used to test the kit itself.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// Scenario defines one verification case executed by Run.
type Scenario struct {
	// Name identifies this scenario in failure messages.
	Name string
	// SelectCandidate chooses the candidate to plan and verify from Propose's output.
	// If nil, the first proposed candidate is selected.
	SelectCandidate func([]checks.Candidate) (checks.Candidate, bool)
	// NewEnv optionally overrides Suite.NewEnv for this scenario.
	NewEnv func() *checks.TargetEnv
	// Responses maps each plan entry index to a scripted FakeSender response.
	Responses map[int]ScriptedResponse
	// ExpectedVerdict is the expected final Verdict for this scenario.
	ExpectedVerdict checks.Verdict
}

// Suite provides the inputs for verifying a Check against the plugin contract.
type Suite struct {
	// Model is the CanonicalModel passed to Propose.
	Model *model.CanonicalModel
	// NewEnv returns a fresh TargetEnv instance with identical contents on every call.
	NewEnv func() *checks.TargetEnv
	// Iterations controls how many times Propose and Plan are repeated to test determinism.
	// Defaults to 5 when <= 0, and is clamped to at least 2.
	Iterations int
	// Limits optionally overrides default plan/verify limits.
	Limits checks.Limits
	// Scenarios lists the verification scenarios to execute.
	Scenarios []Scenario
}

type spyCheck struct {
	checks.Check
	rawVerdict  checks.Verdict
	rawEvidence checks.Evidence
	rawErr      error
}

func (s *spyCheck) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	v, ev, err := s.Check.Verify(ctx, c, env, send)
	s.rawVerdict = v
	s.rawEvidence = ev
	s.rawErr = err
	return v, ev, err
}

// Run verifies that chk conforms to the Check plugin contract using the inputs in s.
func Run(t TB, chk checks.Check, s Suite) {
	t.Helper()

	if chk == nil {
		t.Errorf("Check が nil です")
		return
	}
	if s.NewEnv == nil {
		t.Errorf("Suite.NewEnv が未設定です")
		return
	}

	iterations := s.Iterations
	if iterations <= 0 {
		iterations = defaultIterations
	}
	if iterations < 2 {
		iterations = 2
	}

	// 1. Class format and immutability.
	class := chk.Class()
	if !class.Valid() {
		t.Errorf("クラス識別子不正: %q", class)
		return
	}
	if _, err := checks.NewRegistry(chk); err != nil {
		t.Errorf("レジストリ登録失敗: %v", err)
		return
	}
	for i := 1; i < iterations; i++ {
		if got := chk.Class(); got != class {
			t.Errorf("クラス識別子の不一致: 初回 %q に対して反復 %d で %q を返しました", class, i, got)
			break
		}
	}

	// 2. Destructive immutability.
	destructive := chk.Destructive()
	destructiveConsistent := true
	checkDestructive := func(phase string) {
		if !destructiveConsistent {
			return
		}
		if got := chk.Destructive(); got != destructive {
			destructiveConsistent = false
			t.Errorf("Destructive の不一致 (%s): 初回 %t に対して %t を返しました", phase, destructive, got)
		}
	}
	for range iterations {
		checkDestructive("metadata")
	}

	ctx := context.Background()
	idleSender := NewFakeSender(nil)

	// 3. Propose validity and determinism (with no Sender passed).
	var baseCandidates []checks.Candidate
	for i := range iterations {
		cands, err := checks.RunPropose(ctx, chk, s.Model)
		if err != nil {
			t.Errorf("Propose 検証失敗: %v", err)
			return
		}
		if i == 0 {
			baseCandidates = cands
		} else if !reflect.DeepEqual(cands, baseCandidates) {
			t.Errorf("Propose の非決定性（結果の不一致）: 反復 %d の候補集合が初回と一致しません", i)
			break
		}
		checkDestructive("Propose")
	}

	if idleSender.Calls() != 0 {
		t.Errorf("Propose 中に送信が発生しました: %d 件", idleSender.Calls())
	}

	if len(s.Scenarios) == 0 {
		return
	}
	if len(baseCandidates) == 0 {
		t.Errorf("Propose が候補を0件返したためシナリオを実行できません")
		return
	}

	// Track which (candidateID, canonicalPlan) pairs have already run the auto-generated all-error scenario.
	testedAllErrors := make(map[string]bool)

	for idx, scenario := range s.Scenarios {
		name := scenario.Name
		if name == "" {
			name = "scenario"
		}
		envFactory := scenario.NewEnv
		if envFactory == nil {
			envFactory = s.NewEnv
		}

		var cand checks.Candidate
		if scenario.SelectCandidate != nil {
			var ok bool
			cand, ok = scenario.SelectCandidate(baseCandidates)
			if !ok {
				t.Errorf("シナリオ %q (%d): 候補を選択できませんでした", name, idx)
				continue
			}
		} else {
			cand = baseCandidates[0]
		}

		// 4. Plan validity and determinism across fresh TargetEnv instances.
		var basePlan []checks.PlannedRequest
		var baseCanon []byte
		planOK := true
		for iter := range iterations {
			env := envFactory()
			plan, err := checks.RunPlan(ctx, chk, cand, env, checks.WithLimits(s.Limits))
			if err != nil {
				t.Errorf("シナリオ %q: Plan 検証失敗: %v", name, err)
				planOK = false
				break
			}
			canon, err := checks.CanonicalPlan(plan)
			if err != nil {
				t.Errorf("シナリオ %q: 計画正規形の生成失敗: %v", name, err)
				planOK = false
				break
			}
			if iter == 0 {
				basePlan = plan
				baseCanon = canon
			} else if !bytes.Equal(canon, baseCanon) {
				t.Errorf("シナリオ %q: 正規形の不一致（非決定的な計画）: 反復 %d の正規形が初回と一致しません", name, iter)
				planOK = false
				break
			}
			checkDestructive("Plan")
		}
		if idleSender.Calls() != 0 {
			t.Errorf("シナリオ %q: Plan 中に送信が発生しました: %d 件", name, idleSender.Calls())
		}
		if !planOK {
			continue
		}

		// 5. Verify with scripted FakeSender behind RunVerify (recorder -> plan guard -> fake sender).
		runScenarioVerify(t, ctx, chk, cand, envFactory(), basePlan, scenario, name, s.Limits)
		checkDestructive("Verify")

		// 6. Auto-generated all-send-error scenario: Check must never return vulnerable when every send errors.
		key := cand.ID + "\x00" + string(baseCanon)
		if !testedAllErrors[key] {
			testedAllErrors[key] = true
			runAllErrorScenario(t, ctx, chk, cand, envFactory(), basePlan, name, s.Limits)
			checkDestructive("Verify(all-error)")
		}
	}
}

func runScenarioVerify(
	t TB,
	ctx context.Context,
	chk checks.Check,
	cand checks.Candidate,
	env *checks.TargetEnv,
	plan []checks.PlannedRequest,
	scenario Scenario,
	name string,
	limits checks.Limits,
) {
	t.Helper()

	fake := NewFakeSender(scenario.Responses)
	spy := &spyCheck{Check: chk}

	var rejectedCount int
	res, err := checks.RunVerify(
		ctx,
		spy,
		cand,
		env,
		plan,
		fake,
		checks.WithVerifyLimits(limits),
		checks.WithOnReject(func(_ context.Context, _ *http.Request, _ error) {
			rejectedCount++
		}),
	)

	if len(res.Violations) > 0 || rejectedCount > 0 {
		t.Errorf("シナリオ %q: 計画外送信が検出されました (拒否=%d): %v", name, rejectedCount, res.Violations)
	}

	if err != nil {
		t.Errorf("シナリオ %q: Verify 実行エラー: %v", name, err)
		return
	}

	checkEvidenceRule(t, name, spy, res)

	if res.Verdict != scenario.ExpectedVerdict {
		t.Errorf("シナリオ %q: 期待判定の不一致: 期待=%s, 実際=%s", name, scenario.ExpectedVerdict, res.Verdict)
	}
}

func runAllErrorScenario(
	t TB,
	ctx context.Context,
	chk checks.Check,
	cand checks.Candidate,
	env *checks.TargetEnv,
	plan []checks.PlannedRequest,
	name string,
	limits checks.Limits,
) {
	t.Helper()

	simErr := errors.New("checktest: simulated transport failure")
	errScript := make(map[int]ScriptedResponse, len(plan))
	for i := range plan {
		errScript[i] = ScriptedResponse{Err: simErr}
	}
	fake := NewFakeSender(errScript)
	spy := &spyCheck{Check: chk}

	var rejectedCount int
	res, err := checks.RunVerify(
		ctx,
		spy,
		cand,
		env,
		plan,
		fake,
		checks.WithVerifyLimits(limits),
		checks.WithOnReject(func(_ context.Context, _ *http.Request, _ error) {
			rejectedCount++
		}),
	)

	if len(res.Violations) > 0 || rejectedCount > 0 {
		t.Errorf("シナリオ %q (全送信エラー): 計画外送信が検出されました (拒否=%d): %v", name, rejectedCount, res.Violations)
	}
	if err != nil {
		t.Errorf("シナリオ %q (全送信エラー): Verify 実行エラー: %v", name, err)
		return
	}
	if spy.rawVerdict == checks.VerdictVulnerable || res.Verdict == checks.VerdictVulnerable {
		t.Errorf("シナリオ %q (全送信エラー): 証拠規則違反: 全送信がエラーのときに vulnerable を返しました", name)
	}
}

func checkEvidenceRule(t TB, name string, spy *spyCheck, res checks.VerifyResult) {
	t.Helper()

	if spy.rawErr != nil || spy.rawVerdict != checks.VerdictVulnerable {
		return
	}
	hasResponse := false
	for _, ex := range res.Evidence.Exchanges {
		if ex.Err == nil && ex.Error == "" {
			hasResponse = true
			break
		}
	}
	if !hasResponse {
		t.Errorf("シナリオ %q: 証拠規則違反: 応答を受信した交信が無い状態で vulnerable を返しました", name)
	}
	if strings.TrimSpace(spy.rawEvidence.Reasoning) == "" {
		t.Errorf("シナリオ %q: 証拠規則違反: 判定根拠が空の状態で vulnerable を返しました", name)
	}
}
