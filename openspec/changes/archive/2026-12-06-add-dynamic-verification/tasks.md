# Tasks

## 1. 設定とスキーマ

- [x] 1.1 #1 の設定機構に `verify_candidate_timeout`（既定 10 分、1 秒〜1 時間）を追加する。範囲外では起動を拒否することを、`go test ./internal/config -run TestConfig_VerifyCandidateTimeout`（既定値・下限・上限・範囲外の 4 ケース）で確認する
- [x] 1.2 `verification_runs`・`verification_items`・`findings`・`finding_exchanges` のマイグレーション（up / down、タイムスタンプ版）を追加する。`go test ./internal/verify -run TestMigration_VerificationTables`（実 DB）で次を確認する: verdict の CHECK 違反が拒否される、`(project_id, candidate_id)` の重複が拒否される、`verification_runs.project_id` の重複が拒否される

## 2. オラクル基盤（`internal/verify/oracle`）

- [x] 2.1 `Observation`・`Observe`・`Classify` を実装する。切り詰めは #4 の `checks.BodyTruncated(resp)` で判定する。`go test ./internal/verify/oracle -run 'TestObserve|TestClassify'` で、応答なし・切り詰め・6 分類（`2xx` `3xx` `denied` `4xx` `5xx` `missing`）がすべて期待どおりになることを確認する
- [x] 2.2 `Match`（JSON Pointer の `Ignore` / `Only`）・`EqualBody`・`EqualResponse` を実装する。`go test ./internal/verify/oracle -run TestEqual` で、spec「応答の観測と比較の部品」の 4 シナリオ（キー順・空白、指定項目のみ、非 JSON の 1 バイト差、切り詰めによる比較不能）が通ることを確認する
- [x] 2.3 `Differential` を実装する。`go test ./internal/verify/oracle -run TestDifferential` で、spec の 4 シナリオ（`signal` / `no_signal` / 基準 500 で `indeterminate` / 2xx で内容が異なる場合の `indeterminate`）と、切り詰め時の `indeterminate` が通ることを確認する
- [x] 2.4 ラウンド単位の `Boolean` を実装する。`go test ./internal/verify/oracle -run TestBoolean` で、spec の 4 シナリオ（偽条件だけが異なる、真条件がベースラインを再現しない、ベースラインが不安定、ラウンド間で揺れる）が通ることを確認する
- [x] 2.5 `Measurement`・`Measure`・`ReportTiming`・`TimingRule`（既定 0.5 / 0.8 / 0.5 / 3）・`TimeDelay` を実装する。`go test ./internal/verify/oracle -run 'TestTimeDelay|TestMeasure'` で次を確認する: spec の数値例 4 件、スロットが無いときに `OK=false` になり結果が `indeterminate` になること、応答なしの時間差要求があれば `indeterminate` になること
- [x] 2.6 `StatusSchema` を実装する（`$ref` は正規化モデル内のキー参照として解決する）。`go test ./internal/verify/oracle -run TestStatusSchema` で、spec の 3 シナリオに加えて、スキーマがあるのに JSON でない場合に `indeterminate` になることを確認する
- [x] 2.7 オラクルの import 制約と、判定根拠の決定性のテストを追加する。`go test ./internal/verify/oracle -run 'TestOracleImports|TestReasoningDeterministic'` で次を確認する: `go list -deps` に `internal/verify`・`internal/transport`・`internal/checks/builtin` が含まれないこと、同じ入力を 2 回与えて判定根拠がバイト単位で一致すること

## 3. 所見リポジトリ

- [x] 3.1 所見と交信の保存を実装する。保存前に #3 のマスカーを通し、`crypto.Envelope` で暗号化する（AAD `finding:v1|…`、`finding_exchange:v1|…`）。本文は 64 KiB で切り詰める。保存は、プロジェクト行を `FOR UPDATE` で読んで `verifying` を確かめた同じ Tx で行う。`go test ./internal/verify -run TestFindingRepo_Save` で次を確認する: 応答のマーカー文字列が DB の生の列に現れないこと、登録済み秘密値が `****` になること、`cancelled` のプロジェクトでは保存されないこと
- [x] 3.2 一覧（交信本文を除く・`candidate_id` 昇順・判定での絞り込み）、`summary`、`progress`、詳細（`seq` 昇順）の読み出しと、表示時の再マスクを実装する。`go test ./internal/verify -run TestFindingRepo_Read` で次を確認する: 暗号文を別の行へ移すと `detail_error: "decryption_failed"` になり他の行は返ること、記録後に登録した秘密値が表示時にマスクされること

## 4. 送信チェーン

- [x] 4.1 観測アダプタを実装する。全送信に `transport.WithNoRetry` を付け、リダイレクト追従は付けない。`PlanIndexOf` をキーに `ExchangeID` / `Timing` / `BodyTruncated` を収集し、計測スロットへ書き込む。監査記録の失敗を検出したら中断フラグを立てて context を取り消す。`go test ./internal/verify -run TestObserver` で、フェイクの下位 Sender を使って各動作を確認する
- [x] 4.2 計画ガードの `OnReject` を `RecordScopeDecision`（`denied`・`outside_approved_plan`・候補 ID）に接続し、記録失敗時は中断させる。`go test ./internal/verify -run TestRejectAudit` で次を確認する: 拒否 1 件につき監査が 1 件記録されること、取り消しによる拒否は記録されないこと、記録失敗で中断フラグが立つこと
- [x] 4.3 証拠交信のエラー種別の分類（D8 の表）を実装する。`go test ./internal/verify -run TestClassifyExchangeError` で、6 種別すべてを確認する
- [x] 4.4 チェーンの組み立て（`RunVerify` に「観測アダプタ → #9 ハーネス → #3 Gate」を下位 Sender として渡す）を実装する。`httptest.Server`（`allowed_internal_cidrs: ["127.0.0.1/32"]`）を使う結合テスト `go test ./internal/verify -run TestChain` で次を確認する: 受信側には `Authorization` が届くが証拠には無く、監査では `****` になること（`CredentialsNotInEvidence`）、計画外の要求が受信されないこと（`OutsidePlanNotDelivered`）、503 が 1 回しか受信されないこと（`NoRetryOn503`）、送信時に内部アドレスへ解決されると `out_of_scope` になること（`OutOfScopeAtSendTime`）

## 5. 検証開始 API

- [x] 5.1 `POST /projects/{id}/verify` を実装する。1 つの Tx で、遷移・`approval.ApprovedPlans`・スナップショットの INSERT・`jobs.Enqueue` を行う。`go test ./internal/verify -run TestStartVerify` で、spec「検証開始 API」の全シナリオ（202、`no_approved_candidates`、`invalid_state` の 5 状態、`plan_integrity_mismatch`、2 件同時の要求で 1 件だけ 202、404、401、本文の無視）と、`state_transition` の actor がオペレータであることを確認する
- [x] 5.2 ジョブ種別 `verify` と API ルートを `cmd/server` の組み立て部に登録する。`go build ./...` が通り、`go test ./cmd/server -run TestRoutes_Verify` でルートが認証済みグループにあることを確認する

## 6. 検証ジョブ

- [x] 6.1 送信準備を実装する。内容は、引き渡しの再取得、`EnvBuilder.Build`、`plan.Hash` の再計算とスナップショットとの照合、ハーネスの構築、失敗コード（`plan_integrity_mismatch` / `credentials_unavailable`）である。`go test ./internal/verify -run 'TestVerifyJob_PlanTamperedAfterStart|TestVerifyJob_CredentialsUnavailable'` で、対象の受信件数が 0 で、`failure.code` が期待どおりになることを確認する
- [x] 6.2 候補の逐次実行・期限と猶予・判定の写像（D8）を実装する。`go test ./internal/verify -run 'TestVerifyJob_Sequential|TestVerifyJob_Timeout|TestVerifyJob_PanicContinues|TestVerifyJob_CheckUnavailable|TestVerifyJob_ContractViolation|TestVerdictMapping'` で次を確認する: 次の候補の最初の送信が、前の候補の終了より後になること。期限 2 秒の停止 Check が約 2 秒で `verify_timeout` になること。パニック時に証拠 1 件付きの `verify_error` になること。`check_unavailable` と `contract_violation` になること
- [x] 6.3 取り消しと監査不能の処理を実装する。`go test ./internal/verify -run 'TestVerifyJob_CancelStopsSending|TestVerifyJob_AuditUnavailable'` で次を確認する: cancel の応答以降に対象の新しい受信が 0 で、所見が保存されず、状態が `cancelled` のままであること。監査ストアが障害のとき、対象の受信が 0 で `failure.code` が `audit_unavailable` になること
- [x] 6.4 完了時の `reporting` への遷移と、所見保存失敗時の `failed` を実装する。`go test ./internal/verify -run 'TestVerifyJob_CompletesToReporting|TestVerifyJob_LLMDisabled|TestVerifyJob_PersistFailure'` で次を確認する: 承認済み 3 件で所見が 3 件になり `reporting` に遷移すること、LLM 無効で stage `verifying` の使用量が 0 件であること、保存失敗で `failed` になること
- [x] 6.5 流量と計測の結合テストを追加する。`go test ./internal/verify -run 'TestVerifyJob_RespectsRateLimit|TestMeasure_ExcludesRateWait'` で次を確認する: `rate_limit_rps` 2 で 5 件の最初と最後の受信の差が 1.9 秒以上になること、`rate_limit_rps` 0.5 で `Measure` の計測値が 3 件とも 1 秒未満になること

## 7. LLM 注記

- [x] 7.1 `inconclusive` の所見に限った注記を実装する（stage `verifying`、purpose `verify.inconclusive_note`、マスク済みの入力、出力は 2,000 文字で切り詰め、失敗時は注記なし）。#5 の `llmtest` フェイクを使う `go test ./internal/verify -run TestAnnotate` で次を確認する: 「脆弱である」と返されても判定が `inconclusive` のままで、注記が出所 `llm` で保存され、使用量が 1 件記録されること。タイムアウトで `llm_note` が null になり、`reporting` まで完了すること。`vulnerable` / `not_vulnerable` では呼び出しが 0 件であること。フェイクが受信したプロンプトに登録済み秘密値が含まれないこと

## 8. 所見 API

- [x] 8.1 `GET /projects/{id}/findings` を実装する。`go test ./internal/verify -run TestFindingsAPI` で、spec「所見一覧 API」の 4 シナリオと、404・401、判定の順序（404 → 409 → 422）を確認する
- [x] 8.2 `GET /projects/{id}/findings/{finding_id}` を実装する。`go test ./internal/verify -run TestFindingDetailAPI` で次を確認する: 交信 3 件が送信順に返り、計画エントリ位置と監査の交信 ID を含むこと。本文の `utf8` / `base64` の表現。別プロジェクトの ID または存在しない ID で 404 になること。`verifying` 中は 409 になること

## 9. 受け入れと品質

- [x] 9.1 Phase 1 受け入れ 3 の機械検証として、`go test ./internal/verify -run TestVerify_AuditMatchesFindings` を追加する。正常候補・計画外送信の候補・未承認候補を含むプロジェクトで検証を完了させ、次を確認する: 監査の `http_exchange` のすべての ID が、ちょうど 1 つの所見の、計画エントリ位置を持つ証拠交信に現れること。その候補が開始時に承認済みだったこと。未承認候補の計画の要求が受信されていないこと
- [x] 9.2 `make lint` と `go test -race ./...` を実行し、どちらも成功することを確認する（#3 の送信経路の lint で `internal/verify` と `internal/verify/oracle` に違反が無いことを含む）
