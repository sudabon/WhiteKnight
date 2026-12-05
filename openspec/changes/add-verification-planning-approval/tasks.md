# Tasks

## 1. 基盤（マイグレーション・設定・依存制約・テスト用 Check）

- [ ] 1.1 `candidate_plans` と `candidate_approvals` のマイグレーション（up/down、承認可否と計画ハッシュ・理由コードの整合 CHECK、有効な承認の部分ユニーク索引）を追加する。検証: `go test ./internal/plan -run 'TestMigrationCandidatePlans'` と `go test ./internal/approval -run 'TestMigrationCandidateApprovals'`（testcontainers の PostgreSQL）で、up/down が往復でき、承認可能なのに `plan_hash` が NULL の行と、同じ候補に有効な承認が2行ある状態の INSERT がいずれも制約違反になることを確認する
- [ ] 1.2 設定 `WK_PLAN_TIMEOUT`（既定 10 秒）と `WK_REPLAN_TIMEOUT`（既定 60 秒）を #1 の設定機構に追加する。検証: `go test ./internal/config -run 'TestPlanTimeouts'` で、既定値の適用と、0 以下・不正値の起動時エラーを確認する
- [ ] 1.3 golangci-lint の depguard に、`internal/plan` と `internal/approval` からの `internal/transport`・`internal/llm` の import 禁止を追加する。スコープ事前判定は `plan.ScopeChecker` インタフェースで受け取る。検証: `golangci-lint run ./internal/plan/... ./internal/approval/...` の指摘が0件であることを確認する。加えて、`go list -deps ./internal/plan/... ./internal/approval/... | grep -E 'whiteknight/internal/(transport|llm)'` の出力が空であることを確認する
- [ ] 1.4 テスト用 Check（クラス `x_safe` は非破壊、`x_destructive` は破壊）を `internal/plan/plantest` に実装する。計画内容・計画不能・パニック・停止を設定で切り替えられ、受け取った対象環境を記録する。検証: `go test -race ./internal/plan/plantest -run 'TestTestCheckContract'` で、#4 の契約テストキットに通常設定の両 Check が合格することを確認する

## 2. 計画の純粋ロジック（base URL・対象環境・候補1件の計画・ハッシュ・描画）

- [ ] 2.1 `BaseURLResolver` を実装する。有効な servers を宣言順に調べ、相対 server は `start_url` のオリジン基準で解決し、最後に `start_url` のオリジンを調べる。採用条件（http/https、ユーザ情報なし、`ScopeChecker` の許可）、表記の正規化、`out_of_scope` の説明（調べたホストの列挙）も実装する。検証: `go test ./internal/plan -run 'TestResolveBaseURL'` のテーブルで次を確認する
  - spec「base URL の決定」の5シナリオ（`https://api.example.com/v1`、`https://app.example.com`、`https://api.example.com/api`、apex 不一致での `out_of_scope` と説明中の `example.com`、操作ごとの server）
  - 既定ポートの除去（`:443`）と既定以外のポートの保持
  - ユーザ情報付き server の不採用
- [ ] 2.2 `EnvBuilder` を実装する。#9 の非秘匿情報を同じ Tx/Pool で読み、`checks.TargetEnv` と、名前から資格情報表示への対応を組み立てる。検証: `go test ./internal/plan -run 'TestEnvBuilder'` で、フェイクの #9 情報源（`userA`、秘密値 `secret-token-A`）から、対象環境に `anonymous`・`userA`・`Authorization`・ID ヒントが含まれることを確認する。また、リフレクションで全フィールドを走査し、`secret-token-A` が現れないことを確認する
- [ ] 2.3 `plan.Hash` を実装する（封筒 `v:1`、`checks.CanonicalPlan` の埋め込み、計画で使った非 anonymous コンテキストの資格情報表示を `auth_ctx` 昇順・ヘッダ名昇順で並べる、SHA-256 の小文字16進）。検証: `go test ./internal/plan -run 'TestPlanHash'` で次を確認する
  - `testdata/plan_hash.golden` とのバイト一致と、64文字の小文字16進であること
  - 本文の差・資格情報表示のヘッダ名の差でハッシュが変わること
  - 計画で使わないコンテキストの追加や、資格情報の値の違いではハッシュが変わらないこと
- [ ] 2.4 `Planner.PlanOne` を実装する。レジストリ取得（`check_unavailable`）、base URL（`out_of_scope`）、`checks.RunPlan` の別ゴルーチン実行と `WK_PLAN_TIMEOUT` での打ち切り、`*NotPlannableError` → `not_plannable`（理由文字列をそのまま保持）、その他のエラー → `plan_rejected`、全 URL の事前判定、ハッシュ計算を行う。検証: `go test -race ./internal/plan -run 'TestPlanOne'` で、spec「承認不可の判定と理由」の各シナリオを確認する
  - `order` を含む計画不能の理由がそのまま保持される
  - `https://evil.example.net/orders/1` を含む計画が `plan_rejected` になり、計画リクエストを持たない
  - パニックしてもテストプロセスが落ちずに `plan_rejected` になる
  - 停止する Check が期限で `plan_rejected` になる
  - 未登録クラスは `check_unavailable` になる
  - 事前判定のフェイクで拒否すると `out_of_scope` になる
- [ ] 2.5 `Render` を実装する。計画由来の URL・ヘッダ・本文にマスカーを適用した後に、保存済みの資格情報表示を `placeholder: true` のヘッダとして追加する。本文は `utf8`/`base64` で表示する。検証: `go test ./internal/plan -run 'TestRenderDryRun'` で次を確認する
  - `userA` のリクエストに `Authorization` / `{{auth:userA}}` のプレースホルダが付き、`****` に潰されない
  - anonymous のリクエストにはプレースホルダが付かない
  - 本文中の登録済み秘密値が `****` になる
  - 不正な UTF-8 の本文が `base64` になる
  - 出力全体に `secret-token-A` が含まれない

## 3. 計画の保存と調査後段ステップ

- [ ] 3.1 `plan.Repository` を実装する。全候補の結果を1トランザクションで保存し、その中でプロジェクト行を `FOR UPDATE` でロックして `investigating` を確認する（違えば何も書かない）。候補単位の UPSERT と読み出しも実装する。検証: `go test ./internal/plan -run 'TestPlanRepository'`（実 DB）で、保存と読み出しの往復でリクエスト・資格情報表示・ハッシュが一致すること、状態が `cancelled` のときに1行も書かれないことを確認する
- [ ] 3.2 `PlanningStep`（名前 `verification_planning`）を #8 の `PostStep` として実装する。候補を保存順に `PlanOne` で処理し、Destructive をレジストリの値で保存する。検証: `go test ./internal/plan -run 'TestPlanningStep'`（実 DB、テスト用 Check、#8 のパイプライン）で、spec「調査後段での検証計画の生成」の各シナリオを確認する
  - 2候補の計画が保存されて `awaiting_approval` に遷移する
  - 記録された対象環境に `secret-token-A` が無い
  - 候補0件でも成功する
  - 保存時の DB エラーで `failed` になり、理由が `post_step_failed`、説明に `verification_planning` が含まれる
  - 実行中に cancel すると計画が保存されず、状態は `cancelled` のまま
  - 1候補のパニックがあっても他候補は保存されて `awaiting_approval` になる
  - 同一入力の2プロジェクトで、同じ候補 ID の計画ハッシュが一致する

## 4. 候補一覧 API

- [ ] 4.1 候補一覧の読み出しを実装する。`REPEATABLE READ` の1トランザクションで、状態・候補・計画・承認・モデル・調査警告・ID ヒントを読む。承認状態（`none`/`approved`/`invalidated`）と `not_planned` を導出し、`warnings`（出所付き）と `object_types`（`hinted_by` 付き）を組み立てる。検証: `go test ./internal/approval -run 'TestCandidateView'`（実 DB）で次を確認する
  - 候補がクラス・エンドポイント・ファイル・行・ID の順に並ぶ
  - 計画行が無い候補が `not_planned` になる
  - `route_not_in_openapi` と `endpoint_without_handler` が出所 `static_analysis` で含まれる
  - 種別 `order` の `hinted_by` が `["userA"]` になる
  - オブジェクト種別0件で `object_types` が空配列になる
- [ ] 4.2 `GET /projects/{id}/candidates` の echo ハンドラを #1 の認証済みグループに登録する。`created`/`investigating` は 409、マスク失敗は 500 とする。検証: `go test ./internal/approval -run 'TestGetCandidatesAPI'`（httptest＋実 DB）で次を確認する
  - `awaiting_approval` で 200 と spec の各キー（`plan.plan_hash`、`plan.requests`、`approval.status` `none` など）が返る
  - `investigating` で 409 `invalid_state` が返る
  - 存在しない ID で 404 `not_found`、トークンなしで 401 が返る
  - 応答本文に `secret-token-A` が含まれない

## 5. 承認 API

- [ ] 5.1 `approval.Repository` を実装する。承認行の INSERT、無効化の一度きりの UPDATE、有効な承認と承認状態の読み出しを行う。検証: `go test ./internal/approval -run 'TestApprovalRepository'`（実 DB）で次を確認する
  - 承認 → 無効化 → 再承認で、状態が `approved` → `invalidated` → `approved` と遷移する
  - 無効化済みの行を再度 UPDATE できない
- [ ] 5.2 承認要求の解析と検証を実装する。1 MiB 上限、未知キー拒否、両配列空の拒否、クラス形式の検証（422 `invalid_request`）を行い、要素ごとの違反（`candidate_not_found`・`candidate_not_approvable`・`plan_hash_mismatch`・`plan_hash_required`・`destructive_confirmation_required`・`class_not_registered`）を `details` に集める。検証: `go test ./internal/approval -run 'TestValidateApprovalRequest'` のテーブルで、spec「承認 API の受付条件と入力」「候補単位とクラス単位の承認」の各入力について、コードと `details` の `field`・`reason` が期待どおりになることを確認する。あわせて、非破壊候補の `confirm_destructive` が無視されることも確認する
- [ ] 5.3 `approval.Service` と `POST /projects/{id}/approvals` ハンドラを実装する。プロジェクト行のロックと状態確認（409）、候補指定優先の集合決定、クラス指定での破壊的候補・承認不可候補の `skipped`、承認済み候補の `unchanged`、`RecordApproval(granted)` の同一トランザクション記録、応答（`approved`・`unchanged`・`skipped`・`approved_total`）を行う。検証: `go test ./internal/approval -run 'TestApprovalsAPI'`（httptest＋実 DB、テスト用 Check）で次を確認する
  - `x_safe`/`x_destructive` のクラス承認で `c-2` が `skipped` になる
  - 承認不可の `c-3` が `skipped` になる
  - 破壊的候補 `c-2` の個別承認が成功する
  - 確認フラグなしで `destructive_confirmation_required` になる
  - `plan_hash_mismatch` になる
  - 存在しない候補を含む要求で `c-1` も承認されない
  - 同じ要求の2回目が `unchanged` になり、`approval` 監査イベントが1件だけである
  - `verifying` で 409、トークンなしで 401 が返る
  - 監査イベントに actor `op-1`・操作 `granted`・計画ハッシュが記録される
- [ ] 5.4 監査記録の失敗と状態遷移との直列化を確認するテストを追加する。検証: `go test -race ./internal/approval -run 'TestApprovalAuditFailureRollsBack|TestApprovalVsVerifyTransition'` で次を確認する
  - 失敗する Recorder を注入すると要求がエラーになり、`approval.status` が `none` のままである
  - 承認要求と `awaiting_approval → verifying` の遷移を並行に実行した結果が、「承認が確定してから遷移」か「遷移後の承認が 409」のどちらかだけになる（100回反復）

## 6. 再計画と承認の無効化

- [ ] 6.1 `Replanner` を実装し、#9 の変更フックに登録する。`awaiting_approval` 以外では何もしない。同じトランザクションで全候補に `PlanOne` を実行して UPSERT し、ハッシュが変わった承認と承認不可になった承認を無効化して、`RecordApproval(invalidated)` を記録する。`WK_REPLAN_TIMEOUT` を超えたらエラーを返す。検証: `go test ./internal/plan ./internal/approval -run 'TestReplan'`（実 DB、#9 の API 経由）で、spec「認証コンテキスト変更時の再計画と承認の無効化」の各シナリオを確認する
  - `userB` の削除で `c-1` が `invalidated` になり、actor `op-2`・理由 `became_unapprovable` が記録される
  - `admin` の登録で `c-1` のハッシュが `h2` になり、`invalidated` になる。`h2` で再承認すると `approved` に戻る
  - anonymous だけを使う `c-5` は `approved` のままで、無効化イベントが無い
  - `c-3` が承認可能になり、状態は `none`
  - `created` での変更では計画が作られない
- [ ] 6.2 再計画の失敗時に、認証コンテキストの変更ごとロールバックされることを確認するテストを追加する。検証: `go test ./internal/plan -run 'TestReplanFailureRollsBack'` で、計画保存に失敗するリポジトリを注入した状態で `admin` を登録すると、API がエラーを返すことを確認する。あわせて、`GET /projects/{id}/auth-contexts` に `admin` が無いこと、各候補の計画ハッシュと承認状態が変更前と一致することを確認する

## 7. 動的検証への引き渡し

- [ ] 7.1 `approval.ApprovedPlans` と `*PlanIntegrityError` を実装する。有効な承認行と計画を結合して読み、`plan.Hash` を再計算し、3つの値（再計算値・計画行・承認行）を照合する。検証: `go test ./internal/approval -run 'TestApprovedPlans'`（実 DB）で次を確認する
  - `c-1` 承認済み・`c-2` 未承認・`c-3` `invalidated` のとき、`c-1` だけが返る
  - DB 上の `c-1` の計画 URL を直接書き換えると `*PlanIntegrityError{CandidateID:"c-1"}` が返り、計画が0件である
  - 返した計画から `EnvBuilder.Build` で作った対象環境で `checks.RunPlan` をやり直すと、同じハッシュになる

## 8. 配線と横断確認

- [ ] 8.1 `cmd/server` の起動処理に配線を追加する。`PlanningStep` を後段ステップとして、`Replanner` を #9 のフックとして登録し、`ScopeChecker` を #3 の `Gate.Precheck` に接続し、2つのルートを登録する。検証: `go test ./cmd/server -run 'TestStartupWiresPlanning'` で次を確認する
  - 後段ステップ `verification_planning` とフックが登録されている
  - 起動したサーバで、トークンなしの `GET /api/v1/projects/x/candidates` と `POST /api/v1/projects/x/approvals` が 401 になる
- [ ] 8.2 計画・承認の工程で送信も LLM 呼び出しもしないことを確かめる結合テストを追加する。検証: `go test ./internal/approval -run 'TestNoActiveSendDuringPlanningAndApproval'` で、観測用の `httptest.Server` を `start_url`・allowlist・servers に指定した状態で、次を順に行う。調査、候補一覧の取得、承認、`admin` 登録による再計画。その後、観測サーバの受信件数が0、監査の `http_exchange` が0件、フェイク LLM サーバの計画工程中の受信件数が0であることを確認する。LLM を無効化した設定でも `awaiting_approval` に到達し、計画が保存されることを確認する
- [ ] 8.3 品質ゲートを通す。検証: `go test -race ./internal/plan/... ./internal/approval/... ./cmd/server/...` がすべて成功し、`golangci-lint run ./...` の指摘が0件で、CI（#1 の go test / lint ジョブ）が緑になることを確認する
