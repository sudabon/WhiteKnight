# Design

## Context

動機は proposal.md の Why を参照。要求は `specs/verification-approval/spec.md` を参照。

- **前提となる change**:
  - #1: 状態機械、行ロック、オペレータ認証、エラー形式、設定、マイグレーション基盤
  - #3: スコープ事前判定、監査、マスカー
  - #4: Plan 実行器、計画正規形、対象環境の型、レジストリ
  - #6: servers と Objects を持つ正規化モデル
  - #8: 後段ステップの拡張点、保存済みの候補・モデル・警告
  - #9: 非秘匿の認証コンテキスト情報、変更フック
- **後続の change**:
  - #11: 承認済み計画を受け取り、plan-bound Sender で送信を計画に縛る
  - #14: 承認情報をレポートに載せる
  - #15: 候補画面と承認画面を作る
- **SPEC が定める制約**:
  - §6: `Plan` と `Verify` の送信内容は一致させる
  - §7.3: 候補ごとに認証コンテキストを組み、破壊的候補に印を付ける
  - §10: 承認は候補単位またはクラス単位。破壊的候補は個別承認。dry-run 表示が実行内容と一致すること
  - §11: 状態遷移はサーバ側で強制する
- **共通決定 B**:
  - base URL の規則
  - 計画ハッシュは #10 が算出し、#11 が送信時に照合する
  - dry-run の秘密はプレースホルダで表示する
  - LLM が無効でも全機能が動く

### Assumptions（他 change のインタフェースに置く前提）

- **A1（#1、計画の前提1）**:
  - オペレータ ID は `auth.OperatorID(ctx)` で取得でき、これを承認者として記録する。認証方式は、設定ファイルの静的トークン（ハッシュ保存）である。
  - トランザクション内でプロジェクト行を `Service.LockState(ctx, tx, id)`（`SELECT … FOR UPDATE`）でロックし、状態を読める。`Service.Transition` / `TransitionTx` も同じ行ロックを取る。
  - `apierr.Error{Status, Code, Message, Details}` を使う。`Details` の各要素は `{field, reason}` の形である。
  - `db.WithTx` を使う。設定は `WK_` 接頭辞の環境変数で与える。
- **A2（#3）**:
  - `Gate.Precheck(ctx, projectID, rawURL)` は、送信時と同じ照合規則で判定する。名前解決をせず、監査にも記録しない。
  - `audit.Recorder.RecordApproval(ctx, tx, …)` は、呼び出し元のトランザクション内で記録する。actor はオペレータでなければならない。詳細には、操作種別（`granted` / `invalidated`）と本設計 D10 の項目を持てる。
  - `mask.Masker` は、ヘッダ・URL・本文に監査と同じマスク規則を適用する。秘密値の供給元は #9 の `SecretSource` である。
- **A3（#4）**:
  - `checks.RunPlan` は、クラス一致の確認、パニックの回収、計画の妥当性検証を行う。理由付きの計画不能は `*checks.NotPlannableError` として返り、`errors.As` で判別できる。
  - `checks.CanonicalPlan` は、決定的な正規形（`v:1` JSON）を返す。
  - `checks.TargetEnv{BaseURL, Model, AuthContexts []AuthContextInfo}` には秘密値のフィールドが無い。
  - レジストリは `Get(class)` で Check を返し、Destructive を登録時の値で保持する。
  - 候補 ID は #4 が決定的に導出し、#8 はそれをそのまま保存する（オーケストレータ決定 D4 は解決済み）。
- **A4（#6）**:
  - `Endpoint.Servers` は有効な servers を宣言順に持つ。各要素は `URL`・`ResolvedURL`・`Host`（相対 URL なら空）・`BasePath` を持つ。
  - `Objects` の各要素は `Kind`・`IDParams`・`IDField`・`OwnerFields`・`TenantFields`・`Confidence` を持つ。
  - `CanonicalModel.Warnings` に正規化の警告がある。
- **A5（#8）**:
  - `investigation.PostStep{Name(); Run(ctx, PostStepInput{ProjectID, Model, Candidates})}` を、起動時に `RegisterPostStep` で登録する。
  - cancel はコンテキストの取り消しで通知される。後段ステップがエラーを返すと `post_step_failed` になる。
  - 保存済みの候補（クラス・エンドポイント・SourceRef 順）、正規化モデル、`investigation_warnings`（静的解析の警告と `candidate_rejected`）を、リポジトリ IF で読める。
- **A6（#9）**:
  - 認証コンテキストを変更できるのは `created` / `awaiting_approval` のときだけで、変更はプロジェクト行をロックしたトランザクション内で行う。
  - 確定前に、登録済みフックを同じトランザクション内で呼ぶ。フックの引数は、プロジェクト ID、操作したオペレータ ID、操作種別、コンテキスト名である。フックがエラーを返すと、変更全体がロールバックされる。
  - 同じトランザクション内から読める非秘匿情報の取得 IF を持つ。返す内容は、`checks.AuthContextInfo`（名前・付与ヘッダ名・既知 ID ヒント）と、付与ヘッダごとのプレースホルダ表示である。表示値は `{{auth:<名前>}}` を含み、実値を含まない。
- **A7（#11）**:
  - 承認済み計画は本 change の引き渡し IF からだけ取得する。計画ハッシュの再計算には本 change の `plan.Hash` を使う。
  - `awaiting_approval → verifying` の遷移は #1 の `Service.TransitionTx`（行ロック付き。#11 D2）で行う。
- **A8（計画の前提3・4・5）**:
  - Phase 1 の LLM 利用は、正規化補完・オラクル補助・レポート文章化に限る。リクエスト列の生成は Phase 2 で扱う。そのため、計画工程は LLM を呼ばない。
  - BOLA の対象 ID は、#9 の既知 ID ヒントで与えられる。
  - start_url のクロールと多段リクエスト（前段の応答値を後段に注入するもの）は Phase 2 で扱う。

## Goals / Non-Goals

**Goals:**
- 計画の生成と再計画を、同じ関数（候補1件の計画）で行う。こうすることで、初回の計画と再計画で結果がずれないようにする。
- 「承認した計画ハッシュ＝保存済み計画から再計算したハッシュ＝#11 が照合するハッシュ」を1つのハッシュ関数で保証し、ゴールデンテストで固定する。
- 承認・再計画・`verifying` への遷移をプロジェクト行ロックで直列化し、競合しても承認と計画がずれないようにする。
- 計画工程と承認工程には、送信手段も LLM クライアントも渡さない。これを型（依存の注入）と lint で強制する。

**Non-Goals:**
- 承認の取り消し API（承認は追加のみ。取り消したい場合はプロジェクトを cancel する）。Phase 2 で検討する。
- 候補一覧のページングと候補単位の詳細 API。MVP の規模では一覧1回で返す。
- 計画工程での `scope_decision` 監査記録。送信を伴わない事前判定は承認不可理由として DB に残し、送信時の判定は #3 が記録する。
- 動的検証の開始条件（承認済み1件以上）の判定と、plan-bound Sender（#11）。
- 資格情報の付与（#9 のハーネス）と、マスク規則そのもの（#3）。

## Decisions

### D1. パッケージ構成と依存の向き
- `internal/plan`:
  - `BaseURLResolver`（base URL の決定）
  - `EnvBuilder`（対象環境と資格情報表示の組み立て）
  - `Planner`（候補1件の計画。`RunPlan`、時間上限、事前判定、承認不可の分類）
  - `Hash`（計画ハッシュ）
  - `Render`（dry-run の描画とマスク）
  - `Repository`（`candidate_plans`）
  - `PlanningStep`（#8 の `PostStep` 実装）
  - `Replanner`（#9 フックの実装）
- `internal/approval`:
  - `Service`（承認の検証と記録、無効化）
  - `Repository`（`candidate_approvals`）
  - `ApprovedPlans`（#11 向けの引き渡し）
  - echo ハンドラ（`GET /projects/{id}/candidates`、`POST /projects/{id}/approvals`）
- 依存の向きは `approval` → `plan` → `checks`・`model` とする。どちらのパッケージも `internal/transport` と `internal/llm` を import しない。スコープ事前判定は `plan.ScopeChecker` インタフェース（`Precheck(ctx, projectID, rawURL) (allowed bool, reason string)`）として受け取り、`cmd/server` で #3 の `Gate.Precheck` に接続する。depguard で、`internal/plan` と `internal/approval` からの `internal/transport`・`internal/llm` の import を禁止する。
- **不採用案**:
  - 承認を `internal/plan` に同居させる案: 計画（調査ジョブ側）と承認（API 側）でトランザクションの持ち方が違い、テストも分けたいので採らない。
  - `transport` を直接 import する案: Sender 型に手が届くため、「送信手段を持たない」ことを構造的に保証できない。

### D2. 候補1件の計画（初回と再計画で共通）
`Planner.PlanOne(ctx, cand, env) PlanResult` は、次の順に処理する。

1. レジストリから Check を取得する。無ければ `check_unavailable` とする。
2. base URL を決める（D3）。決まらなければ `out_of_scope` とする。
3. `checks.RunPlan` を、候補ごとの時間上限（`WK_PLAN_TIMEOUT`、既定 10 秒）付きで実行する。
   - `RunPlan` は別ゴルーチンで実行し、`select` で期限を待つ。Check がコンテキストを無視しても、期限で打ち切って `plan_rejected` にする。
   - `*NotPlannableError` → `not_plannable`。説明には Check の理由文字列をそのまま入れる。
   - それ以外のエラー（妥当性違反、パニック、期限超過）→ `plan_rejected`。説明は #4 のエラー文字列を使う。内部の絶対パスは含めない。
4. 計画の全リクエスト URL を `ScopeChecker` で事前判定する。1件でも拒否されたら `out_of_scope` とする。#4 の同一オリジン検証があるので通常は到達しない、多層防御である。
5. 承認可能な場合は、計画で使った非 anonymous の認証コンテキストの資格情報表示を集め（D4）、計画ハッシュを計算する（D5）。

候補は保存順に1件ずつ処理する（並列化しない）。結果の決定性を優先し、Plan は CPU だけを使う処理なので並列化しても得が小さい。

### D3. base URL の決定
- 候補のエンドポイントの `Servers` を宣言順に調べ、次に `start_url` のオリジンを調べる。
- **相対 server**: `Host` が空の server は、`ResolvedURL` を `start_url` のオリジンを基準に `url.ResolveReference` で解決する。
- **採用条件**: スキームが http/https、ユーザ情報が無い、ホストが空でない、`ScopeChecker` が許可する。
- **base URL の組み立て**: スキームとホストを小文字にし、既定ポートを除き、パスの末尾 `/` を除く。クエリとフラグメントは捨てる。#4 の正規形と同じ表記にそろえ、#4 の「base パス配下」検証と矛盾しないようにする。
- **out_of_scope の説明**: 調べたホストを重複なく出現順に列挙する。
- **Assumption**: 相対 server を `start_url` 基準で解決するのは本 change の解釈である（OpenAPI は文書の配置先を基準にするが、WhiteKnight は文書の配置先を持たない）。解決結果は dry-run の `base_url` に表示され、承認前にオペレータが確認できる。
- **不採用案**:
  - allowlist に一致する server が複数あるとき、オペレータに選ばせる案: 計画の決定性が下がり、API も増えるため採らない。宣言順で最初のものを使う。

### D4. 対象環境と資格情報表示
- `EnvBuilder.Build(ctx, q, projectID, baseURL)` は、#9 の非秘匿情報取得 IF（A6）を同じ `q`（Tx または Pool）で呼ぶ。そのうえで、`checks.TargetEnv{BaseURL, Model: 保存済みモデル, AuthContexts}` と、名前 → 資格情報表示（`[]HeaderDisplay{Name, Value}`）の対応を返す。
- 資格情報表示は、計画ハッシュの入力（D5）と dry-run の描画（D7）の両方に使う。保存時は `candidate_plans.credentials` に、計画で使ったコンテキスト分だけ保存する。描画も再計算も保存済みの値から行い、表示とハッシュの入力が常に同じになるようにする。
- **不採用案**: dry-run 表示のたびに #9 から表示を取り直す案。保存時と表示時で値がずれると、承認したハッシュと表示が対応しなくなるため採らない。

### D5. 計画ハッシュ
- 構造体だけ（map は使わない）を `encoding/json` で直列化した、次の封筒の SHA-256 を小文字16進で表す。

  ```go
  type hashInput struct {
      V           int             `json:"v"`           // 1
      Plan        json.RawMessage `json:"plan"`        // checks.CanonicalPlan の出力
      Credentials []credBinding   `json:"credentials"` // auth_ctx 昇順
  }
  type credBinding struct {
      AuthCtx string          `json:"auth_ctx"`
      Headers []HeaderDisplay `json:"headers"`         // 正規化ヘッダ名の昇順
  }
  ```

- `Credentials` には、計画で使った非 anonymous の認証コンテキストだけを入れる。使っていないコンテキストを追加・削除しても、ハッシュは変わらない。
- 公開する関数は `plan.Hash(reqs []checks.PlannedRequest, creds []CredBinding) (string, error)` だけとし、#10 と #11 がこれを使う。`testdata/plan_hash.golden` でバイト列とハッシュ値を固定する。
- **不採用案**: `CanonicalPlan` の出力だけをハッシュする案（#4 の Assumption）。dry-run に表示される資格情報ヘッダ（例: `Authorization` か `Cookie` か）がハッシュに含まれないので、認証種別を変えても承認が有効なまま、実際の送信だけが変わってしまう。#4 の正規形は封筒の中にそのまま入れるので、#4 の決定とは両立する。

### D6. 永続化
マイグレーションを1本追加する（up / down）。

```sql
CREATE TABLE candidate_plans (
  project_id           <projects.id 型> NOT NULL,
  candidate_id         text NOT NULL,
  approvable           boolean NOT NULL,
  destructive          boolean NOT NULL,
  base_url             text,
  requests             jsonb,      -- []PlannedRequest（本文は base64）
  credentials          jsonb,      -- []credBinding（プレースホルダ表示のみ）
  plan_hash            text,
  unapprovable_code    text CHECK (unapprovable_code IN
                         ('out_of_scope','not_plannable','plan_rejected','check_unavailable')),
  unapprovable_message text,
  planned_at           timestamptz NOT NULL,
  PRIMARY KEY (project_id, candidate_id),
  FOREIGN KEY (project_id, candidate_id) REFERENCES candidates (project_id, id),
  CHECK ((approvable AND plan_hash IS NOT NULL AND unapprovable_code IS NULL)
      OR (NOT approvable AND plan_hash IS NULL AND unapprovable_code IS NOT NULL))
);

CREATE TABLE candidate_approvals (
  id                    uuid PRIMARY KEY,
  project_id            <projects.id 型> NOT NULL,
  candidate_id          text NOT NULL,
  plan_hash             text NOT NULL,
  via                   text NOT NULL CHECK (via IN ('candidate','class')),
  destructive_confirmed boolean NOT NULL,
  approved_by           text NOT NULL,
  approved_at           timestamptz NOT NULL,
  invalidated_at        timestamptz,
  invalidated_by        text,
  invalidation_reason   text CHECK (invalidation_reason IN ('plan_changed','became_unapprovable')),
  FOREIGN KEY (project_id, candidate_id) REFERENCES candidates (project_id, id)
);
CREATE UNIQUE INDEX candidate_approvals_active
  ON candidate_approvals (project_id, candidate_id) WHERE invalidated_at IS NULL;
```

- **`not_planned`**: 保存しない。候補はあるが `candidate_plans` に行が無い場合に、読み出し時に導出する。
- **承認状態**: 有効行（`invalidated_at IS NULL`）があれば `approved`、無効化済みの行だけがあれば `invalidated`、どちらも無ければ `none` とする。
- **承認行の更新**: 無効化の項目を一度だけ埋める UPDATE に限る。承認行の DELETE はしない。追記専用の正本は `audit-trail` が持ち、この表は現在状態を高速に引くためのものである。
- **暗号化しない理由**: 計画と資格情報表示は秘密を含まない。#4 が資格情報ヘッダと `{{auth:` を禁止し、対象環境に秘密値が無いためである。
- **初回保存**: 後段ステップは、全候補の結果をメモリで作ってから1つのトランザクションで保存する。その中で、プロジェクト行を `FOR UPDATE` でロックし、`investigating` であることを確認する。違えば何も書かずに終える（cancel との競合対策。#8 D8 と同じ方式）。

### D7. 候補一覧の読み出しと描画
- **一貫した読み出し**: 1つの `REPEATABLE READ` 読み取りトランザクションで、次をまとめて読む。プロジェクトの状態、候補、計画、承認、保存済みモデル（Objects と Warnings）、調査警告、#9 の ID ヒント（`hinted_by` 用）。
- **描画の手順**:
  1. 計画由来の URL・ヘッダ・本文に `mask.Masker` を適用する。
  2. その後に、保存済みの資格情報表示をプレースホルダのヘッダ（`placeholder: true`）として追加する。

  この順にするのは、プレースホルダのヘッダ（例: `Authorization`）が認証系ヘッダのマスク規則で `****` に潰されないようにするためである。
- **本文の表示**: `utf8.Valid` が真なら `utf8`、偽なら `base64` で返す。
- **マスク失敗時**: `SecretSource` がエラーを返したら 500 にする（フェイルクローズ）。
- **warnings の並び**: 出所の順（`normalization` → `static_analysis` → `investigation`）に、各出所の保存順で連結する。
- **object_types**: 種別名の昇順に並べる。`hinted_by` は、ID ヒントにその種別名を持つコンテキスト名の昇順とする。

### D8. 承認の処理
1. 本文を最大 1 MiB で読み、`json.Decoder.DisallowUnknownFields` で解析する。形式違反は 422 `invalid_request` にする。
2. `db.WithTx` の中で次を行う。
   1. プロジェクト行を `FOR UPDATE` でロックし、状態が `awaiting_approval` であることを確認する。違えば 409。
   2. 計画と有効な承認を読む。
   3. 候補指定・クラス指定のすべての要素を検証し、違反を `details`（`{field: "candidates[i]" | "classes[i]", reason}`）に集める。1件でもあれば 422 `approval_rejected` を返し、ロールバックする。
   4. 承認の対象を集合として決める。候補指定を優先し、残りをクラス指定で補う。
   5. 承認済みでない候補だけ承認行を INSERT し、`RecordApproval(granted)` を同じトランザクションで記録する。
- `verifying` への遷移も同じ行ロックを取るので、承認と遷移は直列化され、spec の「遷移後の承認は 409」が成り立つ。
- **不採用案**:
  - `plan_hash` をすべての候補で必須にする案: 破壊的でない候補をクラス単位で承認する、という SPEC §10 の運用と相いれないため採らない。破壊的候補だけ必須にする。
  - 部分成功（有効な要素だけ承認する）案: オペレータの意図と違う集合が承認されうるため採らない。全体拒否にする。

### D9. 再計画と承認の無効化
- `Replanner` は #9 のフックとして登録する。#9 のトランザクション（プロジェクト行はロック済み）の中で、次を行う。
  1. 状態が `awaiting_approval` でなければ何もしない。
  2. 同じトランザクションで #9 の変更後の情報を読み、全候補に `PlanOne` を実行する。
  3. `candidate_plans` を候補ごとに UPSERT する。
  4. 有効な承認のうち、新しい計画ハッシュと一致しないもの（承認不可を含む）を無効化し、`RecordApproval(invalidated)` を候補ごとに記録する。
- 全体の時間上限（`WK_REPLAN_TIMEOUT`、既定 60 秒）を超えた場合や、DB・監査でエラーが起きた場合は、エラーを返す。#9 がそれを受けて変更全体をロールバックする（spec「再計画を完了できない」）。
- **不採用案**:
  - コミット後に非同期で再計画する案: 再計画が終わるまでの間に、古い承認のまま `verify` が始まりうるため採らない。
  - 認証コンテキストが変わったら全承認を無条件に無効化する案: 計画に影響しない変更（無関係なコンテキストの追加など）でも再承認が必要になり、運用負荷が高いので採らない。ハッシュ比較で判定する。

### D10. 監査ペイロード
- **`granted`**:
  - summary: `{action:"granted", approved_count}`
  - detail: `{requested:{candidates:[id…], classes:[…]}, approved:[{candidate_id, plan_hash, via, destructive_confirmed}]}`
- **`invalidated`**:
  - summary: `{action:"invalidated", candidate_id}`
  - detail: `{candidate_id, previous_plan_hash, new_plan_hash|null, reason, trigger:{auth_context, operation}}`
- **actor**: どちらもオペレータとする。`invalidated` の actor は、認証コンテキストを変更したオペレータである（#3 は `approval` の actor にオペレータを必須としているため、システムではなく変更者を記録する）。
- 承認行の INSERT・UPDATE と監査記録は同じトランザクションで行う。監査が失敗したら全体をロールバックする。

### D11. #11 への引き渡し
- `approval.ApprovedPlans(ctx, q, projectID) ([]ApprovedPlan, error)` を公開する。`ApprovedPlan` は、`Candidate`、`BaseURL`、`Requests []checks.PlannedRequest`、`PlanHash`、`Destructive`、`Approval{By, At, Via, DestructiveConfirmed}` を持つ。
- 有効な承認行と `candidate_plans` を結合して読み、各行について `plan.Hash` を再計算する。次の3つが一致しない行が1件でもあれば `*PlanIntegrityError{CandidateID}` を返し、計画は1件も返さない。
  - 再計算したハッシュ
  - `candidate_plans.plan_hash`
  - 承認行の `plan_hash`
- Verify に渡す対象環境は、`EnvBuilder.Build(ctx, q, projectID, baseURL)` で作れる（`verifying` 中は #9 が変更を受け付けないので、計画時と同じ内容になる）。

### D12. テスト戦略
- **ユニットテスト**（DB 不要）:
  - base URL の決定（spec の各シナリオ、ポート、相対パス、IP リテラル）
  - ハッシュのゴールデンと各差分
  - 描画（プレースホルダ、マスク、base64）
  - 承認要求の検証テーブル
  - `PlanOne` の分類（計画不能、別ホスト、パニック、時間上限）
- **DB 結合テスト**（testcontainers-go、実 PostgreSQL）:
  - 後段ステップ（保存、cancel 競合、保存失敗）
  - 承認 API
  - 再計画フック（無効化・維持・ロールバック）
  - `ApprovedPlans` の改ざん検出
- **テスト用 Check**: `internal/plan/plantest` に、クラス `x_safe`（非破壊）と `x_destructive`（破壊）を用意する。計画内容・計画不能・パニック・停止を設定で切り替えられ、受け取った対象環境を記録する。本番のレジストリには登録しない。
- **送信しないことの確認**: 観測用の `httptest.Server` の受信件数と、監査の `http_exchange` 件数が0であることを確かめる。LLM はフェイクサーバの受信件数で確かめる。

## Risks / Trade-offs

- [Risk] コンテキストを無視する Check が期限後もゴルーチンとして残り続ける → Mitigation: 結果を捨てて `plan_rejected` とし、放棄したゴルーチン数をログに出す。Check は同梱コードだけで、#4 の契約テストキットと `-race` 付きテストで検出する。
- [Risk] 再計画が #9 のトランザクション内でプロジェクト行を長く保持する → Mitigation: Plan は CPU だけを使う処理で通常は数ミリ秒で終わる。候補ごとの上限と全体の上限（60 秒）で抑え、上限を超えたら変更全体をロールバックする。
- [Risk] 候補数 × 計画件数が大きいと、候補一覧の応答が肥大する → Mitigation: MVP の検証用アプリの規模では問題にならない。Phase 2 でページングと候補単位の詳細 API を追加する（Non-Goal に明記）。
- [Risk] マスクのため、表示された dry-run が実際の送信内容と一部異なる（例: API キー系ヘッダが `****`）→ Mitigation: ハッシュはマスク前の内容で計算し、マスクされた箇所は `****` で明示する。マスクの対象は認証系ヘッダと登録済み秘密値に限る。
- [Risk] クラス単位の承認で、一覧を見た後に再計画された計画まで承認してしまう → Mitigation: 再計画はオペレータの認証コンテキスト操作でしか起きない。応答と監査には、承認した各候補の計画ハッシュを返して記録する。#15 は候補ごとに `plan_hash` を付けて送れば厳密に束縛でき、破壊的候補ではそれを必須にしている。
- [Risk] #10 と #11 でハッシュの算出がずれる → Mitigation: `plan.Hash` を唯一の実装とし（A7）、ゴールデンテストで固定する。封筒に `v` を持たせ、形式を変えるときは既存承認が自動的に無効になるようにする。
- [Risk] 相対 server の `start_url` 基準の解決が、実際の配置と異なる → Mitigation: `base_url` を dry-run に表示し、allowlist 外なら承認不可になる。承認前にオペレータが確認できる。
- [Risk] サーバの更新で Check の実装が変わり、保存済みの計画と新しい Verify の送信が食い違う → Mitigation: #11 の plan-bound Sender が計画外の送信を拒否し、結果は `inconclusive` になる。計画外の送信は起こらない。

## Migration Plan

1. マイグレーション（D6 の2テーブル、down で削除）を追加する。greenfield なので、移行が必要なデータは無い。
2. `cmd/server` の起動処理で、次を行う。
   - `PlanningStep` を #8 の `RegisterPostStep` に登録する
   - `Replanner` を #9 のフックに登録する
   - 2つの API ルートを、#1 の認証済みグループに登録する
   - `ScopeChecker` を #3 の `Gate.Precheck` に接続する
3. ロールバック手順:
   1. ルートとフック・後段ステップの登録を外す。
   2. down マイグレーションを実行する。

   ロールバックすると、`awaiting_approval` のプロジェクトは計画と承認を失う。これらは検証に進めないので、cancel してから作り直す。

## Open Questions

- `WK_PLAN_TIMEOUT`（10 秒）と `WK_REPLAN_TIMEOUT`（60 秒）の既定値が十分かは、#12・#13 の統合テストで実測して確認する。変わるのは既定値だけで、spec・方針・タスクは変わらない。
