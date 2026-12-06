# Design

## Context

- 動機は proposal.md の Why、要求は `specs/dynamic-verification/spec.md` を参照する。
- 本 change は、作成済みの次の change の公開インタフェースを組み合わせて検証工程を作る。
  - #1: 状態遷移・ジョブ・暗号化・API 基盤
  - #3: Scope Gate・監査・マスカー
  - #4: Check 契約・`RunVerify`・計画ガード・レコーダ
  - #5: LLM ゲートウェイ
  - #8: 候補と正規化モデルの保存
  - #9: 資格情報ハーネス
  - #10: 承認済み計画の引き渡し
- 新たに作るのは、検証の開始と実行の制御、送信チェーンの組み立て、観測アダプタ、オラクル基盤、所見の保存と API、LLM 注記である。
- 共通技術方針（Go / echo、module `github.com/sudabon/whiteknight`、pgx/v5 と埋め込みマイグレーション、testcontainers-go による実 DB テスト、golangci-lint）に従う。エンジンは単一プロセスで動く。

**Assumptions**（記録する前提と、他 change のインタフェースに置く前提）:

- **A1**（計画前提 1）: 検証を開始したオペレータは、#1 の `auth.OperatorID(ctx)` で特定する。`state_transition` の actor と `verification_runs.started_by` に記録する。
- **A2**（計画前提 2）: 取り消しは #1 の `POST /projects/{id}/cancel` で行う。#1 はコミット後に `JobCanceller.CancelProject` でジョブの context を取り消す。本 change は、この context を送信チェーンの末端まで伝えるだけで送信を止める。
- **A3**（計画前提 3）: Phase 1 で `verifying` 工程が LLM を使うのは、`inconclusive` の解釈注記だけである。
- **A4**（計画前提 5）: マーカー反射オラクルと sqlmap への委譲は Phase 2 で扱う。
- **A5**（#1）: 呼び出し元のトランザクションでの遷移には `Service.TransitionTx(ctx, tx, req)` を使う（#1 D6）。#8 も同じ前提を置いている。`jobs.Enqueue(ctx, tx, ...)`、`jobs.Failure{Code, Message}`、終端状態への遷移失敗（`ErrInvalidState`）の扱いは #1 D8 のとおりとする。失敗理由コード（`audit_unavailable` `plan_integrity_mismatch` `credentials_unavailable`）は、本 change で新たに定める文字列である。
- **A6**（#3）: 次の 4 点を前提にする。
  - `Gate.ForProject(ctx, projectID)` が返す Sender は、応答本文を受信し終えてから返す（#3 D7）。そのため、返った直後に `transport.ExchangeID` / `Timing` / `BodyTruncated` を読める。
  - `transport.WithNoRetry(ctx)` で再試行を無効にできる。リダイレクトは既定で追従しない。
  - `audit.Recorder.RecordScopeDecision` は理由コード `outside_approved_plan` を受け付ける（#3 の audit-trail spec の拒否理由コードに記載済み）。
  - 監査記録の失敗によって Gate が返すエラーは、`errors.Is(err, audit.ErrRecordFailed)` で判別できる（#3 D14 で定義済み）。
- **A7**（#4）: `checks.RunVerify(ctx, chk, cand, env, plan, downstream, opts...)` について、次を前提にする。
  - 計画ガードの拒否フック（`OnReject`）と上限（`checks.Limits`）をオプションで渡せる。
  - 下位に渡す要求から `checks.PlanIndexOf(req)` と `checks.AuthContextOf(req)` を取得できる。
  - `VerifyResult` は `Verdict` / `Evidence` / `Violations` を持つ。各交信は計画エントリ位置と、`errors.Is` で判別できるエラー値を保持する。
  - レコーダが Check に返す応答から、記録上限で切り詰めたかどうかを `checks.BodyTruncated(resp) bool` で取得できる（#4 D10 で定義済み。#12 も同じ前提を置いている）。
  - レコーダは本文を差し替えて Check に返すので、#3 の `ExchangeID` / `Timing` は Check 側の応答からは読めない（#4 D10 に転送の定義が無い）。
- **A8**（#9）: `authctx.Service.NewHarness(ctx, projectID, next)` は、`verifying` へ遷移した後に検証ジョブの中で構築し、計画ガードと Gate の間に置く。資格情報を復号できなければエラーを返す。資格情報付きの要求でリダイレクトを追従しない（本 change は全送信で追従しない）。
- **A11**（#12・#13）: オラクルは、両 Check が呼べる汎用部品として提供する。クラス固有の判定表と同等性の細則は、#12・#13 の spec が正である。
  - #12 は、観測値の取り出し（切り詰め・応答なしを含む）、ステータスの分類、JSON の正規化比較とバイト比較を使う。ID 項目と所有者項目による同一性は、比較項目の指定（JSON Pointer）で表せるが、規則の正は #12 にある。
  - #13 は、真偽差オラクル（ラウンド単位）と時間差オラクル（ベースライン統計に対する相対閾値。既定値は #13 の spec の 0.5D / 0.8D / 0.5D）を使う。
  - #4 のレコーダは応答本文を差し替えて Check に返すので、#3 が本文のラッパに載せた付帯情報（`transport.Timing`）は Check に届かない。本 change は `oracle.Measure` で #3 の `Timing` を Check に届け、取得できなければ「計測不能」を返す（D6）。#13 は計測時間をこの `oracle.Measure` 経由で取得する（#13 の design）。
- **A9**（#10 D4・D5・D11）: 次の公開 IF を使う。
  - `approval.ApprovedPlans(ctx, q, projectID) ([]ApprovedPlan, error)`。`ApprovedPlan` は `Candidate`・`BaseURL`・`Requests []checks.PlannedRequest`・`PlanHash`・`Destructive`・`Approval` を持つ。内部で `plan.Hash` を再計算し、1 件でも不一致なら `*PlanIntegrityError{CandidateID}` を返して計画を 1 件も返さない。
  - `EnvBuilder.Build(ctx, q, projectID, baseURL)`。`checks.TargetEnv` と、名前 → 資格情報表示（`[]HeaderDisplay`）の対応を返す。計画時と同じ関数なので、同じ入力なら同じ対象環境になる。
  - `plan.Hash(reqs, creds []CredBinding)`。**計画ハッシュの算出と照合には、この関数だけを使う**。入力は #4 の正規形と、計画で使う非 anonymous の認証コンテキストの資格情報表示（ヘッダ名と表示値）である。本 change は独自にハッシュを算出しない。
  - 候補の属性（クラス・エンドポイント ID・SourceRef・暫定重大度）は `ApprovedPlan.Candidate` から読む。正規化モデルは `EnvBuilder` が #8 の保存済みモデルから読む。
  - #10 の承認不可理由コード `not_planned`（計画の行が無い候補）とは別の意味の語を使うため、本 change の計画外送信の理由コードとエラー種別は `outside_approved_plan` とする。
- **A10**（#5）: `llm.Gateway.Complete` を `Stage: llm.StageVerifying` で呼ぶ。無効時は `llm.ErrUnavailable` を返す。

## Goals / Non-Goals

**Goals:**

- 送信経路を 1 本に固定する。#3・#4・#9 が前提にしている合成順序のどれとも矛盾しないようにし、組み立てを 1 か所（`internal/verify`）に閉じ込める。
- 「承認済み・計画どおり・allowlist 内・監査済み」でない送信が対象に届く経路を作らない。どの異常も、送らない側（フェイルクローズ）に倒す。
- 判定は決定的なオラクルと証拠だけで確定させる。LLM の出力から判定値へ至るコード経路を持たない。
- 監査の `http_exchange` と所見の証拠交信を、ID で 1 対 1 に突き合わせられるようにする（Phase 1 受け入れ 3 の機械検証）。

**Non-Goals:**

- 候補の並列実行。候補の中での並行送信は Check に任せ、Gate の上限で抑える。
- `failed` / `cancelled` 後の再検証と途中再開。
- 前段の応答値を後段の要求に使う多段計画（#4 の Non-Goal と同じ）。リダイレクトの追従。
- レポートの生成（#14）と画面（#15）。BOLA・SQLi 固有の判定ロジック（#12・#13）。

## Decisions

### D1. パッケージ構成

- `internal/verify`: 開始 API、検証ジョブ、送信チェーンの組み立て、観測アダプタ、判定の写像、LLM 注記、所見リポジトリ、所見 API。
- `internal/verify/oracle`: オラクル基盤と計測ヘルパ。#12・#13 の Check から import される。import してよいのは、標準ライブラリ、`internal/model`、`internal/checks`（`BodyTruncated` のため）だけとする。`internal/verify`・`internal/transport`・`internal/checks/builtin` を import しないので、循環は起きない（#12 の design が求める `go list -deps` 検査と同じ条件）。この制約は `go list -deps` によるテストで固定する。
- 代替案は次のとおり。
  - `internal/checks/oracle` に置く案: #4 が所有するパッケージ木に、#11 が所有するコードが混ざるため採らない。SPEC §13 も Oracle を `/internal/verify` に置いている。
  - オラクルを `internal/verify` 本体に置く案: Check が検証ジョブ・DB・Gate まで推移的に依存してしまうため採らない。

### D2. 検証開始（`POST /projects/{id}/verify`）

1 つのトランザクションで次の順に処理する。

1. `project.Service.TransitionTx(ctx, tx, …)`（`awaiting_approval` → `verifying`、actor はオペレータ）を呼ぶ。プロジェクトの行ロックを取り、#3 の `state_transition` も同じ Tx で記録される。行が無ければ 404、状態が違えば 409 `invalid_state` を返す。
2. 行ロックを持ったまま `approval.ApprovedPlans(ctx, tx, projectID)` を呼ぶ。
   - `*PlanIntegrityError` なら、ロールバックして 409 `plan_integrity_mismatch` を返す。
   - 0 件なら、ロールバックして 409 `no_approved_candidates` を返す。
3. `verification_runs` に 1 行を、`verification_items` に承認済み候補ごとの行（候補 ID・クラス・承認時の計画ハッシュ・順序）を INSERT する。これがスナップショットである。
4. `jobs.Enqueue(ctx, tx, projectID, "verify", {run_id})` でジョブを登録する。
5. コミットして 202 を返す。

- 遷移を最初に行うことで、#9 の認証コンテキスト変更と #10 の承認・再計画とが、同じ行ロックで直列化される。承認の読み取りは遷移後の状態で行うので、「承認の確定」と「検証開始」の間に割り込みは起きない。
- 409 の 2 つのコード（`no_approved_candidates` と `plan_integrity_mismatch`）は、共通規約 B の `invalid_state` に加えて本 change で定める。理由の違いを #15 が表示し分けられるようにするためである。
- 代替案として、遷移の前に承認件数を確かめる案を検討した。しかし、ロックを取る前に読むことになり、承認の無効化（#10 の再計画）と競合しうるため採らない。

### D3. 検証ジョブの流れ

ジョブ種別 `verify` のハンドラは、次の順に処理する。

1. `verification_runs` と `verification_items` を読む。
2. `approval.ApprovedPlans` を、もう一度プールで呼ぶ。`*PlanIntegrityError` なら `jobs.Failure{plan_integrity_mismatch}` を返す。
3. 候補ごとに `EnvBuilder.Build(ctx, pool, projectID, ap.BaseURL)` で対象環境と資格情報表示を作る。計画で使う非 anonymous のコンテキスト分の `CredBinding` を組み立て、`plan.Hash(ap.Requests, creds)` を再計算する。再計算した値がスナップショットの承認時ハッシュと一致することを確かめる。
   - 一致しない場合と、取得した（候補 ID, 計画ハッシュ）の集合がスナップショットと一致しない場合は、`jobs.Failure{plan_integrity_mismatch}` を返す。
   - この照合は、検証に実際に使う対象環境と資格情報表示（＝ハーネスが付けるヘッダ名）が、承認されたものと同じであることも保証する。
   - これ以降、計画と対象環境は、照合を通過したメモリ上の値だけを使う。DB は読み直さない。
4. Gate（`ForProject`）を作り、その上にハーネス（`NewHarness`）を作る。ハーネスの構築に失敗したら `jobs.Failure{credentials_unavailable}` を返す。この時点まで、送信は 1 件も起きない。ハーネスは `verifying` へ遷移した後に作るので（#9 A8）、構築時に読んだ資格情報が検証中の正となる。
5. 候補を ID の昇順で 1 件ずつ処理する（D6〜D9）。各候補の所見の保存が終わってから次の候補へ進む。
6. 全件の処理を終えたら `Transition(verifying → reporting, actor system)` を呼ぶ。`ErrInvalidState`（取り消し済み）なら何もしない。

`verifying` では認証コンテキストを変更できない（#9）。そのため、対象環境は計画時のものと同じ内容になる。手順 3 の照合で、このことを実行時にも確かめる。

### D4. 送信チェーンの合成順序（#3・#4・#9 の前提の統合）

```
Check.Verify ── send.Do(req)
  [1] 交信レコーダ        (#4, RunVerify 内蔵)  受け取った時点の要求を記録（資格情報なし）
  [2] 計画ガード          (#4, RunVerify 内蔵)  = #11 の plan-bound Sender
        ctx 終了なら拒否 / 承認済み計画の未使用エントリと照合 / PlanIndex を付与
        不一致 → ErrNotPlanned（下位は呼ばない）+ OnReject → 監査 outside_approved_plan（D5）
  [3] 観測アダプタ        (#11)  再試行無効を指定、交信 ID・計測時間を収集（D6）。要求の内容は変えない
  [4] 資格情報ハーネス    (#9)   AuthContextOf で主体を取り、Clone にヘッダを付与
  [5] Scope Gate          (#3)   事前判定・流量・名前解決/IP 検査・scope_decision・送信・http_exchange
```

`RunVerify` には、[3]→[4]→[5] を連結した Sender を「下位 Sender」として渡す。[1] と [2] は `RunVerify` が内部で前段に付ける。この 1 本の鎖が、各 change の前提をどう満たすかは次のとおり。

| 前提を置いた change | 前提とする順序 | 本書の鎖での対応 |
|---|---|---|
| #4 D10 | レコーダ → 計画ガード → 下位 Sender（例: ハーネス → Gate） | [1] → [2] → ([3] → [4] → [5])。[3] は要求の内容を変えない透過層なので、#4 の言う「下位 Sender」の内側に収まる |
| #3 D1 | #11 plan-bound → #9 資格情報注入 → #3 Gate | [2] = plan-bound。[3] は透過層なので、plan-bound → 注入 → Gate の相対順序は保たれる |
| #9 D6 | Check → レコーダ → 計画ガード → ハーネス → Gate | 同上。ハーネスは計画照合の後・スコープ判定の前にある |

- **照合は資格情報を付ける前に行う**: #3 の言う「プレースホルダ形での照合」は、#4 の方式では「主体を `AuthCtx` 名で表した、資格情報の付いていない要求との照合」に当たる。両者は同じことを指す。
- **資格情報が現れるのは [4] から [5] の間だけ**: レコーダ [1] と観測アダプタ [3] は、資格情報の付いていない要求しか見ない。Gate [5] は実値入りの要求をマスクしてから監査に記録する。
- **[3] をハーネスより上に置く理由**: 観測には資格情報が要らないからである。下に置くと、観測層が秘密を扱う層になってしまう。
- **代替案**:
  - 計画照合を Gate の直前（注入の後）に置く案: 実値入りの要求と計画を比べることになり、計画側に秘密が必要になるため採らない。
  - ハーネスをレコーダより上に置く案: 証拠に資格情報が入るため採らない。

### D5. 計画外送信の監査

`RunVerify` の `OnReject` に、候補 ID を束縛したクロージャを渡す。このクロージャは `audit.Recorder.RecordScopeDecision` を次の内容で同期的に呼ぶ。
- 判定: `denied`
- 理由: `outside_approved_plan`
- メソッド、ホスト、ホップ番号 0
- detail: マスク済み URL、認証コンテキスト名、候補 ID

記録に失敗した場合は、実行全体の中断フラグを立てて実行 context を取り消す。以後の送信は計画ガード [2] が拒否する。候補の処理を終えた時点で、`jobs.Failure{audit_unavailable}` を返す。

取り消し・期限切れによる計画ガードの拒否（`ctx.Err()`）は、計画外送信ではないので監査には記録しない（レコーダの交信記録には残る）。

- 代替案は次のとおり。
  - `http_exchange` として記録する案: 実際には送信していない試行が交信として数えられ、#16 の「全能動送信」の突合を誤らせるため採らない。
  - 監査に記録しない案: ブリーフ（計画外送信は拒否・監査）と SPEC §10（スコープ判定の記録）に反するため採らない。
- この方式は、#3 の `scope_decision` の拒否理由コードの列挙に `outside_approved_plan` があることを前提とする（A6。#3 の spec に記載済み）。

### D6. 観測アダプタと計測ヘルパ

観測アダプタ（[3]）の `Do` は、次の順に処理する。

1. `transport.WithNoRetry(ctx)` を付けて下位へ渡す。リダイレクト追従のオプションは付けない。どちらも全送信に適用する（再試行しない・追従しない）。
2. 下位から応答が返ったら、直ちに `ExchangeID` / `Timing` / `BodyTruncated` を読む。これを、`checks.PlanIndexOf(req)` をキーとする候補ごとの表に保存する。各計画エントリは 1 回しか使われないので、キーは一意である。
3. 要求の context に計測スロット（後述）があれば、`Timing` を書き込む。
4. 下位がエラーを返した場合は、その種別を表に保存する。監査記録の失敗（A6）であれば、D5 と同じく中断フラグを立てて実行 context を取り消す。

`oracle.Measure(ctx, send, req)` は、Check が時間差オラクル用に使う計測ヘルパである。
- 計測スロットを要求の context に入れて `send.Do` を呼ぶ。要求の内容は変えないので、計画照合には影響しない。
- スロットが埋まっていれば、#3 の `Timing`（接続開始から本文受信完了まで。流量・同時実行の待機を含まない）を `Measurement{Duration, OK: true}` として返す。
- 埋まっていなければ `OK: false`（計測不能）を返す。送信前後の経過時間で代用はしない（#13 の「壁時計で代用しない」と一致させる）。
- スロットへの書き込みは `oracle.ReportTiming(req, d)` で行う。本番では観測アダプタだけがこれを呼ぶ。テストでは、#13 などがフェイクの下位 Sender からこれを呼べば、計測値を台本で与えられる。
- 代替案として、Check が `transport.Timing(resp)` を直接呼ぶ案を検討した。しかし #4 のレコーダは応答本文を記録済みのバイト列に差し替えて Check に返すので、#3 が本文のラッパに載せた付帯情報は Check に届かない。そのため成立しない。もう 1 つの解決策として、#4 のレコーダが差し替えた本文から元の付帯情報を辿れるようにする案もある。ただし #3・#4 の両方を変える必要があるため、本 change の部品で閉じる方式を採る。
- 再試行の無効化は、観測アダプタが全送信に一律に適用する（手順 1）。Check が自分で `transport.WithNoRetry` を付けても結果は同じで、害もない。

再試行を一律に無効にするのは、「計画の 1 エントリ = 対象への送信 1 回」を保ち、承認した dry-run と対象が受けた要求の数を一致させるためである。一時的な 503 などは `inconclusive` として表に出る（Risks を参照）。

### D7. 逐次実行・時間上限・中断

- 候補は 1 件ずつ実行する。理由は次の 3 つである。
  - 時間差オラクルが、別の候補の遅延ペイロードによる対象側の混雑（DB コネクションの占有など）で誤検知しないようにする。
  - #4 のレコーダのメモリ上限（最悪で約 200 MiB / 候補）を 1 候補分に抑える。
  - 監査の順序を決定的にする。
- 候補ごとの context に `verify_candidate_timeout`（既定 10 分）の期限を付ける。
- `RunVerify` は別のゴルーチンで呼び、「終了」か「期限 + 猶予 5 秒」の早い方を待つ。期限を過ぎると計画ガードと Gate が送信を拒否するので、戻らない Check があっても送信は起きない。猶予を過ぎても戻らなければ、そのゴルーチンを見捨てて `verify_timeout` で確定し、ログに残す。
- 取り消し（ジョブ context の取り消し）を検出したら、所見を保存せずに直ちに戻る。#1 がジョブを `cancelled` として扱う。
- 中断フラグ（監査不能）を検出したら、所見を保存せずに `jobs.Failure{audit_unavailable}` を返す。

### D8. 判定と理由コードの写像

| 状況 | verdict | reason_code |
|---|---|---|
| クラスの Check がレジストリに無い（送信なし） | `inconclusive` | `check_unavailable` |
| `RunVerify` がエラーを返し、候補の期限が切れている | `inconclusive` | `verify_timeout` |
| 猶予を過ぎても戻らない | `inconclusive` | `verify_timeout` |
| `RunVerify` がエラーを返した（パニックを含む） | `inconclusive` | `verify_error` |
| `VerifyResult.Violations` が空でない（計画外送信） | `inconclusive`（#4 が確定） | `contract_violation` |
| 上記以外 | `VerifyResult.Verdict`（証拠の無い `vulnerable` は #4 が降格済み） | null |

エラーの場合、判定根拠には内部情報を含まない定型文を入れ、詳細はログにだけ出す。どの場合も、レコーダの交信記録（エラー時は `RunVerify` が返す途中までの記録）を証拠として保存する。

証拠交信のエラー種別は、記録されたエラーを `errors.Is` で分類して決める。

| 記録されたエラー | エラー種別 |
|---|---|
| `checks.ErrNotPlanned` | `outside_approved_plan` |
| `transport.ErrOutOfScope` | `out_of_scope` |
| `context.DeadlineExceeded`、または Gate のタイムアウト | `timeout` |
| `context.Canceled` | `cancelled` |
| 名前解決エラー、接続エラー | `connection_error` |
| 上記以外（ハーネスの拒否を含む） | `send_error` |

### D9. オラクル基盤（`internal/verify/oracle`）

```go
type Outcome string // "signal" | "no_signal" | "indeterminate"
type Result struct{ Outcome Outcome; Reasoning string; Details map[string]any }

// 観測と比較の部品（#12・#13 が直接使う）
type Observation struct{ Status int; Header http.Header; Body []byte; Truncated, Missing bool; Err error }
func Observe(resp *http.Response, err error) Observation          // 本文を読み切り、Truncated は checks.BodyTruncated(resp)
type StatusClass string                                             // "2xx" "3xx" "denied" "4xx" "5xx" "missing"
func Classify(o Observation) StatusClass
type Match struct{ Ignore, Only []string }                          // JSON Pointer（RFC 6901）
type Comparison struct{ Equal, Comparable bool; Reason string }
func EqualBody(a, b Observation, m Match) Comparison                // JSON 正規化比較 / バイト比較
func EqualResponse(a, b Observation, m Match) Comparison            // ステータス一致 + EqualBody

// オラクル
func Differential(ref, probe Observation, m Match) Result
type Round struct{ Baseline, True, False Observation }
func Boolean(rounds []Round, m Match) Result
type Measurement struct{ Duration time.Duration; OK bool }
func Measure(ctx context.Context, s Doer, req *http.Request) (*http.Response, Measurement, error)
func ReportTiming(req *http.Request, d time.Duration)
type TimingRule struct{ Unstable, Positive, Negative float64; MinSamples int } // 既定 0.5 / 0.8 / 0.5 / 3
func TimeDelay(base, delayed []Measurement, delayErrs []error, d time.Duration, r TimingRule) Result
func StatusSchema(o Observation, expected []int, schema *model.Schema, cm *model.CanonicalModel) Result
```

- **API 名**: #12 の design は「ステータスの分類、JSON の正規化比較とバイト比較、切り詰めの検出」を、#13 の design は「差分/真偽差、時間差（反復計測・ベースライン比較・閾値）」を前提にしている。それぞれ `Classify`・`EqualBody` / `EqualResponse`・`Observe`、`Boolean`・`TimeDelay`・`Measure` が対応する。
- **切り詰めの検出**: `Observe` は #4 の `checks.BodyTruncated(resp)`（A7）で切り詰めを判定する。Gate 側の上限（10 MiB）で切れた本文は、レコーダの上限（1 MiB）でも必ず切れるので、この 1 つの判定で両方を覆う。`Truncated` または `Missing` の観測値を使う比較は `Comparable=false` を返し、各オラクルは `indeterminate` になる。これが、#12 が求める「切り詰めを理由に `inconclusive` にできる仕組み」である。
- **同等性**: `EqualBody` は、両方の本文が JSON なら `encoding/json` で `any` に復号して比較する。`Ignore` の項目は除外し、`Only` が指定されていればその値だけを比較する（欠けていれば不一致）。JSON でなければバイト列で比較する。`EqualResponse` は、これにステータスの一致を加えたものである（#13 の spec の「同等」と同じ）。#12 固有の「ID 項目＋所有者項目」の同一性は `Only` で表せるが、規則の正は #12 の spec にある。
- **判定規則**: spec のとおりである。真偽差はラウンド単位で、#13 の spec と同じ規則にする。時間差の既定値は #13 の spec の係数（揺らぎ 0.5D、陽性 0.8D、陰性 0.5D 未満）と最小標本数 3 で、`TimingRule` で上書きできる。`OK=false` の標本や応答のない時間差要求があれば `indeterminate` とする。
- **ステータス/スキーマ乖離**: #6 の `Schema` から、宣言済みのプロパティを再帰的に辿る（`$ref` は正規化モデル内のキー参照として解決する）。辿れない場合は `indeterminate` とする。
- **判定根拠の文字列**: 決定的に生成する（入力が同じなら同じ文字列）。#14 がそのまま転記できるようにするためである。
- **代替案**: オラクルが Verdict を直接返す案は採らない。クラスごとに「兆候あり」の意味が違う（BOLA では差分の signal が脆弱、SQLi では真偽差と時間差の組み合わせ）ため、最終判定の写像は Check に任せ、オラクルは 3 値の兆候と根拠を返すだけにする。

### D10. LLM 注記

- 対象は、写像後の判定が `inconclusive` の所見だけとする。
- `llm.Request` の内容は次のとおり。
  - `Stage`: `verifying`
  - `Purpose`: `verify.inconclusive_note`
  - `MaxOutputTokens`: 512
  - 入力: クラス、エンドポイント ID、理由コード、判定根拠、交信の要約（最大 10 件。各件はメソッド、パス、認証コンテキスト名、ステータスまたはエラー種別、本文先頭 1 KiB）
- 入力は #3 のマスカーを通してから渡す（#5 も送信前にもう一度マスクする）。system プロンプトでは「判定はしない。追加で確認すべき点を述べる」ことを指示する。
- 出力は 2,000 文字で切り詰め、`llm_note{text, model}` として暗号化した detail に保存する。
- 注記を作る関数の戻り値は文字列だけで、所見の判定値を受け取らない。そのため、LLM の出力から判定値へ至るコード経路は型の上で存在しない。
- 失敗した場合（`ErrUnavailable` や timeout など）は、注記なしで続行する。ログには種別だけを出す。
- 代替案として、`vulnerable` の再確認にも LLM を使う案を検討した。しかし、ブリーフ（`inconclusive` の注記のみ）と誤検知抑制の方針に反するため採らない。

### D11. 永続化

マイグレーション 1 本（#1 のタイムスタンプ版）で、次のテーブルを追加する。

| テーブル | 主な列 |
|---|---|
| `verification_runs` | `id uuid` PK、`project_id` UNIQUE FK、`started_by`、`started_at`、`finished_at` |
| `verification_items` | (`run_id`, `candidate_id`) PK、`ord`、`class`、`approved_plan_hash`、`status`（`pending` / `done`） |
| `findings` | `id uuid` PK、`project_id`、`run_id`、`candidate_id`（`(project_id, candidate_id)` UNIQUE）、`class`、`endpoint_id`、`source_file`、`source_line`、`tentative_severity`、`destructive`、`verdict`（CHECK 3 値）、`reason_code`、`plan_hash`、`exchange_count`、`started_at`、`finished_at`、`detail_ciphertext`、`detail_key_id` |
| `finding_exchanges` | (`finding_id`, `seq`) PK、`plan_index`、`auth_ctx`、`audit_exchange_id`、`started_at`、`duration_ms`、`network_duration_ms`、`status`、`error_kind`、`detail_ciphertext`、`detail_key_id` |

- **暗号化と AAD**: `findings` の detail（判定根拠と LLM 注記）と、`finding_exchanges` の detail（要求と応答）は、#3 のマスカーでマスクしてから `crypto.Envelope.Seal` で暗号化する。AAD はそれぞれ `finding:v1|<id>|<project_id>` と `finding_exchange:v1|<finding_id>|<seq>` とし、暗号文を別の行へ移すと復号に失敗するようにする。絞り込みに使う列（判定・クラスなど）だけを平文にする。
- **本文の上限**: 証拠の本文は 64 KiB で切り詰める。全文（最大 10 MiB）は監査に残っているので、`audit_exchange_id` から辿れる。
- **保存のトランザクション**: 所見は 1 候補ごとに 1 つの Tx で保存する。最初にプロジェクトの行を `FOR UPDATE` で読み、`verifying` でなければ保存せずに打ち切る（取り消しとの競合対策）。所見と交信を INSERT し、item を `done` にする。
- **不変性**: 所見を更新・削除するコードパスは持たない。
- **代替案**:
  - 証拠を監査イベントの参照だけで持つ案: 証拠の要求が「資格情報付与後をマスクしたもの」になり、#14 の再現手順（プレースホルダ表記）と合わず、表示のたびに監査の復号が要るため採らない。
  - 交信を 1 つの JSON 列にまとめる案: 1 行が数十 MiB に達しうるため採らない。

### D12. 所見 API

- `GET /api/v1/projects/:id/findings` と `GET /api/v1/projects/:id/findings/:finding_id` を `internal/verify/httpapi.go` に実装し、#1 の認証済みグループに登録する。
- **判定の順序**: 404（プロジェクト）→ 409（状態）→ 422（`verdict`）→ 404（所見）。
- **一覧**: `findings` から交信本文を除いて、`candidate_id` の昇順で返す。`summary` は `GROUP BY verdict`、`progress` は `verification_items` の件数から作る。
- **復号失敗**: 判定根拠などを null にし、`detail_error: "decryption_failed"` を付けて返す。一覧全体は失敗させない（#3 の監査 API と同じ扱い）。
- **詳細**: 交信を `seq` の昇順で返す。本文は、UTF-8 として妥当なら `utf8`、そうでなければ `base64` で表す（`body_encoding`。#3・#10 と同じ値）。表示の直前に、現時点の `SecretSource` で再マスクする。
- **ページング**: 所見の件数は承認済み候補の数で上限が決まるので、MVP ではページングを設けない。

### D13. 設定値

#1 の設定機構に、次の論理キーを追加する（環境変数名は #1 D2 の規約に従う）。

| 論理キー | 環境変数 | 既定値 | 範囲 |
|---|---|---|---|
| `verify_candidate_timeout` | `WK_VERIFY_CANDIDATE_TIMEOUT` | 10 分 | 1 秒〜1 時間 |

次の値は定数として持ち、設定可能にしない。
- 猶予 5 秒
- 証拠の本文上限 64 KiB
- LLM 注記の上限

### D14. テスト方針

| 種類 | 方法 |
|---|---|
| 単体 | オラクル（表駆動。spec の数値例をそのまま使う）、判定の写像表、エラー種別の分類、`Observe` の切り詰め・応答なしの検出、`Measure` の計測不能（`OK=false`）、`ReportTiming` による台本計測 |
| 結合 | testcontainers-go の PostgreSQL と、`httptest.Server`（127.0.0.1、`allowed_internal_cidrs: ["127.0.0.1/32"]`）を使う。`checks.NewRequest` で送信するテスト用 Check（正常・計画外送信・パニック・停止・送信なし vulnerable）を、テスト用レジストリに登録する |
| 障害注入 | 監査ストアへの書き込み失敗、資格情報の復号失敗、計画の DB 直接改変 |
| LLM | #5 の `llmtest` のフェイクサーバ（「脆弱である」と答えるシナリオ、タイムアウトのシナリオ） |
| 受け入れ | `TestVerify_AuditMatchesFindings`: 監査の `http_exchange` と、所見の証拠交信の 1 対 1 の対応を確かめる |

## Risks / Trade-offs

- [Risk] Check が context を無視して戻らず、ゴルーチンが残る。 → Mitigation: 期限後は計画ガードと Gate が送信を拒否するので、対象には何も届かない。猶予の後に見捨てて `verify_timeout` で確定し、警告ログを出す。#4 の契約テストキットで、Check の context 尊重を確かめるよう #12・#13 に求める。
- [Risk] 再試行しないので、一時的な 429 / 503 や接続断が `inconclusive` を増やす。 → Mitigation: 「承認 1 回 = 送信 1 回」を優先する意図的なトレードオフとする。エラー種別とステータスは所見に出るので、オペレータは原因を判断できる。
- [Risk] 逐次実行のため、候補が多いと検証に時間がかかる。 → Mitigation: MVP の候補数は少ない。候補ごとの期限で全体の上限を見積もれる。並列化は Phase 2 で、時間差オラクルとの干渉対策と合わせて検討する。
- [Risk] 対象側の負荷やネットワークの揺らぎで、時間差オラクルが誤る。 → Mitigation: 流量待ちを除いたネットワーク時間を使い、ベースラインが不安定なら判定不能にし、全標本の一貫性を要求する。候補は逐次に実行する。
- [Risk] 対象の応答に埋め込まれたプロンプトインジェクションで、LLM の注記が誘導される。 → Mitigation: 注記は判定に影響しない（型の上で経路が無い）。出所 `llm` として区別し、#14 は HTML をエスケープし、#15 はテキストとして描画する。
- [Risk] #3 の実装が `outside_approved_plan` を受け付けない、または監査失敗のエラーを判別できない（どちらも #3 の spec・design では定義済み）。 → Mitigation: 前者の場合は記録エラーとなり、`audit_unavailable` で失敗する（安全側）。後者の場合は Check にエラーが返るだけで、送信は Gate のフェイルクローズで止まる。どちらも結合テストで検出できるようにする。
- [Risk] Check が `transport.Timing(resp)` を直接読むと、常に取得できず、時間差オラクルが常に判定不能になる。 → Mitigation: Check は `oracle.Measure` を使う（#13 の design）。本 change の結合テストで、`Measure` 経由なら #3 の `Timing` が届くことを確かめる。
- [Risk] ジョブの開始後に DB 上の計画が改ざんされる。 → Mitigation: 照合済みの計画をメモリに保持し、DB を読み直さない。
- [Risk] 証拠の保存で DB が肥大化する。 → Mitigation: 本文を 64 KiB で切り詰め、全文は監査の上限（10 MiB）に任せる。保持期間は #3 と同様に Phase 3 で扱う。

## Migration Plan

1. #1 のマイグレーション基盤に 4 テーブルのマイグレーション（up / down）を追加する。エンジンの起動時に適用される。greenfield なので、データ移行は不要である。
2. ジョブ種別 `verify` の登録と API ルートの登録を、`cmd/server` の組み立て部に追加する。
3. ロールバックはバイナリを戻すだけで行う。down マイグレーションは開発環境でのみ使い、所見のデータは保全する。

## Open Questions

- `verify_candidate_timeout` の既定値（10 分）が、#13 の時間差計画（遅延上限 10 秒 × 反復 × 方言）に十分かどうかは、#13 の統合テストで実測して確かめる。変わるのは既定値だけで、spec・方針・タスクは変わらない。
