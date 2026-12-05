# Proposal

## Why

SPEC §1-2・§7.5・§7.6 の目的は、人が承認した候補についてだけ実リクエストを送り、脆弱性の実在を証拠付きで確定することである。Scope Gate と監査（#3）、Check 契約（#4）、LLM ゲートウェイ（#5）、計画・承認（#10）はそろうが、それらをつないで承認済み計画を安全に実行し、判定を所見として残す工程がまだない。BOLA（#12）と SQLi（#13）の Verify、レポート（#14）、Phase 1 受け入れ条件 1〜3（一気通貫・証拠付き検出・全能動送信が allowlist 内かつ承認済み）は、すべてこの工程を前提にしている。

## What Changes

- `POST /projects/{id}/verify` を追加する。
  - 受け付けるのは、`awaiting_approval` で、承認済み候補が 1 件以上あるときだけとする。承認済み候補が無ければ 409 を返す。
  - 受け付けたら `verifying` へ遷移させ、承認済み候補と計画ハッシュの組をその時点で確定（スナップショット）して、非同期の検証ジョブを登録する。
  - 全候補を処理し終えたら `reporting` へ遷移させる。
- 承認済み候補だけに対して `Check.Verify` を実行する。
  - 開始時と最初の送信の前に、#10 の引き渡しを通じて保存済み計画のハッシュと承認時の計画ハッシュを照合する。1 件でも一致しなければ 1 件も送信しない（開始時は 409、ジョブ内なら `failed`）。資格情報を読み出せない場合も 1 件も送信せずに `failed` とする。
  - 送信経路は次の 1 本に固定する: 交信レコーダ → 計画ガード（plan-bound Sender）→ 観測アダプタ → 資格情報ハーネス（#9）→ Scope Gate（#3）。この順序は、#4 の「レコーダ → 計画ガード → 下位 Sender」と、#3・#9 の「plan-bound → 資格情報付与 → Gate」の両方を満たす。
  - 承認済み計画に一致しない送信は、Scope Gate に渡さずに拒否し、`audit-trail` に `scope_decision`（`denied`、理由 `outside_approved_plan`）として記録する。
  - 計画の一部だけを送って打ち切ることは許容する。検証の送信は再試行しない（計画 1 エントリにつき、対象への送信は 1 回）。
- 実行を制御する。
  - 候補は 1 件ずつ、決まった順序で実行する。
  - 送信のレートと同時実行数は、プロジェクトの上限を Scope Gate が強制する。
  - 候補ごとに時間上限を設け、超過・エラー・パニックは `inconclusive` と理由コードで記録する。
  - cancel を受けたら、新しい送信を直ちに止める。cancel 後は所見を保存しない。
  - 監査が記録できない場合は、検証全体を `failed` にする。
- Check（#12・#13）が呼べる汎用のオラクル部品を追加する。クラス固有の判定表は各 Check が持つ。
  - 応答の観測（切り詰め・応答なしの検出）、ステータスの分類、JSON 正規化比較とバイト比較
  - 差分（主体間の応答の同等性）
  - 真偽差（ラウンド単位の反復）
  - 時間差（反復計測、ベースライン統計に対する相対閾値）。計測には、Scope Gate が測った流量待ちを除く時間を使い、取得できなければ判定不能とする。
  - ステータス/スキーマ乖離
  - どのオラクルも「兆候あり / 兆候なし / 判定不能」の 3 値と根拠文を返す。証拠が足りなければ判定不能とする。
- LLM 補助を追加する。
  - `inconclusive` の所見に、解釈の注記を付けるだけに限る。判定値は変えず、`vulnerable` へ昇格させる経路を持たない。
  - 計量は stage `verifying` で行う。LLM が無効または失敗した場合は、注記なしで続行する。
- 所見（Findings）を保存する。
  - 候補ごとに 1 件保存し、判定、根拠、理由コード、マスク済みの証拠交信、監査の交信 ID との対応を含める。
  - 証拠はマスクしてから暗号化して保存する。
- 所見を参照する API を追加する。
  - `GET /projects/{id}/findings`: verdict で絞り込める。`reporting` と `done` では所見の一覧を返し、`verifying` 中は進捗だけを返す。
  - `GET /projects/{id}/findings/{finding_id}`: 証拠交信の詳細を返す。SPEC §11 にない追加 API である。
- マーカー反射オラクル、sqlmap への委譲、候補の並列実行は Phase 2 とし、本 change には含めない。

## Capabilities

### New Capabilities

- `dynamic-verification`: 次を扱う。
  - 検証開始 API と、状態の前提条件・遷移（`awaiting_approval` → `verifying` → `reporting`）
  - 承認済み候補のスナップショットと、計画ハッシュの照合
  - 計画に一致しない送信の拒否と監査
  - 送信経路の合成順序
  - 実行制御（逐次実行・候補ごとの時間上限・再試行しない・cancel 時の即時停止・監査不能時の失敗）
  - エラーを `inconclusive` と理由へ写像すること
  - オラクル基盤（差分・真偽差・時間差・ステータス/スキーマ乖離）
  - LLM による `inconclusive` の注記（昇格の禁止）
  - 所見と証拠の保存（マスク・暗号化・監査との対応付け）
  - 所見の一覧・詳細 API と、検証中の進捗表示

### Modified Capabilities

（なし。`scope-gate`・`audit-trail`・`check-plugin-framework`・`llm-gateway`・`auth-contexts`・`verification-approval` は他の change が所有しており、本 change は公開インタフェースを使うだけにとどめる）

## Impact

- **新規コード**:
  - `internal/verify`: 開始 API、検証ジョブ、送信チェーンの組み立て、観測アダプタ、所見リポジトリ、所見 API、LLM 注記
  - `internal/verify/oracle`: オラクル基盤と計測ヘルパ。Check から import される葉パッケージ
- **DB**: `verification_runs`・`verification_items`・`findings`・`finding_exchanges` のマイグレーションを追加する（#1 のタイムスタンプ版）。
- **API**: `POST /api/v1/projects/{id}/verify`、`GET /api/v1/projects/{id}/findings`、`GET /api/v1/projects/{id}/findings/{finding_id}` を追加する。
- **依存**:
  - #1: 状態遷移サービス（遷移と同じトランザクション）、ジョブ（`jobs.Register` / `Enqueue` / `Failure`、cancel による context の取り消し）、`crypto.Envelope`、`apierr`、オペレータ ID
  - #3: `transport.Gate.ForProject`、`ExchangeID` / `Timing` / `WithNoRetry`、`audit.Recorder.RecordScopeDecision`、`mask.Masker`
  - #4: `checks.RunVerify`、レジストリ、`PlanIndexOf`、`AuthContextOf`、`VerifyResult`
  - #5: `llm.Gateway`（stage `verifying`）
  - #9: 資格情報ハーネス（`verifying` へ遷移した後に構築する）
  - #10: `approval.ApprovedPlans`（承認済み計画の引き渡し）、`EnvBuilder.Build`（対象環境）、`plan.Hash`（計画ハッシュの唯一の算出関数。照合にもこれを使う）
- **利用側**:
  - #12・#13: オラクル基盤と計測ヘルパ
  - #14: 所見リポジトリ（証拠・SourceRef・理由）
  - #15: 検証開始・進捗・所見の表示
  - #16: 監査と所見に基づく E2E 受け入れ（3: 全能動送信が allowlist 内かつ承認済み）
