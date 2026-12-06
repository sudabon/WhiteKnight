# Proposal

## Why

SPEC §0・§10 は「人が承認した候補だけを能動検証する」「承認画面で見た dry-run がそのまま実行される」「破壊的チェックは候補ごとに個別承認する」ことを必須としている。調査（#8）で候補は保存できるようになったが、各候補の送信予定リクエスト（計画）を作り、提示し、承認を記録する仕組みはまだ無い。そのため、プロジェクトは `awaiting_approval` に到達しても先へ進めず、動的検証（#11）も「何が承認されたか」を判断できない。この change では、計画生成・計画ハッシュ・候補一覧・承認を確立し、承認と実行内容の一致を構造的に担保する。

## What Changes

- 調査パイプライン（#8）の後段ステップとして、検証計画の生成を追加する。
  - 各候補について base URL を決める。規則は「エンドポイントの有効な OpenAPI `servers` のうち allowlist に一致する最初のもの → `start_url` のオリジン（allowlist 内に限る）→ どちらも無ければ承認不可」とする。
  - 資格情報の値を含まない対象環境（base URL・正規化モデル・認証コンテキストの名前・付与ヘッダ名・既知 ID ヒント）を組み立てる。そのうえで、#4 の Plan 実行器で `Check.Plan` を実行する。
  - 計画リクエスト・資格情報のプレースホルダ表示・計画ハッシュ（SHA-256）・Destructive フラグ・承認可否と理由を保存する。
  - 宛先が allowlist 外の候補、計画不能の候補、不正な計画を返した候補は、理由付きで「承認不可」にする。
  - この工程では診断対象へ送信せず、LLM も使わない。
- `GET /projects/{id}/candidates` を追加する。返す内容は次のとおり。
  - 候補ごと: Rationale、SourceRef、暫定重大度、Destructive、マスク済み dry-run（資格情報は `{{auth:<名前>}}`）、計画ハッシュ、承認状態、承認不可理由
  - `warnings`: 調査警告（未対応ルートなど）
  - `object_types`: 正規化モデル上のオブジェクト種別と ID 項目の要約、および各種別の ID ヒントを持つ認証コンテキスト名
- `POST /projects/{id}/approvals` を追加する。
  - `awaiting_approval` のときだけ受け付ける。
  - 候補指定とクラス指定のどちらか、または両方で承認できる。クラス承認には破壊的候補を含めない。
  - 破壊的候補の承認には、候補 ID・個別確認フラグ・現在の計画ハッシュとの一致がすべて必要である。
  - 承認は追加的かつ冪等で、1件でも不正があれば全体を拒否する。
  - 承認者（オペレータ ID）・時刻・計画ハッシュを `audit-trail` に `approval` として同じトランザクションで記録する。
- 認証コンテキストの登録・削除への対応を追加する。`awaiting_approval` 中に #9 からの変更通知を受けたら、全候補の計画を同じトランザクションで作り直す。計画ハッシュが変わった候補や承認不可になった候補の承認は無効化し、`approval`（無効化）として監査に記録する。
- 動的検証（#11）向けに、承認が有効な候補の計画だけを引き渡す。引き渡す前に、保存済み計画から計画ハッシュを再計算し、承認時のハッシュと一致することを確認する。

## Capabilities

### New Capabilities
- `verification-approval`: 次を扱う。
  - 調査後段での検証計画の生成（base URL の決定、対象環境の構築、スコープ事前判定、承認不可の判定）
  - 計画ハッシュ
  - 候補一覧 API（マスク済み dry-run、調査警告、オブジェクト種別の要約を含む）
  - 承認 API（候補単位・クラス単位、破壊的候補の個別承認、冪等性）
  - 承認の監査記録
  - 認証コンテキスト変更時の再計画と承認の無効化
  - 動的検証への承認済み計画の引き渡し

### Modified Capabilities
（なし。`investigation-pipeline`・`check-plugin-framework`・`scope-gate`・`audit-trail`・`auth-contexts`・`project-lifecycle` は、それぞれの change が公開するインタフェースを利用するだけにとどめる）

## Impact

- **新規コード**:
  - `internal/plan`: base URL の決定、対象環境の構築、計画生成の後段ステップ、計画ハッシュ、dry-run の描画、計画リポジトリ、再計画。
  - `internal/approval`: 承認サービス、承認リポジトリ、`GET /projects/{id}/candidates` と `POST /projects/{id}/approvals` の echo ハンドラ、#11 向けの承認済み計画の引き渡し。
- **DB**: マイグレーションを追加する（`candidate_plans`、`candidate_approvals`）。
- **API**: `GET /api/v1/projects/{id}/candidates`、`POST /api/v1/projects/{id}/approvals`。どちらも SPEC §11 に記載がある。
- **依存**:
  - #1: 状態と行ロック、`auth.OperatorID`、`apierr`、`db.WithTx`
  - #3: `Gate.Precheck`、`audit.Recorder.RecordApproval`、マスカー
  - #4: Plan 実行器、`NotPlannableError`、計画正規形、`TargetEnv`、レジストリの Destructive
  - #6: 有効な servers、Objects
  - #8: `PostStep` 登録、保存済み候補・正規化モデル・調査警告
  - #9: 非秘匿の認証コンテキスト情報、プレースホルダ表示、変更フック
- **利用側**:
  - #11: 承認済み計画の引き渡し IF と計画ハッシュ関数
  - #12・#13: 計画不能の理由がそのまま利用者に表示される
  - #14: 承認情報
  - #15: 候補画面・承認画面（警告とオブジェクト種別の表示を含む）
  - #16: 「全能動送信が承認済み」の E2E 検証
