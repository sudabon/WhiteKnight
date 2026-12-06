# Proposal

## Why

SPEC §3・§7.4 は、権限系チェック（BOLA など）のために、同じ論理リクエストを複数の主体（anonymous / userA / userB / admin）で打ち分ける「認証コンテキスト・ハーネス」を求めている。SPEC §10 は、その資格情報を暗号化して保存し、ログに平文を残さないことを求めている。BOLA チェック（#12）、計画と承認（#10）、動的検証（#11）は、どれも「名前で指せる主体」と「送信直前にだけ実値を付ける仕組み」を前提にしている。そのため、Phase 1 の検証より前に、資格情報の登録・秘匿・付与を 1 か所で確立する必要がある。

## What Changes

- 認証コンテキストを管理する API を追加する（SPEC §11 にない追加 API）。
  - 登録は `POST /projects/{id}/auth-contexts`、一覧は `GET /projects/{id}/auth-contexts`、削除は `DELETE /projects/{id}/auth-contexts/{name}` とする。
  - 登録と削除は、プロジェクトが `created` または `awaiting_approval` のときだけ受け付ける。それ以外の状態では 409 `invalid_state` を返す。
  - 種別は `bearer` / `cookie` / `apikey`（いずれも固定値）とする。`login_flow` は Phase 2 で扱うため、422 `unsupported_auth_kind` で拒否する。
  - 名前はプロジェクト内で一意とする。`anonymous` は予約名で、資格情報を持たない主体として常に暗黙に存在する。
- 資格情報を秘匿する。
  - 資格情報は #1 のエンベロープ暗号で暗号化して保存する。
  - 一覧や登録の応答では、資格情報を常に `****` で返す。平文を返す API は設けない。
  - ログやエラー応答にも資格情報を出さない。
- 登録された資格情報を、#3 のマスカーが使う秘密値の供給元（`mask.SecretSource`）として提供する。削除した資格情報もマスク対象に残す。
- 送信直前に資格情報を付ける Sender デコレータ（ハーネス）を追加する。
  - ハーネスは、#4 が送信リクエストに付けた認証コンテキスト名を読み、その主体の資格情報ヘッダを付ける。
  - 未知の名前の要求や、資格情報ヘッダを既に含む要求は、送信せずに拒否する。
  - 文字列のプレースホルダを置換する方式は採らない。合成順序は #3 が定めた「plan-bound → 資格情報付与 → Scope Gate」に従う。
- 既知オブジェクト ID ヒントを登録できるようにする。ヒントは「オブジェクト種別名 → そのコンテキストが所有する ID の配列」で表し、BOLA の計画に使う。種別名は #6 の正規化規則（小文字・単数形・snake_case）に合わせる。
- #10 が対象環境（#4 の `TargetEnv`）を組み立てられるように、資格情報の値を含まない認証コンテキスト情報を提供する。内容は、名前・付与ヘッダ名・既知 ID ヒント・プレースホルダ表示である。
- 登録・削除を、同じトランザクションで #3 の `auth_context_change` として監査に記録する。監査には秘密を含めない。
- 変更が確定するときに、登録済みのフック（#10 が計画の再生成と承認の無効化に使う）へ同じトランザクションで通知する。

## Capabilities

### New Capabilities

- `auth-contexts`: 次を扱う。
  - 認証コンテキストの登録・一覧・削除 API と、状態による変更制限
  - 種別ごとの資格情報の検証（`login_flow` は未対応として拒否）
  - 名前の一意性と、暗黙の `anonymous`
  - 既知オブジェクト ID ヒント
  - 資格情報の暗号化保存と非開示
  - マスク対象としての秘密値の提供
  - 送信直前の資格情報付与（ハーネス）
  - 対象環境向けの非秘匿情報とプレースホルダ表示の提供
  - 変更の監査記録と、後続処理（再計画）への通知

### Modified Capabilities

（なし）

## Impact

- **新規コード**: `internal/authctx`（モデル・検証・リポジトリ・サービス・HTTP ハンドラ・ハーネス・`SecretSource` 実装・変更フック）。
- **DB**: `auth_contexts` テーブルのマイグレーションを追加する（#1 のタイムスタンプ版マイグレーション）。
- **API**: `POST|GET /api/v1/projects/{id}/auth-contexts` と `DELETE /api/v1/projects/{id}/auth-contexts/{name}` を追加する。
- **依存**:
  - #1: オペレータ認証（`auth.OperatorID`）、プロジェクトの状態と行ロック、`crypto.Envelope`、`apierr`、`db.WithTx` / `db.AfterCommit`、マイグレーション基盤
  - #3: `audit.Recorder.RecordAuthContextChange`、`mask.SecretSource`、Sender の合成順序
  - #4: `checks.AuthContextOf`、`checks.AuthContextInfo`、`checks.Sender`（ハーネスはこの IF を満たす）
- **利用側**:
  - #3 / #5 / #14: 登録された秘密値によるマスク（`SecretSource` 経由）
  - #10: 対象環境の構築、dry-run のプレースホルダ表示、変更フックによる再計画と承認の無効化
  - #11: 検証時の送信チェーンにハーネスを組み込む
  - #12: 既知オブジェクト ID ヒント
  - #15: 認証コンテキストの登録画面
