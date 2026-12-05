# Proposal

## Why

SPEC §0 は「診断を許可された対象にのみ能動リクエストを送る」ことを構造的に強制し、送信・判定・承認の全証跡を永続化することを最重要要件としている。後続の調査・計画・検証・LLM・レポートの各 change はすべて「単一の送信口」と「追記専用の監査証跡」を前提にするため、Phase 0 のうちに Scope Gate（Sender）と監査基盤を確立し、Phase 0 受け入れ条件「allowlist 外への送信が `Sender` で確実に拒否・記録される」をテストで保証する必要がある。

## What Changes

- 診断対象への唯一の送信口となる Scope Gate（Sender）を追加する。
  - 送信前に宛先ホストをプロジェクトの `allowed_api_domains`（完全一致 or `*.` 明示サフィックス、apex 不一致）と照合し、不一致は送信せず `ErrOutOfScope` を返して監査に記録する。
  - スキームは http/https のみ。ユーザ情報付き URL は拒否する。
  - 名前解決した全 IP を検査し、検査済み IP にのみ接続する（DNS リバインディング対策）。
  - ループバック／プライベート／リンクローカル／メタデータ IP／IPv6 相当の内部宛先は、`allowed_internal_cidrs` で明示許可されない限り遮断する。
  - リダイレクトは既定で追従しない。追従を明示した場合はホップごとに再検査・記録する。
  - 環境変数のプロキシ設定は無視する。
  - プロジェクト単位でレート・同時実行数・タイムアウトを制御する。リトライは安全かつ冪等なメソッドに限り、スコープ拒否はリトライしない。
  - 監査記録に失敗した場合は送信しない（フェイルクローズ）。
- 送信を伴わないスコープ事前判定（同一の照合規則）を、計画時判定（#10）などの用途に提供する。
- `internal/transport` と `internal/llm` 以外での HTTP クライアント／ソケット直接利用を golangci-lint で禁止する。
- 監査証跡（audit-trail）を追加する。
  - イベント種別 `http_exchange` `scope_decision` `approval` `tool_invocation` `state_transition` `auth_context_change` を追記専用で永続化する。更新・削除の API は持たず、DB でも拒否する。
  - 秘密情報のマスクを提供する。Authorization / Cookie / Set-Cookie / API キー系ヘッダと、登録済み秘密値の出現箇所を `****` に置き換える。他 change も同じマスカーを使う。
  - 証跡本文はマスク後に暗号化して保存する。
  - #1 の状態遷移を同一トランザクションで `state_transition` として記録する。
  - 承認（#10）・認証コンテキスト変更（#9）・ツール起動（#8）を記録する API を提供する。
- `GET /projects/{id}/audit` を追加する。種別・期間で絞り込め、ページングでき、マスク済み表示を返す。
- Phase 0 受け入れテストを追加する。ローカル HTTP サーバを使い、allowlist 外への送信が送信前に拒否され、宛先に到達せず、監査に記録されることを確認する。

## Capabilities

### New Capabilities

- `scope-gate`: 診断対象への唯一の送信口。allowlist 照合、解決後 IP 検査と固定接続、内部宛先遮断、リダイレクト再検査、プロキシ無視、レート・同時実行・タイムアウト・リトライ、送信を伴わない事前判定、送信経路の静的強制（lint）を扱う。
- `audit-trail`: 追記専用の監査イベント（6 種別）の永続化、秘密情報のマスク、証跡本文の暗号化保存、状態遷移の記録、他 capability 向けの記録 API、`GET /projects/{id}/audit` による閲覧を扱う。

### Modified Capabilities

（なし）

## Impact

- **新規コード**: `internal/transport`（Sender / Scope Gate）、`internal/audit`（Recorder・ストア・API ハンドラ）、`internal/mask`（マスカー）。
- **DB**: `audit_events` テーブルと、追記専用を強制するトリガのマイグレーションを追加する。
- **API**: `GET /api/v1/projects/{id}/audit` を追加する。
- **静的解析**: `.golangci.yml` に forbidigo / depguard ルールを追加する。CI の lint で HTTP クライアントの直接利用を検出する。
- **依存（#1 bootstrap-engine-foundation）**: プロジェクト設定（`allowed_api_domains` `allowed_internal_cidrs` `rate_limit_rps` `max_concurrency` `request_timeout_seconds`）、オペレータ認証（actor の特定）、暗号化ユーティリティ、状態機械の遷移フック、マイグレーション基盤、エラー応答形式、ジョブの取消。
- **利用側**:
  - #5: マスカー。
  - #8: `tool_invocation` の記録。
  - #9: `SecretSource` の実装と `auth_context_change` の記録。
  - #10: 事前判定と `approval` の記録。
  - #11: Sender（plan-bound Sender で装飾）と交信 ID。
  - #14: マスカー。
  - #16: 監査に基づく E2E 検証。
