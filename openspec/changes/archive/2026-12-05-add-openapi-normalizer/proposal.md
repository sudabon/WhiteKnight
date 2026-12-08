# Proposal

## Why

WhiteKnight のチェック（BOLA / SQLi など）は「フレームワーク差を知らず正規化モデルだけを見る」設計であり（SPEC §6, §7.1）、そのモデルの主入力であるアップロード済み OpenAPI を共通内部表現（CanonicalModel）へ落とす層がまだ存在しない。静的解析（#8）・検証計画（#10）・各チェック（#12, #13）・レポート（#14）はすべてこのモデルを前提とするため、Phase 1 MVP の調査工程を成立させるには、原本受領（#2）と LLM ゲートウェイ（#5）が揃った今の段階で、安全かつ決定的な正規化層を用意する必要がある。

## What Changes

- OpenAPI 3.0.x / 3.1.x（YAML / JSON）をプロジェクト単位で解析し、CanonicalModel（Endpoints・AuthSchemes・Objects・Servers・警告）を生成する正規化機能を新設する。
- Endpoint は method・path template・パラメータ（path / query / header / cookie / body、型、required、例示値）・要求/応答スキーマ・認可要件（OpenAPI の `security` から導出し出所を明示）を持ち、`METHOD path` 形式の安定した ID を付与する。`Handler`（file:line）と DataFlows は本 change では空のまま許容し、#8 が埋める。
- 3.0 と 3.1 の差異（`nullable` と型配列、`paths` 省略可など）を吸収し、型を共通の型集合へ正規化する。
- `$ref` はドキュメント内（`#/...`）のみ解決する。URL・相対ファイル・`file:` などの外部参照は**取得せず**未解決の警告として記録し、正規化処理全体でネットワーク・ファイルアクセスを一切行わない。再帰スキーマは有限の表現で打ち切る。
- 文書サイズ・ネスト深さ・ノード数・YAML エイリアス展開・`$ref` 連鎖に上限を設け、超過時は部分結果を返さず拒否する。
- 不正な OpenAPI は `code` / `message` / `location`（JSON Pointer）を持つ構造化エラーとして返し、調査パイプライン（#8）がそのままプロジェクトの失敗理由に使える形にする。
- リソース種別・ID 項目・所有者/テナント項目をパス構造とスキーマから決定的なヒューリスティックで推定し、根拠と確度を付けて Objects に格納する（BOLA の入力）。
- 任意機能として、セキュリティ定義の無いエンドポイントの認可要件を LLM で推定する。推定値は出所 `llm` として明示値と区別して保持し、OpenAPI の明示値を上書きしない。LLM 呼び出しは stage `investigating` で計量され、LLM 無効・失敗時は決定的結果のみで正規化を完了する。
- 同一入力（LLM 無効時）からは同一の正規化モデルを生成する。モデルは JSON の往復で情報を失わない形で調査工程（#8）へ返し、保存は #8 が行う。
- 本 change は HTTP API を追加しない（正規化の起動は #8 の `POST /projects/{id}/investigate` が行う）。

## Capabilities

### New Capabilities
- `api-normalization`: OpenAPI 3.0/3.1 から CanonicalModel（エンドポイント・パラメータ・スキーマ・認可要件・認証方式・servers・オブジェクト種別推定）を安全かつ決定的に生成し、外部参照を取得しない制約、資源上限、構造化エラー、LLM による認可要件補完（出所区別・計量）、正規化モデルの受け渡しを定める。

### Modified Capabilities
- なし（他 change の capability は変更しない）

## Impact

- **新規コード**: `/internal/normalize`（OpenAPI 解析、ドキュメント内参照解決、モデル生成、オブジェクト推定、LLM 補完アダプタ）。正規化モデルの型は #4 が用意する共有パッケージ `internal/model` の CanonicalModel に項目を追加して定義する。
- **DB・API**: 変更なし（マイグレーション・HTTP API を追加しない。正規化モデルの保存は #8 `investigation-pipeline` が担う）。
- **依存ライブラリ**: YAML v3 系パーサ（JSON も同一パーサで処理）。リモート参照取得機能を持つ OpenAPI ライブラリは採用しない（理由は design.md）。
- **依存する change**: #2 `source-intake`（原本 OpenAPI の読み取り口）、#5 `llm-gateway` / `token-metering`（LLM 呼び出しと計量、無効時の `unavailable`）、#4 `check-plugin-framework`（共有ドメイン型 `internal/model`）、#1（設定）。
- **利用する change**: #8 `investigation-pipeline`（正規化の起動、エラーを失敗理由 `openapi_invalid` へ、Handler / DataFlows の付与とモデル保存）、#10 `verification-approval`（servers による base URL 決定、認可要件）、#12 `bola-check`（Objects と ID パスパラメータ）、#13 `sqli-check`（パラメータと例示値）、#14 `vulnerability-report`（エンドポイント情報）。
- **外向き通信**: なし（診断対象・外部参照先・OpenID Connect ディスカバリ URL などへは一切接続しない。LLM 通信は #5 のクライアント経由のみ）。
