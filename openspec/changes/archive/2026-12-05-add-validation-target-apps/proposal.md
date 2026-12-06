# Proposal

## Why

SPEC §14 の Phase 1 受け入れ条件2「既知の BOLA/SQLi を持つ検証用アプリで Vulnerable を証拠付き検出、健全版で NotVulnerable」を判定するには、脆弱性の有無と位置が既知で、何度実行しても同じ結果になる診断対象が必要である。静的解析ルール（#8・#12・#13）と動的検証（#11〜#13）、E2E（#16）は共通の正解付き対象を前提にするため、依存なしで先行して用意する。

## What Changes

- 実行可能な検証用 API を 3 言語で用意する（Go/echo、Express/TypeScript、FastAPI）。それぞれに `vulnerable` と `fixed` の 2 変種を `testdata/targets/<lang>/{vulnerable,fixed}` に置く（lang = `go-echo` `node-express` `python-fastapi`）。
- 静的解析専用の fixture を追加する。Go net/http（`go-nethttp`）と Flask（`python-flask`）の vulnerable/fixed で、実行はせず構文が正しいことだけを保証する。
- 全変種で API 契約をそろえる:
  - 固定ユーザー `userA` `userB` `admin` と固定 Bearer トークン
  - `GET /orders/{id}`: vulnerable は所有者チェックがなく BOLA、fixed は所有者以外に 404 を返す
  - `GET /products/search?category=`: vulnerable は文字列連結 SQL による SQLi、fixed はプレースホルダ
  - `GET /healthz`
- 検証用アプリ専用の PostgreSQL を用意する。シードデータは決定的で、アプリは SELECT 権限のみのロールで接続し、`pg_sleep` が使える。
- 各変種に `openapi.yaml` を同梱する。OpenAPI 3.0.3 と 3.1.0 の両方を含め、セキュリティ要件・`example`・`servers` を記載する。
- 正解マニフェスト `testdata/targets/manifest.yaml` を追加する。ユーザー・トークン・所有オブジェクト ID、ハンドラ位置、期待される脆弱性（クラス・エンドポイント・パラメータ・file:line・期待 Verdict）を機械可読な形で持つ。
- 実行可能な各変種に Dockerfile（linux/arm64・amd64、非 root）を用意する。Compose 定義では内部ネットワークのみに公開し、ループバックへの公開は明示オーバーライドに限る。意図的に脆弱である旨の警告を README に書く。
- 決定的なソース zip と OpenAPI を出力するパッケージングスクリプトを追加する。出力は #2 の取り込み制約を満たし、正解情報を含めない。
- 既知の脆弱性の有無を直接 HTTP で確かめる適合性テストを追加する。マニフェスト・OpenAPI・Compose の整合を確かめる静的テストと CI ワークフローも追加する。

## Capabilities

### New Capabilities
- `validation-targets`: 正解が既知の検証用 API 群（3 言語×vulnerable/fixed と静的解析専用 fixture）の API 契約、決定的シードデータ、OpenAPI 同梱、正解マニフェスト、隔離公開、パッケージング、適合性テスト

### Modified Capabilities
（なし）

## Impact

- 追加: `testdata/targets/**`（各変種のソース・`openapi.yaml`・Dockerfile、`db/init.sql`、`manifest.yaml`、`compose.yaml`、`compose.loopback.yaml`、`README.md`、`Makefile`、`conformance/`（独立 Go モジュール: 適合性テストと pack コマンド）、`.gitignore`）、`.github/workflows/targets.yml`
- エンジン本体（ルートの Go モジュール）のコード・API・DB スキーマには影響しない。検証用アプリと適合性テストは独立したモジュールにするため、#3 の net/http 直叩き禁止 lint の対象外になる。
- 他 change に提供するインタフェース:
  - #8・#12・#13: ルール/ルート抽出テスト用の fixture とマニフェスト
  - #9・#12: 固定トークンと既知の所有オブジェクト ID
  - #2・#8: ソース zip と OpenAPI
  - #16: Compose サービス定義と内部ホスト名
- 依存関係（検証用アプリ内に閉じる）: echo v4、pgx/v5（database/sql 経由）、GORM、Express 5、TypeScript、node-postgres、FastAPI、psycopg 3、Flask 3、SQLAlchemy 2、PostgreSQL 公式イメージ。
- セキュリティ: 意図的に脆弱なコードを含むため、ネットワーク公開の制限とデータベース権限の最小化を必須とする。
