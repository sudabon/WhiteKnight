# Proposal

## Why

WhiteKnight は SPEC.md しか存在しない greenfield リポジトリで、後続の全 change（ソース受領・Scope Gate・監査・チェック・検証・レポート・Web コンソール）が前提とする「プロジェクトとその状態機械」「API の入口と認証」「永続化・非同期処理・暗号化・ファイル保管の実装基盤」がまだない。SPEC §2・§11 は状態遷移をサーバ側で強制することを求め、§10 は承認者と時刻の記録を求めている。最初にこの土台と共通規約を固めておかないと、後続 change がそれぞれ別の前提で実装を始めてしまう。

## What Changes

- Go 1.22+ / echo によるエンジンの骨組み（module `github.com/sudabon/whiteknight`、SPEC §13 準拠のディレクトリ）、環境変数による設定、`/healthz` を新設する。
- すべての API を `/api/v1` 配下に置き、共通のエラー形式 `{"error":{"code","message"}}` と状態コードの規約（401 / 404 / 409 `invalid_state` / 422）を定める。
- オペレータ認証を新設する。全 API で `Authorization: Bearer <operator token>` を必須にし、設定ファイルに置いたトークンハッシュと照合する。認証したオペレータ ID をリクエスト文脈に付け、操作者・承認者の記録に使う。
- プロジェクトを新設する。
  - `POST /projects`（multipart/form-data）でメタデータを検証して作成し、状態を `created` にする。
  - 取得は `GET /projects/{id}`、一覧は `GET /projects`（SPEC §11 にない追加 API）。
  - 取り消しは `POST /projects/{id}/cancel`（SPEC §11 にない追加 API）。
- 8 状態（`created` `investigating` `awaiting_approval` `verifying` `reporting` `done` `failed` `cancelled`）の状態機械と遷移表をサーバ側で強制する。
  - 不正な遷移は 409 `invalid_state` で拒否する。
  - 遷移時刻と操作者を保持する。
  - `failed` の理由を保持する。
  - エンジン再起動時、処理中だったプロジェクトを `failed` にする。
- 実装基盤を整える（spec 外。design と tasks で扱う）。
  - PostgreSQL 接続と埋め込みマイグレーション
  - 非同期ジョブ基盤（プロセス内ワーカーと DB 上の永続状態）
  - AES-256-GCM エンベロープ暗号化ユーティリティ（#3・#9 が利用）
  - BlobStore（インタフェースとローカル FS 実装）
  - golangci-lint と CI（go test / lint）

## Capabilities

### New Capabilities
- `project-lifecycle`: 次を扱う。
  - プロジェクトの作成・取得・一覧・取り消し
  - 設定項目の検証（allowlist 書式・内部 CIDR・start_url・レート等の数値範囲）
  - 8 状態の定義と遷移表のサーバ側強制
  - 失敗理由・遷移時刻・操作者の保持
  - 再起動時に処理中だったプロジェクトを失敗にする扱い
- `operator-authentication`: 次を扱う。
  - `/api/v1` 全体での Bearer トークン必須化と 401 応答
  - 設定ファイル上のトークンハッシュとの照合と、設定不備時の起動拒否
  - オペレータ ID のリクエスト文脈への付与と操作記録
  - トークンの非露出

### Modified Capabilities
（なし。既存 spec は存在しない）

## Impact

- **コード**: 次を新設する。
  - `/cmd/server`
  - `/internal/{config,server,auth,project,db,jobs,crypto,blob}`
  - `go.mod` / `go.sum`
  - `.golangci.yml`
  - CI ワークフロー
  - `Makefile`
- **API**: 新設するのは `GET /healthz`、`POST /api/v1/projects`、`GET /api/v1/projects`、`GET /api/v1/projects/{id}`、`POST /api/v1/projects/{id}/cancel`。後続 change の API はすべてこの認証とエラー規約に従う。
- **後続 change への提供インタフェース**: 次の 7 つを提供する。
  - 状態遷移サービス（遷移表の強制、遷移フック: #3 の監査が `state_transition` を記録するために使う）
  - プロジェクト作成フック（#2 がファイル部の検証・保存をトランザクション内で行うために使う）
  - ジョブ種別の登録（#8 の調査、#11 の検証）
  - 暗号化ユーティリティ（#3 の証跡、#9 の秘密）
  - BlobStore（#2 の原本、#3 の証跡）
  - マイグレーションの置き場所と命名規約
  - golangci-lint 設定（#3 が net/http 直叩き禁止ルールを追加）
- **依存**: 次を追加する。
  - 実行時: echo、pgx/v5、マイグレーションツール、公開サフィックスリスト
  - テスト: testcontainers-go
  - 実行環境: PostgreSQL。テストには Docker が要る
- **運用**: 起動には DB 接続先、オペレータ設定ファイル、鍵暗号化鍵（KEK）、Blob 保存先の設定が要る。不備があれば起動しない（fail closed）。
