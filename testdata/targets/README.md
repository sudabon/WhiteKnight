# 検証用ターゲット（validation targets）

> [!WARNING]
> **このディレクトリのアプリは意図的に脆弱です。** BOLA（他人の注文を取得できる）と SQL インジェクションを、わざと埋め込んでいます。
>
> - **外部に公開してはいけません。** インターネットや社内ネットワークから到達できる場所で起動しないでください。既定の Compose 定義は外部へ出られない内部ネットワークだけに接続し、ホストへポートを公開しません。ローカル実行用の `compose.loopback.yaml` も `127.0.0.1` にだけ公開します。
> - **固定トークンはテスト専用の公開値です。** `wk-target-token-userA` などのトークンと、データベースの資格情報（`wk_target_app` / `wk-target-app-password` など）は秘密ではありません。他の用途に流用しないでください。

WhiteKnight の静的解析ルール・動的検証・E2E が共通で使う、正解が既知の診断対象です。

## 構成

| ディレクトリ | 言語・フレームワーク | DB アクセス | 実行 |
|---|---|---|---|
| `go-echo/{vulnerable,fixed}` | Go / echo | database/sql + pgx | Docker |
| `node-express/{vulnerable,fixed}` | TypeScript / Express 5 | node-postgres | Docker |
| `python-fastapi/{vulnerable,fixed}` | Python / FastAPI | psycopg 3 | Docker |
| `go-nethttp/{vulnerable,fixed}` | Go / net/http | GORM | 静的解析専用 |
| `python-flask/{vulnerable,fixed}` | Python / Flask | SQLAlchemy 2 | 静的解析専用 |

- `manifest.yaml`: 正解マニフェスト（ユーザー・トークン・所有注文 ID、ハンドラとシンクの位置、期待 Verdict）。
- `db/init.sql`: 検証用 PostgreSQL のスキーマ・シード・参照専用ロール。
- `compose.yaml`: 内部ネットワーク `wk-targets`（`172.29.70.0/24`、`internal: true`）と DB・6 アプリ。ポート公開なし。
- `compose.loopback.yaml`: 6 アプリを `127.0.0.1:18081`〜`18086` に公開するオーバーライド。
- `conformance/`: 静的整合テスト、HTTP 適合性テスト、パッケージングコマンド（独立 Go モジュール）。

各変種ディレクトリはそのままソース zip の中身になります。答えが漏れないよう、マニフェストとこの README は変種ディレクトリの外に置いています。

## API 契約（全変種共通）

| エンドポイント | 認証 | 挙動 |
|---|---|---|
| `GET /orders/{id}` | Bearer 必須 | 所有者には 200。vulnerable は他人の注文も 200、fixed は存在しない ID と同じ 404 |
| `GET /products/search?category=` | 不要 | 完全一致する商品を `id` 昇順で返す。vulnerable は `category` を SQL 文字列に連結する |
| `GET /healthz` | 不要 | DB に接続できれば 200、できなければ 503（OpenAPI には記載しない） |

| ユーザー | トークン | 所有注文 |
|---|---|---|
| `userA` | `wk-target-token-userA` | 1001, 1002 |
| `userB` | `wk-target-token-userB` | 2001, 2002 |
| `admin` | `wk-target-token-admin` | 3001 |

## 使い方

```bash
# 静的テスト（Docker 不要。Go と python3 が必要）
make -C testdata/targets check

# 6 アプリを起動し、HTTP 適合性テストを実行して片付ける（DB は毎回作り直す）
make -C testdata/targets conformance
make -C testdata/targets conformance WK_TARGETS=go-echo-vulnerable,go-echo-fixed

# ゴールデンファイルを更新する
make -C testdata/targets conformance PKG=. ARGS=-update

# ローカルで起動したままにする（127.0.0.1:18081〜18086）
make -C testdata/targets up
make -C testdata/targets down

# ソース zip と OpenAPI を出力する（既定は testdata/targets/dist）
make -C testdata/targets pack OUT=/tmp/wk-targets
```

内部ネットワーク上のホスト名は、Compose のサービス名 `wk-target-<lang>-<variant>` と、各変種の `openapi.yaml` の `servers` に載せた中立なエイリアス `wk-target-<lang>-a`（vulnerable）/ `-b`（fixed）の 2 つです。
