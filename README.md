# WhiteKnight

グレーボックス型脆弱性診断ツール（エンジン基盤）

## ビルドとテスト

```bash
make build   # bin/server を生成
make test    # go test -race ./... を実行（要 Docker、または WK_TEST_DATABASE_URL）
make lint    # golangci-lint run ./... を実行
make lint-selftest  # 送信経路の lint 規則（forbidigo）が違反を検出できることを確認
```

診断対象への HTTP 送信は `internal/transport`（Scope Gate）だけが行います。それ以外の本番コードで `net/http` のクライアント、`net` / `crypto/tls` のダイヤル、サードパーティ HTTP クライアントを使うと lint が失敗します。

## 環境変数

起動時にすべての必須環境変数・オペレータ設定・KEK を検証し、不備がある場合はポートを開かずに終了コード 1 で終了します（fail closed）。

| 変数 | 必須 | 既定値 | 説明 |
|---|---|---|---|
| `WK_HTTP_ADDR` | 任意 | `127.0.0.1:8080` | HTTP 待受アドレス（Compose 等では `0.0.0.0:8080`） |
| `WK_DATABASE_URL` | 必須 | - | PostgreSQL 16 の接続文字列 |
| `WK_OPERATORS_FILE` | 必須 | - | オペレータ設定ファイル（YAML）のパス |
| `WK_KEKS` | 必須 | - | `<keyID>:<base64(32 bytes)>` のカンマ区切り一覧 |
| `WK_ACTIVE_KEK_ID` | 必須 | - | 暗号化に使う keyID（`WK_KEKS` に含まれること） |
| `WK_BLOB_DIR` | 必須 | - | BlobStore のルートディレクトリ |
| `WK_INTAKE_SOURCES_DIR` | 必須 | - | 検証済みソースと取込用ステージングのルートディレクトリ |
| `WK_INTAKE_MAX_ZIP_BYTES` | 任意 | 200 MiB | ソース ZIP の上限 |
| `WK_INTAKE_MAX_OPENAPI_BYTES` | 任意 | 10 MiB | OpenAPI 原本の上限 |
| `WK_INTAKE_MAX_ENTRIES` | 任意 | 100,000 | ZIP のエントリ数上限 |
| `WK_INTAKE_MAX_TOTAL_BYTES` | 任意 | 1 GiB | 展開後の合計バイト数上限 |
| `WK_INTAKE_MAX_FILE_BYTES` | 任意 | 100 MiB | 展開後のファイル単体のバイト数上限 |
| `WK_INTAKE_MAX_COMPRESSION_RATIO` | 任意 | 100 | 展開後のサイズが 1 MiB を超えるエントリと ZIP 全体の圧縮率上限 |
| `WK_INTAKE_MAX_PATH_BYTES` | 任意 | 1,024 | 正規化した ZIP エントリ名のバイト数上限 |
| `WK_INTAKE_MAX_SEGMENT_BYTES` | 任意 | 255 | ZIP エントリ名の各セグメントのバイト数上限 |
| `WK_INTAKE_MAX_DEPTH` | 任意 | 64 | ZIP エントリ名の階層深さ上限 |
| `WK_INTAKE_TIMEOUT` | 任意 | `5m` | ZIP 展開と OpenAPI 確認を含む取込準備の時間上限 |
| `WK_INTAKE_MAX_CONCURRENT` | 任意 | 2 | 受信から取込準備までを同時に処理するリクエスト数の上限 |
| `WK_SENDER_MAX_RETRIES` | 任意 | 2 | 送信の再試行回数の上限（GET / HEAD / OPTIONS のみ、0〜10） |
| `WK_SENDER_MAX_REDIRECTS` | 任意 | 5 | リダイレクト追従を指定したときのホップ数上限（1〜20） |
| `WK_AUDIT_MAX_BODY_BYTES` | 任意 | 10 MiB | 監査に保存する要求・応答本文のバイト数上限 |
| `WK_SENDER_IDLE_CONN_TIMEOUT` | 任意 | `30s` | 送信用のアイドル接続を保持する時間 |
| `WK_NORMALIZE_MAX_DOCUMENT_BYTES` | 任意 | 8 MiB | 正規化する OpenAPI 文書のバイト数上限（超過時は解析前に拒否） |
| `WK_NORMALIZE_MAX_DEPTH` | 任意 | 128 | マッピング/配列のネスト深さ上限（エイリアス展開後） |
| `WK_NORMALIZE_MAX_NODES` | 任意 | 2,000,000 | ノード訪問総数の上限（YAML エイリアス・マージキーの展開を含む） |
| `WK_NORMALIZE_MAX_ENDPOINTS` | 任意 | 5,000 | エンドポイント数の上限 |
| `WK_NORMALIZE_TIMEOUT` | 任意 | `30s` | 正規化（LLM 補完を除く）の処理時間上限 |
| `WK_NORMALIZE_MAX_REF_CHAIN` | 任意 | 32 | `$ref` 連鎖段数の上限（超過分は未解決として警告） |
| `WK_NORMALIZE_MAX_ALLOF_DEPTH` | 任意 | 32 | `allOf` 統合深さの上限（超過分は打ち切って警告） |
| `WK_NORMALIZE_MAX_LLM_TARGETS` | 任意 | 200 | LLM で認可要件を補完するエンドポイント数の上限 |
| `WK_NORMALIZE_LLM_BATCH_SIZE` | 任意 | 20 | LLM 1 呼び出しあたりの補完エンドポイント数 |
| `WK_WORKER_CONCURRENCY` | 任意 | `2` | ジョブワーカー数（1〜16） |
| `WK_SHUTDOWN_TIMEOUT` | 任意 | `30s` | グレースフル停止の待ち時間 |
| `WK_LOG_LEVEL` | 任意 | `info` | `debug` / `info` / `warn` / `error` |
| `WK_WEB_DIR` | 任意 | （未設定） | Web コンソールのビルド成果物ディレクトリ。指定時は起動時に `index.html` の読み取りを確認 |

取込のバイト数を上書きする場合は、バイト単位の整数を指定します。ファイル単体の上限は総展開上限以下、パスセグメントの上限はパス全体の上限以下に設定します。

## Web コンソール

`web/.nvmrc` の Node.js で、リポジトリのルートから `make web-build` を実行します。エンジンの起動時に `WK_WEB_DIR` を生成済みの `web/dist` に設定すると、ブラウザでエンジンのルート URL を開いてオペレータトークンでログインできます。

`make web-test` で lint・型検査・単体テストを実行し、`make web-e2e` で Chromium のテストを実行できます。テスト用 DB で起動したエンジンの静的配信も検証する場合は、`WK_WEB_ENGINE_URL` とテスト用の `WK_WEB_ENGINE_TOKEN` を渡して `cd web && npm run e2e -- served.spec.ts` を実行します。

## 起動手順（クイックスタート）

### 1. バイナリのビルド

```bash
make build
```

### 2. オペレータトークンの生成と設定ファイルの作成

`gen-operator-token` で 256 ビット乱数トークン（URL 安全な 43 文字）と SHA-256 ハッシュを生成します。平文トークンはこの出力に 1 回だけ表示されます。

```bash
./bin/server gen-operator-token --id alice
```

出力された `token:` の値を手元に控え、`operators:` の YAML スニペットをファイルに保存します（例: `operators.yaml`）。

```yaml
operators:
  - id: alice
    token_sha256: "<出力された64桁の16進ハッシュ>"
```

### 3. KEK（鍵暗号化鍵）の生成

32 バイトの乱数を標準 Base64 でエンコードします。

```bash
openssl rand -base64 32
```

### 4. エンジンの起動

PostgreSQL 16 が起動している状態で環境変数を設定して起動します。起動時に埋め込みマイグレーションが自動で適用されます。

```bash
export WK_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/whiteknight?sslmode=disable"
export WK_OPERATORS_FILE="./operators.yaml"
export WK_KEKS="k1:$(openssl rand -base64 32)"
export WK_ACTIVE_KEK_ID="k1"
export WK_BLOB_DIR="./tmp-blobs"
export WK_INTAKE_SOURCES_DIR="./tmp-sources"

./bin/server serve
```

### 5. 動作確認

```bash
# ヘルスチェック（認証不要）
curl -i http://127.0.0.1:8080/healthz

# 未認証の API 要求は 401 を返す
curl -i http://127.0.0.1:8080/api/v1/projects

# プロジェクトの作成（201 Created）
curl -i -X POST http://127.0.0.1:8080/api/v1/projects \
  -H "Authorization: Bearer <生成したトークン>" \
  -F 'metadata={"name":"shop-api","start_url":"https://shop.example.com/","allowed_api_domains":["api.shop.example.com"]}' \
  -F 'source_zip=@source.zip' \
  -F 'openapi_yaml=@openapi.yaml'

# プロジェクトの取り消し（200 OK）
curl -i -X POST http://127.0.0.1:8080/api/v1/projects/<作成されたID>/cancel \
  -H "Authorization: Bearer <生成したトークン>"
```

## 運用手順

### オペレータトークンの交換（ローテーション / 失効）

1. `./bin/server gen-operator-token --id <operator-id>` で新しいトークンとハッシュを生成します。
2. `WK_OPERATORS_FILE` の対象オペレータの `token_sha256` を新しいハッシュに差し替えます（失効のみの場合はエントリを削除します。ただしオペレータは最低 1 人必要です）。
3. エンジンを再起動します。再起動後、旧トークンは即座に 401 で拒否されます。

### KEK の追加とローテーション

既存の暗号文を復号できなくならないよう、旧鍵を残したまま新鍵を追加して `WK_ACTIVE_KEK_ID` を切り替えます。

1. 新しい 32 バイト鍵を生成します（`openssl rand -base64 32`）。
2. `WK_KEKS` に旧鍵を残したまま新しい `<keyID>:<base64>` をカンマ区切りで追加します（例: `WK_KEKS="k1:<old>,k2:<new>"`）。
3. `WK_ACTIVE_KEK_ID="k2"` に切り替えてエンジンを再起動します。
4. 再起動後、新規の暗号化は `k2` で行われ、既存の `k1` で暗号化されたデータも引き続き復号できます。
