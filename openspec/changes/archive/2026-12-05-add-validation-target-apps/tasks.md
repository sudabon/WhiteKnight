# Tasks

## 1. 共通基盤（ディレクトリ・DB・Compose 骨格）

- [x] 1.1 `testdata/targets/` に README.md（冒頭に「意図的に脆弱・外部公開禁止・固定トークンはテスト専用の公開値」という警告と使い方）、`.gitignore`（`dist/`）、`Makefile`（`up` `down` `check` `conformance` `pack` の各ターゲット）を作成する。検証: `make -C testdata/targets -n conformance` が compose up → `go test -tags conformance` → down の順にコマンドを表示し、`git check-ignore testdata/targets/dist/x` が該当パスを返す
- [x] 1.2 `testdata/targets/db/init.sql` を作成する。内容は users/orders/products のスキーマ、固定シード（userA=1001,1002 / userB=2001,2002 / admin=3001、books 3 件・games 2 件・tools 2 件）、SELECT のみを持つロール `wk_target_app`、`statement_timeout = '15s'`。検証: `docker compose -f testdata/targets/compose.yaml up -d --wait targets-db` の後、`wk_target_app` で `psql` し、件数（users 3・orders 5・products 7）、`INSERT INTO orders ...` が `permission denied` になること、`SHOW statement_timeout` が `15s` であること、`SELECT pg_sleep(1)` が成功することを確認する
- [x] 1.3 `testdata/targets/compose.yaml` に、プロジェクト名 `wk-targets`、ネットワーク（`name: wk-targets` で実名を固定、`internal: true`、サブネット `172.29.70.0/24`）、`targets-db`（ヘルスチェック付き・ポート公開なし）を定義する。`compose.loopback.yaml` はアプリ追加時に拡張する前提で空の骨格を置く。検証: `docker compose -f testdata/targets/compose.yaml config` が成功し、`docker network inspect wk-targets` で `Internal: true` とサブネット `172.29.70.0/24` を確認する

## 2. 適合性テストモジュールの土台

- [x] 2.1 `testdata/targets/conformance` に独立 Go モジュールを作成し、manifest.yaml の型定義と読込処理を実装する。あわせて `manifest.yaml` に `version`・`network`・`users`（名前・ロール・トークン・所有注文 ID）を記載する。検証: `cd testdata/targets/conformance && go vet ./... && go test -run TestManifestLoad ./...` が成功し、ユーザー 3 件と所有 ID が読める
- [x] 2.2 HTTP 適合性チェッカーを実装する。各チェックは spec の各シナリオに対応させる（認証 401、所有者取得、他人注文の取得可否、不正 ID 400、検索ベースライン・該当なし・欠落 400、真偽差、時間差、構文エラー 500、スタッククエリ後のデータ不変、2 回同一応答）。接続先は `127.0.0.1:<loopback_port>` に限り、期待値はマニフェストから導き、不一致は変種・エンドポイント・期待値・実測値を含むエラーで返す。検証: `httptest` のフェイクサーバ（fixed なのに他人の注文で 200 を返す）を使う `TestCheckerReportsMismatch` が、変種 ID・`GET /orders/{id}`・期待 404・実測 200 を含む失敗を検出する
- [x] 2.3 `-tags conformance` の `TestConformance` を実装する。マニフェストの実行可能変種ごとにサブテストを作り、環境変数 `WK_TARGETS` で対象を絞り込めるようにする。応答本文はゴールデンファイル（`conformance/testdata/golden/<target-id>/`）とバイト比較し、`-update` フラグで更新できるようにする。検証: `go test -tags conformance -run TestConformance -list . ./...` がコンパイルされ、テスト名を列挙する

## 3. Go/echo 変種（go-echo）

- [x] 3.1 `go-echo/vulnerable` を実装する。echo、database/sql + pgx stdlib、起動時のトークン表読込、`/orders/:id`（所有者チェックなし）、`/products/search`（文字列連結 SQL）、`/healthz`（DB 不通時 503）、統一エラーハンドラ、書き込みタイムアウト 30 秒を含む。検証: `cd testdata/targets/go-echo/vulnerable && go vet ./... && go build ./...` が成功する
- [x] 3.2 `go-echo/fixed` を実装する。vulnerable との差分は、取得後のコードによる所有者比較（不一致は不存在と同じ 404）と、`$1` バインドの 2 か所だけにする。検証: `go vet ./... && go build ./...` が成功し、`diff -r go-echo/vulnerable go-echo/fixed` の差分がこの 2 ハンドラ内に収まる
- [x] 3.3 両変種の `openapi.yaml`（3.0.3、Bearer が全体既定、`/products/search` は `security: []`、`Order`/`Product` スキーマ、`example`、`servers: http://wk-target-go-echo-<label>:8080`。`<label>` は vulnerable が `a`、fixed が `b` で、Compose のネットワークエイリアスとして付与する）と、Dockerfile（マルチステージ、alpine ランタイム、UID 10001、`wget` ヘルスチェック）を作成し、compose.yaml と compose.loopback.yaml（127.0.0.1:18081/18082）に追加する。検証: `make -C testdata/targets conformance WK_TARGETS=go-echo-vulnerable,go-echo-fixed` が成功し、`docker inspect` で実行ユーザーが `10001` である

## 4. Express/TypeScript 変種（node-express）

- [x] 4.1 `node-express/vulnerable` を実装する。Express 5 + TypeScript、`pg`、起動時のトークン表読込、`/orders/:id`、`/products/search`（テンプレートリテラル連結）、`/healthz`、非同期例外を 500 `{"error":"internal"}` にする共通エラーハンドラを含める。`package-lock.json` も作る。検証: `npm ci && npx tsc --noEmit && npm run build` が成功する
- [x] 4.2 `node-express/fixed` を実装する（コードによる所有者比較と `$1` バインドだけが差分）。検証: `npm ci && npx tsc --noEmit && npm run build` が成功し、`diff -r`（`node_modules`・`dist` は除く）の差分が 2 ハンドラ内に収まる
- [x] 4.3 両変種の `openapi.yaml`（3.0.3）と Dockerfile（`node:24-slim`、`USER node`、`node -e fetch` によるヘルスチェック）を作成し、Compose（127.0.0.1:18083/18084）に追加する。検証: `make -C testdata/targets conformance WK_TARGETS=node-express-vulnerable,node-express-fixed` が成功する

## 5. FastAPI 変種（python-fastapi）

- [x] 5.1 `python-fastapi/vulnerable` を実装する。FastAPI + psycopg 3、`==` で固定した `requirements.txt`、起動時のトークン表読込、`/orders/{id}`（正規表現で検証）、`/products/search`（f-string を `execute`）、`/healthz`、`RequestValidationError` を 400 に変換、500 は `{"error":"internal"}`。検証: `python3 -m py_compile` が全ファイルで成功し、`docker build` が成功する
- [x] 5.2 `python-fastapi/fixed` を実装する（コードによる所有者比較と `%s` バインドだけが差分）。検証: `python3 -m py_compile` と `docker build` が成功し、`diff -r` の差分が 2 ハンドラ内に収まる
- [x] 5.3 両変種の `openapi.yaml`（3.1.0）と Dockerfile（`python:3.13-slim`、非 root ユーザー、uvicorn、`python -c urllib` によるヘルスチェック）を作成し、Compose（127.0.0.1:18085/18086）に追加する。検証: `make -C testdata/targets conformance WK_TARGETS=python-fastapi-vulnerable,python-fastapi-fixed` が成功する

## 6. 静的解析専用 fixture（go-nethttp / python-flask）

- [x] 6.1 `go-nethttp/{vulnerable,fixed}` を作成する。Go 1.22 の `mux.HandleFunc("GET /orders/{id}", ...)` と GORM を使う。vulnerable は `db.First` で所有者条件なし、`db.Raw` へ連結。fixed は `Where("id = ? AND user_id = ?")` と `Where("category = ?")`。`go.mod` と `openapi.yaml`（3.0.3）も置く。検証: `gofmt -l -e` が構文エラーなしで終わる
- [x] 6.2 `python-flask/{vulnerable,fixed}` を作成する。Flask 3 の `@app.get("/orders/<int:id>")` と SQLAlchemy 2 を使う。vulnerable は所有者条件なしのクエリと `text(f"...")`。fixed は `id = :id AND user_id = :uid` と `:category` バインド。`requirements.txt` と `openapi.yaml`（3.1.0）も置く。検証: `python3 -m py_compile` が全ファイルで成功する

## 7. 正解マニフェストの完成と静的整合テスト

- [x] 7.1 `manifest.yaml` に 10 変種すべてのエントリを記入する（framework・db_access・owner_check・runnable・dir・host・port・loopback_port・openapi・endpoints のハンドラ位置とアンカー・undocumented_routes・expected のクラス/パラメータ/Verdict/sink 位置）。検証: `TestManifestAnchors`（各 file:line の行にアンカーが含まれる）と `TestManifestExpectedVerdicts`（各変種にクラスごと 1 件、vulnerable は `vulnerable`・fixed は `not_vulnerable`）が成功する
- [x] 7.2 OpenAPI の整合テストを実装する。検証: `TestOpenAPIContractsIdentical`（`openapi` 欄と `servers` を除いて正規化すると 10 件が一致）、`TestOpenAPISecurity`（`/products/search` は `security: []`、`/orders/{id}` は全体既定を継承）、`TestOpenAPINoExternalRefs`（`$ref` はすべて `#/` で始まる）が成功する
- [x] 7.3 公開設定・答え漏れ・構文の検査テストを実装する。検証: `TestComposeExposure`（既定定義には `ports` がなくネットワークは internal、オーバーライドの `ports` はすべて `127.0.0.1:` で始まる）、`TestNoAnswerLeakWords`（変種ディレクトリ内に禁止語が大文字小文字を問わず出現しない）、`TestStaticFixturesSyntax`（Go は `go/parser`、Python は `python3 -m py_compile`）が成功する。さらに、オーバーライドに `0.0.0.0:` の公開を一時的に加えると `TestComposeExposure` が失敗することを確認する

## 8. パッケージングコマンド

- [x] 8.1 `conformance/cmd/pack` を実装する。エントリはソートし、更新時刻は 2000-01-01Z、モードは 0644、シンボリックリンクはエラー、除外リスト（`node_modules` `.venv` `__pycache__` `dist` `bin` など）、1 MiB 超はエラーとする。出力は `<out>/<lang>-<variant>/{source.zip,openapi.yaml}`。`make -C testdata/targets pack OUT=...` から呼ぶ。検証: `TestPackDeterministic`（2 回実行して SHA-256 が一致）、`TestPackEntries`（相対パスの通常ファイルで 0644、除外対象と `manifest.yaml` を含まない、1 MiB 以下）、`TestPackContainsManifestFiles`（マニフェストの全 file が zip エントリに存在）、`TestPackRejectsSymlink`（一時ディレクトリにシンボリックリンクを置くとエラー）が成功する

## 9. 全体適合性と回帰固定

- [x] 9.1 6 変種すべてのゴールデンファイルを `-update` で生成してコミット対象にし、その後 `make -C testdata/targets conformance`（毎回 `down -v` で DB を作り直す）を 2 回続けて実行する。検証: 2 回とも終了コード 0 で、ゴールデンとの不一致がない（再初期化後も同一であることの確認になる）
- [x] 9.2 時間のかかる検証を `TestConformanceResilience` として最後に実装する（vulnerable 各変種で `pg_sleep(20)` が 20 秒未満に 500 で返ること、`docker compose stop targets-db` 後に `/healthz` が 503 になり、再起動すると 200 に戻ること）。検証: `make -C testdata/targets conformance` の出力でこのテストが PASS している
- [x] 9.3 `docker buildx build --platform linux/arm64` で実行可能な 6 変種をビルドする。検証: 6 件とも成功し、`docker image inspect` で `Architecture: arm64` と非 root ユーザーを確認する

## 10. CI

- [x] 10.1 `.github/workflows/targets.yml` を追加する。`testdata/targets/**` の変更で起動し、3 ジョブを持つ: static（`cd testdata/targets/conformance && go test ./...`、python3 が必要）、conformance（`make -C testdata/targets conformance`）、build-arm64（QEMU + buildx、キャッシュあり）。検証: `actionlint .github/workflows/targets.yml` が成功し、PR 上で 3 ジョブとも成功する
