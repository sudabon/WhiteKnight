# Tasks

## 1. 共通の土台

- [ ] 1.1 ルートの `.gitignore` に `deploy/.env`・`deploy/secrets/`・`deploy/pricing.yaml`・`.e2e/` を追加し、ルートに `.dockerignore`（`.git`・`deploy/.env`・`deploy/secrets/`・`.e2e/`・`web/node_modules`・`testdata/targets/dist`）を作成する。検証: `git check-ignore deploy/.env deploy/secrets/x deploy/pricing.yaml .e2e/x` が 4 パスすべてを返す。ダミーの `deploy/.env` を置いた状態で、標準入力の Dockerfile（`FROM busybox` / `COPY . /ctx` / `RUN test ! -e /ctx/deploy/.env && test ! -e /ctx/.git`）による `docker build -f - .` が成功する
- [ ] 1.2 `Makefile` に `compose-check` ターゲットを追加する。`docker compose version --short` が 2.24 未満なら、理由を表示して非 0 で終了する。ほかの配備・E2E ターゲットは、すべてこれに依存させる。検証: `make compose-check` が現在の環境で 0 を返す。`DOCKER_COMPOSE_VERSION_OVERRIDE=2.20.0 make compose-check`（試験用の上書き変数）が非 0 で、必要な版を表示する

## 2. 起動前検査（`internal/deploy/preflight`・`cmd/wk-entrypoint`）

- [ ] 2.1 `/proc/self/mountinfo` の解析と、パスを含む最長一致マウントの判定を実装する。エスケープ（`\040` 等）、bind マウント、入れ子のマウントを扱う。検証: `go test ./internal/deploy/preflight -run 'TestParseMountInfo|TestMountFor'` が、固定の mountinfo fixture（overlay のルート、noexec の tmpfs、入れ子、空白を含むパス）で期待のマウントとオプションを返す
- [ ] 2.2 データルートの検査を実装する。対象は、存在・ディレクトリであること・所有者の一致・グループや他者の書き込み不可・書き込み試験・配下パスの包含（`WK_BLOB_DIR`・`WK_INTAKE_SOURCES_DIR`・`TMPDIR`）・不足ディレクトリの 0700 作成・noexec（`WK_DEPLOY_ALLOW_EXEC_DATA=true` なら警告）・`statfs` の空き容量（`WK_DEPLOY_MIN_FREE_BYTES`、既定 4 GiB）・`TMPDIR` の中身の削除である。失敗は理由コードとパスだけを返す。検証: `go test ./internal/deploy/preflight -run TestCheck_` が、一時ディレクトリと注入した mountinfo・statfs で、各失敗の理由コード（`data_root_missing`・`data_root_not_writable`・`data_root_bad_owner`・`data_root_too_permissive`・`data_root_exec_allowed`・`data_root_low_space`・`path_outside_data_root`）、無効化時の警告と成功、`TMPDIR` の残骸の削除を確認し、どの出力にも環境変数の値（ダミーの KEK）が含まれないことを確認する
- [ ] 2.3 `cmd/wk-entrypoint` を実装する。第 1 引数が `serve` のときだけ検査し、成功したら `syscall.Exec` で `wk-server` に置き換わる。それ以外の引数は検査せずにそのまま渡す。失敗したら標準エラーに理由を出し、終了コード 1 で終わる。検証: `go test ./cmd/wk-entrypoint -run TestEntrypoint` が、exec 関数の差し替えで、`serve` の時だけ検査が呼ばれること、`gen-operator-token --id x` の引数がそのまま渡ること、検査の失敗で終了コード 1 になることを確認する。`golangci-lint run ./cmd/wk-entrypoint/... ./internal/deploy/...` が成功する（#3 の net/http 禁止ルールに違反しない）

## 3. エンジンイメージ

- [ ] 3.1 エンジンイメージの Semgrep は、#8 が作った `build/semgrep/requirements.txt`（#8 design D12）から導入する。本 change では版を定義しない。`.dockerignore` がこのファイルを除外しないことを確かめる。検証: `pip install --dry-run --require-hashes -r build/semgrep/requirements.txt` が linux/amd64 と linux/arm64 のコンテナの両方で成功する。`make semgrep-version` が `semgrep==` 行と同じ版を出力する
- [ ] 3.2 `deploy/engine/Dockerfile` を作成する。構成は web ステージ（`npm ci && npm run build`）、build ステージ（`$BUILDPLATFORM` でクロスコンパイルし、`wk-server` と `wk-entrypoint` を作る）、runtime ステージ（ダイジェストで固定した `python:3.12-slim-bookworm`、ハッシュ固定の Semgrep、UID/GID 10001、`/opt/whiteknight/web`、ENV の `WK_WEB_DIR` と `WK_SEMGREP_MIN_VERSION` と `PYTHONDONTWRITEBYTECODE=1`、ENTRYPOINT `wk-entrypoint`・CMD `serve`、Python の `urllib` による HEALTHCHECK）とする。検証: `docker buildx build --platform linux/amd64 --load` が成功する。`docker run --rm --entrypoint semgrep <img> --version` の出力が `make semgrep-version` と一致する。`docker run --rm --entrypoint id <img>` が `uid=10001` を示す。`docker run --rm --entrypoint ls <img> /opt/whiteknight/web/index.html` が成功する
- [ ] 3.3 linux/arm64 のビルドを確認する。検証: `docker buildx build --platform linux/arm64` が成功する（amd64 のホストでは QEMU を使う）。`docker run --platform linux/arm64 --rm --entrypoint semgrep <img> --version` が固定した版を出力する

## 4. 本番の Compose 構成

- [ ] 4.1 `deploy/compose.yaml` に、ネットワーク（design D3 の `wk-core`・`wk-egress`。サブネットは環境変数で変更可能）と `wk-db` を定義する。`wk-db` は `postgres:16-alpine` をダイジェストで固定し、名前付きボリューム `wk-pgdata`、`pg_isready` によるヘルスチェック、`wk-core` だけへの接続、ポートの非公開、`POSTGRES_PASSWORD=${WK_DB_PASSWORD:?}`、ログのローテーション、`restart: unless-stopped` を設定する。検証: `docker compose -f deploy/compose.yaml --env-file deploy/.env.example config` が `WK_DB_PASSWORD` の未設定を理由に失敗する。値を与えると成功し、`wk-db` に `ports` が無く、`networks` が `wk-core` だけである
- [ ] 4.2 `wk-engine` を定義する。内容は次のとおりとする。
  - ビルドとイメージタグ `${WK_IMAGE_TAG:-local}`
  - design D7 の環境変数
  - `WK_DATABASE_URL` の組み立て
  - file secret `wk_operators`
  - 単価表の読み取り専用マウント
  - `${WK_DATA_DIR:?}:/var/lib/whiteknight` の bind
  - design D6 の実行制約（`user`・`read_only`・`/tmp` の tmpfs・`cap_drop`・`no-new-privileges`・`ulimits core 0`・`pids_limit`・`mem_limit`・`init`・`stop_grace_period`・`restart`）
  - `depends_on: wk-db (service_healthy)`
  - `127.0.0.1:${WK_PUBLISH_PORT:-8080}:8080` の公開
  - `extra_hosts: host.docker.internal:host-gateway`
  - ログのローテーション

  検証: `go test ./test/deploycheck -run TestComposeEngineHardening` が、ダミーの値を与えた `docker compose -f deploy/compose.yaml config --format json` の出力を読み、上記の各項目と、公開先が `127.0.0.1` に限られることを確認する（Docker Compose が無い環境ではテストを失敗させる）
- [ ] 4.3 `tls` プロファイルの `wk-proxy` を定義する。Caddy をダイジェストで固定し、`deploy/proxy/Caddyfile`（`auto_https off`、証明書ファイルの指定、`reverse_proxy wk-engine:8080`、要求本文の上限は #2 の zip 上限以上）を使う。`deploy/secrets/tls/` を読み取り専用でマウントし、`${WK_TLS_BIND:-0.0.0.0}:${WK_TLS_PORT:-8443}` で公開する。検証: `docker compose --profile tls config` で `wk-proxy` が現れ、プロファイルなしでは現れない。HTTPS の実際の疎通は 7.3 で確認する
- [ ] 4.4 `deploy/pricing.example.yaml` を作成する（#5 の形式。値は例であることをコメントで明記する）。検証: エンジンを `WK_LLM_PRICING_FILE` にこのファイルを指定して起動すると、起動に成功する（#5 の単価表の検証を通る）。`GET /projects/{id}/llm-usage` の `cost_forecasts` に例の項目名が現れる

## 5. 秘密の初期化と文書

- [ ] 5.1 `deploy/.env.example` を作成する。全変数に説明コメントを付け、秘密の変数（`WK_DB_PASSWORD`・`WK_KEKS`・`WK_LLM_API_KEY`）は空にする。LLM の既定の接続先は `http://host.docker.internal:8000/v1` とし、commercial の LLM では `https` を使う旨を書く。検証: `deploy/scripts/check-env-example.sh` が、秘密の変数がすべて空であること、`compose.yaml` が参照する全変数が記載されていることを確認して 0 を返す。秘密に値を入れた複製に対しては非 0 を返す
- [ ] 5.2 `deploy/scripts/init.sh`（`make deploy-init`）を実装する。既存の `.env` か operators.yaml があれば非 0 で終了する。無ければ `umask 077` の下で次を行う。
  - `.env` を生成する（DB パスワード・KEK は `/dev/urandom` 由来、`.env` は 0600）。
  - `gen-operator-token` の出力から YAML だけを `deploy/secrets/operators.yaml`（0644、ディレクトリは 0700）に書き、トークンは 1 回だけ表示する。
  - `pricing.yaml` を複製する。

  検証: 一時的な複製のリポジトリで `make deploy-init` を実行し、次を確認する。
  - `.env` の権限が 0600 で、KEK が 32 バイトに復号できる。
  - operators.yaml に表示されたトークンの文字列が含まれない。
  - そのトークンで起動したエンジンの `GET /api/v1/projects` が 200 になる。
  - 2 回目の実行が非 0 で、`.env` の SHA-256 が変わらない。
  - `git status --porcelain` に秘密のファイルが現れない。
- [ ] 5.3 `deploy/README.md` を作成する。内容は次のとおりとする。
  - 前提（Docker Compose v2.24 以上、DGX Spark の arm64）
  - noexec のデータディレクトリの用意（fstab の例、`install -d -o 10001 -g 10001 -m 0700`）
  - `make deploy-init` / `up` / `down` / `destroy` / `up-targets`
  - SSH のポート転送による利用と `tls` プロファイル
  - LLM の接続先の設定と商用への切り替え
  - 更新と切り戻し（`WK_IMAGE_TAG`、`pg_dump` によるスナップショット）
  - docker グループの権限に関する注意と、検証用アプリが意図的に脆弱である旨の警告

  検証: 空の Linux ホスト（CI の ubuntu ランナー）で、README の手順だけを順に実行するスクリプト `deploy/scripts/readme-walkthrough.sh` が、`/healthz` の 200 まで到達する
- [ ] 5.4 `Makefile` に `up`・`down`・`logs`・`ps`・`destroy`（確認プロンプト付きの `down -v`）を追加する。`-p whiteknight` と `--env-file deploy/.env` を固定する。検証: `make up` の後に `make ps` で `wk-db` と `wk-engine` が healthy と表示される。`make down` の後もボリューム `whiteknight_wk-pgdata` が残る。`yes | make destroy` の後はボリュームが無い

## 6. 検証用アプリの重ね合わせ

- [ ] 6.1 `deploy/compose.targets.yaml` を作成する。`include: ../testdata/targets/compose.yaml` で #7 の定義を取り込み、`wk-engine` を `wk-targets` に追加で接続する。`make up-targets` から使う。起動前に、`wk-targets` ネットワークが別プロジェクトのものでないことを確かめ、別プロジェクトのものなら停止手順を表示して非 0 で終了する。検証: `make up-targets` で #7 の 6 アプリと `targets-db` が healthy になる。`docker network inspect wk-targets` で `Internal: true`、サブネット `172.29.70.0/24`、`wk-engine` の接続を確認する。#7 の単独起動中に `make up-targets` を実行すると非 0 で中止される
- [ ] 6.2 検証用アプリを含まない構成で、エンジンが `wk-targets` に接続されないことを確認する。検証: `make up` の後に `docker inspect` で、`wk-engine` のネットワークが `wk-core` と `wk-egress` だけである

## 7. 配備スモーク（`deploy/scripts/smoke.sh`、`make deploy-smoke`）

- [ ] 7.1 公開範囲と実行制約のスモークを実装する。確認する項目は次のとおりとする。
  - 公開ポートが `127.0.0.1` のエンジンだけである。
  - `wk-db` と検証用アプリに公開ポートが無い。
  - `wk-engine` の `User`・`ReadonlyRootfs`・`SecurityOpt`・`CapDrop`・`Ulimits(core=0)`・`PidsLimit`・`Memory` が設定どおりである。
  - 各サービスのログ設定にサイズ上限と世代数の上限がある。

  検証: `make deploy-smoke` の該当の検査が PASS を出力する。`compose.yaml` の `ports` を `0.0.0.0` に変えた一時ファイルで実行すると FAIL を出力して非 0 になる
- [ ] 7.2 起動前検査の結合スモークを実装する。確認する項目は次のとおりとする。
  - noexec でないデータディレクトリでは `wk-engine` が終了コード 1 で終わり、ログに `data_root_exec_allowed` が出る。
  - `WK_DEPLOY_ALLOW_EXEC_DATA=true` では警告付きで healthy になる。
  - UID 10001 が書き込めないディレクトリでは `data_root_not_writable` が出る。
  - 一時ディレクトリの残骸が再起動後に消えている。

  検証: `make deploy-smoke` の該当の検査が PASS を出力する（noexec の用意には `sudo mount -t tmpfs -o noexec,...` を使い、CI の ubuntu ランナーでも動く）
- [ ] 7.3 TLS・隔離・耐障害・永続化のスモークを実装する。確認する項目は次のとおりとする。
  - 自己署名証明書で `tls` プロファイルを起動し、`curl --cacert` の `https://127.0.0.1:8443/healthz` が 200 になる。同じポートへの平文 HTTP にはエンジンの応答が返らない。
  - 検証用アプリのコンテナから `wk-db` の名前を解決できず、外部アドレス（`1.1.1.1:443`）へも接続できない。
  - LLM を有効にして接続先を到達不能なアドレスにしても、`wk-engine` が healthy になる。
  - プロジェクトを 1 件作成した後に `make down && make up` を実行しても、`GET /projects/{id}` でそのプロジェクトを取得できる。

  検証: `make deploy-smoke` の全検査が PASS を出力し、終了コードが 0 である

## 8. E2E 用の補助コマンドとイメージ

- [ ] 8.1 `test/e2e/cmd/wk-fake-llm` を実装する。#5 の `llmtest` の `Handler()` を `0.0.0.0:8080` で待ち受けるようにラップし、固定の本文と `usage {120, 30}` を返す。`GET /__wk/stats` で受信件数と usage の合計を返す。受信した本文はログに出さない。検証: `go test ./test/e2e/cmd/wk-fake-llm` が、`/v1/chat/completions` への 3 件の要求の後に、stats が `{"requests":3,"prompt_tokens":360,"completion_tokens":90}` を返すこと、標準出力に要求本文の文字列が現れないことを確認する
- [ ] 8.2 `test/e2e/cmd/wk-canary` を実装する。おとり（8080）は全要求を記録して 404 を返し、参照用（9090）の `GET /records` で記録を返す。参照用への要求は記録しない。検証: `go test ./test/e2e/cmd/wk-canary` が、おとりへの 2 件の後に `/records` が 2 件を返し、`/records` の要求自体は件数に含まれないことを確認する
- [ ] 8.3 `deploy/e2e/Dockerfile` を作成する。ビルド時に次を作り、同梱する。
  - `go test -c -tags e2e ./test/e2e` のテストバイナリ
  - フェイク LLM とカナリアのバイナリ
  - #7 の `conformance/cmd/pack` で作った各変種の zip と OpenAPI
  - `testdata/targets/manifest.yaml`

  `deploy/e2e/ui.Dockerfile` も作成する。Playwright の公式イメージをダイジェストで固定し、`web/package*.json` で `npm ci` を実行し、`test/e2e/ui` を同梱する。検証: 両イメージの `docker build` が linux/amd64 と linux/arm64 で成功し、ランナーのイメージに 6 変種分の zip とマニフェストが含まれる（`docker run --rm <img> ls /e2e/dist /e2e/manifest.yaml`）
- [ ] 8.4 `deploy/compose.e2e.yaml` を作成する。内容は次のとおりとする。
  - `wk-e2e`・`wk-e2e-canary` のネットワーク（internal、固定サブネット）
  - `wk-engine` の上書き: `networks: !override`（`wk-core`・`wk-targets`・`wk-e2e`・`wk-e2e-canary`）、`ports: !reset []`、tmpfs のデータボリューム（noexec、uid 10001）、design D7 の E2E 用環境変数
  - `wk-fake-llm`・`wk-e2e-canary`・`wk-e2e-runner`・`wk-e2e-ui` のサービス

  `deploy/e2e/pricing.yaml`（`e2e-commercial`、USD、3.00 / 15.00）と `deploy/compose.e2e-real-llm.yaml` も作成する。後者は、`wk-fake-llm` を起動せず、`wk-engine` に `wk-egress` を戻し、`E2E_LLM_*` を渡す。検証: `docker compose -f deploy/compose.yaml -f deploy/compose.targets.yaml -f deploy/compose.e2e.yaml config --format json` を検査する `go test ./test/deploycheck -run TestComposeE2E` が次を確認する。
  - `wk-engine` に `ports` が無い。
  - `wk-engine` のネットワークがすべて internal である。
  - データのマウント先が noexec の tmpfs ボリュームである。
  - カナリアが `wk-e2e-canary` だけに接続している。

## 9. E2E テスト本体（`test/e2e`、ビルドタグ `e2e`）

- [ ] 9.1 API クライアントとマニフェストの読み込みを `_test.go` に実装する。対象は、プロジェクト作成（multipart の `metadata`・`source_zip`・`openapi_yaml`）、認証コンテキスト、調査・候補・承認・検証・所見・レポート・監査（カーソルによる全ページ取得）・LLM 使用量、状態のポーリング（上限時間付き）である。OpenAPI の派生（`servers` の置換、トップレベル `security` の削除）も実装する。検証: `go vet -tags e2e ./test/e2e` が成功する。`go test -tags e2e ./test/e2e -run TestHelpers` が、`httptest` のフェイク API に対して、multipart のパート名、`Authorization` の付与、監査のページ連結（3 ページ）、OpenAPI の派生結果（他の部分がバイト単位で変わらないこと）を確認する
- [ ] 9.2 V・FD・FS のシナリオ（design D10）を実装する。調査は並行して進め、検証は排他で 1 件ずつ行う。期待値はすべてマニフェストから導出する。V と FD ではレポートの検査も行う。対象は、3 形式の取得、JSON の `schema_version` と所見の項目、資格情報の値と `/var/lib/whiteknight` の不在、`{{auth:` のプレースホルダ、再生成の決定性（世代の項目を除く一致）である。検証: 9.6 の通し実行で、`summary.json` の `criteria.1` と `criteria.2` が `pass` になる。マニフェストの fixed の期待判定を一時的に `vulnerable` に書き換えて実行すると、`criteria.2` が `fail` になり、対象のシナリオ名が記録される
- [ ] 9.3 受け入れ条件 3 の突き合わせ（design D11 の正常系の不変条件 1〜6）と、NP・NS のシナリオ、最後のカナリア件数 0 の確認を実装する。検証: 9.6 の通し実行で `criteria.3` が `pass` になる。突き合わせ関数の単体テスト `go test -tags e2e ./test/e2e -run TestReconcile` が、固定の fixture を使って次の 4 件の違反を検出する。
  - 対応する所見の無い `http_exchange`
  - allowlist 外のホスト
  - dry-run と URL が異なる交信
  - 検証工程の外の時刻
- [ ] 9.4 受け入れ条件 4 の判定（design D12）を実装する。フェイク LLM モードでは、件数・トークンの合計とフェイクの stats の一致、`estimated_calls` 0、NS の 3 工程それぞれ 1 件以上、V の `verifying` 0 件を確かめる。費用は `big.Rat` で計算した期待値と小数第 6 位まで一致することを確かめる。実 LLM モードの緩和した判定も実装する。検証: 9.6 の通し実行で `criteria.4` が `pass` になる。費用計算の単体テスト `go test -tags e2e ./test/e2e -run TestExpectedCost` が、入力 350・出力 70 トークンで `0.002100` を返す
- [ ] 9.5 コンソールの HTTP スモーク（`GET /` の CSP 付き HTML、未認証の `/api/v1/projects` の 401 JSON）をランナーに実装する。`test/e2e/ui/smoke.spec.ts`（ログイン → 一覧 → V-go-echo の詳細が `done` → 所見一覧に `vulnerable` 2 件）を実装する。検証: 9.6 の通し実行で、ランナーのコンソールの検査が PASS になり、`wk-e2e-ui` の Playwright が 1 件 passed を報告する
- [ ] 9.6 要約 `summary.json` の出力を実装する。内容は、受け入れ条件ごとの合否、失敗したシナリオ名、プロジェクト数、判定別の所見数、`http_exchange` 数、拒否の `scope_decision` 数、工程別の LLM 使用量、予測費用、カナリアの受信件数である。テストの失敗と要約の不合格は一致させる。検証: 10.2 の `make e2e` の後に、`.e2e/artifacts/summary.json` の `criteria.1`〜`criteria.4` がすべて `pass`、`canary_requests` が 0 である

## 10. E2E 実行スクリプト（`make e2e`）

- [ ] 10.1 `deploy/scripts/scan-logs.sh` を実装する。`wk-engine` と `wk-db` のログ全文を、渡された秘密の値の一覧で固定文字列として検索する。一致したら、値ではなく種類名を表示して非 0 で終了する。検証: 秘密を含むダミーのログファイルを入力すると、種類名だけを表示して非 0 になる（出力に値そのものが現れない）。秘密を含まないログでは 0 になる
- [ ] 10.2 `deploy/scripts/e2e.sh` と `make e2e` を実装する（design D9 の 1〜7）。対象は、事前確認、実行ごとの秘密の生成、起動（`--wait`）、ランナーと UI スモークの実行、ログの秘匿検査、エンジンの全ネットワークが internal であることの確認、`trap` による `down -v --remove-orphans` と `.e2e/run/` の削除、`E2E_KEEP=1`、`E2E_LLM=real` である。検証: Docker だけが使えるホストで `make e2e` を実行すると、終了コードが 0 になる。実行後に `docker ps -a --filter label=com.docker.compose.project=wk-e2e` と `docker volume ls --filter label=com.docker.compose.project=wk-e2e` が空で、`.e2e/run/` が無い。ランナーの途中で `wk-target-go-echo-fixed` を停止させた実行では、非 0 で終了し、環境は片付けられる

## 11. CI

- [ ] 11.1 `.github/workflows/e2e.yml` を追加する。e2e ジョブ（main への PR と毎日の定期実行、ubuntu の amd64 で `make e2e`、`.e2e/artifacts` を保存、タイムアウト 90 分）と、image-arm64 ジョブ（QEMU と buildx で、エンジン・E2E ランナー・UI のイメージを linux/arm64 でビルドし、arm64 で `semgrep --version` を実行）を置く。`make deploy-smoke` のジョブも追加する。検証: ワークフローを手動実行（`workflow_dispatch`）し、3 ジョブが成功する。成果物に `summary.json` が含まれる
- [ ] 11.2 #8 の CI ジョブとエンジンイメージが、同じ定義ファイル（`build/semgrep/requirements.txt`）の版を使うことを確かめる。検証: CI のログに出る Semgrep の版と、エンジンイメージの `semgrep --version` が一致する。`build/semgrep/requirements.txt` の版だけを変えたブランチでは、両方が同じ新しい版になる

## 12. DGX Spark での受け入れ

- [ ] 12.1 DGX Spark（linux/arm64）で、README の手順どおりに `make deploy-init` → `make up` → `make deploy-smoke` を実行する。実ローカル LLM の接続先を設定した本番構成で、検証用アプリを重ねて（`make up-targets`）、コンソールから V-go-echo 相当のプロジェクトを 1 件、手動で一気通貫させる。検証: `make deploy-smoke` が 0 で終わる。コンソールで所見 2 件が `vulnerable` と表示される。`GET /projects/{id}/llm-usage` に実モデル名で `reporting` の使用量が記録されている
- [ ] 12.2 DGX Spark で `make e2e`（フェイク LLM）と `E2E_LLM=real E2E_LLM_BASE_URL=<DGX の推論サーバ> E2E_LLM_MODEL=<モデル> make e2e` を実行し、両方の `summary.json` を受け入れ記録として保存する。検証: 両方の終了コードが 0 で、`summary.json` の受け入れ条件 1〜4 がすべて `pass`、`canary_requests` が 0 である
