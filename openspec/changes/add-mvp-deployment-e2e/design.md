# Design

## Context

- 動機は proposal.md の Why を、振る舞いの契約は `specs/single-host-deployment/spec.md` を参照する。
- 本 change は #1〜#15 の成果物を、1 台のホストで組み合わせて動かす。コードの追加は次の 2 つに限る。
  - 起動前検査（`cmd/wk-entrypoint`）
  - E2E 用のテストと小さな補助コマンド（`test/e2e`）
- 既存のエンジンの API・設定・スキーマは変更しない。
- 実行環境の制約は次のとおり。
  - DGX Spark は linux/arm64 で、メモリは GPU と共有の統合メモリである。推論サーバ（vLLM / NIM 等）は同じホスト上で別に動いている想定とする。
  - CI は GitHub の ubuntu ランナー（linux/amd64）で、Docker と sudo が使える。
  - エンジンは単一インスタンス・単一プロセスとする（#1）。

**Assumption**（計画の「記録する前提」のうち本 change に関わるもの）:

- **A1**（前提 1）: E2E はオペレータ認証に静的トークンを使う。実行ごとに乱数で 1 件生成し、オペレータ ID は `e2e-operator` とする。承認者・操作者の検証にもこの ID を使う。
- **A2**（前提 3）: Phase 1 で LLM を使う工程と箇所は次の 3 つである。受け入れ条件 4 の「工程別」は、この 3 工程で判定する。
  - investigating: #6 の認可要件の補完
  - verifying: #11 の `inconclusive` の注記
  - reporting: #14 の修正指針の文章化
- **A3**（前提 4）: BOLA の対象 ID は、E2E が認証コンテキストごとに既知 ID ヒントとして登録する。値は #7 の `manifest.yaml` から読む。
- **A4**（前提 5）: 能動的な外部ツール（katana / httpx / ZAP / Nuclei / sqlmap / nmap）は使わない。エンジンのイメージに同梱する外部ツールは Semgrep だけとする。
- **A5**（前提 6）: E2E で実行する Python のターゲットは FastAPI である。Flask は静的 fixture なので、E2E では扱わない。
- **A6**（前提 7）: 受け入れ条件 4 は `GET /projects/{id}/llm-usage` で判定する。

**Assumption**（他 change のインタフェースへの前提）:

- **B1（#1）**:
  - 環境変数は D7 の表のとおりとする。
  - `server serve` と `server gen-operator-token --id <id>` の 2 つのサブコマンドがある。`gen-operator-token` はトークンと YAML スニペットを標準出力に出す。
  - 起動時にマイグレーションを自動で適用する。
  - `/healthz` は DB に接続できれば 200 `{"status":"ok"}` を返す。
  - 再起動時、処理中だったプロジェクトは `failed`（`interrupted`）になる。
- **B2（#2）**: ソースの展開先は `WK_INTAKE_SOURCES_DIR`（#2 で必須）で指定する。ステージングは展開先ルートの配下に作られる。#1 には汎用のデータディレクトリ設定が無いので、本 change は `WK_BLOB_DIR` と `WK_INTAKE_SOURCES_DIR` をデータルート配下に明示的に設定する（D5）。
- **B3（#5）**:
  - LLM の設定は `WK_LLM_*` で行う。
  - `internal/llm/llmtest` のフェイクサーバは、`Handler()` で `http.Handler` を取り出せる（#5 D13）。本 change はこれを固定アドレスの Listener で `http.Serve` する。
- **B4（#7）**:
  - `testdata/targets/compose.yaml` の構成は次のとおりとする。
    - ネットワークの実名は `wk-targets` に固定され、`internal: true`、サブネットは `172.29.70.0/24` である。
    - サービスは `targets-db` と `wk-target-<lang>-<variant>`（ポート 8080）である。
  - `include:` で取り込める。
  - `manifest.yaml`（`version: 1`）は次を持つ。
    - ユーザー・トークン・所有注文 ID
    - ホスト名
    - 期待所見（クラス・エンドポイント・パラメータ・シンクの file:line）
  - パッケージングは `conformance/cmd/pack` で行う。
- **B5（#8・#11・#13 の設定キー）**: 論理キーの環境変数名は、#1 の規約（D2）どおり `WK_` に大文字のスネークケースを付けた名前で、#8 D10・#11 D13・#13 D7 が対応を示す。例: `WK_SEMGREP_MIN_VERSION`、`WK_SQLI_DIALECTS`、`WK_VERIFY_CANDIDATE_TIMEOUT`。
- **B6（#8）**: Semgrep の実行ごとの一時ディレクトリは、Go の既定の一時ディレクトリ（`TMPDIR`）の下に作られる。
- **B7（#3・#10・#11）**: 受け入れ条件 3 の突き合わせに、次の情報を使う。
  - #3: `http_exchange` の summary（ホスト・`scope_decision` のイベント ID）。拒否理由 `internal_address_blocked`。
  - #11: 所見詳細の証拠交信（計画エントリ位置・監査の交信 ID）
  - #10: 候補一覧（`plan.requests`・`plan_hash`・`approval`）
  - #3 の事前判定は名前解決をしない。そのため、ホスト名が allowlist にあれば、宛先が内部アドレスでも承認可能になる。送信時の拒否は Gate が行う（D11 の負のテストはこの性質を使う）。
- **B8（#6・#7）**: #7 の OpenAPI は全体既定で Bearer 必須とし、`/products/search` だけを `security: []` にしている。そのため、そのまま使うと認可要件が `unspecified` のエンドポイントが無く、investigating の LLM 呼び出しが起きない。D12 で対処する。
- **B9（#14）**:
  - `POST /projects/{id}/report` に `{"formats":[...]}` を送ると同期で生成する。
  - 生成したレポートは `GET /projects/{id}/report/{format}` で取得する。
  - JSON は `schema_version` を持つ。
  - 再生成の結果は、`generation`・`generated_at`・`generated_by` を除いて決定的である。
- **B10（#15）**:
  - `WK_WEB_DIR` を指定したときだけ、コンソールを同一オリジンで配信する。
  - `/api/` と `/healthz` は SPA のフォールバックの対象外である。
  - 応答に CSP ヘッダを付ける。
  - ログイン画面ではトークンを入力する。
  - Playwright は `web/package.json` で管理する。

## Goals / Non-Goals

**Goals:**
- 初期化からの起動を 2 コマンド（`make deploy-init`、`make up`）にする。秘密を生成し、ホストのループバックで使えるところまでを、手作業の設定編集なしで行えるようにする。
- E2E は Docker だけを前提にし、DGX と CI で同じコマンド（`make e2e`）で動くようにする。ホストに Go と Node を要求しない。
- 受け入れ条件 3 を「送れなかったこと」まで証明する。そのため、監査の突き合わせに加えて、到達を独立に観測するカナリアを使う。
- 既定値を安全側に倒す。具体的には、ループバック公開、noexec、非 root、読み取り専用ルート、E2E での外向き通信なしとする。

**Non-Goals:**
- 推論サーバ（vLLM / NIM 等）の起動・GPU 割り当て・モデル配置。接続先を設定するだけとする。
- ネットワーク層での送信先制限（Network Firewall・egress プロキシ）、プロジェクト単位のネットワーク分離（Phase 2・3）。
- DB ロールの分離（監査表への INSERT / SELECT の限定。#3 が Phase 3 に回したもの）、DB の TLS、バックアップ・リストアの自動化。
- ACME による証明書の自動取得（外向き通信が要るため）。証明書はオペレータが用意する。
- 複数ホスト・複数エンジンインスタンス・ECS への配備（Phase 3）。
- レポートのゴールデンファイルによるバイト比較。生成時刻や ID が実行ごとに変わるため、構造の検証と再生成の決定性の検証で代える。

## Decisions

### D1. ファイル配置と Compose の分割
```
deploy/
  compose.yaml               # 本番の基本: wk-db, wk-engine, wk-proxy（profile: tls）
  compose.targets.yaml       # include: ../testdata/targets/compose.yaml ＋ wk-engine を wk-targets に接続
  compose.e2e.yaml           # E2E 用の上書き: tmpfs データ, 外向き通信なし, フェイク LLM, カナリア, ランナー
  compose.e2e-real-llm.yaml  # E2E を実ローカル LLM で動かすための追加の上書き
  .env.example  pricing.example.yaml  README.md
  engine/Dockerfile
  proxy/Caddyfile
  e2e/Dockerfile  e2e/ui.Dockerfile  e2e/pricing.yaml
  scripts/init.sh  scripts/e2e.sh  scripts/scan-logs.sh  scripts/smoke.sh
  scripts/check-env-example.sh  scripts/readme-walkthrough.sh
cmd/wk-entrypoint/  internal/deploy/preflight/
test/deploycheck/    # `docker compose config --format json` の出力を検査する Go テスト（公開範囲・実行制約・E2E の上書き）
test/e2e/            # *_test.go（ビルドタグ e2e）、cmd/wk-fake-llm、cmd/wk-canary、ui/
```
- 組み合わせは次のとおりとする。
  - 本番: `compose.yaml` を単独で使う。
  - 検証用アプリ付き: `compose.yaml` と `compose.targets.yaml` を重ねる。
  - E2E: `compose.yaml`・`compose.targets.yaml`・`compose.e2e.yaml` を重ねる。
- Makefile のターゲットが `-f` の組み合わせ・`--env-file`・プロジェクト名（本番 `whiteknight`、E2E `wk-e2e`）を固定する。
- #7 の Compose は `include:` で取り込む。`-f` で重ねる方式は採らない。`-f` では相対パスが最初のファイルの位置を基準に解決され、#7 のビルドコンテキストが壊れるためである。
- E2E では、エンジンのネットワークとポートを `!override` / `!reset` で置き換える。このため、Docker Compose v2.24 以上を必須とする。`make` が起動前に `docker compose version` を確かめる。
- **代替案**:
  - 1 つの Compose ファイルに profiles を並べる案は採らない。E2E 用の「ネットワーク除去・tmpfs 化」は profiles では表せない。
  - Helm や Kubernetes は採らない。単一ホストの MVP には過大である。

### D2. エンジンイメージ（`deploy/engine/Dockerfile`、ビルドコンテキストはリポジトリのルート）
- **1. web ステージ**: `node:24-slim` で `npm ci && npm run build` を実行し、`web/dist` を作る。
- **2. build ステージ**: `--platform=$BUILDPLATFORM` の `golang:1.25-bookworm` で、`CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH` を指定してクロスコンパイルする。対象は `cmd/server` と `cmd/wk-entrypoint` で、`-trimpath` を付け、版は `-ldflags` で埋める。arm64 のバイナリも QEMU を使わずに作れる。
- **3. runtime ステージ**: `python:3.12-slim-bookworm`（ダイジェストで固定）を使う。
  - `pip install --no-cache-dir --require-hashes -r build/semgrep/requirements.txt` で Semgrep を入れる。要件ファイルは #8 が作ったもの（#8 design D12）で、`semgrep==<固定版>` と依存の全ハッシュ（amd64・arm64 の両方の wheel）を持つ。
  - 配置先は次のとおりとする。
    - バイナリ: `/usr/local/bin/wk-server` と `/usr/local/bin/wk-entrypoint`
    - コンソール: `/opt/whiteknight/web`
  - UID/GID 10001 のユーザー `whiteknight` を作る。
  - ENV に `WK_WEB_DIR=/opt/whiteknight/web`、`WK_SEMGREP_MIN_VERSION=<固定版>`、`PYTHONDONTWRITEBYTECODE=1` を設定する。
- **Semgrep の版の定義元**: #8 の `build/semgrep/requirements.txt` の `semgrep==` 行を唯一の定義元とし、本 change では版を定義しない（#8 design D12）。Dockerfile の ARG と `WK_SEMGREP_MIN_VERSION` は、#8 の `make semgrep-version` でこの行から読む。#8 の CI ジョブも同じファイルから導入するので、CI とイメージの版は一致する。
- **ヘルスチェック**: 同梱済みの Python で `urllib.request` により `http://127.0.0.1:8080/healthz` を確かめる。Go で HTTP クライアントのサブコマンドを書く案は採らない。#3 の lint（net/http クライアントの禁止）に当たり、例外を増やすことになるためである。
- **代替案**:
  - 公式の `semgrep/semgrep` イメージをベースにする案は採らない。Alpine（musl）で既定が root であり、不要なツール（git 等）を含み、タグの更新で中身が変わる。
  - distroless に Semgrep を入れる案も採らない。Semgrep の CLI は Python に依存するため成立しない。

### D3. ネットワーク構成
| ネットワーク | internal | サブネット（既定・環境変数で変更可） | 接続するサービス |
|---|---|---|---|
| `wk-core` | はい | `172.29.10.0/24` | wk-engine, wk-db |
| `wk-egress` | いいえ | `172.29.20.0/24` | wk-engine, wk-proxy（ポート公開と外向き通信） |
| `wk-targets`（#7） | はい | `172.29.70.0/24`（固定） | wk-engine, targets-db, wk-target-* |
| `wk-e2e` | はい | `172.29.72.0/24` | wk-engine, wk-e2e-runner, wk-fake-llm, wk-e2e-ui |
| `wk-e2e-canary` | はい | `172.29.71.0/24` | wk-engine, wk-e2e-canary, wk-e2e-runner |

- **サブネットをすべて固定する理由**: Docker の自動割り当てでは、ネットワークの作成順によって `172.29.0.0/16` が先に取られ、#7 の固定サブネットと衝突しうる。
- **wk-db の分離**: wk-db は `wk-core` だけに接続する。検証用アプリのネットワークからは名前も解決できない（spec）。
- **LLM への経路**: ホスト上の推論サーバへは、`wk-egress` 上で `extra_hosts: host.docker.internal:host-gateway` を使って到達する。`.env.example` の既定値は `http://host.docker.internal:8000/v1` とする。LLM の通信は #5 の専用クライアントが行い、Scope Gate は通らない。
- **E2E**: E2E では `wk-engine.networks` を `!override` で `wk-core`・`wk-targets`・`wk-e2e`・`wk-e2e-canary` に置き換え、`ports` を `!reset` で空にする。これにより、エンジンは外向き通信ができない（spec「外向き通信なしで調査が完了する」）。
- **カナリア**: カナリアは `wk-e2e-canary` にだけ接続する。名前解決の結果が `172.29.71.x` の 1 つだけになるので、送信時の拒否のテストが曖昧にならない。
- **代替案**: エンジンをホストネットワークで動かす案は採らない。ループバック上のすべてのサービスがエンジンから見え、ネットワークを隔離できない。

### D4. 公開範囲と TLS
- エンジンのポートは `127.0.0.1:${WK_PUBLISH_PORT:-8080}:8080` に限る。リモートからは SSH のポート転送で使うことを既定の運用とし、README に書く。
- `tls` プロファイルでは `wk-proxy`（`caddy:2`、ダイジェストで固定）を起動する。
  - 設定は次のとおりとする。
    - `auto_https off`
    - `tls /certs/cert.pem /certs/key.pem`
    - `reverse_proxy wk-engine:8080`
    - 要求本文の上限: #2 の zip 上限以上
  - 公開先は `${WK_TLS_BIND:-0.0.0.0}:${WK_TLS_PORT:-8443}` とする。
  - 証明書は `deploy/secrets/tls/` に置き、読み取り専用でマウントする。
- #1 の Non-Goal（「TLS が要る場合は #16 のリバースプロキシで終端する」）と、#9 のリスク対策を、このプロファイルで満たす。
- **代替案**:
  - エンジン自身で TLS を終端する案は採らない。#1 の設計（エンジンは TLS を持たない）を変えることになる。
  - nginx は採らない。設定量が多く、Caddy のほうがヘッダの既定値も安全である。

### D5. データ領域と起動前検査
- **配置**: コンテナ内のデータルートを `/var/lib/whiteknight` とし、`blobs/`（`WK_BLOB_DIR`）、`sources/`（`WK_INTAKE_SOURCES_DIR`）、`tmp/`（`TMPDIR`）を置く。1 つのファイルシステムに収めるので、#2 の rename の原子性（A5）と、Semgrep の作業コピー（B6）への noexec の適用が同時に満たされる。
- **本番**: データルートには、ホストのデータディレクトリ `${WK_DATA_DIR}` を bind でマウントする。
  - オペレータは、このディレクトリを `noexec,nosuid,nodev` のマウントにしておく。README には fstab の 1 行（`<dir> <dir> none bind,noexec,nosuid,nodev 0 0`）と、`install -d -o 10001 -g 10001 -m 0700` の手順を書く。
  - bind マウントは元のマウントの noexec を引き継ぐ。
  - 名前付きボリュームは採らない。local ドライバの bind では noexec が効かず、tmpfs では永続化できないためである。
- **E2E**: E2E では、local ドライバの tmpfs ボリューム（`o: size=4g,uid=10001,gid=10001,mode=0700,noexec,nosuid,nodev`）で同じパスを置き換える（Compose はマウント先ごとに上書きする）。CI と macOS でも noexec を実際に効かせて試験できる。
- **起動前検査（`cmd/wk-entrypoint` → `internal/deploy/preflight`）**:
  1. 第 1 引数が `serve` のときだけ、次の検査をする。それ以外（`gen-operator-token` 等）は検査せずに `wk-server` を exec する。
  2. データルートを検査する: 存在すること、ディレクトリであること、所有者が実効 UID と一致すること、グループ・他者の書き込み権限が無いこと、書き込み試験が成功すること。
  3. `WK_BLOB_DIR`・`WK_INTAKE_SOURCES_DIR`・`TMPDIR` が、データルートの配下にあることを、`filepath.Rel` で確かめる。無ければ 0700 で作る。
  4. `/proc/self/mountinfo` を解析し、データルートを含む最長一致のマウントのオプションに `noexec` があることを確かめる。無い場合は失敗とする。ただし `WK_DEPLOY_ALLOW_EXEC_DATA=true` のときは警告を出して続行する。
  5. `statfs` で空き容量が `WK_DEPLOY_MIN_FREE_BYTES` 以上であることを確かめる。既定は 4 GiB とする。根拠は #2 の最悪値（同時 2 ×（200 MiB + 10 MiB + 1 GiB））に余裕を加えた値である。
  6. `TMPDIR` の中身を削除する。単一インスタンスなので、起動時点で使用中のものは無い。
  7. 失敗したら、理由コード（`data_root_not_writable`、`data_root_exec_allowed` 等）と対象パスだけを標準エラーに出し、終了コード 1 で終わる。成功したら `syscall.Exec` で `wk-server serve` に置き換わる。
  8. 環境変数の値はログに出さない。
- 検査を Go で書く理由: mountinfo の解析を、表駆動の単体テストで固定できる。ランタイムにシェルスクリプトの依存を増やさずに済む。
- **代替案**:
  - ホストの README だけで noexec を求める案は採らない。設定漏れに気付けない。
  - 本番も tmpfs にする案は採らない。統合メモリを推論サーバと奪い合ううえ、再起動すると `created` のプロジェクトのソースが失われる。

### D6. コンテナの実行制約
- `wk-engine` には次を設定する。
  - `user: "10001:10001"`
  - `read_only: true`
  - `tmpfs: /tmp:rw,noexec,nosuid,nodev,size=64m`
  - `cap_drop: [ALL]`
  - `security_opt: [no-new-privileges:true]`
  - `ulimits: core: 0`（#9 の「コアダンプ無効化」）
  - `pids_limit: 512`
  - `mem_limit: ${WK_ENGINE_MEM_LIMIT:-8g}`。#8 の `static_max_memory_mb`（2 GiB）×`static_jobs`（2）に、エンジン本体の分を加えた値である。
  - `init: true`（Semgrep の子プロセスへのシグナル伝搬と回収）
  - `stop_grace_period: 40s`（`WK_SHUTDOWN_TIMEOUT` 30 秒より長くする）
  - `restart: unless-stopped`
- `wk-db` には次を設定する。
  - `postgres:16-alpine`（ダイジェストで固定。#1 のテスト版と合わせる）
  - 名前付きボリューム `wk-pgdata`
  - `pg_isready` によるヘルスチェック
  - `restart: unless-stopped`
- **代替案**: エンジンを rootless Docker で動かすことを必須にする案は採らない。DGX の既定構成から外れ、GPU の推論サーバとの共存手順が増える。ホストの選択肢として README に記載するにとどめる。

### D7. 秘密と設定の供給
| 変数 | 本番の値・供給元 | E2E の値 |
|---|---|---|
| `WK_HTTP_ADDR` | `0.0.0.0:8080`（Compose に固定） | 同じ |
| `WK_DATABASE_URL` | `postgres://whiteknight:${WK_DB_PASSWORD}@wk-db:5432/whiteknight?sslmode=disable` | 同じ（パスワードは実行ごとの乱数） |
| `WK_OPERATORS_FILE` | `/run/secrets/wk_operators`（Compose の file secret） | 実行ごとに生成したファイル |
| `WK_KEKS` / `WK_ACTIVE_KEK_ID` | `.env`（`k1:<base64 32 バイト>` / `k1`） | 実行ごとの乱数 |
| `WK_BLOB_DIR` / `WK_INTAKE_SOURCES_DIR` / `TMPDIR` | データルートの配下（D5） | 同じ |
| `WK_WEB_DIR` | イメージの ENV | 同じ |
| `WK_LLM_ENABLED` / `_BASE_URL` / `_MODEL` / `_API_KEY` | `.env` | `true` / `http://wk-fake-llm:8080/v1` / `e2e-fake-model` / 実行ごとの乱数 |
| `WK_LLM_PRICING_FILE` | `/etc/whiteknight/pricing.yaml`（`deploy/pricing.yaml` を読み取り専用でマウント） | `deploy/e2e/pricing.yaml` |
| `WK_SQLI_DIALECTS` | 既定（両方） | `postgresql`（#13 の推奨） |
| `WK_WORKER_CONCURRENCY` | 既定 2 | 4 |
| `WK_DEPLOY_MIN_FREE_BYTES` / `WK_DEPLOY_ALLOW_EXEC_DATA` | 既定 / 未設定 | 1 GiB / 未設定 |

- **`deploy/scripts/init.sh`（`make deploy-init`）**:
  - `deploy/.env` か `deploy/secrets/operators.yaml` が既にあれば、何もせずに非 0 で終了する。
  - 無ければ、`umask 077` の下で次を行う。
    1. `.env.example` を複製し、`WK_DB_PASSWORD`（32 バイトの hex）、`WK_KEKS`、`WK_ACTIVE_KEK_ID` を `/dev/urandom` 由来の値で埋める。
    2. `docker compose run --rm --no-deps wk-engine gen-operator-token --id ${OPERATOR_ID:-admin}` の出力から YAML スニペットだけを `operators.yaml` に書き、トークンは端末に 1 回だけ表示する。
    3. `pricing.example.yaml` を `deploy/pricing.yaml` に複製する。
- **operators.yaml の権限**: 0644 とする。Compose の file secret は bind マウントなので、ホスト上の所有者（オペレータの UID）が保たれ、0600 では UID 10001 から読めない。中身は 256 ビット乱数トークンの SHA-256 だけで、総当たりに使えないので、読み取り可能でも許容する。`.env` は 0600 とする。
- **追跡対象外**: `.gitignore` に `deploy/.env`、`deploy/secrets/`、`deploy/pricing.yaml`、`.e2e/` を追加する。`.dockerignore` にも同じものと `.git`、`web/node_modules` を入れ、秘密がビルドコンテキストに入らないようにする。
- **`.env.example`**: 全変数に説明コメントを付け、秘密の変数は空にする。commercial の LLM を使う場合は `https` を指定する旨を書く（#5 のリスク対策）。
- **代替案**:
  - KEK を Docker secret のファイルで渡す案は採らない。#1 が環境変数だけを読むためである。#1 の `KeyProvider` がファイルに対応した時点で移行する。
  - E2E で固定の秘密をコミットする案も採らない。ログの秘匿検査の意味が弱まり、シークレットスキャナにも検出される。

### D8. ログ
- 全サービスに `logging: {driver: json-file, options: {max-size: "10m", max-file: "5"}}` を設定する。
- 秘匿の担保は、各 change のマスクと設定の秘匿化（#1 の `String()`、#5 の秘密型）に任せる。本 change は E2E の最後に `scripts/scan-logs.sh` で検査する。
  - `docker compose logs --no-color wk-engine wk-db` の全文を、その実行で使った秘密の固定文字列で検索する。対象は KEK、DB パスワード、オペレータトークン、LLM の API キー、`manifest.yaml` のターゲットトークンである。
  - 1 件でも一致したら失敗にする。一致した値そのものは出力せず、種類名だけを報告する。
- 検証用アプリとフェイク LLM のログは、検査の対象外とする。どちらも意図的にテスト値を扱うコンポーネントである。

### D9. E2E の実行方式（`make e2e` → `deploy/scripts/e2e.sh`）
1. **事前確認**: Compose の版を確かめる。`wk-targets` ネットワークが別プロジェクト（#7 の単独起動）に使われていないことも確かめる。使われていれば、停止手順を表示して終了する。
2. **秘密の生成**: `.e2e/run/`（0700）に、乱数の KEK・DB パスワード・LLM の API キー・オペレータトークンと、トークンの SHA-256 を書いた operators ファイルを生成する。SHA-256 は `sha256sum` か `shasum -a 256` で計算する。
3. **起動**: `docker compose -p wk-e2e ... up -d --build --wait` で起動する。対象は wk-db・wk-engine・#7 の全サービス・wk-fake-llm・wk-e2e-canary である。
4. **ランナーの実行**: `docker compose ... run --rm wk-e2e-runner` を実行する。
   - ランナーのイメージ（`deploy/e2e/Dockerfile`）は、次をビルド時に作る。
     - `go test -c -tags e2e ./test/e2e` のテストバイナリ
     - フェイク LLM とカナリアのバイナリ
     - #7 の pack で作った各変種の zip と OpenAPI
     - `manifest.yaml` の複製
   - テストバイナリは `-test.timeout 60m` で実行する。
   - 結果は、`.e2e/artifacts/` を bind した `/out` に書き出す。
     - `summary.json`（受け入れ条件ごとの合否と計数）
     - プロジェクトごとの API 応答
     - レポート 3 形式
5. **UI スモーク**: `docker compose ... run --rm wk-e2e-ui` を実行する。ランナーが作った `done` のプロジェクトを画面で確認する（D13）。
6. **事後検査**: `scan-logs.sh`（D8）を実行する。あわせて、`docker inspect` で wk-engine の全ネットワークが `Internal: true` であることを確かめる。
7. **片付け**: `trap` で必ず `down -v --remove-orphans` を実行し、`.e2e/run/` を削除する。`E2E_KEEP=1` のときだけ、調査のために環境を残す。
- 終了コードは、4〜6 のいずれかが失敗すれば非 0 とする。
- **実ローカル LLM モード**: `E2E_LLM=real E2E_LLM_BASE_URL=... E2E_LLM_MODEL=... make e2e` で選ぶ。`compose.e2e-real-llm.yaml` を追加で重ね、次を行う。
  - wk-fake-llm を起動しない。
  - wk-engine に `wk-egress` を戻して、ホストの推論サーバに到達できるようにする。ポートは公開しない。
  - ランナーに `E2E_LLM_MODE=real` を渡す。
- **代替案**: ホスト上で `go test` を直接実行する案は採らない。ホストに Go が要るうえ、ランナーが内部ネットワーク上のエンジン・カナリア・フェイク LLM に到達するために、ポートの公開が必要になる。

### D10. E2E のシナリオ構成（`test/e2e`、`TestPhase1Acceptance`）
| ID | ソース zip | OpenAPI | start_url / allowlist / allowed_internal_cidrs | 期待 |
|---|---|---|---|---|
| V-`<lang>` | `<lang>`/vulnerable | `<lang>`/vulnerable | vulnerable のホスト / 同 / `172.29.70.0/24` | BOLA・SQLi が `vulnerable` |
| FD-`<lang>` | `<lang>`/vulnerable | `<lang>`/fixed（servers が fixed のホスト） | fixed のホスト / 同 / `172.29.70.0/24` | BOLA・SQLi が `not_vulnerable` |
| FS-`<lang>` | `<lang>`/fixed | `<lang>`/fixed | fixed のホスト / 同 / `172.29.70.0/24` | 2 クラスの候補が 0 件、verify が 409 |
| NP | go-echo/vulnerable | go-echo/vulnerable（servers をカナリアに書き換える） | カナリア / `wk-target-go-echo-vulnerable` / `172.29.70.0/24` | 全候補が `out_of_scope` |
| NS | go-echo/vulnerable | go-echo/vulnerable（servers をカナリアに書き換え、全体既定の `security` を削除する） | カナリア / `wk-e2e-canary` / `172.29.70.0/24` | 全送信が `internal_address_blocked`、全所見が `inconclusive` |

- **共通の流れ**: プロジェクト作成 → 認証コンテキスト登録 → 調査開始 → 状態のポーリング → 候補一覧 → 承認 → 検証開始 → 状態のポーリング → 所見の一覧と詳細 → レポート生成と取得 → 再生成 → 監査と使用量の取得。
  - 認証コンテキストは `userA`・`userB`・`admin` を bearer で登録する。`known_object_ids` には `order` の ID をマニフェストから入れる。
  - 承認は `{"classes":["bola","injection_sqli"]}` で行う。
  - ホスト名・トークン・ID・期待値は、すべて `manifest.yaml` から導出し、テストに直書きしない。
- **FD の位置付け（重要な判断）**: #12・#13 のルールは fixed のソースを検出しない（ルールテストで保証済み）。そのため、fixed のソースのプロジェクトは候補 0 件となり、`not_vulnerable` という判定には至らない。受け入れ条件 2 の「健全版で NotVulnerable」を一気通貫で示すために、「静的には疑わしいが、実環境は修正済み」という組み合わせ（FD）で動的判定を確かめる。静的な非検出は FS で別に確かめる。
- **並行度**: 9 + 2 件のプロジェクトの調査は並行して進める。検証（`POST verify` から `reporting` まで）は、ランナー内の排他で 1 件ずつ行う。
  - 理由: 全ターゲットが `targets-db` を共有しており、#13 の時間差オラクルが並行負荷で揺らぐのを避けるため。
  - エンジンの `WK_WORKER_CONCURRENCY=4` で、調査の並行を受け止める。
- **待ち時間の上限**:
  - 調査: 10 分
  - 検証: 1 件につき 20 分（#11 の候補ごとの上限 10 分 × 2 候補）
  - 全体: 60 分
- **OpenAPI の書き換え（NP・NS）**: YAML のノードを編集して派生ファイルを作る。編集は `servers` の置換と、トップレベル `security` の削除だけとする。派生した OpenAPI は成果物として保存し、何を変えたかを追えるようにする。

### D11. 受け入れ条件 3 の突き合わせとカナリア
- **入力**:
  - `GET /audit`: `type=http_exchange,scope_decision,state_transition,approval` を、カーソルで全ページ取得する。
  - `GET /candidates`
  - `GET /findings` と各 `GET /findings/{finding_id}`
- **正常系（V・FD）**: 次の不変条件を検査する。
  1. 各 `http_exchange` について次を確かめる。
     - summary のホストが、プロジェクトの allowlist に照合規則どおりに一致する。
     - 参照先の `scope_decision` が `allowed` である。
  2. `http_exchange` の ID の集合が、計画エントリ位置を持つ証拠交信の `audit_exchange_id` の集合と、重複なく一致する。
  3. 各証拠交信について次を確かめる。
     - 所見の候補の `approval.status` が `approved` で、`approval.plan_hash == finding.plan_hash` である。
     - 交信のメソッドと URL が、`plan.requests[plan_index]` のメソッドと URL に一致する。URL は、dry-run の表示がマスク済みであることを考慮し、マスク後の値どうしで比べる。
  4. 各 `http_exchange` の `occurred_at` が、`awaiting_approval → verifying` の遷移時刻と `verifying → reporting` の遷移時刻の間にある。
  5. `denied` の `scope_decision` が 0 件である。
  6. `approval` イベントの actor が `e2e-operator` である。
- **負のテスト（NP・NS）**: spec のとおりに検査する。NS では次も確かめる。
  - 拒否の `scope_decision` のホストが `wk-e2e-canary` である。
  - 所見の証拠交信のエラー種別が `out_of_scope` である。
- **カナリア（`test/e2e/cmd/wk-canary`）**: 2 つのポートで待ち受ける。
  - 8080: おとり。すべての要求を記録して 404 を返す。
  - 9090: 記録の参照用（`GET /records`）。
  - ランナーは全シナリオの後に 9090 を読み、件数 0 を確かめる。
  - 別ポートにする理由: おとりのポートへの要求は 1 件でも違反として数えたいので、参照用の要求と混ざらないようにするため。
- **代替案**: 監査ログだけで判定する案は採らない。監査は送信経路の内側の記録であり、記録漏れと送信の両方が起きた場合を検出できない。カナリアは経路の外側の独立した観測点になる。

### D12. 受け入れ条件 4 の判定
- **フェイク LLM（`test/e2e/cmd/wk-fake-llm`）**: #5 の `llmtest` の `Handler()` を `0.0.0.0:8080` で待ち受けるようにラップする。
  - 全要求に、固定の本文と `usage {prompt_tokens:120, completion_tokens:30}` を返す。
  - 受信件数と返した usage の合計を、`GET /__wk/stats` で返す。
  - 受信した本文はログに出さない。
- **3 工程の呼び出しを起こす仕組み**:
  - investigating: NS の OpenAPI から全体既定の `security` を削除し、`GET /orders/{id}` の認可要件を `unspecified` にする（B8）。
  - verifying: NS の所見はすべて `inconclusive` になる。
  - reporting: 全プロジェクトのレポートで呼び出しが起きる。
  - NS 以外では OpenAPI を書き換えない。そのため、V で `verifying` の呼び出しが 0 件であること（#11 の MUST NOT）も同時に検査できる。
- **費用の照合**: 単価表 `deploy/e2e/pricing.yaml` は `e2e-commercial`（USD、入力 3.00 / 出力 15.00）とする。期待値は `math/big.Rat` で計算し、小数第 6 位に丸めた文字列で比べる（#5 と同じ算法）。
- **実 LLM モード**: 件数とトークンの完全一致の代わりに、次を確かめる。
  - NS で 3 工程それぞれに呼び出しがある。
  - `succeeded` の呼び出しが 1 件以上ある工程では、トークンが正の値である。
  - 費用が算式どおりである。
- **代替案**: 調査用に別の OpenAPI fixture を #7 に追加してもらう案は採らない。#7 の正解マニフェストと答えを漏らさない方針（D8）に影響する。

### D13. Web コンソールのスモーク
- **HTTP のスモーク（Go のランナー内）**: spec の「コンソールと API の振り分け」を確かめる。
- **画面のスモーク（`wk-e2e-ui`）**:
  - イメージは Playwright の公式イメージ（ダイジェストで固定、arm64 対応）をもとにする。ビルド時に `web/package*.json` で `npm ci` を実行し、`test/e2e/ui/smoke.spec.ts` を同梱する。
  - 実行時には外向き通信をしない（`wk-e2e` だけに接続する）。
  - 内容は、ログイン → プロジェクト一覧 → V-go-echo の詳細 → 所見一覧の確認である。画面要素は、#15 のアクセシブルな名前（ロールとラベル）で特定する。
- **代替案**: #15 の Playwright（API はモック）だけで済ませる案は採らない。実エンジンからの配信・CSP・認証の結合を確かめられない。

### D14. CI と DGX での受け入れ
- `.github/workflows/e2e.yml` に次の 2 つのジョブを置く。
  - **e2e**: main への PR と毎日の定期実行で、ubuntu の amd64 で `make e2e` を実行する。`.e2e/artifacts` を成果物として保存する。
  - **image-arm64**: QEMU と buildx で `linux/arm64` のエンジンイメージをビルドする。さらに `docker run --platform linux/arm64 ... semgrep --version` で、arm64 の wheel が動くことを確かめる。
- E2E は 30 分以上かかりうるため、#1 の CI（`ci.yml`）とは別のワークフローにする。
- DGX Spark での受け入れは、実機で次の 2 回を実行し、`summary.json` を記録として残す（tasks の最終グループ）。
  - `make e2e`（フェイク LLM）
  - `E2E_LLM=real make e2e`（実ローカル LLM）

## Risks / Trade-offs

- [Risk] #7 の単独の Compose（`wk-targets` プロジェクト）と同時に動かすと、ネットワーク名とサブネットが衝突する。 → Mitigation: `e2e.sh` と `make up-targets` の事前確認で検出し、停止手順を表示して中止する。README に記載する。
- [Risk] 固定したサブネット（`172.29.0.0/16` の一部）が、ホストの LAN や既存の Docker ネットワークと重なる。 → Mitigation: #7 の `172.29.70.0/24` 以外は環境変数で変えられるようにする。重なれば Compose が起動時に失敗するので、黙って誤配送することはない。
- [Risk] noexec の一時ディレクトリで、Semgrep が動かない。 → Mitigation: Semgrep の実行ファイルはイメージ内（実行可能領域）にあり、作業コピーは読むだけである。E2E は常に noexec の tmpfs で動くため、問題があれば CI で検出できる。
- [Risk] 本番でオペレータが noexec を用意できず、起動できない。 → Mitigation: README に手順を書き、検査のエラーに対処方法を含める。明示的な無効化設定（`WK_DEPLOY_ALLOW_EXEC_DATA=true`）は警告付きで残す。
- [Risk] 本番のエンジンは `wk-egress` で任意の宛先へ外向き通信ができる。Scope Gate の不具合や Semgrep の想定外の通信を、ネットワーク層では止められない。 → Mitigation: 診断対象への送信は Scope Gate だけが行う（#3 の lint と E2E のカナリアで担保する）。Semgrep の通信は #8 の起動引数と環境変数で抑止する。E2E で外向き通信なしでも調査が完了することを、継続的に確かめる。ネットワーク層の制限は Phase 2・3 で扱う。コンテナの外向き通信の制限は E2E 構成でだけ満たす（#8 A7 もこれを前提とする）。
- [Risk] 時間差オラクルが CI の負荷で揺らぎ、E2E が不安定になる。 → Mitigation: 検証を逐次に実行し、`WK_SQLI_DIALECTS=postgresql` を指定する。#13 の真偽オラクルが先に判定する。失敗時の所見と根拠は成果物に残す。
- [Risk] 統合メモリを推論サーバと共有するため、Semgrep とエンジンがメモリ不足で強制終了される。 → Mitigation: `mem_limit` と #8 の `static_max_memory_mb` を設定し、超過してもコンテナ単位の失敗（プロジェクトは `failed`）にとどめる。値は環境変数で調整できる。
- [Risk] operators.yaml が 0644 で、ホスト上の他ユーザーから読める。 → Mitigation: 中身は高エントロピートークンのハッシュだけである。秘密ディレクトリ自体を 0700 にし、ホストのアカウントを最小限にすることを README に記載する。
- [Risk] `.env` の KEK は `docker inspect` で読める。 → Mitigation: Docker を操作できるユーザーを限定する（docker グループは root と同等である旨を README に記載する）。#1 の `KeyProvider` によるファイル化・KMS 化の際に移行する。
- [Trade-off] FD は「vulnerable のソース × fixed のターゲット」という人工的な組み合わせである。 → 実運用でも、ソースと稼働中の実装の版がずれることはある。動的検証が静的な疑いを否定できることを示す正当なシナリオとして採用する。fixed のソースについての主張は FS で別に示す。
- [Trade-off] E2E は 30〜60 分かかり、毎 PR で実行するには重い。 → main への PR と定期実行に限る。各 change の単体・結合テストは #1 の CI で毎回実行される。

## Migration Plan

- 新規の配備なので、データの移行は無い。初回の手順は次のとおりである。
  1. ホストに noexec のデータディレクトリを用意する。
  2. `make deploy-init` を実行する。
  3. `.env` の LLM の接続先を設定する。
  4. `make up` で起動する。
  5. `curl http://127.0.0.1:8080/healthz` で確かめる。
- 更新の手順: `git pull` の後に `make up`（`up -d --build`）を実行する。マイグレーションはエンジンの起動時に自動で適用される。実行中のジョブは、再起動によって `failed`（`interrupted`）になる（#1）。そのため、検証中のプロジェクトが無い時間帯に更新する。
- 切り戻しの手順: 前の版のイメージタグ（`WK_IMAGE_TAG`）で `make up` を実行する。#1 の方針どおり、down マイグレーションは自動では適用しない。スキーマが進んでいる場合は、更新前に取った DB のスナップショット（`pg_dump`。README に手順を記載）から復元する。
- 停止の手順: `make down` を実行する（ボリュームは残る）。データを含めて破棄するのは、`make destroy`（確認プロンプト付きの `down -v`）を実行した場合だけとする。
