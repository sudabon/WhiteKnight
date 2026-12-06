# Design

## Context

- 動機は proposal.md の Why を、振る舞いの契約は `specs/validation-targets/spec.md` を参照する。
- リポジトリは greenfield である。本 change は他 change に依存しない。成果物は次の change が前提にする。
  - #8: ルート抽出・テイントのテスト
  - #9・#12: 既知オブジェクト ID ヒント
  - #12・#13: Semgrep ルールテストと統合テスト
  - #2・#8: zip・OpenAPI の取り込みテスト
  - #16: Compose と E2E
- 制約は次のとおり。
  - DGX Spark（linux/arm64）と CI（linux/amd64）の両方で動くこと。
  - 意図的に脆弱なコードを含むため、ネットワークへの露出とデータベース権限を最小にすること。
  - エンジン本体（ルートの Go モジュール `github.com/sudabon/whiteknight`）の依存関係と lint 設定を汚さないこと。
- **Assumption**（計画の「記録する前提」から該当分）
  - (前提4) BOLA の対象オブジェクト ID は、オペレータが AuthContext ごとに既知 ID ヒントとして登録する。本 change はその値（各ユーザーの所有注文 ID）を正解マニフェストで提供する。
  - (前提5) start_url クロール・ZAP/Nuclei/sqlmap 連携・login_flow は Phase 1 の対象外とする。したがって検証用アプリにログイン API やクロール導線は設けず、固定トークンのみとする。
  - (前提6) Flask は Semgrep ルールテスト用の静的 fixture で担保する。E2E で実行する Python アプリは FastAPI とする。
- **Assumption**（他 change のインタフェースへの前提）
  - #1 の `allowed_api_domains` は `wk-target-go-echo-vulnerable` のような単一ラベルのホスト名を完全一致で受け付ける。
  - #3 の Scope Gate を通して検証用アプリへ送信するには、`allowed_internal_cidrs` に検証用ネットワークのサブネット `172.29.70.0/24` を設定する必要がある（設定は #16 の責務）。
  - #2 の zip 上限（総サイズ・エントリ数・単一ファイルサイズ・圧縮率）は 1 MiB 以下・数十エントリの zip を受理する。
  - #13 の時間差ペイロードの遅延上限は 10 秒以下で設定する。検証用 DB は 15 秒でクエリを打ち切る。
  - #12・#13 のルールテストは、本 change の fixture と `manifest.yaml` の期待所見（クラス単位）を正解として使う。ルール ID には依存しない。

## Goals / Non-Goals

**Goals:**
- vulnerable と fixed の差を、意図した 2 か所（BOLA 1、SQLi 1）だけに限定する。静的・動的どちらの判定も 1 か所に収束するようにする。
- #12・#13 のルール対象（Go database/sql・GORM、Node pg、Python DB-API・SQLAlchemy、5 種のルーティング記法）を fixture で一通りカバーする。
- 正解情報を機械可読にする。下流のテストがハードコードせずにマニフェストから期待値を導けるようにする。
- 同じ入力から同じ zip・同じ応答・同じ判定が得られる決定性を保つ。

**Non-Goals:**
- 数値文脈・LIKE 文脈・エラーベースの SQLi、書き込み系エンドポイント、BFLA や Mass Assignment など他クラスの検証対象（Phase 2 で追加する）。
- MySQL・Sequelize・mysql2 の fixture（ルール側は対応するが、本 change では PostgreSQL に統一する）。
- 静的解析専用 fixture のビルドと実行（構文が正しいことだけを保証する）。
- エンジンの Compose（#16）や E2E シナリオそのもの。本 change はその部品となるサービス定義と正解を提供するまでとする。

## Decisions

### D1. ディレクトリとモジュール構成
```
testdata/targets/
  README.md                 # 警告（意図的に脆弱・外部公開禁止）と使い方
  manifest.yaml             # 正解マニフェスト
  compose.yaml              # 既定: internal ネットワークのみ・ポート公開なし
  compose.loopback.yaml     # ローカル用: 127.0.0.1 のみ公開
  Makefile                  # up / down / conformance / pack / check
  .gitignore                # dist/
  db/init.sql               # スキーマ・シード・ロール
  go-echo/{vulnerable,fixed}/          # 独立 Go モジュール + Dockerfile + openapi.yaml
  node-express/{vulnerable,fixed}/     # package.json + package-lock.json + tsconfig + Dockerfile
  python-fastapi/{vulnerable,fixed}/   # requirements.txt + Dockerfile
  go-nethttp/{vulnerable,fixed}/       # 静的専用（go.mod + main.go + openapi.yaml）
  python-flask/{vulnerable,fixed}/     # 静的専用（app.py + requirements.txt + openapi.yaml）
  conformance/              # 独立 Go モジュール: 静的整合テスト・HTTP 適合性テスト・cmd/pack
```
- 各変種は自己完結させる。変種ディレクトリそのものがソース zip の中身になるためである。
- Go の変種と `conformance` は、それぞれ独自の `go.mod` を持つネストモジュールにする。モジュール名は両変種とも `wktarget/ordersapi` で同じにし、変種を示す語は入れない。
- 代替案:
  - 適合性テストをエンジンモジュール内（例 `test/targets`）に置く案は採らない。#1 の go.mod に依存してしまい（本 change は依存なし）、エンジンの依存に HTTP テスト用ライブラリが混ざり、#3 の net/http 禁止 lint の対象にもなる。
  - testdata をエンジンモジュールのパッケージとして共有する案も採らない。zip が自己完結しなくなる。

### D2. 言語・フレームワーク・DB アクセス方式の割り当て
| 変種 | ルート記法 | DB アクセス | SQLi シンク（vulnerable） | fixed の書き方 | 所有者チェック（fixed） |
|---|---|---|---|---|---|
| go-echo | `e.GET("/orders/:id")` | database/sql + pgx/v5 stdlib | `db.QueryContext(ctx, "...category = '" + c + "' ORDER BY id")` | `$1` | 取得後にコードで比較 |
| node-express | `app.get('/orders/:id')`（Express 5, TS） | node-postgres (`pg`) | テンプレートリテラル `` `...category = '${c}'...` `` | `$1` | 取得後にコードで比較 |
| python-fastapi | `@app.get("/orders/{id}")` | psycopg 3（DB-API） | f-string を `cur.execute()` に渡す | `%s` バインド | 取得後にコードで比較 |
| go-nethttp | `mux.HandleFunc("GET /orders/{id}", ...)`（Go 1.22 パターン） | GORM | `db.Raw("...category = '" + c + "'...")` | `db.Where("category = ?", c)` | クエリ条件 `id = ? AND user_id = ?` |
| python-flask | `@app.get("/orders/<int:id>")` | SQLAlchemy 2 `text()` | `text(f"...category = '{c}'...")` | `text("... = :category")` + bind | クエリ条件 `id = :id AND user_id = :uid` |

- 理由: #8 のパス記法正規化（`:id` `{id}` `<int:id>`、Go 1.22 のメソッド付きパターン）と、#12・#13 が対象とするドライバや ORM を最小の変種数で網羅できる。所有者チェックも「コードで比較」と「クエリ条件」の 2 形式を用意し、#12 のルールの両方の分岐をテストできるようにする。各変種の方式はマニフェストの `framework` `db_access` `owner_check` に記録する。
- 代替案: 全変種で同じドライバを使う案は採らない。#12・#13 のルールテストでカバーできる範囲が狭くなる。

### D3. 認証は起動時に読み込んだ固定トークン表で行う
- 起動時にリクエスト入力を含まない `SELECT id, name, role, api_token FROM users` を 1 回実行してメモリ上の表に載せ、ミドルウェアは Bearer トークンをこの表で照合する。DB 接続はリトライしながら待ち、Compose 側では `depends_on: condition: service_healthy` を使う。
- トークン値は `wk-target-token-userA` / `wk-target-token-userB` / `wk-target-token-admin` とする。テスト専用の公開値であることを README とマニフェストに明記する。
- 代替案:
  - リクエストごとに DB で照合する案は採らない。リクエスト由来の値が所有者チェックなしに DB 取得に届く形になり、#12 の BOLA ルールの誤検知源になって fixed の非検出を壊す。
  - ユーザー表を各言語のコードに直書きする案も採らない。5 言語でシードが重複し、ずれの原因になる。

### D4. 検証用データベース
- エンジンの DB とは別のコンテナ `targets-db`（PostgreSQL 17 公式イメージ、arm64 対応）を使う。`db/init.sql` を `/docker-entrypoint-initdb.d/` にマウントし、初回起動時に次を実行する。
  - テーブル: `users(id int PK, name text UNIQUE, role text, api_token text UNIQUE)`、`orders(id int PK, user_id int FK, item text, quantity int, total_cents int)`、`products(id int PK, name text, category text, price_cents int)`
  - シード: ID と値はすべて明示し、`now()` や乱数を使わない（所有関係とカテゴリは spec に記載）。
  - ロール: `wk_target_app`（LOGIN、スーパーユーザーではない）。3 テーブルへの `SELECT` だけを GRANT し、`ALTER ROLE wk_target_app SET statement_timeout = '15s'` を設定する。`pg_sleep` は PUBLIC に EXECUTE が許可されているので、そのまま使える。
- 6 アプリは同じ DB とロールを共有する。参照しかしないため相互に干渉しない。
- 代替案:
  - アプリごとに DB を立てる案は採らない。参照専用なので分ける利点がなく、コンテナ数が増えるだけになる。
  - エンジンの DB を共用する案も採らない。脆弱なアプリからエンジンのデータへ経路ができてしまう。

### D5. API の細部をそろえる
- `id` は DB アクセス前に正規表現 `^[1-9][0-9]{0,8}$` で検証し、合わなければ 400 を返す。Python の任意精度整数や JS の数値精度による言語差もここで吸収する。
- フレームワーク既定の挙動を明示的に上書きする。
  - FastAPI: `RequestValidationError` を 400 `{"error":"bad_request"}` に変換する。
  - Express 5: 非同期例外を共通エラーハンドラで 500 `{"error":"internal"}` にする。
  - echo: HTTPErrorHandler を差し替え、エラー本文を上記の形式に統一する。
- DB エラーの詳細は標準出力のログにだけ出し、応答には出さない。
- 応答は `Content-Type: application/json` とし、キーの順序を固定する。要求者・時刻・要求 ID に依存する値は本文に入れない。
- HTTP サーバの書き込みタイムアウトは 30 秒とし、DB 側の 15 秒より長くする。
- SQLi の文脈は完全一致の文字列リテラル（`WHERE category = '<入力>'`）とする。
  - 代替案の `LIKE '%<入力>%'` は採らない。一般的な真偽ペイロード対（`' AND '1'='1`）が偽陰性になり、#13 の統合テストと E2E が不安定になる。

### D6. admin に追加権限を与えない
- `admin` は所有注文 3001 を持つ普通の主体とし、fixed でも所有者のみ取得できる。
- 理由: #12 の差分オラクルは、既知 ID ヒントを持つ非匿名コンテキストの組み合わせで攻撃を計画する。admin が全件を読めると、正当な権限による 200 が fixed でも `vulnerable` と判定され、E2E の `not_vulnerable` が崩れる。admin 専用の機能は Phase 2 の BFLA 対象として追加する。
- 代替案: admin が全件を参照できる構成は採らない。現実的ではあるが、上記の誤判定が起きる。

### D7. OpenAPI は変種ごとに手書きし、整合はテストで担保する
- `go-echo` `node-express` `go-nethttp` は 3.0.3、`python-fastapi` `python-flask` は 3.1.0 で書き、#6 の両方のパーサ経路を通す。型は `integer` と `string` のみとし、`nullable` などバージョン差が出る構文は使わない。
- `servers` は `http://wk-target-<lang>-<label>:8080` とする。`<label>` は vulnerable が `a`、fixed が `b` の中立なラベルで、Compose のネットワークエイリアスとして付与する（D9）。静的専用変種も同じ命名にする（実在しない）。
  - 変種名（`vulnerable` / `fixed`）をホスト名に入れないのは、`openapi.yaml` が変種ディレクトリ内にあって zip にも入るためである。変種名を含めると D8 の禁止語に当たり、#6 の正規化や LLM 補完に答えが漏れる。
- `Order` スキーマには所有者項目 `owner` を置き、#6 の所有者推定ヒューリスティックの手掛かりにする。
- 代替案:
  - FastAPI の自動生成を使う案は採らない。バージョンで出力が変わり、`/healthz` や検証エラーのスキーマが混ざるため、他言語と一致しなくなる。
  - 1 ファイルを共有する案も採らない。`servers` が変種ごとに異なり、ブリーフの「各変種に同梱」とも合わない。

### D8. 正解マニフェストの形と、答えを漏らさない方針
```yaml
version: 1
network: { name: wk-targets, subnet: 172.29.70.0/24 }
users:
  - { name: userA, role: user,  token: wk-target-token-userA, orders: [1001, 1002] }
  - { name: userB, role: user,  token: wk-target-token-userB, orders: [2001, 2002] }
  - { name: admin, role: admin, token: wk-target-token-admin, orders: [3001] }
targets:
  - id: go-echo-vulnerable
    lang: go-echo
    variant: vulnerable
    framework: echo
    db_access: database/sql
    owner_check: none          # fixed では code | query
    runnable: true
    dir: go-echo/vulnerable
    service: wk-target-go-echo-vulnerable   # Compose のサービス名
    host: wk-target-go-echo-a               # ネットワークエイリアス（openapi.yaml の servers と同じ）
    port: 8080
    loopback_port: 18081
    openapi: go-echo/vulnerable/openapi.yaml
    endpoints:
      - { method: GET, path: "/orders/{id}",     handler: { file: main.go, line: 0, anchor: "func getOrder(" } }
      - { method: GET, path: "/products/search", handler: { file: main.go, line: 0, anchor: "func searchProducts(" } }
    undocumented_routes: [ { method: GET, path: /healthz } ]
    expected:
      - { class: bola,           method: GET, path: "/orders/{id}",     param: id,       verdict: vulnerable, sink: { file: main.go, line: 0, anchor: "..." } }
      - { class: injection_sqli, method: GET, path: "/products/search", param: category, verdict: vulnerable, sink: { file: main.go, line: 0, anchor: "..." } }
```
（`line: 0` は設計上の仮値で、実装時に実際の行番号を入れる）
- ループバックポートは次のとおり: go-echo 18081/18082、node-express 18083/18084、python-fastapi 18085/18086（vulnerable/fixed の順）。
- 行番号はアンカー文字列との一致をテストで検査する。行がずれたらすぐに失敗させる。
- `sink` の行は、`bola` では DB からオブジェクトを取得する呼び出し式の開始行、`injection_sqli` では SQL を実行する呼び出し式の開始行とする（#12・#13 のルールテストの照合基準）。
- fixed の「取得後にコードで比較」は、取得したオブジェクトの名前付き項目（例: `order.UserID`、`row["user_id"]`）と認証主体の ID を比較する形で書く。行の位置添字（例: `row[2]`）による比較にはしない（#12 の除外パターンが名前付き項目を前提とするため）。
- 答えを漏らさない方針:
  - マニフェストと警告 README は変種ディレクトリの外に置き、zip に入れない。
  - 変種ディレクトリ内のコード・コメント・識別子・モジュール名には `vulnerab` `bola` `idor` `sqli` `injection` `insecure` `exploit` を含めない（大文字小文字を区別しない禁止語テスト）。#8 や LLM 補完の結果が答えに引きずられるのを防ぐ。
- 代替案:
  - ソースに `# ruleid:` やマーカーコメントを埋める案は採らない。答えが zip に混ざり、ルール ID が #12・#13 の実装に結合する。
  - 行番号だけを持つ案も採らない。編集のたびに黙ってずれる。

### D9. コンテナと Compose
- Go: マルチステージビルドで `CGO_ENABLED=0` の静的バイナリを作り、`alpine` ランタイムで非 root ユーザー（UID 10001）として実行する。ヘルスチェックには busybox の `wget` を使う。
- Node: `node:24-slim` で TypeScript をビルドし、ランタイムは `USER node`。ヘルスチェックは `node -e "fetch(...)"`。
- Python: `python:3.13-slim` に非 root ユーザーを作り、`uvicorn` で起動する。ヘルスチェックは `python -c "urllib.request..."`。
- 依存はロックファイル（`go.sum`・`package-lock.json`・`==` 固定の `requirements.txt`）で固定する。ベースイメージはタグで固定する。
- `compose.yaml`:
  - プロジェクト名 `wk-targets`。
  - ネットワーク `wk-targets`（`internal: true`、サブネット `172.29.70.0/24`）。
  - サービス `targets-db` と `wk-target-<lang>-<variant>`（6 件）。各アプリには中立なネットワークエイリアス `wk-target-<lang>-<label>`（D7）を付け、`openapi.yaml` の `servers` とマニフェストの `host` はこのエイリアスを使う。サービス名は人と #16 向けの名前として残す。
  - `ports` は置かない。
  - DB 資格情報はテスト専用の固定値とする（内部ネットワーク専用）。
- `compose.loopback.yaml`: 6 アプリに非 internal のブリッジネットワークを追加し、`127.0.0.1:<loopback_port>:8080` だけを公開する。
- #16 は `include:` でこの定義を取り込むか、同等の定義を複製し、エンジンを `wk-targets` に接続する。
- 代替案: testcontainers-go で起動する案は採らない。既定のポート公開が全インタフェースに束縛されて「ループバックのみ」の制約を破りやすく、#16 と定義を共有することもできない。

### D10. パッケージングコマンド
- `conformance/cmd/pack`（Go、`archive/zip`）で実装し、`make -C testdata/targets pack OUT=<dir>` から呼ぶ。出力先の既定は `testdata/targets/dist`（`.gitignore` 対象）。
- 手順: エントリをソートし、更新時刻を `2000-01-01T00:00:00Z` に固定し、モード 0644、Deflate で書く。シンボリックリンクに出会ったらエラーにする。除外リストに当たるものは書かない。1 MiB を超えたらエラーにする。
- `openapi.yaml` は変種のファイルをそのままコピーする。
- 代替案: `zip -X` のシェルスクリプトは採らない。OS ごとにエントリ順と属性の扱いが違い、バイト単位の再現性を保証できない。

### D11. テストの構成
- 静的テスト（Docker 不要）: `cd testdata/targets/conformance && go test ./...`
  - マニフェストのアンカー整合
  - OpenAPI の正規化比較
  - Compose の公開設定検査
  - 禁止語検査
  - 静的専用 fixture の構文検査（Go は `go/parser`、Python は `python3 -m py_compile` のサブプロセス）
  - pack の再現性と zip 内容の検査
- HTTP 適合性テスト: `make -C testdata/targets conformance`
  - `docker compose -f compose.yaml -f compose.loopback.yaml up -d --build --wait` で起動し、`go test -tags conformance ./...` を実行し、最後に `down -v` で片付ける。
  - テストはマニフェストの `loopback_port` に `127.0.0.1` 経由でだけ接続する。
  - 応答本文は変種ごとのゴールデンファイル（`conformance/testdata/golden/<target-id>/*.json`）とバイト比較する。CI は毎回新しい DB で起動するので、ゴールデン一致がそのまま「再初期化後も同一」の保証になる。
  - DB 停止時の 503 と `pg_sleep(20)` の打ち切りは時間がかかり状態も変えるため、テスト関数の最後に置く。
- CI: `.github/workflows/targets.yml`（`testdata/targets/**` の変更時に起動）。#1 の CI 定義とは別ファイルにする。ジョブは次の 3 つ。
  1. static: 静的テスト
  2. conformance: amd64 で HTTP 適合性テスト
  3. build-arm64: QEMU + buildx で linux/arm64 ビルド

## Risks / Trade-offs

- [Risk] 意図的に脆弱なアプリが外部に公開される → 既定の Compose は `internal: true` でポート公開なしにし、ループバック用は明示オーバーライドに分ける。Compose 検査テストで、`127.0.0.1:` 以外での公開を CI で失敗させる。README の冒頭に警告を置く。
- [Risk] 脆弱なアプリを踏み台にして他のデータへ到達される → 専用の DB インスタンス、参照権限だけのロール、スーパーユーザーではない、エンジン DB とは別の資格情報、内部ネットワークで外向き通信を不可にする。
- [Risk] `pg_sleep` が行ごとに評価されて遅延が増える → 商品は 7 件に抑え、`statement_timeout` を 15 秒にする。spec の例は相関のないサブクエリ（1 回だけ評価される）を使う。
- [Risk] CI 上で時間差テストがぶれる → 2 秒の遅延と 1 秒未満のベースラインで十分な差をとる。fixed 側は「1 秒未満」だけを検査する。
- [Risk] フレームワークを更新すると既定のエラー応答が変わる → エラーハンドラを明示的に上書きし、依存はロックファイルで固定する。ゴールデン比較で差分を検出する。
- [Risk] マニフェストの行番号がずれる → アンカー整合テストが、変種・ファイル・行を示して失敗する。
- [Risk] node-postgres は引数なしのクエリで単純クエリプロトコルを使うため、スタッククエリが通る → 参照だけのロールにしているので変更系の文は権限エラーになる。spec の「注入されてもデータは変更されない」シナリオで検証する。
- [Risk] arm64 の QEMU ビルドで CI が遅くなる → `testdata/targets/**` の変更時だけ実行し、buildx のキャッシュを使う。
- [Trade-off] ループバック用オーバーライドでは、アプリが非 internal ネットワークにも接続され、外向き通信ができるようになる → アプリ自身は外部へ通信しない。ローカル専用であることを README に明記して受け入れる。
- [Trade-off] 静的専用 fixture は構文検査だけで、実フレームワーク上での動作は保証しない → Semgrep とルート抽出に必要なのは構文だけである。動作の保証は実行可能な 3 言語でとる。
- [Trade-off] リポジトリに固定トークンを置くとシークレットスキャナに検出され得る → `wk-target-token-` という明らかなテスト用の接頭辞を使い、README とマニフェストに公開値であることを書く。
