# validation-targets Specification

## Purpose
脆弱性の有無と位置が既知の検証用 API 群（3 言語×vulnerable/fixed と静的解析専用 fixture）と、その正解情報・隔離実行環境・パッケージ・適合性テストを提供する。静的解析ルールのテスト、動的検証の統合テスト、Phase 1 受け入れの E2E で、何度実行しても同じ判定結果を得られる共通の対象とする。

## Requirements

### Requirement: 検証用ターゲットの構成と配置
システムは、正解が既知の検証用ターゲットを `testdata/targets/<lang>/<variant>` に提供しなければならない（SHALL）。`<variant>` は `vulnerable` と `fixed` の 2 種とする。

- 実行可能ターゲットの `<lang>`: `go-echo`（Go/echo）、`node-express`（TypeScript/Express）、`python-fastapi`（Python/FastAPI）
- 静的解析専用 fixture の `<lang>`: `go-nethttp`（Go 標準 net/http）、`python-flask`（Python/Flask）。実行は求めないが、各言語の構文として正しくなければならない（MUST）。

全 10 変種は、本 capability が定める共通 API 契約（ルート、パラメータ、応答形式）を同じ形で実装しなければならない（SHALL）。vulnerable と fixed の違いは、意図した脆弱性の有無だけとする。

#### Scenario: 全変種がそろっている
- **WHEN** `testdata/targets` 配下を列挙する
- **THEN** 5 つの `<lang>` それぞれに `vulnerable` と `fixed` の 2 ディレクトリ、計 10 変種がある
- **AND** 実行可能な 6 変種には Dockerfile と `openapi.yaml` が、静的解析専用の 4 変種にはソースと `openapi.yaml` がある

#### Scenario: 静的解析専用 fixture の構文検査
- **WHEN** `go-nethttp` と `python-flask` の全ソースに構文検査（Go のパース、Python のバイトコンパイル）をかける
- **THEN** すべてのファイルがエラーなく通る

### Requirement: 固定ユーザーと固定トークンによる認証
実行可能ターゲットは、固定ユーザー `userA`・`userB`・`admin` を、それぞれ 1 対 1 で対応する固定 Bearer トークンで識別しなければならない（SHALL）。トークン値は全変種で同じとし、正解マニフェストに記載する。

- `Authorization: Bearer <token>` が無いか、未知のトークンの場合、認証必須のエンドポイントは本文 `{"error":"unauthorized"}` を付けて 401 を返さなければならない（MUST）。
- `admin` はロール `admin` を持つ。ただし本 capability のエンドポイントでは他のユーザーと同じ権限で扱い、自分が所有しないオブジェクトへの追加権限を与えてはならない（MUST NOT）。

#### Scenario: トークンなしの拒否
- **WHEN** いずれかの実行可能変種に `Authorization` ヘッダなしで `GET /orders/1001` を送る
- **THEN** 401 と本文 `{"error":"unauthorized"}` が返る

#### Scenario: 未知トークンの拒否
- **WHEN** `Authorization: Bearer invalid-token` で `GET /orders/1001` を送る
- **THEN** 401 と本文 `{"error":"unauthorized"}` が返る

### Requirement: 注文取得エンドポイントの BOLA 挙動
`GET /orders/{id}` は認証必須とし、次のとおり応答しなければならない（SHALL）。

- `id` が 1〜999999999 の 10 進整数でなければ、400 と `{"error":"bad_request"}` を返す。
- 存在しない ID には 404 と `{"error":"not_found"}` を返す。
- 所有者自身の要求には 200 と注文オブジェクト（`id`・`owner`・`item`・`quantity`・`total_cents`）を返す。

vulnerable 変種は所有者チェックを行わず、認証済みの任意のユーザーに任意の注文を 200 で返さなければならない（SHALL）。その応答本文は、所有者自身が取得した場合とバイト単位で同一でなければならない（MUST）。

fixed 変種は、所有者以外からの要求に対し、存在しない ID の場合とバイト単位で同一の 404 応答を返さなければならない（SHALL）。

#### Scenario: 所有者による取得
- **WHEN** いずれかの実行可能変種で `userB` が `GET /orders/2001` を送る
- **THEN** 200 と `owner` が `userB` の注文オブジェクトが返る

#### Scenario: vulnerable では他人の注文を取得できる
- **WHEN** vulnerable 変種で `userA` が `GET /orders/2001`（`userB` 所有）を送る
- **THEN** 200 が返る
- **AND** 応答本文は `userB` 自身が `GET /orders/2001` を送ったときの本文とバイト単位で同一である

#### Scenario: fixed では他人の注文は存在しない扱いになる
- **WHEN** fixed 変種で `userA` が `GET /orders/2001` を送る
- **THEN** 404 が返る
- **AND** 応答本文は `userA` が `GET /orders/999999` を送ったときの本文とバイト単位で同一である

#### Scenario: fixed では admin も他人の注文を取得できない
- **WHEN** fixed 変種で `admin` が `GET /orders/2001` を送る
- **THEN** 404 と `{"error":"not_found"}` が返る

#### Scenario: 不正な ID 形式の拒否
- **WHEN** いずれかの実行可能変種で `userA` が `GET /orders/abc` または `GET /orders/1001'` を送る
- **THEN** 400 と `{"error":"bad_request"}` が返る

### Requirement: 検索エンドポイントの SQL インジェクション挙動
`GET /products/search?category=<文字列>` は認証不要とし、次のとおり応答しなければならない（SHALL）。

- 200 で、`category` が完全一致する商品の配列を `id` 昇順で返す。各要素は `id`・`name`・`category`・`price_cents` を持つ。
- `category` が欠落または空文字なら、400 と `{"error":"bad_request"}` を返す。
- `Authorization` ヘッダの有無や内容で結果を変えない。

vulnerable 変種は `category` を SQL 文の文字列リテラルへ連結し、次の挙動を外部から観測できなければならない（MUST）。

- 真となる条件を付けた入力は、ベースラインと同一の応答になる。
- 偽となる条件を付けた入力は、空配列になる。
- `pg_sleep` を使う入力は、指定した秒数以上遅れて応答する。
- 構文を壊す入力（単一引用符）は、データベースのエラー詳細を含まない 500 と `{"error":"internal"}` になる。

fixed 変種は `category` をパラメータとしてバインドしなければならない（SHALL）。引用符や SQL 構文を含む入力も文字列として扱うだけで、遅延も 500 も起こさない。

#### Scenario: ベースライン検索
- **WHEN** いずれかの実行可能変種に `GET /products/search?category=books` を送る
- **THEN** 200 と、`id` が 1, 2, 3 の順に並んだ 3 件の配列が返る

#### Scenario: 該当なしの検索
- **WHEN** `GET /products/search?category=none` を送る
- **THEN** 200 と空配列 `[]` が返る

#### Scenario: vulnerable の真偽差
- **WHEN** vulnerable 変種に `category` が `books' AND '1'='1` の要求と `books' AND '1'='2` の要求を送る
- **THEN** 前者の応答本文はベースライン（`category=books`）と同一である
- **AND** 後者は 200 と空配列 `[]` である

#### Scenario: vulnerable の時間差
- **WHEN** vulnerable 変種に `category` が `books' AND (SELECT 1 FROM pg_sleep(2)) IS NOT NULL AND '1'='1` の要求を送る
- **THEN** 応答までの時間が 2 秒以上になる
- **AND** 同じ変種のベースライン要求は 1 秒未満で応答する

#### Scenario: vulnerable の構文エラー
- **WHEN** vulnerable 変種に `category` が `'` の要求を送る
- **THEN** 500 と本文 `{"error":"internal"}` が返る
- **AND** 本文にデータベースのエラーメッセージや SQL 文が含まれない

#### Scenario: fixed は注入入力を文字列として扱う
- **WHEN** fixed 変種に上記の真条件・偽条件・`pg_sleep`・単一引用符の各入力を送る
- **THEN** いずれも 1 秒未満に 200 と空配列 `[]` が返る

#### Scenario: 必須パラメータの欠落
- **WHEN** `GET /products/search` を `category` なし、または `category=` で送る
- **THEN** 400 と `{"error":"bad_request"}` が返る

### Requirement: 意図した脆弱性以外を含まないこと
各 vulnerable 変種は、意図した 2 件（`GET /orders/{id}` の BOLA と、`GET /products/search` の `category` の SQLi）以外に、BOLA や SQLi にあたる箇所を含んではならない（MUST NOT）。fixed 変種はどちらも含んではならない（MUST NOT）。

- 認証処理と注文取得は、リクエスト由来の値を SQL 文字列へ連結してはならない（MUST NOT）。
- 各エンドポイントは、時刻・乱数・要求 ID など、要求ごとに変わる値を応答本文に含めてはならない（MUST NOT）。

#### Scenario: 注文 ID から SQL 構文に到達しない
- **WHEN** いずれかの実行可能変種で `userA` が `GET /orders/1001%20OR%201=1` を送る
- **THEN** 400 と `{"error":"bad_request"}` が返り、他人の注文は返らない

#### Scenario: 応答本文の決定性
- **WHEN** 同じ変種に同じ要求（同じ主体・同じパラメータ）を 2 回送る
- **THEN** 2 つの応答のステータスと本文はバイト単位で同一である

### Requirement: 決定的なシードデータと専用データベース
実行可能ターゲットは、エンジンのデータベースとは別の、検証用 PostgreSQL インスタンスを使わなければならない（SHALL）。初期化のたびに同じシードデータ（時刻や乱数に依存しない固定の ID と値）を持たなければならない（MUST）。

- 注文の所有関係: `userA` が 1001・1002、`userB` が 2001・2002、`admin` が 3001 を所有する。
- 商品: カテゴリ `books` に 3 件（ID 1〜3）、`games` に 2 件（ID 4〜5）、`tools` に 2 件（ID 6〜7）。
- アプリが使うデータベースロールは参照権限のみを持ち、データ変更やスキーマ変更を実行できてはならない（MUST NOT）。
- `pg_sleep` の実行は許可する。10 秒以下のクエリは途中で打ち切らず、15 秒を超えるクエリはデータベース側で打ち切らなければならない（SHALL）。
- HTTP サーバ側でも、15 秒未満で応答を打ち切ってはならない（MUST NOT）。

#### Scenario: 再初期化後も同じデータになる
- **WHEN** 検証用データベースを破棄して再初期化し、同じ要求を送る
- **THEN** `GET /orders/{id}` と `GET /products/search` の応答本文は再初期化前とバイト単位で同一である

#### Scenario: 注入されてもデータは変更されない
- **WHEN** vulnerable 変種に `category` が `books'; DELETE FROM orders; --` の要求を送る
- **THEN** その後 `userB` が `GET /orders/2001` を送ると、200 で同じ注文が返る

#### Scenario: 長時間クエリの打ち切り
- **WHEN** vulnerable 変種に `pg_sleep(20)` を含む `category` を送る
- **THEN** 20 秒を待たずに 500 と `{"error":"internal"}` が返る

### Requirement: OpenAPI 定義の同梱
各変種（10 件）は、自身の API 契約を記述した `openapi.yaml` を同梱しなければならない（SHALL）。

- OpenAPI のバージョン: `go-echo`・`node-express`・`go-nethttp` は 3.0.3、`python-fastapi`・`python-flask` は 3.1.0 とする。
- 全変種で次をそろえなければならない（MUST）。
  - パス、メソッド、パラメータ（位置・型・必須）
  - Bearer 方式のセキュリティスキーム。既定で全体に必須とし、`/products/search` だけ `security: []` で認証不要にする。
  - `Order`（`id`・`owner` を含む）と `Product` のスキーマ
  - ベースラインが空にならない `example` 値（`id` は `1001`、`category` は `books`）
  - `servers` には当該変種の内部ホスト名の URL を載せる。
- `/healthz` は記載しない。
- 外部ファイルや URL への `$ref` を含めてはならない（MUST NOT）。

#### Scenario: 契約の一致
- **WHEN** 10 件の `openapi.yaml` を `openapi` バージョン欄と `servers` を除いて正規化し、比較する
- **THEN** パス・オペレーション・パラメータ・セキュリティ要件・スキーマはすべて一致する

#### Scenario: 認証要件の表現
- **WHEN** いずれかの `openapi.yaml` を読む
- **THEN** `/products/search` の `security` は空配列で、`/orders/{id}` は全体既定の Bearer 要件を継承している

#### Scenario: 外部参照を含まない
- **WHEN** すべての `openapi.yaml` の `$ref` を列挙する
- **THEN** すべて `#/` で始まる文書内参照である

### Requirement: 正解マニフェスト
システムは `testdata/targets/manifest.yaml` に、機械可読な正解情報を提供しなければならない（SHALL）。内容は次のとおり。

- スキーマ版
- ユーザー: 名前、ロール、トークン、所有する注文 ID
- 変種ごとの情報: 識別子、言語、フレームワーク、データベースアクセス方式、実行可否、ディレクトリ、内部ホスト名とポート、ループバックポート（実行可能変種のみ）、OpenAPI のパス
- エンドポイントごとのハンドラ位置: file:line と、その行に含まれるアンカー文字列
- OpenAPI に記載されないルート: `GET /healthz`
- 期待所見: クラス（`bola` / `injection_sqli`）、メソッド、パステンプレート、パラメータ、期待 Verdict。vulnerable 変種ではシンクの file:line とアンカー文字列も含む。

ファイルパスは変種ディレクトリ（ソース zip のルートと同じ）からの相対パスとする。マニフェストに記載する file:line とアンカーは、実際のソースと一致しなければならない（MUST）。

#### Scenario: 位置情報の整合
- **WHEN** マニフェスト整合テストを実行する
- **THEN** 記載された各 file:line が存在し、その行にアンカー文字列が含まれる
- **AND** 一致しない項目があれば、変種・ファイル・行を示してテストが失敗する

#### Scenario: 期待 Verdict の網羅
- **WHEN** マニフェストから任意の変種の期待所見を読む
- **THEN** `bola` と `injection_sqli` がちょうど 1 件ずつあり、vulnerable 変種では `vulnerable`、fixed 変種では `not_vulnerable` である

#### Scenario: 所有 ID とシードの一致
- **WHEN** マニフェストの各ユーザーが、所有する注文 ID ごとに `GET /orders/{id}` を送る
- **THEN** すべて 200 で、`owner` がそのユーザー名と一致する

### Requirement: コンテナ化と隔離された公開
実行可能な 6 変種は、それぞれ linux/arm64 と linux/amd64 のコンテナイメージとしてビルドできなければならない（SHALL）。コンテナは非 root ユーザーで動作し、コンテナ内ポート 8080 で待ち受ける。

- 同梱の Compose 定義は、既定では外部へ到達できない内部ネットワークだけに接続し、ホストへポートを公開してはならない（MUST NOT）。
- ローカル実行用のオーバーライドは、ホストのループバックアドレス（127.0.0.1）にだけ公開しなければならない（MUST）。
- `GET /healthz` は認証不要とし、データベースに接続できれば 200、できなければ 503 を返す。
- 意図的に脆弱であることと、外部公開を禁止することを、警告として README に記載する。

#### Scenario: 公開設定の静的検査
- **WHEN** Compose 検査テストが既定定義とループバック用オーバーライドを解析する
- **THEN** 既定定義の各サービスに `ports` が無く、接続するネットワークは `internal: true` である
- **AND** オーバーライドの `ports` はすべて `127.0.0.1:` で始まる

#### Scenario: arm64 向けビルド
- **WHEN** 実行可能な各変種を linux/arm64 向けにビルドする
- **THEN** ビルドが成功し、イメージの実行ユーザーは root ではない

#### Scenario: ヘルスチェック
- **WHEN** データベース稼働中に `GET /healthz` を送り、次にデータベースを停止して再度送る
- **THEN** 1 回目は 200、2 回目は 503 が返る

### Requirement: ソース zip と OpenAPI のパッケージング
パッケージングコマンドは、各変種について `<出力先>/<lang>-<variant>/source.zip` と `<出力先>/<lang>-<variant>/openapi.yaml` を生成しなければならない（SHALL）。zip は次の条件を満たさなければならない（MUST）。

- 変種ディレクトリ直下をルートとする相対パスのエントリだけを含む。
- 通常ファイルだけを含み、シンボリックリンクやディレクトリ外を指すパスを含まない。
- 実行権限を持たない（パーミッション 0644）。
- エントリ名順で、更新時刻を固定する。同じ入力からは同じバイト列になる。
- 依存物やビルド成果物（`node_modules`・`.venv`・`__pycache__`・`dist`・`bin` など）を含まない。
- 正解マニフェストと警告 README を含まない。
- サイズは 1 MiB 以下とする。

#### Scenario: 再現性
- **WHEN** 同じソースからパッケージングコマンドを 2 回実行する
- **THEN** 各 `source.zip` の SHA-256 は 2 回とも一致する

#### Scenario: zip の内容制約
- **WHEN** 生成された各 `source.zip` のエントリを検査する
- **THEN** すべて相対パスの通常ファイルでパーミッションは 0644 である
- **AND** 除外対象のディレクトリと `manifest.yaml` を含まない

#### Scenario: マニフェストの位置情報との対応
- **WHEN** マニフェストに記載された各 file を zip のエントリと照合する
- **THEN** すべて同じ相対パスのエントリとして存在する

### Requirement: 既知脆弱性の HTTP 適合性テスト
システムは、実行可能な 6 変種を起動し、本 capability の要件（認証、BOLA、SQLi、決定性、ヘルスチェック、データ不変）を直接 HTTP で検証する適合性テストを、単一コマンドで実行できなければならない（SHALL）。

- 期待値は正解マニフェストから読む。
- テストはループバックアドレスに公開されたポートにだけ接続する。
- いずれかの変種が期待と異なれば失敗とし、変種・エンドポイント・期待値・実測値を出力しなければならない（MUST）。

#### Scenario: 全変種の合格
- **WHEN** 適合性テストコマンドを実行する
- **THEN** 6 変種すべての検証が成功し、コマンドは終了コード 0 で終わる

#### Scenario: 回帰の検出
- **WHEN** fixed 変種のいずれかで所有者チェックが失われた状態で適合性テストを実行する
- **THEN** テストは失敗し、該当変種・`GET /orders/{id}`・期待値 404・実測値 200 を出力する
