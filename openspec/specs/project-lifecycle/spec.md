# project-lifecycle Specification

## Purpose
診断対象 1 件を表すプロジェクトについて、設定の検証・作成・取得・一覧・取り消しを扱う。あわせて、8 つの状態とその遷移表をサーバ側で強制する。こうして、全工程が同じ状態定義と同じ API 規約に依拠できるようにする。

## Requirements

### Requirement: API の配置と共通エラー形式
エンジンの業務 API は、すべてパス接頭辞 `/api/v1` 配下に置かなければならない（SHALL）。エラーはすべて JSON 形式 `{"error":{"code":"<code>","message":"<message>"}}` で返さなければならない（SHALL）。本 spec と後続 capability の spec では、`/api/v1` を省いた相対パスで表記する（例: `POST /projects` は `POST /api/v1/projects` を指す）。

- エラーコードと状態コードの対応は次のとおり。後続 capability も同じ対応を使う。後続 capability は、表の状態コードの用途の範囲内で、より具体的な `code`（英小文字とアンダースコア）を定義してよい（例: 422 `source_zip_unsafe_entry`、422 `unsupported_auth_kind`、409 `already_exists`）。

| 状態コード | `code` | 用途 |
|---|---|---|
| 401 | `unauthorized` | 未認証 |
| 403 | `out_of_scope` | 許可範囲外の宛先・操作 |
| 404 | `not_found` | 存在しないリソース・ルート |
| 409 | `invalid_state` | 現在の状態では実行できない操作 |
| 409 | `already_exists` | 一意であるべき名前・識別子の重複 |
| 422 | `invalid_request` | 入力の形式・値が不正 |
| 500 | `internal_error` | 内部エラー（内部情報を含めない汎用メッセージ） |

- 422 のときは、任意の `details` 配列に項目ごとの誤りを並べる。各要素は `{"field":"<項目パス>","reason":"<理由>"}` で、検出したすべての誤りを含める。
- JSON の項目名は snake_case とする。時刻は UTC の RFC 3339 文字列とする。
- 500 応答には、スタックトレース・SQL 文・ファイルパス等の内部情報を含めてはならない（MUST NOT）。

#### Scenario: 存在しないルートへのアクセス
- **WHEN** 認証済みのオペレータが `GET /api/v1/unknown-resource` を要求する
- **THEN** システムは 404 と `{"error":{"code":"not_found","message":"..."}}` を返す

#### Scenario: 入力不正時の詳細
- **WHEN** 認証済みのオペレータが、`name` を欠き、`max_concurrency` が範囲外のメタデータで `POST /projects` を要求する
- **THEN** システムは 422 と `code` `invalid_request` を返す
- **AND** `details` には `name` と `max_concurrency` の 2 件の誤りが含まれる

#### Scenario: 内部エラー時に内部情報を返さない
- **WHEN** リクエスト処理中に予期しない内部エラーが発生する
- **THEN** システムは 500 と `code` `internal_error` を返す
- **AND** 応答本文にはスタックトレース・SQL 文・ファイルパスが含まれない

### Requirement: プロジェクトの作成
システムは `POST /projects` を `multipart/form-data` で受け付けなければならない（SHALL）。`metadata` パートの JSON オブジェクトを検証し、成功した場合はプロジェクトを状態 `created` で作成して 201 を返さなければならない（SHALL）。

- `metadata` パートが受け付けるキーは次の 7 つに限る。`name`, `start_url`, `allowed_api_domains`, `allowed_internal_cidrs`, `rate_limit_rps`, `max_concurrency`, `request_timeout_seconds`。
- 上記以外のキーが含まれる場合は 422 で拒否しなければならない（MUST）。例えば SPEC §11 の旧称 `allowed_domains` も拒否の対象になる。
- 次の場合は 422 で拒否し、プロジェクトを作成してはならない（MUST NOT）。
  - `metadata` パートがない
  - JSON として解釈できない
  - JSON オブジェクトでない
  - 64 KiB を超える
  - リクエストが `multipart/form-data` でない
- 成功応答の内容は次のとおり。
  - 本文は「プロジェクトの取得」と同じ表現とする。
  - `Location` ヘッダは `/api/v1/projects/{id}` とする。
  - `created_by` には要求したオペレータの ID を入れる。
- 作成後のプロジェクト設定を変更する API は提供しない。作成時に検証・正規化した値を、以後の全工程で使わなければならない（SHALL）。
- `source_zip` と `openapi_yaml` パートの検証と保存は source-intake capability が行う。

#### Scenario: 正常な作成
- **WHEN** オペレータ `alice` が `metadata` に `{"name":"shop-api","start_url":"https://shop.example.com/","allowed_api_domains":["api.shop.example.com"]}` を入れて `POST /projects` を要求する
- **THEN** システムは 201 と `Location: /api/v1/projects/{id}` を返す
- **AND** 本文の `state` は `created`、`created_by` は `alice` である
- **AND** `rate_limit_rps` は 5、`max_concurrency` は 2、`request_timeout_seconds` は 30、`allowed_internal_cidrs` は空配列である

#### Scenario: 未知のキーを拒否する
- **WHEN** `metadata` に `allowed_domains` キーが含まれる
- **THEN** システムは 422 と `code` `invalid_request` を返す
- **AND** `details` は `allowed_domains` を未知の項目として示す
- **AND** プロジェクトは作成されない

#### Scenario: metadata パートがない
- **WHEN** `metadata` パートを含まない `multipart/form-data` で `POST /projects` を要求する
- **THEN** システムは 422 を返し、プロジェクトは作成されない

### Requirement: 許可 API ドメイン（allowlist）の検証
システムは `allowed_api_domains` を必須項目とし、各要素を次の書式規則で検証しなければならない（SHALL）。1 件でも違反があればプロジェクトを作成してはならない（MUST NOT）。この allowlist は能動送信を許可する唯一の根拠である。

- 要素数は 1 以上 100 以下とする。
- 各要素は次のいずれかとする。
  - (a) 完全一致ホスト: DNS ホスト名、または IPv4 / IPv6 のアドレスリテラル
  - (b) 明示サフィックス: `*.` に 2 ラベル以上の DNS ホスト名を続けたもの（例: `*.example.com`）
- (b) はサブドメインのみを表し、apex（`example.com` 自体）を含まない。宛先との照合は scope-gate capability が行う。
- DNS ホスト名の各ラベルは、英小文字・数字・ハイフンからなる 1〜63 文字とし、先頭と末尾をハイフンにしない。名前全体は 253 文字以下とする。非 ASCII 名は Punycode（`xn--`）で表記する。
- 次のものは拒否する。
  - スキーム・ポート・パス・クエリ・フラグメント・userinfo・空白を含むもの
  - 空文字列
  - `*` 単独
  - 先頭以外にワイルドカードを含むもの、`*` を 2 つ以上含むもの、ラベルの一部だけがワイルドカードのもの（例: `*api.example.com`）
  - IP アドレスとワイルドカードの組み合わせ
  - ワイルドカードの接尾辞が公開サフィックスそのものであるもの（例: `*.co.jp`）
- 受理した値は次のように正規化して保存する。
  - 英大文字を小文字にする。
  - 末尾のドットを除く。
  - 重複を除く（初出の順序を保つ）。

#### Scenario: 完全一致とサフィックスを受理する
- **WHEN** `allowed_api_domains` が `["API.Example.com.","*.example.com","10.0.0.5"]` である
- **THEN** プロジェクトは作成される
- **AND** 保存値は `["api.example.com","*.example.com","10.0.0.5"]` である

#### Scenario: スキームやポートを含む要素を拒否する
- **WHEN** `allowed_api_domains` に `https://api.example.com` または `api.example.com:8443` が含まれる
- **THEN** システムは 422 を返す
- **AND** `details` は該当要素の位置を示す
- **AND** プロジェクトは作成されない

#### Scenario: 過度に広いワイルドカードを拒否する
- **WHEN** `allowed_api_domains` に `*`、`*.com`、`*.co.jp`、`api.*.example.com` のいずれかが含まれる
- **THEN** システムは 422 を返し、プロジェクトは作成されない

#### Scenario: allowlist が空
- **WHEN** `allowed_api_domains` が空配列であるか、省略されている
- **THEN** システムは 422 を返し、プロジェクトは作成されない

### Requirement: 内部宛先許可 CIDR の検証
システムは任意項目 `allowed_internal_cidrs` を、CIDR 表記の配列（0 件以上 32 件以下）として検証しなければならない（SHALL）。この項目が省略または空のとき、プロジェクトには内部宛先の明示許可がないものとして保存しなければならない（SHALL）。

- 各要素は IPv4 または IPv6 の CIDR 表記（例: `172.18.0.0/16`）とする。
- 次のものは拒否する。
  - プレフィックス長のない単独アドレス
  - プレフィックス長 0（`0.0.0.0/0`、`::/0`）
  - 書式不正
- 受理した値は次のように正規化して保存する。
  - ホスト部をゼロにする（例: `10.1.2.3/8` → `10.0.0.0/8`）。
  - 重複を除く。
- 内部・ループバック・リンクローカル宛先を遮断するかどうかの判定は、scope-gate capability がこの値を使って行う。

#### Scenario: CIDR を正規化して保存する
- **WHEN** `allowed_internal_cidrs` が `["172.18.5.9/16","172.18.0.0/16"]` である
- **THEN** 保存値は `["172.18.0.0/16"]` である

#### Scenario: 全アドレスを許可する CIDR を拒否する
- **WHEN** `allowed_internal_cidrs` に `0.0.0.0/0` または `::/0` が含まれる
- **THEN** システムは 422 を返し、プロジェクトは作成されない

#### Scenario: プレフィックス長のないアドレスを拒否する
- **WHEN** `allowed_internal_cidrs` に `127.0.0.1` が含まれる
- **THEN** システムは 422 を返し、プロジェクトは作成されない

### Requirement: 名前と start_url の検証
システムは `name` と `start_url` を必須項目として検証しなければならない（SHALL）。`start_url` は送信許可の根拠として扱ってはならない（MUST NOT）。

- `name`: 前後の空白を除いて 1 文字以上 100 文字以下とし、制御文字を含めない。
- `start_url`:
  - 2048 文字以下の絶対 URL とする。
  - スキームは `http` か `https` とする。
  - ホストは必須で、DNS ホスト名または IP アドレスリテラルとする。
  - userinfo（`user:pass@`）を含めない。
- `start_url` のホストが `allowed_api_domains` に含まれていなくてもプロジェクトは作成できる。その場合でも、このホストへの能動送信は許可されない。

#### Scenario: 不正なスキームを拒否する
- **WHEN** `start_url` が `ftp://shop.example.com/` または `javascript:alert(1)` である
- **THEN** システムは 422 を返し、プロジェクトは作成されない

#### Scenario: 認証情報入りの URL を拒否する
- **WHEN** `start_url` が `https://user:pass@shop.example.com/` である
- **THEN** システムは 422 を返す
- **AND** 応答本文には `pass` の値が含まれない

#### Scenario: 空白のみの名前を拒否する
- **WHEN** `name` が `"   "` である
- **THEN** システムは 422 を返し、プロジェクトは作成されない

### Requirement: 送信制御パラメータの検証と既定値
システムは次の送信制御パラメータを範囲検証しなければならない（SHALL）。省略された項目には既定値を設定しなければならない（SHALL）。範囲外の値や型の異なる値は 422 で拒否しなければならない（MUST）。

| 項目 | 型 | 範囲 | 既定値 |
|---|---|---|---|
| `rate_limit_rps` | 数値 | 0.1 以上 50 以下 | 5 |
| `max_concurrency` | 整数 | 1 以上 16 以下 | 2 |
| `request_timeout_seconds` | 整数 | 1 以上 300 以下 | 30 |

保存した値は、scope-gate capability が送信時に強制する上限として使う。

#### Scenario: 既定値の適用
- **WHEN** 3 項目をすべて省略して作成する
- **THEN** 作成されたプロジェクトの値は、`rate_limit_rps` が 5、`max_concurrency` が 2、`request_timeout_seconds` が 30 である

#### Scenario: 範囲外の値を拒否する
- **WHEN** `rate_limit_rps` が 0、`max_concurrency` が 17、`request_timeout_seconds` が 301 のいずれかである
- **THEN** システムは 422 を返し、プロジェクトは作成されない

#### Scenario: 整数項目への小数を拒否する
- **WHEN** `max_concurrency` が 2.5 である
- **THEN** システムは 422 を返す

### Requirement: 作成の原子性
システムは、メタデータの検証と、作成時に実行される付随処理（source-intake capability によるソース・OpenAPI の受領など）がすべて成功した場合にのみ、プロジェクトの作成を確定しなければならない（SHALL）。いずれかが失敗した場合は、プロジェクト・状態遷移の記録・付随処理の中間生成物を一切残してはならない（MUST NOT）。

#### Scenario: メタデータ不正時は何も残らない
- **WHEN** `allowed_api_domains` が不正な `POST /projects` が 422 で拒否される
- **THEN** 直後の `GET /projects` の結果に該当プロジェクトは含まれない

#### Scenario: 付随処理の失敗時は作成しない
- **WHEN** メタデータは正しいが、作成時の付随処理がエラーを返す
- **THEN** システムは付随処理が示したエラー応答を返す
- **AND** プロジェクトと状態遷移の記録は永続化されない

### Requirement: プロジェクトの取得
システムは `GET /projects/{id}` で、プロジェクトの設定・現在状態・失敗理由・遷移履歴を返さなければならない（SHALL）。存在しない ID と形式不正の ID には、どちらも 404 `not_found` を返さなければならない（SHALL）。

応答には少なくとも次の項目を含める。
- `id`
- `name`
- `start_url`
- `allowed_api_domains`
- `allowed_internal_cidrs`
- `rate_limit_rps`
- `max_concurrency`
- `request_timeout_seconds`
- `state`
- `failure`: `failed` のときは `{"code","message"}`。それ以外は `null`
- `created_by`
- `created_at`
- `updated_at`
- `state_changed_at`
- `transitions`: 古い順。各要素は `{"from","to","at","actor"}`。最初の要素は `from` が `null`、`to` が `created`

#### Scenario: 作成直後の取得
- **WHEN** 作成直後のプロジェクトに `GET /projects/{id}` を要求する
- **THEN** システムは 200 を返す
- **AND** `state` は `created`、`failure` は `null` である
- **AND** `transitions` は `[{"from":null,"to":"created","at":"...","actor":"<作成者>"}]` である

#### Scenario: 存在しない ID
- **WHEN** 存在しない UUID、または UUID 形式でない文字列で `GET /projects/{id}` を要求する
- **THEN** システムは 404 と `code` `not_found` を返す

### Requirement: プロジェクトの一覧
システムは `GET /projects` で、プロジェクトの要約を作成日時の新しい順に、ページ単位で返さなければならない（SHALL）。

- クエリパラメータは次のとおり。
  - `state`: 任意。8 状態のいずれか
  - `limit`: 1 以上 200 以下。既定値 50
  - `cursor`: 任意。前回応答の `next_cursor`
- 応答は `{"items":[...],"next_cursor":<文字列 or null>}` とする。
- `items` の各要素には次を含める。
  - `id`
  - `name`
  - `state`
  - `failure`
  - `created_by`
  - `created_at`
  - `state_changed_at`
- 次の場合は 422 を返す。
  - 未知の `state`
  - 範囲外の `limit`
  - 解釈できない `cursor`

#### Scenario: ページング
- **WHEN** 3 件のプロジェクトがある状態で `GET /projects?limit=2` を要求する
- **THEN** 新しい順に 2 件と非 null の `next_cursor` が返る
- **AND** その `next_cursor` を指定した次の要求では、残り 1 件と `next_cursor` `null` が返る

#### Scenario: 状態で絞り込む
- **WHEN** `GET /projects?state=cancelled` を要求する
- **THEN** `state` が `cancelled` のプロジェクトだけが返る

#### Scenario: 不正なパラメータ
- **WHEN** `GET /projects?state=running` または `GET /projects?limit=0` を要求する
- **THEN** システムは 422 を返す

### Requirement: プロジェクト状態の定義
システムは、プロジェクトの状態として次の 8 つの文字列だけを使わなければならない（SHALL）。`done`・`failed`・`cancelled` は終端状態とする。

| 状態 | 意味 |
|---|---|
| `created` | 設定が登録され、調査の開始を待つ |
| `investigating` | 調査（正規化・静的解析・候補と計画の生成）を実行中 |
| `awaiting_approval` | 候補と送信予定リクエストを提示し、人の承認を待つ |
| `verifying` | 承認済み候補の動的検証を実行中 |
| `reporting` | 所見が確定し、レポート生成を待つ |
| `done` | レポートを生成済み（終端） |
| `failed` | 処理が失敗した（終端・理由を保持） |
| `cancelled` | オペレータが取り消した（終端） |

#### Scenario: 状態値は定義済みの文字列のみ
- **WHEN** 任意のプロジェクトを `GET /projects/{id}` で取得する
- **THEN** `state` は上表の 8 つのいずれかである

### Requirement: 状態遷移表のサーバ側強制
システムは、次の遷移表にある遷移だけを許可しなければならない（SHALL）。表にない遷移の要求はすべて拒否しなければならない（MUST）。その際、状態を変更してはならない（MUST NOT）。API 経由の要求であれば 409 `invalid_state` を返し、メッセージに現在の状態を含めなければならない（SHALL）。

| 遷移元 | 遷移先 | 契機（契機を定める capability） |
|---|---|---|
| `created` | `investigating` | 調査開始（investigation-pipeline） |
| `investigating` | `awaiting_approval` | 調査完了（investigation-pipeline） |
| `awaiting_approval` | `verifying` | 検証開始（dynamic-verification） |
| `verifying` | `reporting` | 検証完了（dynamic-verification） |
| `reporting` | `done` | レポート生成（vulnerability-report） |
| `created` / `investigating` / `awaiting_approval` / `verifying` / `reporting` | `cancelled` | 取り消し（本 capability） |
| `investigating` / `verifying` / `reporting` | `failed` | 処理失敗（各工程の capability） |

- 終端状態からの遷移はない。
- 状態を変えない操作（例: `done` でのレポート再生成）を許すかどうかは、各 capability が定める。
- 同一プロジェクトに対して同じ遷移元からの遷移要求が同時に来た場合、成立させるのは 1 つだけとする。残りは現在状態の不一致として拒否する。

#### Scenario: 表にない遷移の拒否
- **WHEN** 状態が `created` のプロジェクトに対し、いずれかの処理が `verifying` への遷移を要求する
- **THEN** 遷移は拒否され、状態は `created` のまま変わらない
- **AND** API 経由の要求であれば、409 と `code` `invalid_state` が返る

#### Scenario: 終端状態からの遷移の拒否
- **WHEN** 状態が `done` のプロジェクトに対し、いずれかの遷移が要求される
- **THEN** 遷移は拒否され、状態は `done` のまま変わらない

#### Scenario: 同時要求で成立するのは 1 件のみ
- **WHEN** 状態が `created` の同一プロジェクトに、2 つの `POST /projects/{id}/cancel` が同時に届く
- **THEN** 一方は 200 を返し、他方は 409 `invalid_state` を返す
- **AND** `transitions` に `created` から `cancelled` への遷移は 1 件だけ記録される

### Requirement: 遷移履歴の保持と記録の原子性
システムは、成立したすべての状態遷移について、遷移元・遷移先・時刻（UTC）・操作者を保持しなければならない（SHALL）。また、プロジェクトの `state_changed_at` と `updated_at` を更新しなければならない（SHALL）。遷移の確定と、遷移に連動して登録された記録処理（audit-trail capability の `state_transition` 記録など）は同時に確定しなければならない（SHALL）。どちらかが失敗した場合は遷移を確定してはならない（MUST NOT）。

- 操作者は次のとおり記録する。
  - オペレータの API 操作による遷移: そのオペレータの ID
  - エンジン内部の処理による遷移: 予約値 `system`

#### Scenario: 操作者と時刻の記録
- **WHEN** オペレータ `bob` が `POST /projects/{id}/cancel` で取り消す
- **THEN** `transitions` の末尾に `{"from":"created","to":"cancelled","at":"<遷移時刻>","actor":"bob"}` が追加される
- **AND** `state_changed_at` は同じ時刻である

#### Scenario: 連動する記録処理の失敗時は遷移しない
- **WHEN** 遷移に連動して登録された記録処理が失敗する
- **THEN** 遷移は確定しない
- **AND** プロジェクトの状態と `transitions` は遷移前のまま変わらない

### Requirement: プロジェクトの取り消し
システムは `POST /projects/{id}/cancel` で、非終端状態のプロジェクトを `cancelled` へ遷移させ、200 と更新後のプロジェクト表現を返さなければならない（SHALL）。実行中の非同期処理があれば、その処理へ停止通知を送らなければならない（SHALL）。

- 停止通知を受けた処理がその後に完了・失敗しても、プロジェクトの状態を `cancelled` から変更してはならない（MUST NOT）。
- 終端状態（`done` / `failed` / `cancelled`）のプロジェクトに対する取り消しは、409 `invalid_state` で拒否する。
- 存在しない ID には 404 を返す。

#### Scenario: created の取り消し
- **WHEN** 状態が `created` のプロジェクトに `POST /projects/{id}/cancel` を要求する
- **THEN** システムは 200 を返し、`state` は `cancelled` になる

#### Scenario: 実行中処理の停止
- **WHEN** 非同期処理を実行中のプロジェクト（例: `investigating`）を取り消す
- **THEN** 応答時点で `state` は `cancelled` である
- **AND** 実行中の処理に停止通知が届く
- **AND** その処理が後で終了しても、`state` は `cancelled` のまま変わらない

#### Scenario: 終端状態の取り消しを拒否する
- **WHEN** 状態が `done`、`failed`、`cancelled` のいずれかのプロジェクトに `POST /projects/{id}/cancel` を要求する
- **THEN** システムは 409 と `code` `invalid_state` を返し、状態は変わらない

### Requirement: 失敗理由の保持
システムは、`failed` への遷移ごとに、機械可読な理由コードと人が読むためのメッセージを保持しなければならない（SHALL）。`GET /projects/{id}` の `failure` でこれを返さなければならない（SHALL）。失敗理由には、認証情報・トークン・API キー等の秘密値を含めてはならない（MUST NOT）。

- 理由コードは英小文字とアンダースコアからなる文字列とする。メッセージは 1000 文字以下とし、超える分は切り詰める。
- 非同期処理がエラーで終了した場合は、その処理が示した理由コードとメッセージで `failed` へ遷移させる。
- 非同期処理が予期しない内部エラー（パニックを含む）で終了した場合は、理由コード `internal_error` と、内部情報を含まない汎用メッセージで `failed` へ遷移させる。

#### Scenario: 処理失敗時の理由
- **WHEN** 調査処理が理由コード `openapi_invalid` とメッセージを示して失敗する
- **THEN** プロジェクトは `failed` になる
- **AND** `failure` は `{"code":"openapi_invalid","message":"..."}` である

#### Scenario: 予期しない内部エラー
- **WHEN** 非同期処理がパニックで終了する
- **THEN** プロジェクトは `failed` になり、`failure.code` は `internal_error` である
- **AND** `failure.message` にはスタックトレースが含まれない

### Requirement: 再起動時に処理中だったプロジェクトの扱い
システムは、エンジンの起動時に、前回停止の時点で未完了（待機中または実行中）の非同期処理を持っていたプロジェクトをすべて `failed` に遷移させなければならない（SHALL）。このときの理由コードは `interrupted`、操作者は `system` とする。中断された処理を自動で再実行してはならない（MUST NOT）。

#### Scenario: 調査中の停止と再起動
- **WHEN** 調査処理の実行中にエンジンのプロセスが停止し、その後に再起動する
- **THEN** 該当プロジェクトの `state` は `failed`、`failure.code` は `interrupted` になる
- **AND** 調査処理は再実行されない

#### Scenario: 待機状態のプロジェクトは影響を受けない
- **WHEN** 非同期処理を持たない `created` または `awaiting_approval` のプロジェクトがある状態で、エンジンが再起動する
- **THEN** それらのプロジェクトの状態は変わらない
