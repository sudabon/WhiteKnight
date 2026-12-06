# web-console Specification

## Purpose
オペレータがブラウザから、プロジェクトの作成、調査、dry-run を確かめたうえでの承認、検証、所見とレポートの受け取り、監査と LLM 使用量の確認までを行えるようにする。あわせて、診断対象由来の文字列を表示しても、オペレータのブラウザでスクリプトが実行されず、診断対象へも通信しないことを保証する。

## Requirements

### Requirement: コンソールの同一オリジン配信
システムは、設定でコンソールの配信ディレクトリが指定された場合に限り、ビルド済みのコンソールを、エンジンの API と同じオリジンで配信しなければならない（SHALL）。配信の規則は次のとおりとする。

- `/api/` で始まるパスと `/healthz` を除く GET・HEAD 要求について:
  - 配信ディレクトリ内に一致するファイルがあれば、そのファイルを返す。
  - 一致するファイルがなければ、`index.html` を返す。
- `/api/` で始まるパスの要求に `index.html` を返してはならない（MUST NOT）。認証の評価、エラー形式、状態コードを変えてはならない（MUST NOT）。
- 配信ディレクトリの外にあるファイルを返してはならない（MUST NOT）。対象は、`..`、エンコードされた区切り文字、シンボリックリンクによる参照を含む。
- コンソールの静的ファイルは認証なしで配信する。静的ファイルに、秘密値と環境ごとの設定値を含めてはならない（MUST NOT）。
- CORS の応答ヘッダ（`Access-Control-Allow-Origin` など）を付けてはならない（MUST NOT）。
- 配信ディレクトリが指定されていない場合は、コンソールを配信しない。`/api/v1` 配下と `/healthz` の振る舞いは変えない。
- 指定された配信ディレクトリに `index.html` がない、または読めない場合は、起動を失敗させる。

#### Scenario: クライアント側ルートへの直接アクセス
- **WHEN** 配信ディレクトリを指定して起動したエンジンに、`GET /projects/0b7c9e1a-0000-4000-8000-000000000001/candidates` を認証なしで要求する
- **THEN** 200 と `index.html` の内容が返る

#### Scenario: API のパスは横取りしない
- **WHEN** 配信ディレクトリを指定して起動したエンジンに、未認証で `GET /api/v1/unknown-resource` を要求する
- **THEN** 401 と `{"error":{"code":"unauthorized",...}}` が返り、本文は `index.html` ではない

#### Scenario: 配信ディレクトリ外のファイル
- **WHEN** `GET /../go.mod`、`GET /%2e%2e/go.mod`、または配信ディレクトリ外を指すシンボリックリンクのパスを要求する
- **THEN** 配信ディレクトリ外のファイルの内容は返らない

#### Scenario: 配信ディレクトリ未指定
- **WHEN** 配信ディレクトリを指定せずに起動したエンジンに `GET /` を要求する
- **THEN** 404 が返り、`GET /healthz` と `/api/v1` 配下の振る舞いは指定時と変わらない

#### Scenario: CORS を許可しない
- **WHEN** `Origin: https://evil.example.org` を付けて、`/api/v1/projects` に OPTIONS 要求、または GET 要求を送る
- **THEN** 応答に `Access-Control-Allow-Origin` ヘッダは含まれない

### Requirement: 配信時のセキュリティヘッダ
システムは、コンソールの静的ファイルを返すすべての応答に、次のヘッダを付けなければならない（SHALL）。

- `Content-Security-Policy`: 次を満たす。
  - スクリプトは同一オリジンのファイルに限る。インラインスクリプトと、文字列からのコード評価を許可しない。
  - 通信先（`connect-src`）・画像・フォント・スタイルは同一オリジンに限る。画像には `data:` を許してよい。スタイルにはインラインを許してよい。
  - `object-src 'none'`、`base-uri 'none'`、`frame-ancestors 'none'` を含む。
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`
- `X-Frame-Options: DENY`
- `index.html` への応答には `Cache-Control: no-store`

コンソールは、外部オリジンからスクリプト・スタイル・フォント・画像を読み込んではならない（MUST NOT）。

#### Scenario: index.html のヘッダ
- **WHEN** `GET /` を要求する
- **THEN** 応答の `Content-Security-Policy` の `script-src` には `'self'` だけが含まれ、`'unsafe-inline'` と `'unsafe-eval'` は含まれない
- **AND** `connect-src` は `'self'` だけを許可し、`frame-ancestors 'none'` を含む
- **AND** 応答には `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store` が付く

#### Scenario: 外部リソースを読み込まない
- **WHEN** ブラウザでコンソールを開いてログイン画面を表示する
- **THEN** ブラウザが送信した要求の宛先は、すべてコンソールと同じオリジンである

### Requirement: オペレータトークンによるログイン
コンソールは、オペレータトークンの入力によってログインさせなければならない（SHALL）。ログインの扱いは次のとおりとする。

- トークンの入力欄は、入力値を画面に表示しない。
- 入力されたトークンを `Authorization: Bearer <token>` ヘッダに付けて `GET /projects?limit=1` を要求し、トークンを確認する。
  - 200 が返ればログインを成立させる。
  - 401 が返れば、トークンが無効である旨を表示し、トークンを破棄する。
  - それ以外の応答や通信の失敗では、ログインを成立させずに理由を表示する。
- トークンは、そのタブのメモリとタブ単位のセッション保存領域（sessionStorage）にだけ保持する。Cookie、localStorage、IndexedDB、URL（パス・クエリ・フラグメント）に置いてはならない（MUST NOT）。
- トークンは、同一オリジンの `/api/v1` 配下への要求の `Authorization` ヘッダとしてだけ送る。クエリ・本文・Cookie・他のオリジンへ送ってはならない（MUST NOT）。
- いずれかの API 要求が 401 を返したら、トークンと取得済みのデータを破棄し、再ログインが必要である旨とともにログイン画面へ戻す。
- ログアウト操作では、トークンと取得済みのデータを破棄して、ログイン画面へ戻す。
- 同じタブで再読み込みしてもログイン状態を保つ。タブを閉じるとトークンは失われる。

#### Scenario: 有効なトークンでのログイン
- **WHEN** オペレータが有効なトークンを入力してログインする
- **THEN** コンソールは `Authorization: Bearer <token>` を付けた `GET /api/v1/projects?limit=1` を送り、200 を受けてプロジェクト一覧を表示する
- **AND** `document.cookie` と localStorage にはトークンの文字列が含まれず、URL にも含まれない

#### Scenario: 無効なトークン
- **WHEN** オペレータが未登録のトークンを入力してログインを試み、401 が返る
- **THEN** トークンが無効である旨が表示され、ログイン画面のままである
- **AND** sessionStorage にトークンは保存されていない

#### Scenario: 操作中の 401
- **WHEN** ログイン後に、いずれかの API 要求が 401 を返す
- **THEN** コンソールはトークンを破棄してログイン画面を表示し、再ログインが必要である旨を示す

#### Scenario: ログアウト
- **WHEN** ログイン中のオペレータがログアウトする
- **THEN** sessionStorage からトークンが消え、以後の API 要求は送られず、ログイン画面が表示される

### Requirement: API 呼び出しとエラー表示の共通規約
コンソールは、すべての API 要求を同一オリジンの `/api/v1` 配下へ送り、エラー応答を次のとおり表示しなければならない（SHALL）。

- エラー形式 `{"error":{"code","message","details"}}` の応答では、`code` と `message` を表示する。
- 422 の `details` があれば、各要素の `field` に対応する入力欄の近くに `reason` を表示する。対応する入力欄がない要素は、一覧として表示する。
- 409 `invalid_state` を受けたら、メッセージを表示し、プロジェクトを取得し直して、現在の状態に合わせて画面と操作の可否を更新する。
- エラー形式でない応答と通信の失敗では、状態コードまたは通信失敗である旨を表示する。応答本文を HTML として表示してはならない（MUST NOT）。
- 状態を変える操作（作成・開始・承認・登録・削除・取り消し・レポート生成）の要求中は、同じ操作を再度送れないようにする。

#### Scenario: 状態の不一致
- **WHEN** 画面上では `created` のプロジェクトで調査開始を押し、サーバが 409 `invalid_state` を返す
- **THEN** コンソールはメッセージを表示し、`GET /projects/{id}` を取得し直して、最新の状態と操作の可否を表示する

#### Scenario: 二重送信の防止
- **WHEN** 承認ボタンを押して応答を待っている間に、同じボタンをもう一度押す
- **THEN** 承認の要求は 1 件だけ送られる

#### Scenario: HTML のエラー本文
- **WHEN** 途中のプロキシが `<html><script>alert(1)</script></html>` を本文とする 502 を返す
- **THEN** コンソールは状態コード 502 のエラーを表示し、`script` 要素は生成されない

### Requirement: プロジェクト一覧
コンソールは、`GET /projects` の結果を、サーバが返した順（作成日時の新しい順）で一覧表示しなければならない（SHALL）。

- 各行には `name`、`state`、`failure` の `code`（あれば）、`created_by`、`created_at`、`state_changed_at` を表示する。
- 8 つの状態のいずれかで絞り込める。絞り込みは `state` クエリとして送る。
- `next_cursor` が null でなければ続きを読み込む操作を示し、その値を `cursor` に指定して次のページを取得し、一覧の末尾に追加する。null なら操作を示さない。
- 行を選ぶと、そのプロジェクトの詳細画面へ移る。

#### Scenario: ページング
- **WHEN** 1 ページ目の応答の `next_cursor` が `c1` で、オペレータが続きを読み込む
- **THEN** コンソールは `GET /api/v1/projects?cursor=c1`（絞り込み中は `state` を含む）を送り、返った項目を一覧の末尾に追加する

#### Scenario: 状態での絞り込み
- **WHEN** オペレータが状態 `awaiting_approval` で絞り込む
- **THEN** コンソールは `state=awaiting_approval` を付けて一覧を取得し直す

### Requirement: プロジェクトの作成
コンソールは、作成フォームの入力から `POST /projects` の `multipart/form-data` 要求を組み立てて送らなければならない（SHALL）。

- 入力項目は次のとおりとする。
  - `name`
  - `start_url`
  - `allowed_api_domains`（1 行 1 要素、1 件以上）
  - `allowed_internal_cidrs`（1 行 1 要素、任意）
  - `rate_limit_rps`・`max_concurrency`・`request_timeout_seconds`（任意）
  - ソース zip ファイル
  - OpenAPI ファイル
- 要求は次の 3 パートだけで構成する。
  - `metadata`: ファイル名を持たないフィールドとし、値は JSON オブジェクトの文字列とする。
  - `source_zip`・`openapi_yaml`: ファイルパートとする。
- `metadata` に入れるキーは、上の 7 項目に限る。各行の前後の空白を除き、空行は送らない。任意項目が未入力なら、そのキーを含めない（サーバの既定値を使う）。
- 必須項目（`name`、`start_url`、`allowed_api_domains` の 1 件以上、2 つのファイル）が欠けている場合は、要求を送らずに欠けている項目を示す。
- 送信の前に、次の 2 点を表示し、入力された allowlist を確認させる。
  - 作成後は設定を変更できないこと
  - `allowed_api_domains` が能動送信を許可する唯一の根拠であること
- 201 を受けたら、応答の `id` のプロジェクト詳細画面へ移る。
- 422 を受けたら、エラーを表示する。
  - `details` の `field`（例: `allowed_api_domains[1]`）は、該当する入力欄・行の近くに表示する。
  - ファイルに関するエラーコード（`source_zip_` または `openapi_` で始まるもの、`duplicate_part`、`unexpected_file_part`、`request_too_large`）は、該当するファイル入力欄の近くに、サーバのメッセージとともに表示する。

#### Scenario: 既定値を使う作成
- **WHEN** オペレータが `name` `shop-api`、`start_url` `https://shop.example.com/`、`allowed_api_domains` `api.shop.example.com` と 2 つのファイルだけを入力して送信する
- **THEN** 送られる要求は `metadata`・`source_zip`・`openapi_yaml` の 3 パートからなり、`metadata` はファイル名を持たない
- **AND** `metadata` の値は `{"name":"shop-api","start_url":"https://shop.example.com/","allowed_api_domains":["api.shop.example.com"]}` と等価な JSON で、送信制御の 3 項目と `allowed_internal_cidrs` を含まない

#### Scenario: 作成成功後の遷移
- **WHEN** サーバが 201 と `id` `p-1` のプロジェクトを返す
- **THEN** コンソールは `p-1` の詳細画面を表示し、状態 `created` を示す

#### Scenario: 安全でない zip の拒否
- **WHEN** サーバが 422 と `code` `source_zip_unsafe_entry`、メッセージ `entry "../evil.txt": parent directory reference` を返す
- **THEN** ソース zip の入力欄の近くに、コードとメッセージがテキストとして表示される
- **AND** 他の入力欄の値は保たれる

#### Scenario: 必須項目の欠落
- **WHEN** OpenAPI ファイルを選ばずに送信しようとする
- **THEN** 要求は送られず、OpenAPI ファイルが必要である旨が表示される

### Requirement: プロジェクト詳細と状態の追従
コンソールは、`GET /projects/{id}` の内容を詳細画面に表示し、処理中のプロジェクトの状態変化に追従しなければならない（SHALL）。

- 次を表示する。
  - `id`、`name`、`start_url`
  - `allowed_api_domains`、`allowed_internal_cidrs`
  - `rate_limit_rps`、`max_concurrency`、`request_timeout_seconds`
  - `state`
  - `failure`（`failed` のとき `code` と `message`）
  - `created_by`、`created_at`、`state_changed_at`
  - `transitions`（`from`・`to`・`at`・`actor` を古い順に）
- 状態が `investigating` または `verifying` の間は、`GET /projects/{id}` を 5 秒以下の間隔で取得し直す。状態の変化は、遅くとも次の取得の後に表示へ反映する。
- それ以外の状態になったら、定期的な取得をやめる。
- 存在しないプロジェクト（404）では、見つからない旨を表示する。

#### Scenario: 調査完了への追従
- **WHEN** 詳細画面を表示中に、プロジェクトの状態がサーバ側で `investigating` から `awaiting_approval` に変わる
- **THEN** 遷移後 10 秒以内に、画面の状態表示が `awaiting_approval` になり、候補の表示と承認の操作が使えるようになる
- **AND** その後、`GET /projects/{id}` の定期的な取得は止まる

#### Scenario: 失敗理由の表示
- **WHEN** プロジェクトが `failed` で、`failure` が `{"code":"openapi_invalid","message":"..."}` である
- **THEN** 詳細画面に `openapi_invalid` とメッセージが表示される

### Requirement: 状態に応じた操作の有効化
コンソールは、プロジェクトの現在状態に応じて、操作の可否を次の表のとおりにしなければならない（SHALL）。無効な操作では要求を送ってはならない（MUST NOT）。最終的な可否はサーバが判断するため、サーバが拒否した場合は「API 呼び出しとエラー表示の共通規約」に従う。

| 操作 | 有効な状態 |
|---|---|
| 調査の開始 | `created` |
| 認証コンテキストの登録・削除 | `created`、`awaiting_approval` |
| 承認 | `awaiting_approval` |
| 検証の開始 | `awaiting_approval`、かつ `approval.status` が `approved` の候補が 1 件以上 |
| レポートの生成 | `reporting`、`done` |
| レポートのダウンロード | `done` |
| 取り消し | `created`、`investigating`、`awaiting_approval`、`verifying`、`reporting` |
| 候補の閲覧 | `created`・`investigating` 以外 |
| 所見の閲覧 | `reporting`、`done`（`verifying` では進捗のみ） |
| 認証コンテキスト一覧・監査ログ・LLM 使用量の閲覧 | すべての状態 |

#### Scenario: 検証中の操作
- **WHEN** 状態が `verifying` のプロジェクトの詳細画面を表示する
- **THEN** 取り消しだけが有効で、調査の開始・認証コンテキストの登録と削除・承認・検証の開始・レポートの生成は無効である
- **AND** コンソールは `GET /projects/{id}/findings` を進捗の取得にだけ使う

#### Scenario: 承認済み候補がない状態
- **WHEN** `awaiting_approval` のプロジェクトで、`approval.status` が `approved` の候補が 0 件である
- **THEN** 検証の開始は無効で、承認が必要である旨が表示される

#### Scenario: 終端状態
- **WHEN** 状態が `cancelled` のプロジェクトの詳細画面を表示する
- **THEN** 状態を変える操作はすべて無効で、監査ログ・LLM 使用量・認証コンテキスト一覧・候補は閲覧できる

### Requirement: プロジェクトの取り消し
コンソールは、取り消しの前に確認ダイアログを表示し、オペレータが確定した場合にだけ `POST /projects/{id}/cancel` を送らなければならない（SHALL）。ダイアログには、取り消しは元に戻せないこと、実行中の処理（調査・検証）が停止されることを示す。200 を受けたら、応答のプロジェクト表現で表示を更新する。

#### Scenario: 確認を経た取り消し
- **WHEN** `verifying` のプロジェクトで取り消しを選び、確認ダイアログで確定する
- **THEN** `POST /api/v1/projects/{id}/cancel` が 1 件送られ、200 の後に状態 `cancelled` が表示される

#### Scenario: 確認ダイアログでの中止
- **WHEN** 確認ダイアログで取り消しを中止する
- **THEN** 取り消しの要求は送られない

### Requirement: 認証コンテキストの登録と削除
コンソールは、`GET /projects/{id}/auth-contexts` の結果を一覧表示し、登録と削除を行えるようにしなければならない（SHALL）。

- 一覧には、各認証コンテキストの次の項目を表示する。
  - `name`、`kind`
  - `secret`（サーバが返す `****` をそのまま）
  - `header_name` または `cookie_name`
  - `credential_preview`
  - `known_object_ids`
  - `created_by`、`created_at`
- 一覧には、登録しなくても常に使える `anonymous` がある旨も示す。
- 登録フォームの種別の選択肢は `bearer`・`cookie`・`apikey` に限る。種別に応じて、`apikey` では `header_name` を、`cookie` では `cookie_name` を入力させる。
- 要求本文には、選んだ種別に該当するキーだけを含める。`known_object_ids` は、入力がある場合にだけ含める。
- `secret` の入力欄は入力値を画面に表示せず、ブラウザの自動補完・保存の対象にしない。
- 登録要求の完了後は、成功・失敗のどちらでも、`secret` の入力欄を空にし、入力値を破棄する。
- 201 を受けたら一覧を取得し直す。409 `already_exists` は名前の入力欄の近くに表示する。422 は `details` を各入力欄の近くに表示する（`details` の理由 `duplicate_credential` を含む）。code が `unsupported_auth_kind` の 422 は、種別の入力欄の近くに表示する。
- 削除は確認ダイアログを経て `DELETE /projects/{id}/auth-contexts/{name}` を送る。204 を受けたら一覧を取得し直す。名前はパスの一部として URL エンコードする。

#### Scenario: bearer 種別の登録
- **WHEN** `created` のプロジェクトで、名前 `userA`、種別 `bearer`、`secret` `tok-userA-001` を入力して登録する
- **THEN** 送られる本文は `{"name":"userA","kind":"bearer","secret":"tok-userA-001"}` と等価で、`header_name` と `cookie_name` を含まない
- **AND** 201 の後、一覧に `userA` が `secret` `****` と `credential_preview` `Authorization: Bearer {{auth:userA}}` で表示され、`secret` の入力欄は空である

#### Scenario: 名前の重複
- **WHEN** 登録要求に 409 `already_exists` が返る
- **THEN** 名前の入力欄の近くに重複である旨が表示され、`secret` の入力欄は空になっている

#### Scenario: login_flow は選べない
- **WHEN** 登録フォームの種別の選択肢を開く
- **THEN** 選択肢は `bearer`、`cookie`、`apikey` の 3 つだけである

### Requirement: ID ヒント入力時のオブジェクト種別の提示
コンソールは、認証コンテキストの既知オブジェクト ID ヒントを入力させるとき、候補一覧 API が返す `object_types` を提示しなければならない（SHALL）。

- プロジェクトが `created`・`investigating` 以外のときは、`GET /projects/{id}/candidates` の `object_types` から、各種別の次の項目を表示する。
  - 種別名
  - ID パラメータ（エンドポイント ID とパラメータ名）
  - `hinted_by`
- ヒントのキーは、表示した種別名から選べる。
- `created` のときは、オブジェクト種別が調査後に分かる旨を示し、種別名を自由入力させる。あわせて、形式（小文字英字で始まる小文字英数字と `_`、単数形の snake_case）を示す。
- 送るキーは、選択または入力した種別名そのものとし、変換してはならない（MUST NOT）。
- ID は 1 行 1 件で入力させる。各行の前後の空白を除き、空行を除いて、入力順の文字列配列として送る。数字だけの ID も文字列として送る。

#### Scenario: 種別の提示と選択
- **WHEN** `awaiting_approval` のプロジェクトで、`object_types` に種別 `order`（ID パラメータ `GET /orders/{id}` の `id`、`hinted_by` `["userA"]`）がある状態で、`userB` の登録フォームを開く
- **THEN** ID ヒントの入力欄に、種別 `order`、ID パラメータ `GET /orders/{id}` の `id`、ヒント登録済みの `userA` が表示される
- **AND** 種別 `order` を選んで `2001` と `2002` を入力して登録すると、本文の `known_object_ids` は `{"order":["2001","2002"]}` である

#### Scenario: 調査前の自由入力
- **WHEN** `created` のプロジェクトで登録フォームを開く
- **THEN** 候補一覧 API は呼ばれず、種別名を自由入力する欄と、形式の説明と、種別が調査後に分かる旨が表示される

### Requirement: 承認待ちでの認証コンテキスト変更の予告
コンソールは、`awaiting_approval` のプロジェクトで認証コンテキストの登録または削除の要求を送る前に、確認ダイアログを表示しなければならない（SHALL）。オペレータが確定した場合にだけ要求を送る。

- ダイアログには次を示す。
  - 変更によって全候補の計画が再生成されること
  - 計画ハッシュが変わった候補と承認不可になった候補の承認が無効化され、再承認が必要になること
  - 現在 `approval.status` が `approved` の候補の件数
- 要求が成功したら、候補一覧を取得し直す。`approval.status` が `invalidated` の候補の件数を表示し、該当する候補を一覧で目立たせる。
- `created` のプロジェクトでは、このダイアログを表示しない。

#### Scenario: 承認済み候補がある状態での削除
- **WHEN** `approval.status` が `approved` の候補が 2 件ある `awaiting_approval` のプロジェクトで、`userB` の削除を選ぶ
- **THEN** 承認が無効化されうること、および承認済み 2 件を示す確認ダイアログが表示される
- **AND** 確定すると DELETE が送られ、204 の後に `GET /projects/{id}/candidates` が再取得され、`invalidated` の候補の件数が表示される

#### Scenario: 予告ダイアログでの中止
- **WHEN** 予告ダイアログで中止する
- **THEN** 認証コンテキストの登録・削除の要求は送られない

### Requirement: 調査の開始と進捗
コンソールは、`created` のプロジェクトで調査の開始を選ぶと `POST /projects/{id}/investigate` を送らなければならない（SHALL）。202 を受けたら状態 `investigating` を表示し、「プロジェクト詳細と状態の追従」に従って状態の変化を追う。

- 調査中は、調査中であることと経過時間を表示する。
- `awaiting_approval` になったら、候補画面を表示できるようにする。
- `failed` になったら、失敗理由を表示する。

#### Scenario: 調査の開始
- **WHEN** `created` のプロジェクトで調査の開始を選ぶ
- **THEN** `POST /api/v1/projects/{id}/investigate` が 1 件送られ、202 の後に状態 `investigating` が表示され、状態の定期的な取得が始まる

#### Scenario: 調査の失敗
- **WHEN** 調査中のプロジェクトが `failed`（`failure.code` は `static_analysis_timeout`）になる
- **THEN** 詳細画面に `static_analysis_timeout` とメッセージが表示され、定期的な取得は止まる

### Requirement: 候補と dry-run の表示
コンソールは、プロジェクトが `created`・`investigating` 以外のとき、`GET /projects/{id}/candidates` の候補を、サーバが返した順で表示しなければならない（SHALL）。

- 各候補には次を表示する。
  - `id`、`class`
  - `endpoint`（ID・メソッド・パステンプレート）
  - `source_ref`（`ファイル:行` の形）
  - `rationale`、`tentative_severity`
  - `destructive`（破壊的であることを目立たせる）
  - `approvable`
  - `unapprovable_reason` の `code` と `message`
  - `approval`（状態に加え、承認済みなら承認者・承認時刻・計画ハッシュ・経路・個別確認の有無）
- 承認可能な候補では、`plan` の `base_url` と `plan_hash`（64 文字すべて）と、`requests` のすべての要素を計画内の順序で表示する。要素を省略してはならない（MUST NOT）。
- 各リクエストには、`auth_ctx`、`method`、`url`、`headers`（名前と値）、`body`、`note` を表示する。
  - プレースホルダとして示されたヘッダは、実値ではないことが分かるように区別して表示する。
  - `body_encoding` が `base64` の本文は、base64 であることを示して、その文字列のまま表示する。復号した内容を描画してはならない（MUST NOT）。
- クラスと承認状態（`none`・`approved`・`invalidated`）で絞り込める。
- 候補が 0 件なら、その旨を表示する。

#### Scenario: プレースホルダ付きの dry-run
- **WHEN** 候補の計画リクエストの `headers` に、名前 `Authorization`・値 `Bearer {{auth:userA}}`・プレースホルダを示す要素がある
- **THEN** そのヘッダは、プレースホルダであることを示す表示で `Authorization: Bearer {{auth:userA}}` と表示される

#### Scenario: 承認不可の候補
- **WHEN** 候補の `approvable` が false で、`unapprovable_reason` が `{"code":"not_plannable","message":"order の ID ヒントを持つ非匿名コンテキストが2つ未満"}` である
- **THEN** 理由コードとメッセージが表示され、その候補を承認する操作は表示されない

#### Scenario: 調査中は候補 API を呼ばない
- **WHEN** 状態が `investigating` のプロジェクトの候補画面を開く
- **THEN** `GET /projects/{id}/candidates` は送られず、調査の完了後に表示される旨が示される

### Requirement: 調査警告とオブジェクト種別の表示
コンソールは、候補画面に、`GET /projects/{id}/candidates` の `warnings` と `object_types` をすべて表示しなければならない（SHALL）。

- 警告は、出所（`normalization`・`static_analysis`・`investigation`）ごとにまとめ、件数を示す。各警告には、種別コード、説明、関連するソース位置またはエンドポイント ID を表示する。
- 警告が 0 件なら、その旨を表示する。
- 警告があっても、承認と検証の操作を無効にしてはならない（MUST NOT）。
- オブジェクト種別には、種別名、ID 項目、ID パラメータ、所有者項目、テナント項目、確度、`hinted_by` を表示する。

#### Scenario: 未対応ルートの警告
- **WHEN** `warnings` に、出所 `static_analysis` の `route_not_in_openapi`（`routes.go:30`）と `endpoint_without_handler`（`GET /reports`）がある
- **THEN** 候補画面の `static_analysis` の欄に 2 件の警告が、コード・説明・関連位置とともに表示される
- **AND** 承認の操作は有効なままである

### Requirement: クラス単位の承認
コンソールは、クラス単位の承認で、クラス識別子の配列を `{"classes":[...]}` として `POST /projects/{id}/approvals` に送らなければならない（SHALL）。

- 送る前に、選んだ各クラスについて次を示す。
  - 承認される見込みの候補数（承認可能かつ破壊的でないもの）
  - 承認されない候補数（破壊的なもの・承認不可のもの）
  - 破壊的候補は個別確認でしか承認できないこと
- 送る直前に候補一覧を取得し直す。選んだクラスの承認可能な候補のうち、計画ハッシュが表示中の値と異なるものが 1 件でもあれば、要求を送らずに、計画が更新されたので再確認が必要である旨を表示する。
- 200 を受けたら、`approved`（候補 ID・計画ハッシュ・経路）、`unchanged`、`skipped`（候補 ID と理由）、`approved_total` を表示し、候補一覧を取得し直す。
- `approved` の計画ハッシュが、送る直前に表示していた値と異なる候補があれば、その候補を警告として示す。

#### Scenario: 破壊的候補を含むクラスの承認
- **WHEN** クラス `x_safe` の承認可能な候補 `c-1` と、破壊的な候補 `c-2` がある状態で、クラス `x_safe` と `x_destructive` を承認する
- **THEN** 送られる本文は `{"classes":["x_safe","x_destructive"]}` である
- **AND** 200 の後に、`c-1` が承認済み、`c-2` が理由付きで `skipped` と表示される

#### Scenario: 表示後に計画が変わっていた
- **WHEN** 表示中の `c-1` の計画ハッシュが `h1` で、送る直前に取得し直した値が `h2` である
- **THEN** 承認の要求は送られず、計画が更新された旨と `c-1` が表示される

### Requirement: 候補単位の承認
コンソールは、候補単位の承認で、選んだ破壊的でない候補ごとに、表示中の計画ハッシュを添えて `{"candidates":[{"id":"<id>","plan_hash":"<表示中のハッシュ>"}]}` を送らなければならない（SHALL）。

- 候補単位の承認で、`plan_hash` を省いてはならない（MUST NOT）。
- 破壊的でない候補に `confirm_destructive` を `true` で送ってはならない（MUST NOT）。
- 選べるのは、承認可能で `approval.status` が `none` または `invalidated` の候補に限る。破壊的候補は、複数選択の対象にしない。
- 200 を受けたら、`approved` と `unchanged` と `approved_total` を表示し、候補一覧を取得し直す。
- 422 `approval_rejected` を受けたら、`details` の各要素（`candidates[i]`）を該当する候補 ID と理由（`plan_hash_mismatch` など）で表示する。何も承認されていないことを示し、候補一覧を取得し直す。

#### Scenario: 複数候補の個別承認
- **WHEN** 計画ハッシュ `h1` の `c-1` と `h4` の `c-4` を選んで承認する
- **THEN** 送られる本文は `{"candidates":[{"id":"c-1","plan_hash":"h1"},{"id":"c-4","plan_hash":"h4"}]}` である

#### Scenario: 計画ハッシュの不一致
- **WHEN** 個別承認の要求に、422 `approval_rejected` と `details` `[{"field":"candidates[0]","reason":"plan_hash_mismatch"}]` が返る
- **THEN** 1 件目に送った候補 ID と `plan_hash_mismatch` が表示され、何も承認されていない旨が示され、候補一覧が取得し直される

#### Scenario: 無効化された承認の再承認
- **WHEN** `approval.status` が `invalidated` で、現在の計画ハッシュが `h2` の候補 `c-1` を選んで承認する
- **THEN** 送られる本文の `c-1` の `plan_hash` は `h2` である

### Requirement: 破壊的候補の個別確認
コンソールは、`destructive` が true の候補を、その候補 1 件だけを対象とする個別確認ダイアログを経た場合にだけ承認しなければならない（SHALL）。

- ダイアログには次を表示する。
  - 書き込み・削除などの副作用を伴いうることを示す警告
  - 候補のクラス・エンドポイント・`source_ref`・`rationale`
  - `base_url`
  - 計画ハッシュ（64 文字すべて）
  - 送信予定リクエストのすべて
- 承認の操作は、オペレータが確認の操作（副作用を理解した旨のチェック）を行うまで無効にする。
- 確定したときだけ、`{"candidates":[{"id":"<id>","plan_hash":"<ダイアログで表示したハッシュ>","confirm_destructive":true}]}` を送る。
- `confirm_destructive` を `true` で送るのは、このダイアログからの要求に限らなければならない（MUST）。クラス単位の承認、複数選択の承認、ダイアログを経ない操作で、破壊的候補を承認しようとしてはならない（MUST NOT）。

#### Scenario: 個別確認を経た承認
- **WHEN** 破壊的な候補 `c-2`（計画ハッシュ `h2`）の個別確認ダイアログで、確認のチェックを入れて承認する
- **THEN** 送られる本文は `{"candidates":[{"id":"c-2","plan_hash":"h2","confirm_destructive":true}]}` で、候補は 1 件だけである

#### Scenario: 確認なしでは承認できない
- **WHEN** 個別確認ダイアログで、確認のチェックを入れない
- **THEN** 承認の操作は無効で、要求は送られない

#### Scenario: 複数選択の対象外
- **WHEN** 候補一覧で複数選択の承認を使う
- **THEN** 破壊的な候補は選択できず、個別確認が必要である旨が表示される

### Requirement: 検証の開始と進捗
コンソールは、検証の開始の前に確認ダイアログを表示し、確定した場合にだけ `POST /projects/{id}/verify` を送らなければならない（SHALL）。

- ダイアログには次を示す。
  - 承認済みの候補数
  - プロジェクトの `allowed_api_domains`
  - 承認済み候補の計画どおりに、診断対象へ実際のリクエストが送られること
- 202 を受けたら、状態 `verifying` と `candidate_count` を表示する。
- `verifying` の間は、`GET /projects/{id}` と `GET /projects/{id}/findings` を 5 秒以下の間隔で取得し、`progress` の `completed` / `total` を表示する。
- 409 のコードは、次のように区別して表示する。
  - `no_approved_candidates`: 承認済み候補がない
  - `plan_integrity_mismatch`: 保存済み計画が承認時と一致しない
  - `invalid_state`: 状態の不一致
- いずれの 409 でも、プロジェクトと候補一覧を取得し直す。
- `reporting` になったら所見を表示する。`failed` になったら失敗理由（例: `plan_integrity_mismatch`、`credentials_unavailable`、`audit_unavailable`）を表示する。

#### Scenario: 検証の開始と進捗表示
- **WHEN** 承認済み候補 3 件の `awaiting_approval` のプロジェクトで検証を開始し、確認ダイアログで確定する
- **THEN** `POST /api/v1/projects/{id}/verify` が 1 件送られ、202 の後に状態 `verifying` が表示される
- **AND** `progress` が `{"total":3,"completed":1}` の応答を受けると、進捗 1/3 が表示される

#### Scenario: 計画の整合性エラー
- **WHEN** 検証の開始に 409 `plan_integrity_mismatch` が返る
- **THEN** 保存済み計画が承認時と一致しない旨が、`no_approved_candidates` とは異なる文言で表示され、候補一覧が取得し直される

### Requirement: 所見の一覧と詳細
コンソールは、状態が `reporting` または `done` のとき、`GET /projects/{id}/findings` の結果を表示しなければならない（SHALL）。

- `summary` の 3 判定の件数を表示する。
- 各所見について、次を表示する。
  - 候補 ID、クラス、エンドポイント ID、ソース位置、暫定重大度、破壊性
  - 判定、理由コード、判定根拠
  - LLM 注記
  - 計画ハッシュ、証拠交信の件数、開始・終了時刻
- 判定 `vulnerable` の所見を目立たせる。
- 判定で絞り込める。絞り込みは `verdict` クエリとして送る。
- LLM 注記は、判定根拠と区別し、LLM による注記であって判定ではない旨を付けて表示する。
- 所見を選ぶと `GET /projects/{id}/findings/{finding_id}` を取得し、証拠交信を送信順に表示する。各交信には次を表示する。
  - 送信順の番号、計画エントリ位置、認証コンテキスト名、監査の交信 ID
  - 要求（メソッド・URL・ヘッダ・本文）
  - 応答（ステータス・ヘッダ・本文）またはエラー種別
  - 送信開始時刻、所要時間、ネットワーク計測時間
- 本文は、`body_encoding` が `base64` なら base64 であることを示してそのまま表示し、`body_truncated` が true なら切り詰められていることを示す。
- `detail_error` がある所見では、詳細を読めなかった旨を表示する。

#### Scenario: 判定の絞り込み
- **WHEN** `reporting` のプロジェクトの所見画面で、判定 `vulnerable` と `inconclusive` で絞り込む
- **THEN** `GET /api/v1/projects/{id}/findings?verdict=vulnerable,inconclusive` が送られ、`summary` の 3 判定の件数は絞り込み前と同じに表示される

#### Scenario: LLM 注記の区別
- **WHEN** 判定 `inconclusive` の所見が、LLM 注記「この応答は脆弱性を示している」を持つ
- **THEN** 判定は `inconclusive` と表示され、注記は判定根拠とは別の欄に、LLM による注記であって判定ではない旨とともに表示される

#### Scenario: 証拠交信の表示
- **WHEN** 交信 3 件を持つ所見の詳細を開く
- **THEN** 3 件が送信順に表示され、各交信の計画エントリ位置と監査の交信 ID が表示される

### Requirement: レポートの生成とダウンロード
コンソールは、状態が `reporting` または `done` のとき、選んだ形式（`json`・`markdown`・`html` から 1 つ以上。既定は 3 つすべて）を `{"formats":[...]}` として `POST /projects/{id}/report` に送らなければならない（SHALL）。

- 生成の要求中は、生成中である旨を表示し、要求をクライアント側で打ち切らない。
- 409 `report_in_progress` は、他の生成が実行中である旨として表示する。
- 201 を受けたら、`generation`、`generated_at`、`generated_by`、`formats`、`counts` を表示し、プロジェクトを取得し直す。
- ダウンロードでは、`Authorization` ヘッダを付けて `GET /projects/{id}/report/{format}` を取得し、ファイルとして保存させる。
  - ファイル名は `Content-Disposition` のファイル名を使う。得られない場合は、プロジェクト ID と形式から作る。
  - 404 は、その形式のレポートが最新世代にない旨として表示する。
- レポートの内容を、コンソールの画面・新しいタブ・フレームに描画してはならない（MUST NOT）。
- `done` のプロジェクトでは、生成応答を保持していなくても、3 形式のダウンロード操作を表示する。

#### Scenario: 形式を選んだ生成
- **WHEN** `reporting` のプロジェクトで、形式 `json` と `html` を選んでレポートを生成する
- **THEN** 送られる本文は `{"formats":["json","html"]}` で、201 の後に世代番号と判定別の件数が表示され、状態が `done` になる

#### Scenario: HTML レポートのダウンロード
- **WHEN** `done` のプロジェクトで、HTML 形式のダウンロードを選ぶ
- **THEN** `Authorization` ヘッダ付きの `GET /api/v1/projects/{id}/report/html` が送られ、内容はファイルとして保存される
- **AND** コンソールのページには、レポート内の要素は 1 つも挿入されない

#### Scenario: 最新世代にない形式
- **WHEN** Markdown 形式のダウンロードに 404 が返る
- **THEN** 最新世代に Markdown 形式がない旨が表示され、ファイルは保存されない

### Requirement: 監査ログの閲覧
コンソールは、プロジェクトの状態にかかわらず、`GET /projects/{id}/audit` の監査イベントを、サーバが返した順で表示しなければならない（SHALL）。

- 6 つの種別（`http_exchange`・`scope_decision`・`approval`・`tool_invocation`・`state_transition`・`auth_context_change`）の複数選択、開始時刻、終了時刻で絞り込める。種別は `type` に、時刻は UTC の RFC 3339 で `since`・`until` に入れて送る。
- `next_cursor` が null でなければ続きを読み込む操作を示し、取得したイベントを末尾に追加する。
- 各イベントには、`occurred_at`、`type`、`actor`（オペレータ ID または system）、`summary` を表示する。
- 選んだイベントの `detail` は、整形した JSON テキストとして表示する。
- `detail_error` があるイベントでは、詳細を復号できなかった旨を表示する。

#### Scenario: 種別と期間での絞り込み
- **WHEN** 種別 `scope_decision` と `http_exchange`、開始時刻 2026-01-01 00:00（UTC）で絞り込む
- **THEN** `type=scope_decision,http_exchange` と `since=2026-01-01T00:00:00Z` を付けた `GET /api/v1/projects/{id}/audit` が送られる

#### Scenario: 復号失敗のイベント
- **WHEN** 応答のイベントの 1 件が、`detail` null と `detail_error` `decryption_failed` を持つ
- **THEN** そのイベントには復号できなかった旨が表示され、他のイベントは通常どおり表示される

### Requirement: LLM 使用量の閲覧
コンソールは、プロジェクトの状態にかかわらず、`GET /projects/{id}/llm-usage` の内容を表示しなければならない（SHALL）。

- `llm_enabled` と `model` を表示する。`llm_enabled` が false なら、LLM が無効である旨を示す。
- `totals` と `by_stage` を表示する。工程は `investigating`・`verifying`・`reporting` の順に並べる。
- `has_estimated` が true なら、推定値を含む旨を表示する。
- `cost_forecasts` の各単価表について、名前・通貨・入出力単価・合計・工程別の予測費用を表示する。
- 数値はサーバが返した値をそのまま表示し、コンソールで再計算してはならない（MUST NOT）。

#### Scenario: 推定値を含む使用量
- **WHEN** 応答の `has_estimated` が true で、`cost_forecasts` に `commercial-a`（`USD`、`total` 10.5）がある
- **THEN** 推定値を含む旨と、`commercial-a` の予測費用 10.5 USD が表示される

### Requirement: 信頼できない文字列の安全な描画
コンソールは、API の応答に含まれるすべての文字列を、テキストとしてだけ描画しなければならない（SHALL）。対象には、プロジェクト名、`start_url`、認証コンテキスト名、Rationale、警告の説明、エラーメッセージ、URL、ヘッダ、本文、監査の詳細、判定根拠、LLM 注記、ファイルパスを含む。

- これらの文字列を、HTML・Markdown として解釈してはならない（MUST NOT）。
- これらの文字列から、要素・属性・スタイル・URL を生成してはならない（MUST NOT）。
- 診断対象由来の URL やホストを、リンク・画像・フレーム・フォームの宛先にしてはならない（MUST NOT）。URL はクリックできないテキストとして表示する。
- コンソールを表示しているブラウザは、コンソール自身のオリジン以外へ要求を送ってはならない（MUST NOT）。

#### Scenario: 応答本文のスクリプト
- **WHEN** 応答本文が `<script>alert(1)</script><img src=x onerror=alert(2)>` の証拠交信を、所見の詳細で表示する
- **THEN** 本文は文字列のまま読める形で表示され、ページには `script` 要素も、`onerror` 属性を持つ要素も生成されず、ダイアログは開かない

#### Scenario: プロジェクト名の注入
- **WHEN** プロジェクト名が `"><svg onload=alert(1)>` のプロジェクトを、一覧と詳細で表示する
- **THEN** 名前はテキストとして表示され、`svg` 要素は生成されない

#### Scenario: 診断対象の URL をリンクにしない
- **WHEN** 計画リクエストの URL が `https://api.example.com/orders/1` の候補を表示する
- **THEN** その URL を `href` や `src` に持つ要素は生成されず、ブラウザは `api.example.com` へ要求を送らない

### Requirement: コンソール側での秘密の非保持
コンソールは、認証コンテキストの資格情報の値を、送信に必要な間だけ保持し、残してはならない（MUST NOT）。

- 資格情報の値を、ブラウザの保存領域（Cookie・localStorage・sessionStorage・IndexedDB）、URL、ブラウザのコンソールへのログ出力に書き込んではならない（MUST NOT）。
- オペレータトークンは、「オペレータトークンによるログイン」で定めた場所以外に書き込んではならない（MUST NOT）。
- コンソールは、利用状況やエラーを外部のサービスへ送信してはならない（MUST NOT）。

#### Scenario: 登録後に資格情報が残らない
- **WHEN** `secret` `tok-userA-001` で認証コンテキストを登録し、要求が完了する
- **THEN** Cookie・localStorage・sessionStorage・URL・ブラウザのコンソールのログのいずれにも `tok-userA-001` は含まれず、`secret` の入力欄は空である
