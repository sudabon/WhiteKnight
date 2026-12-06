# auth-contexts Specification

## Purpose
権限系チェックのために、同じ論理リクエストを複数の主体で打ち分けるための認証コンテキストを、プロジェクト単位で登録・管理する。資格情報は暗号化して保存し、API・ログ・監査・計画のどこにも平文を出さない。資格情報は送信の直前にだけ付与する。既知オブジェクト ID ヒントと非秘匿の主体情報は、計画と検証に提供する。

## Requirements

### Requirement: 認証コンテキストの登録
システムは `POST /projects/{id}/auth-contexts` で、JSON オブジェクトの要求本文から認証コンテキストを 1 件登録し、成功時に 201 と登録内容の表現（「認証コンテキストの一覧取得」の各要素と同じ形）を返さなければならない（SHALL）。要求本文が受け付けるキーは次の 6 つに限る。

- `name`（必須）: 認証コンテキスト名
- `kind`（必須）: 種別
- `secret`（必須）: 資格情報の値
- `header_name`: `apikey` 種別でだけ必須。それ以外の種別では指定できない
- `cookie_name`: `cookie` 種別でだけ必須。それ以外の種別では指定できない
- `known_object_ids`（任意）: 既知オブジェクト ID ヒント

次の場合は 422 `invalid_request` で拒否し、何も登録してはならない（MUST NOT）。

- 要求本文が JSON オブジェクトとして解釈できない、または 64 KiB を超える
- 上記以外のキー、または種別に該当しないキーを含む
- 必須キーが欠けている、または型が異なる

422 のときは、`details` に検出したすべての誤りを `{"field","reason"}` で並べなければならない（SHALL）。存在しないプロジェクトには 404 `not_found` を返さなければならない（SHALL）。

#### Scenario: bearer 種別の登録
- **WHEN** オペレータ `alice` が `created` のプロジェクトに `{"name":"userA","kind":"bearer","secret":"tok-userA-001","known_object_ids":{"order":["1001","1002"]}}` を POST する
- **THEN** システムは 201 を返す
- **AND** 応答の `name` は `userA`、`kind` は `bearer`、`secret` は `****`、`created_by` は `alice` である
- **AND** 応答本文のどこにも `tok-userA-001` は含まれない

#### Scenario: 種別に該当しないキー
- **WHEN** `{"name":"userA","kind":"bearer","secret":"tok-userA-001","header_name":"X-API-Key"}` を POST する
- **THEN** システムは 422 を返し、`details` に `header_name` の誤りが含まれる
- **AND** 認証コンテキストは登録されない

#### Scenario: 存在しないプロジェクト
- **WHEN** 存在しないプロジェクト ID に対して POST する
- **THEN** システムは 404 `not_found` を返す

### Requirement: 種別ごとの資格情報
システムは、種別 `bearer` `cookie` `apikey` の 3 つを受け付け、種別ごとに次の資格情報ヘッダを定めなければならない（SHALL）。

| 種別 | 必須キー | 送信時に付与するヘッダ |
|---|---|---|
| `bearer` | `secret` | `Authorization: Bearer <secret>` |
| `cookie` | `cookie_name`, `secret` | `Cookie: <cookie_name>=<secret>` |
| `apikey` | `header_name`, `secret` | `<header_name>: <secret>` |

値の検証規則は次のとおりとし、違反は 422 `invalid_request` で拒否しなければならない（MUST）。

- `secret`: 8 文字以上 4096 文字以下とする。`bearer` は空白を含まない可視 ASCII（0x21〜0x7E）だけを使える。`cookie` は Cookie 値として使える文字（可視 ASCII から `"` `,` `;` `\` を除いたもの）だけを使える。`apikey` は印字可能 ASCII（0x20〜0x7E）を使えるが、先頭と末尾を空白にしてはならない。制御文字（CR・LF を含む）はどの種別でも使えない。
- `cookie_name`: HTTP のトークン文字だけからなる 1〜64 文字とする。
- `header_name`: HTTP のトークン文字だけからなる 1〜64 文字とする。`Host` `Content-Length` `Content-Type` `Transfer-Encoding` `Connection` `Keep-Alive` `Proxy-Connection` `TE` `Trailer` `Upgrade` `Expect` `Cookie` `Proxy-Authorization` は（大文字小文字を区別せず）指定できない。
- 同じプロジェクトの有効な認証コンテキストと、種別・ヘッダ名（`apikey`）または Cookie 名（`cookie`）・`secret` がすべて同一の資格情報は、主体の区別がなくなるため拒否する（`details` の理由 `duplicate_credential`）。

種別 `login_flow` は 422 と `code` `unsupported_auth_kind` で拒否しなければならない（MUST）。それ以外の未定義の種別は 422 `invalid_request` で拒否しなければならない（MUST）。

#### Scenario: apikey 種別の登録
- **WHEN** `{"name":"svc","kind":"apikey","header_name":"X-API-Key","secret":"key-svc-0001"}` を POST する
- **THEN** システムは 201 を返し、応答の `header_name` は `X-API-Key`、`credential_headers` は `["X-API-Key"]` である

#### Scenario: cookie 種別の登録
- **WHEN** `{"name":"userB","kind":"cookie","cookie_name":"sid","secret":"sess-userB-0001"}` を POST する
- **THEN** システムは 201 を返し、応答の `credential_headers` は `["Cookie"]` である

#### Scenario: login_flow は未対応
- **WHEN** `{"name":"userC","kind":"login_flow","secret":"password-123"}` を POST する
- **THEN** システムは 422 と `code` `unsupported_auth_kind` を返し、何も登録されない

#### Scenario: 改行を含む資格情報
- **WHEN** `secret` に `tok-001\r\nX-Injected: 1` を指定して POST する
- **THEN** システムは 422 を返し、何も登録されない

#### Scenario: 禁止されたヘッダ名
- **WHEN** `apikey` 種別で `header_name` に `Host` を指定して POST する
- **THEN** システムは 422 を返し、`details` に `header_name` の誤りが含まれる

#### Scenario: 他の主体と同一の資格情報
- **WHEN** bearer 種別 `userA`（`secret` は `tok-shared-001`）が登録済みのプロジェクトに、同じ `secret` を持つ bearer 種別 `userB` を POST する
- **THEN** システムは 422 を返し、`details` に理由 `duplicate_credential` が含まれる

### Requirement: 名前の規則と暗黙の anonymous
システムは、認証コンテキスト名を英字で始まり英数字・`_`・`-` だけからなる 1〜64 文字の文字列に限らなければならない（SHALL）。名前は大文字小文字を区別して扱うが、一意性は同じプロジェクトの有効な認証コンテキストの間で大文字小文字を区別せずに判定しなければならない（SHALL）。次のとおり扱わなければならない（SHALL）。

- 規則に反する名前は 422 `invalid_request` で拒否する。
- 名前 `anonymous`（大文字小文字を区別しない）は予約名とし、登録と削除を 422 `invalid_request` で拒否する。
- 既存の有効な認証コンテキストと重複する名前は、409 と `code` `already_exists` で拒否する。
- 1 プロジェクトの有効な認証コンテキストは 16 件までとし、超える登録は 422 `invalid_request` で拒否する。

資格情報を持たない認証コンテキスト `anonymous` は、登録しなくてもすべてのプロジェクトで常に利用可能でなければならない（MUST）。

#### Scenario: 予約名の拒否
- **WHEN** `name` に `Anonymous` を指定して POST する
- **THEN** システムは 422 を返し、何も登録されない

#### Scenario: 大文字小文字だけが異なる名前の重複
- **WHEN** `userA` が登録済みのプロジェクトに、`name` が `usera` の認証コンテキストを POST する
- **THEN** システムは 409 と `code` `already_exists` を返す

#### Scenario: 不正な名前
- **WHEN** `name` に `user A` または `1user` を指定して POST する
- **THEN** システムは 422 を返す

#### Scenario: 登録が無くても anonymous を使える
- **WHEN** 認証コンテキストを 1 件も登録していないプロジェクトで、認証コンテキスト名 `anonymous` の送信リクエストを資格情報付与に渡す
- **THEN** 要求は資格情報ヘッダなしで下位の送信口へ渡される

### Requirement: 既知オブジェクト ID ヒント
システムは、認証コンテキストごとに `known_object_ids` として「オブジェクト種別名 → そのコンテキストが所有するオブジェクト ID の配列」を受け付け、保存しなければならない（SHALL）。次の規則に反する値は 422 `invalid_request` で拒否しなければならない（MUST）。

- 値は JSON オブジェクトとし、キーは 32 個までとする。
- キーは小文字英字で始まり、小文字英数字と `_` だけからなる 1〜64 文字とする。キーには、正規化モデルのオブジェクト種別名（小文字・単数形・snake_case。例: `/orders/{id}` の種別は `order`）をそのまま指定する。本 capability はキーを変換しない。
- 各キーの値は 1〜100 要素の文字列配列とする。各要素は 1〜128 文字で制御文字を含まず、同じ配列の中で重複しない。数値などの文字列以外の要素は受け付けない。

ID ヒントは秘密情報として扱わず、登録された順序のまま返さなければならない（SHALL）。省略した場合は空のオブジェクトとして扱わなければならない（SHALL）。

#### Scenario: ID ヒント付きの登録
- **WHEN** `known_object_ids` に `{"order":["2001","2002"]}` を指定して `userB` を登録し、一覧を取得する
- **THEN** `userB` の `known_object_ids` は `{"order":["2001","2002"]}` である

#### Scenario: 数値の ID
- **WHEN** `known_object_ids` に `{"order":[2001]}` を指定して POST する
- **THEN** システムは 422 を返し、`details` に `known_object_ids.order[0]` の誤りが含まれる

#### Scenario: 種別名の形式違反
- **WHEN** `known_object_ids` に `{"Orders":["2001"]}` を指定して POST する
- **THEN** システムは 422 を返す

### Requirement: 認証コンテキストの一覧取得
システムは `GET /projects/{id}/auth-contexts` で、プロジェクトの有効な認証コンテキストを `{"auth_contexts":[...]}` の形で、名前の昇順に返さなければならない（SHALL）。この API はプロジェクトの状態にかかわらず利用でき、オペレータ認証を必須とする。暗黙の `anonymous` と削除済みの認証コンテキストは含めない。各要素は次の項目を持たなければならない（SHALL）。

- `name`、`kind`
- `secret`: 常に `****`
- `header_name`（`apikey` のみ）、`cookie_name`（`cookie` のみ）
- `credential_headers`: 送信時に付与するヘッダ名の配列
- `credential_preview`: 送信時に付与するヘッダを、資格情報の値の位置にプレースホルダ `{{auth:<name>}}` を置いて表したもの。`[{"name":"<ヘッダ名>","value":"<値>"}]` の形とする
- `known_object_ids`
- `created_by`、`created_at`

資格情報の平文を返す API を提供してはならない（MUST NOT）。

#### Scenario: マスク済みの一覧
- **WHEN** bearer 種別 `userA`（`secret` は `tok-userA-001`）と apikey 種別 `svc`（`header_name` は `X-API-Key`）が登録されたプロジェクトで一覧を取得する
- **THEN** システムは 200 を返し、要素は `svc`、`userA` の順に並ぶ
- **AND** 両要素の `secret` は `****` である
- **AND** `userA` の `credential_preview` は `[{"name":"Authorization","value":"Bearer {{auth:userA}}"}]`、`svc` の `credential_preview` は `[{"name":"X-API-Key","value":"{{auth:svc}}"}]` である
- **AND** 応答本文のどこにも `tok-userA-001` は含まれない

#### Scenario: 終端状態でも参照できる
- **WHEN** `done` のプロジェクトで一覧を取得する
- **THEN** システムは 200 と登録済みの認証コンテキストを返す

#### Scenario: 未認証の拒否
- **WHEN** `Authorization` ヘッダなしで `GET /projects/{id}/auth-contexts` を要求する
- **THEN** システムは 401 を返す

### Requirement: 認証コンテキストの削除
システムは `DELETE /projects/{id}/auth-contexts/{name}` で、名前が完全一致する有効な認証コンテキストを削除し、204 を返さなければならない（SHALL）。該当する有効な認証コンテキストが無い場合は 404 `not_found` を返さなければならない（SHALL）。`anonymous` の削除は 422 `invalid_request` で拒否しなければならない（MUST）。削除した認証コンテキストは、以後の一覧と送信に使ってはならない（MUST NOT）。削除後は同じ名前で新たに登録できなければならない（SHALL）。

#### Scenario: 削除と再登録
- **WHEN** `userB` を削除し、続けて同じ名前 `userB` を別の資格情報で登録する
- **THEN** 削除は 204、登録は 201 を返し、一覧には新しい `userB` だけが含まれる

#### Scenario: 存在しない名前の削除
- **WHEN** 登録されていない名前 `ghost` を削除する
- **THEN** システムは 404 `not_found` を返す

### Requirement: 状態による変更の制限
システムは、認証コンテキストの登録と削除を、プロジェクトの状態が `created` または `awaiting_approval` のときだけ受け付けなければならない（SHALL）。それ以外の状態では、409 `invalid_state` を返し、メッセージに現在の状態を含めなければならない（SHALL）。このとき、認証コンテキストも監査も変化させてはならない（MUST NOT）。

存在しないプロジェクトの判定（404）を状態の判定（409）より先に、状態の判定を入力の検証（422）より先に行わなければならない（SHALL）。認証コンテキストの変更とプロジェクトの状態遷移は直列化しなければならない（SHALL）。変更は、遷移の前に確定するか、遷移後の状態で判定されて 409 になるかのどちらかでなければならない（MUST）。

#### Scenario: 検証中の変更拒否
- **WHEN** `verifying` のプロジェクトに認証コンテキストを POST する
- **THEN** システムは 409 と `code` `invalid_state` を返し、メッセージに `verifying` が含まれる
- **AND** 認証コンテキストは登録されず、`auth_context_change` も記録されない

#### Scenario: 承認待ちでの変更
- **WHEN** `awaiting_approval` のプロジェクトで認証コンテキストを削除する
- **THEN** システムは 204 を返す

#### Scenario: 検証開始との競合
- **WHEN** `awaiting_approval` のプロジェクトで、認証コンテキストの登録と検証開始の要求が同時に届く
- **THEN** 登録は、検証開始より前に確定して 201 になるか、`verifying` を理由に 409 `invalid_state` になるかのどちらかである

### Requirement: 資格情報の秘匿
システムは、資格情報の値を暗号化して保存しなければならない（SHALL）。データベースの生データに資格情報の平文が現れてはならない（MUST NOT）。暗号文を別の認証コンテキストへ移し替えた場合は、復号に失敗しなければならない（SHALL）。資格情報の値を、API の応答（エラー応答を含む）、サーバログ、監査イベント、計画に含めてはならない（MUST NOT）。

#### Scenario: 生データに平文が残らない
- **WHEN** 一意のマーカー文字列を `secret` に持つ認証コンテキストを登録し、データベースの認証コンテキストのテーブルを直接読み出す
- **THEN** 読み出したどの列にもマーカー文字列は含まれない

#### Scenario: エラー応答に資格情報を出さない
- **WHEN** 長さ上限を超える `secret` を指定して POST する
- **THEN** システムは 422 を返し、応答本文とサーバログのどこにも指定した `secret` の文字列は含まれない

#### Scenario: 暗号文の移し替え
- **WHEN** 認証コンテキスト `userA` の暗号文を `userB` の行へ直接コピーし、そのプロジェクトの資格情報を読み出す
- **THEN** 読み出しは復号失敗のエラーとなり、`userA` の資格情報は `userB` として使われない

### Requirement: マスク対象としての秘密値の提供
システムは、プロジェクトに登録されたすべての認証コンテキストの資格情報の値を、audit-trail capability が定める「プロジェクトに登録された秘密値」として提供しなければならない（SHALL）。登録が確定した時点から、その値をマスク対象にしなければならない（SHALL）。削除した認証コンテキストの値も、そのプロジェクトのマスク対象から外してはならない（MUST NOT）。資格情報を取得または復号できない場合は、空の集合を返さず、エラーとしなければならない（MUST）。

#### Scenario: 登録した資格情報が監査でマスクされる
- **WHEN** `userA`（`secret` は `tok-userA-001`）を登録した後、応答本文に `tok-userA-001` を含む交信を記録して監査ログを取得する
- **THEN** 本文の該当箇所は `****` に置き換えられている

#### Scenario: 削除後もマスクされる
- **WHEN** `userA` を削除した後、`tok-userA-001` を含む文字列をマスクする
- **THEN** `tok-userA-001` は `****` に置き換えられる

#### Scenario: 復号できないときはエラー
- **WHEN** 暗号文が改ざんされた認証コンテキストを持つプロジェクトについて、秘密値を要求する
- **THEN** 要求はエラーとなり、空の集合は返らない

### Requirement: 送信直前の資格情報付与
システムは、動的検証の送信経路で、計画との一致判定の後、スコープ判定の前に、送信リクエストに付与された認証コンテキスト名に従って資格情報ヘッダを付与しなければならない（SHALL）。付与の規則は次のとおり。

- 有効な認証コンテキストの名前であれば、「種別ごとの資格情報」で定めたヘッダを付与して下位の送信口へ渡す。
- `anonymous` であれば、資格情報ヘッダを付与せずに渡す。
- 名前が無い要求、未登録の名前、削除済みの名前の要求は、下位の送信口へ渡さずにエラーで拒否しなければならない（MUST）。`anonymous` として扱ってはならない（MUST NOT）。
- `Authorization` `Proxy-Authorization` `Cookie`、またはプロジェクトの認証コンテキストが付与するヘッダ名を既に含む要求は、下位の送信口へ渡さずにエラーで拒否しなければならない（MUST）。

資格情報は、プレースホルダ文字列の置換ではなく、ヘッダの付与で行わなければならない（SHALL）。要求の URL・ヘッダ・本文にある `{{auth:` などの文字列を、資格情報の値に置き換えてはならない（MUST NOT）。付与は、呼び出し元が保持する送信リクエストを変更してはならない（MUST NOT）。資格情報を読み出せない場合は、1 件も送信してはならない（MUST NOT）。

#### Scenario: bearer の付与
- **WHEN** 認証コンテキスト名 `userA`（bearer、`secret` は `tok-userA-001`）の送信リクエストを資格情報付与に渡す
- **THEN** 下位の送信口は `Authorization: Bearer tok-userA-001` を持つ要求を受け取る
- **AND** Check の交信記録に残る要求には `Authorization` ヘッダが含まれない

#### Scenario: 監査には付与後の要求がマスクされて残る
- **WHEN** `userA` として付与された要求が、スコープ判定を通過して送信される
- **THEN** `http_exchange` の要求ヘッダ `Authorization` は `****` であり、`tok-userA-001` はイベントのどこにも現れない

#### Scenario: 未知の名前の拒否
- **WHEN** 登録されていない認証コンテキスト名 `admin` の送信リクエストを資格情報付与に渡す
- **THEN** 要求は下位の送信口へ渡されず、エラーが返る
- **AND** 宛先には何も到達しない

#### Scenario: 資格情報ヘッダを含む要求の拒否
- **WHEN** `Cookie: sid=forged` を含み、認証コンテキスト名 `anonymous` の送信リクエストを資格情報付与に渡す
- **THEN** 要求は下位の送信口へ渡されず、エラーが返る

#### Scenario: プレースホルダ文字列を置換しない
- **WHEN** 本文に文字列 `{{auth:userA}}` を含む認証コンテキスト名 `userB` の送信リクエストを資格情報付与に渡す
- **THEN** 下位の送信口が受け取る本文は `{{auth:userA}}` のままで、`userA` の資格情報の値は含まれない

### Requirement: 計画向けの認証コンテキスト情報の提供
システムは、計画と検証の対象環境を組み立てるために、プロジェクトの有効な認証コンテキストごとに、名前、付与するヘッダ名、既知オブジェクト ID ヒント、プレースホルダ表示（一覧取得の `credential_preview` と同じもの）を提供しなければならない（SHALL）。この情報に資格情報の値を含めてはならない（MUST NOT）。登録内容が同じであれば、情報は同じ順序（名前の昇順）・同じ内容でなければならない（SHALL）。暗黙の `anonymous` はこの情報に含めず、常に利用可能なものとして扱う。

#### Scenario: 対象環境向け情報
- **WHEN** bearer 種別 `userA`（ID ヒント `{"order":["1001"]}`）と `userB`（ID ヒント `{"order":["2001"]}`）が登録されたプロジェクトの情報を取得する
- **THEN** 情報は `userA`、`userB` の順に並び、それぞれヘッダ名 `Authorization` と各自の ID ヒントを持つ
- **AND** 情報のどこにも両者の資格情報の値は含まれない

#### Scenario: 登録が無いプロジェクト
- **WHEN** 認証コンテキストを登録していないプロジェクトの情報を取得する
- **THEN** 情報は空であり、利用可能な主体は `anonymous` だけである

### Requirement: 変更の監査記録
システムは、認証コンテキストの登録と削除が成功するたびに、audit-trail capability の `auth_context_change` イベントを、変更と同じトランザクションで記録しなければならない（SHALL）。イベントには、操作したオペレータ、操作種別（登録は `created`、削除は `deleted`）、認証コンテキスト名、種別を含めなければならない（SHALL）。資格情報の値を含めてはならない（MUST NOT）。監査記録に失敗した場合は、変更を永続化せずに 500 `internal_error` を返さなければならない（SHALL）。拒否された要求（401・404・409・422）では記録してはならない（MUST NOT）。

#### Scenario: 登録の記録
- **WHEN** オペレータ `alice` が bearer 種別 `userA` を登録する
- **THEN** actor `{"kind":"operator","id":"alice"}`、操作種別 `created`、名前 `userA`、種別 `bearer` の `auth_context_change` が記録される
- **AND** そのイベントのどこにも `userA` の資格情報の値は現れない

#### Scenario: 削除の記録
- **WHEN** オペレータ `bob` が `userA` を削除する
- **THEN** actor `bob`、操作種別 `deleted`、名前 `userA` の `auth_context_change` が記録される

#### Scenario: 監査記録の失敗
- **WHEN** 監査ストアの障害で `auth_context_change` の記録が失敗する
- **THEN** システムは 500 を返し、一覧には変更が反映されていない

### Requirement: 変更の確定と再計画の契機
システムは、認証コンテキストの登録と削除を確定させるとき、同じトランザクションの中で、後続処理として登録された処理にプロジェクト、操作種別、名前、その時点のプロジェクト状態を通知しなければならない（SHALL）。`awaiting_approval` での変更は、計画の再生成と、計画が変わった候補の承認の無効化の契機となる（実施は verification-approval capability が行う）。後続処理が失敗した場合は、変更も監査記録も永続化せずに 500 `internal_error` を返さなければならない（SHALL）。

#### Scenario: 承認待ちでの変更通知
- **WHEN** `awaiting_approval` のプロジェクトで `userB` を削除する
- **THEN** 後続処理は、同じトランザクションの中で、プロジェクト、操作種別 `deleted`、名前 `userB`、状態 `awaiting_approval` の通知を受け取る

#### Scenario: 後続処理の失敗
- **WHEN** 登録の通知を受けた後続処理がエラーを返す
- **THEN** システムは 500 を返し、認証コンテキストは登録されず、`auth_context_change` も記録されない
