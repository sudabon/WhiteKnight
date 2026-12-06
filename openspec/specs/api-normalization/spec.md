# api-normalization Specification

## Purpose
プロジェクトにアップロードされた OpenAPI 3.0/3.1 定義を、静的解析・チェック・検証計画・レポートが共通に参照する正規化モデル（CanonicalModel）へ、ネットワーク・外部ファイルへのアクセスなしに安全かつ決定的に変換し、後続工程へ提供するための capability。

## Requirements

### Requirement: OpenAPI 文書の受理と版判定
システムは、プロジェクトに保存された OpenAPI 原本を YAML または JSON として解析し、`openapi` フィールドが 3.0.x または 3.1.x（`3.0`・`3.1` の 2 桁表記を含む）である文書のみを正規化しなければならない（SHALL）。`swagger: "2.0"`、`openapi` フィールドの欠落、3.0.x / 3.1.x 以外の版番号はコード `openapi_unsupported_version` で拒否し、YAML / JSON として構文解析できない文書はエラー行番号を含むコード `openapi_parse_error` で拒否しなければならない（SHALL）。

#### Scenario: 3.0 の YAML 文書を正規化する
- **WHEN** `openapi: 3.0.3` を持つ YAML 文書を正規化する
- **THEN** 正規化モデルが生成される
- **AND** モデルに仕様版 `3.0.3` が記録される

#### Scenario: 3.1 の JSON 文書を正規化する
- **WHEN** `"openapi": "3.1.0"` を持つ JSON 文書を正規化する
- **THEN** 正規化モデルが生成される
- **AND** モデルに仕様版 `3.1.0` が記録される

#### Scenario: Swagger 2.0 を拒否する
- **WHEN** `swagger: "2.0"` を持ち `openapi` フィールドの無い文書を正規化する
- **THEN** コード `openapi_unsupported_version` のエラーが返る
- **AND** 正規化モデルは返されない

#### Scenario: 構文エラーを拒否する
- **WHEN** 12 行目に不正なインデントを含む YAML 文書を正規化する
- **THEN** コード `openapi_parse_error` のエラーが返る
- **AND** エラーの位置情報に行番号 12 が含まれる

### Requirement: 正規化エラーの形式
システムは、正規化に失敗した場合、`code`・`message`・`location`（文書内位置を示す JSON Pointer または `line:<行番号>`。特定できない場合は空）を持つ構造化エラーを返し、部分的な正規化モデルを返してはならない（MUST NOT）。入力文書に起因するエラーのコードは `openapi_parse_error`・`openapi_unsupported_version`・`openapi_invalid_structure`・`openapi_limit_exceeded`・`openapi_no_endpoints` のいずれかでなければならず（SHALL）、呼び出し元が入力文書に起因するエラー（調査工程の失敗理由コード `openapi_invalid` に相当）とそれ以外の失敗（中断など）を区別して判定できなければならない（SHALL）。各エラーは `<code>: <message>`（位置がある場合は末尾に ` (at <location>)`）形式の 1 行の文字列表現を持ち、調査工程がそれをそのまま失敗理由の説明として記録できなければならない（SHALL）。`message` に含める文書本文の断片は 200 文字以内でなければならない（SHALL）。

#### Scenario: 必須要素が欠落した構造を拒否する
- **WHEN** `/orders/{id}` の `get` 操作の 1 番目のパラメータ定義に `in` が無い文書を正規化する
- **THEN** コード `openapi_invalid_structure` のエラーが返る
- **AND** `location` は `#/paths/~1orders~1{id}/get/parameters/0` である

#### Scenario: エンドポイントが 0 件の文書を拒否する
- **WHEN** `paths` が空の 3.0 文書、または `webhooks` のみを持つ 3.1 文書を正規化する
- **THEN** コード `openapi_no_endpoints` のエラーが返る

#### Scenario: 失敗理由として使える文字列表現
- **WHEN** 調査工程が `openapi_invalid_structure` のエラーを受け取る
- **THEN** そのエラーは入力文書に起因するエラーと判定できる
- **AND** エラーの文字列表現は `openapi_invalid_structure: <message> (at #/paths/...)` 形式の改行を含まない 1 行である

### Requirement: 入力に対する資源上限と中断
システムは、文書サイズ、マッピング/配列のネスト深さ、ノード総数、YAML エイリアスの展開量、エンドポイント数、処理時間に設定可能な上限（既定値あり）を設け、いずれかを超えた場合は処理を中止してコード `openapi_limit_exceeded` で拒否しなければならない（SHALL）。上限検査は解析・展開の途中で行い、上限を超える入力によって上限に比例しない量のメモリや時間を消費してはならない（MUST NOT）。呼び出し元から中断が要求された場合も速やかに処理を中止し、モデルを返してはならない（MUST NOT）。

#### Scenario: YAML エイリアス爆弾を拒否する
- **WHEN** 入れ子のアンカー/エイリアスにより展開後のノード数が上限を大きく超える YAML 文書を正規化する
- **THEN** コード `openapi_limit_exceeded` のエラーが返る
- **AND** 処理は既定の処理時間上限内に終了する

#### Scenario: サイズ上限超過を解析前に拒否する
- **WHEN** 文書サイズ上限を超えるバイト列を正規化する
- **THEN** 構文解析を開始する前にコード `openapi_limit_exceeded` のエラーが返る

#### Scenario: 過剰なネストを拒否する
- **WHEN** ネスト深さ上限を超えて入れ子になったマッピングを含む文書を正規化する
- **THEN** コード `openapi_limit_exceeded` のエラーが返る

#### Scenario: 呼び出し元の中断に従う
- **WHEN** 正規化の実行中に呼び出し元が中断を要求する
- **THEN** 正規化は中断を示すエラーで終了し、正規化モデルは返されない
- **AND** そのエラーは入力文書に起因するエラーとは判定されない

### Requirement: 外部参照を取得しない
システムは、正規化の全処理においてネットワーク接続、およびプロジェクトに保存された OpenAPI 原本以外のファイル読み込みを一切行ってはならない（MUST NOT）。`#` で始まらない `$ref`（`http://`・`https://` の URL、相対/絶対ファイルパス、`file:` など）は取得・読み込みせず、参照値と位置を含む警告 `external_ref_unresolved` を記録しなければならない（SHALL）。スキーマ位置の外部参照は未解決スキーマとして表現し、パスアイテム・パラメータ・リクエストボディ・応答・認証方式など要素全体が外部参照である場合はその要素を正規化モデルから除外しなければならない（SHALL）。`servers`・`externalDocs`・`openIdConnectUrl`・OAuth2 の各 URL は値として保持するのみで、接続してはならない（MUST NOT）。

#### Scenario: URL 参照を取得しない
- **WHEN** スキーマが `$ref: "http://127.0.0.1:<port>/schema.yaml"`（テスト用ローカル HTTP サーバ）を指す文書を正規化する
- **THEN** テスト用ローカル HTTP サーバが受信したリクエストは 0 件である
- **AND** 該当スキーマは未解決スキーマとして表現される
- **AND** 参照値と JSON Pointer を含む警告 `external_ref_unresolved` が記録される

#### Scenario: 実在するファイルへの相対参照を読まない
- **WHEN** `$ref: "./common.yaml#/components/schemas/User"` を含み、同名ファイルが展開済みソース内に実在するプロジェクトの文書を正規化する
- **THEN** `common.yaml` の内容は正規化モデルに含まれない
- **AND** 警告 `external_ref_unresolved` が記録される

#### Scenario: 外部参照のパスアイテムを除外する
- **WHEN** `/orders` のパスアイテム全体が `$ref: "paths/orders.yaml"` で、`/users` は文書内に定義されている文書を正規化する
- **THEN** `/orders` 配下のエンドポイントは生成されない
- **AND** `/users` 配下のエンドポイントは生成される
- **AND** 警告 `external_ref_unresolved` が記録される

#### Scenario: OpenID Connect のディスカバリ URL に接続しない
- **WHEN** `openIdConnectUrl` がテスト用ローカル HTTP サーバを指す認証方式を含む文書を正規化する
- **THEN** テスト用ローカル HTTP サーバが受信したリクエストは 0 件である
- **AND** その URL は認証方式の属性として値のまま保持される

### Requirement: ドキュメント内参照の解決
システムは、`#` で始まる `$ref` を同一文書内の JSON Pointer（`~0`・`~1` のエスケープを含む）として解決しなければならない（SHALL）。パラメータ・リクエストボディ・応答・パスアイテム・認証方式など、スキーマ以外の要素への参照は参照先の内容を参照元に展開しなければならない（SHALL）。スキーマへの参照は展開せず、正規化済みスキーマをキー（`#/components/schemas/<名前>` は `<名前>`、それ以外は JSON Pointer 文字列）で保持するモデル内のスキーマ一覧への名前付き参照として表し、参照先がスキーマ一覧に必ず存在するようにしなければならない（SHALL）。これによりスキーマの再帰（自己参照・相互参照）は有限の表現となる。`components.schemas` の定義は参照の有無に関わらずすべてスキーマ一覧に含めなければならない（SHALL）。参照先が存在しない場合、および参照の連鎖が循環するか連鎖段数の上限を超える場合は、参照値と位置を含む警告 `ref_unresolved` を記録し、外部参照と同じ規則で未解決スキーマ化または要素除外を行って正規化を継続しなければならない（SHALL）。

#### Scenario: 参照されたパラメータを解決する
- **WHEN** 操作のパラメータが `$ref: "#/components/parameters/OrderId"` を指し、参照先が `name: id`・`in: path`・整数型である文書を正規化する
- **THEN** そのエンドポイントは名前 `id`・位置 `path`・型 `integer`・required のパラメータを持つ

#### Scenario: 再帰スキーマを有限に表現する
- **WHEN** `Category` スキーマが `children` プロパティの `items` で `#/components/schemas/Category` を参照する文書を正規化する
- **THEN** 正規化は終了し、`children` の `items` はキー `Category` への名前付き参照として表現される
- **AND** モデルのスキーマ一覧にキー `Category` の正規化済みスキーマが存在する

#### Scenario: 存在しない参照先
- **WHEN** あるスキーマが `#/components/schemas/Missing` を参照し、`Missing` が定義されていない文書を正規化する
- **THEN** 警告 `ref_unresolved` が記録される
- **AND** 該当スキーマ以外は正規化される

#### Scenario: 実体の無い参照の循環
- **WHEN** パラメータ `A` が `B` を、`B` が `A` を参照するだけで実体を持たない文書を正規化する
- **THEN** 警告 `ref_unresolved` が記録され、該当パラメータは除外される
- **AND** 正規化は終了する

### Requirement: エンドポイントの抽出
システムは、`paths` の各パスと HTTP メソッド（get・put・post・delete・options・head・patch・trace）の組ごとに 1 つのエンドポイントを生成し、大文字のメソッドと文書記載どおりのパステンプレートを半角空白 1 つで連結した ID（例 `GET /orders/{id}`）を付与しなければならない（SHALL）。エンドポイントは operationId・summary・description・tags・deprecated を保持し、パステンプレートのバイト順、同一パス内ではメソッドの固定順（GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, TRACE）で整列しなければならない（SHALL）。テンプレート変数名だけが異なる同一構造のパス（例 `/orders/{id}` と `/orders/{orderId}`）が複数ある場合は整列順で先のものだけを採用し、残りを警告 `duplicate_path_template` に記録しなければならない（SHALL）。`webhooks` と `callbacks` の定義はエンドポイントとして扱ってはならない（MUST NOT）。

#### Scenario: パスとメソッドからエンドポイントを生成する
- **WHEN** `/orders/{id}` に `delete` と `get` の操作を定義した文書を正規化する
- **THEN** ID `GET /orders/{id}` と `DELETE /orders/{id}` の 2 エンドポイントがこの順で生成される

#### Scenario: テンプレート変数名だけが異なる重複パス
- **WHEN** `/orders/{id}` と `/orders/{orderId}` の両方を定義した文書を正規化する
- **THEN** `/orders/{id}` のエンドポイントだけが生成される
- **AND** `/orders/{orderId}` を示す警告 `duplicate_path_template` が記録される

#### Scenario: webhooks はエンドポイントにしない
- **WHEN** `paths` に `/orders` を持ち、`webhooks` に `orderCreated` を持つ 3.1 文書を正規化する
- **THEN** `/orders` のエンドポイントのみが生成され、`orderCreated` 由来のエンドポイントは存在しない

### Requirement: パラメータの正規化
システムは、各エンドポイントのパラメータを位置（`path`・`query`・`header`・`cookie`・`body`）、名前、型、required、style・explode（未指定時は OpenAPI の位置別既定値）、例示値とその出所で表さなければならない（SHALL）。パスアイテム共通のパラメータと操作のパラメータは（名前, 位置）をキーに統合し、同じキーは操作側の定義を優先しなければならない（SHALL）。`path` パラメータは常に required とし、パステンプレートに現れるのに定義の無い変数は型 `string`・required の `path` パラメータとして補ったうえで警告 `path_param_undeclared` を記録しなければならない（SHALL）。`header` 位置の `Accept`・`Content-Type`・`Authorization`（大文字小文字を区別しない）の定義は OpenAPI 仕様に従い無視しなければならない（SHALL）。例示値は、パラメータの `example`、パラメータの `examples` のキーのバイト順で最初の値、スキーマの `example`、スキーマの `examples` の先頭、`default`、`enum` の先頭の順で最初に見つかったものを採用し、出所（`example`・`examples`・`schema_example`・`default`・`enum`）を記録しなければならない（SHALL）。

#### Scenario: パスアイテム共通パラメータを操作側で上書きする
- **WHEN** パスアイテムに `id`（path, string）、操作に `id`（path, integer）と `limit`（query, integer, 任意）を定義した文書を正規化する
- **THEN** そのエンドポイントのパラメータは `id`（path, integer, required）と `limit`（query, integer, required でない）の 2 件である

#### Scenario: 定義の無いテンプレート変数を補う
- **WHEN** `/users/{userId}` の操作に `userId` のパラメータ定義が無い文書を正規化する
- **THEN** そのエンドポイントは `userId`（path, string, required）のパラメータを持つ
- **AND** 警告 `path_param_undeclared` が記録される

#### Scenario: 予約ヘッダの定義を無視する
- **WHEN** 操作に `header` 位置の `Authorization` パラメータが定義された文書を正規化する
- **THEN** そのエンドポイントのパラメータに `Authorization` は含まれない

#### Scenario: enum から例示値を採用する
- **WHEN** query パラメータ `status` に `example` が無く、スキーマが `enum: [open, closed]` である文書を正規化する
- **THEN** `status` の例示値は `open`、出所は `enum` である

### Requirement: リクエストボディの正規化
システムは、`requestBody` を持つエンドポイントについて、メディアタイプを `application/json`、その他の `+json` 系（バイト順）、`application/x-www-form-urlencoded`、`multipart/form-data` の優先順で 1 つ選び、選んだメディアタイプ、要求スキーマ、ボディ自体の required を保持しなければならない（SHALL）。選んだスキーマ（名前付き参照の場合は参照先）がオブジェクト型の場合は、その直下のプロパティを位置 `body` のパラメータ（名前、型、スキーマの `required` に基づく必須性、例示値）として展開しなければならない（SHALL）。いずれの優先メディアタイプにも該当しない場合は、バイト順で最初のメディアタイプとそのスキーマを保持し、`body` パラメータは展開せず警告 `unsupported_media_type` を記録しなければならない（SHALL）。

#### Scenario: JSON ボディのプロパティを展開する
- **WHEN** `application/json` のスキーマが `required: [name]` で `name`（string）と `age`（integer）を持つ requestBody を正規化する
- **THEN** 要求メディアタイプは `application/json` である
- **AND** `body` パラメータとして `name`（string, required）と `age`（integer, required でない）が存在する

#### Scenario: JSON を優先して選ぶ
- **WHEN** requestBody が `application/xml` と `application/json` の両方を持つ文書を正規化する
- **THEN** 要求メディアタイプとして `application/json` が選ばれる

#### Scenario: 非対応メディアタイプのみのボディ
- **WHEN** requestBody が `application/octet-stream` のみを持つ文書を正規化する
- **THEN** 要求メディアタイプ `application/octet-stream` が保持され、`body` パラメータは存在しない
- **AND** 警告 `unsupported_media_type` が記録される

### Requirement: 応答スキーマの選択
システムは、各エンドポイントで定義された全応答ステータス（`2XX` などの範囲表記と `default` を含む）の一覧を保持し、主たる応答として定義済みの 2xx ステータスのうち最小のもの、無ければ `2XX`、無ければ `default` を選び、そのステータスと、リクエストボディと同じ優先順で選んだメディアタイプのスキーマを応答スキーマとして保持しなければならない（SHALL）。該当する応答が無い場合、主たる応答は未設定としなければならない（SHALL）。

#### Scenario: 最小の 2xx を主たる応答に選ぶ
- **WHEN** 応答に `201`・`200`・`404` を定義した操作を正規化する
- **THEN** 主たる応答ステータスは `200` で、応答スキーマは `200` の JSON スキーマである
- **AND** 応答ステータス一覧は `200`・`201`・`404` を含む

#### Scenario: 本文の無い成功応答
- **WHEN** 応答に `204`（content なし）のみを定義した操作を正規化する
- **THEN** 主たる応答ステータスは `204` で、応答スキーマは空である

#### Scenario: default のみの応答
- **WHEN** 応答に `default` のみを定義した操作を正規化する
- **THEN** 主たる応答として `default` が選ばれる

### Requirement: スキーマと型の正規化
システムは、スキーマの型を `string`・`integer`・`number`・`boolean`・`array`・`object`・`unknown` のいずれかに正規化し、`format`、null 許容、`enum`、`required`、`properties`、`items`、長さ・範囲・`pattern` の制約を保持しなければならない（SHALL）。null 許容は 3.0 の `nullable: true` と 3.1 の型配列中の `"null"` のどちらからも同じ表現に正規化し、3.1 の型配列が複数の非 null 型を含む場合は型を `unknown` として元の型列を保持しなければならない（SHALL）。`allOf` はプロパティと `required` の和集合として 1 つのスキーマに統合し、`oneOf`・`anyOf` は候補スキーマの列として保持しなければならない（SHALL）。型が明示されない場合は `properties` があれば `object`、`items` があれば `array`、それ以外は `unknown` としなければならない（SHALL）。`allOf` の統合で辿る参照・入れ子の深さが上限を超えた部分は打ち切って警告 `schema_truncated` を記録しなければならない（SHALL）。

#### Scenario: 3.0 の nullable と 3.1 の型配列を同一表現にする
- **WHEN** 3.0 文書の `type: integer, format: int64, nullable: true` と、3.1 文書の `type: [integer, "null"], format: int64` をそれぞれ正規化する
- **THEN** どちらも型 `integer`・format `int64`・null 許容として同一の表現になる

#### Scenario: allOf を統合する
- **WHEN** `allOf` が `Base`（`id` を required で持つ）と `name` プロパティを持つスキーマから成るスキーマを正規化する
- **THEN** 型 `object`、プロパティ `id` と `name`、`required` に `id` を持つ 1 つのスキーマになる

#### Scenario: 型の省略を補う
- **WHEN** `type` を持たず `properties` だけを持つスキーマを正規化する
- **THEN** 型は `object` になる

### Requirement: 認証方式の正規化
システムは、`components.securitySchemes` の各定義を名前、種別（`apiKey`・`http`・`oauth2`・`openIdConnect`・`mutualTLS`）、種別ごとの属性（apiKey の位置と名前、http のスキーム名と bearerFormat、oauth2 のフロー種別・各 URL・スコープ一覧、openIdConnect の URL）として AuthSchemes に保持しなければならない（SHALL）。AuthSchemes は名前のバイト順で整列しなければならない（SHALL）。

#### Scenario: Bearer 方式
- **WHEN** `bearerAuth: {type: http, scheme: bearer, bearerFormat: JWT}` を定義した文書を正規化する
- **THEN** AuthSchemes に名前 `bearerAuth`・種別 `http`・スキーム `bearer`・bearerFormat `JWT` の方式が存在する

#### Scenario: API キー方式
- **WHEN** `apiKeyAuth: {type: apiKey, in: header, name: X-API-Key}` を定義した文書を正規化する
- **THEN** AuthSchemes に名前 `apiKeyAuth`・種別 `apiKey`・位置 `header`・名前 `X-API-Key` の方式が存在する

#### Scenario: OAuth2 のスコープ一覧
- **WHEN** `authorizationCode` フローにスコープ `orders:read` と `orders:write` を持つ oauth2 方式を定義した文書を正規化する
- **THEN** その方式のフロー `authorizationCode` はスコープ `orders:read` と `orders:write` を持つ

### Requirement: エンドポイントの認可要件
システムは、各エンドポイントの認可要件を、操作に `security` があればそれを、無ければルートの `security` を用いて導出し、状態（`required`・`optional`・`none`・`unspecified`）、代替要件の列（各代替は認証方式名とスコープの組の集合）、出所（`openapi_operation`・`openapi_root`・`unspecified`）として保持しなければならない（SHALL）。状態は、空配列 `security: []` を `none`、代替に空オブジェクト `{}` を含む場合を `optional`、それ以外の定義を `required`、操作・ルートともに `security` が無い場合を `unspecified` としなければならない（SHALL）。AuthSchemes に存在しない方式名を参照する要件はそのまま保持したうえで警告 `security_scheme_undefined` を記録しなければならない（SHALL）。

#### Scenario: 操作の定義がルートより優先される
- **WHEN** ルートに `security: [{bearerAuth: []}]`、操作に `security: [{apiKeyAuth: []}]` を定義した文書を正規化する
- **THEN** そのエンドポイントの認可要件は状態 `required`、代替 `apiKeyAuth`、出所 `openapi_operation` である

#### Scenario: 操作で明示的に公開する
- **WHEN** ルートに `security: [{bearerAuth: []}]`、操作に `security: []` を定義した文書を正規化する
- **THEN** そのエンドポイントの認可要件は状態 `none`、出所 `openapi_operation` である

#### Scenario: 認証が任意
- **WHEN** 操作に `security: [{}, {bearerAuth: []}]` を定義した文書を正規化する
- **THEN** そのエンドポイントの認可要件の状態は `optional` である

#### Scenario: セキュリティ定義が無い
- **WHEN** ルートにも操作にも `security` が無い文書を正規化する
- **THEN** そのエンドポイントの認可要件は状態 `unspecified`、出所 `unspecified` である

#### Scenario: OAuth2 スコープを保持する
- **WHEN** 操作に `security: [{oauth: [orders:read]}]` を定義した文書を正規化する
- **THEN** 認可要件の代替は方式 `oauth` とスコープ `orders:read` の組を持つ

### Requirement: servers の保持
システムは、ルート・パスアイテム・操作の各レベルの `servers` を宣言順のまま保持し、各エンドポイントについて有効な servers（操作、パスアイテム、ルートの順で最も近いレベルの定義）を参照できるようにしなければならない（SHALL）。各 server は元の URL、サーバ変数を既定値で置換した URL、ホスト（相対 URL の場合は空）、ベースパスを持たなければならない（SHALL）。`servers` がどのレベルにも無い場合、有効な servers は空でなければならない（SHALL）。

#### Scenario: サーバ変数を既定値で置換する
- **WHEN** ルートの server が `https://{env}.example.com/v1` で、変数 `env` の既定値が `api` である文書を正規化する
- **THEN** その server の置換後 URL は `https://api.example.com/v1`、ホストは `api.example.com`、ベースパスは `/v1` である

#### Scenario: 操作レベルの servers を優先する
- **WHEN** ルートに server A、`GET /reports` の操作に server B を定義した文書を正規化する
- **THEN** `GET /reports` の有効な servers は B のみであり、他のエンドポイントの有効な servers は A である

#### Scenario: 相対 URL の server
- **WHEN** ルートの server が `/api` である文書を正規化する
- **THEN** その server のホストは空、ベースパスは `/api` である

#### Scenario: servers が無い
- **WHEN** どのレベルにも `servers` が無い文書を正規化する
- **THEN** 各エンドポイントの有効な servers は空である

### Requirement: オブジェクト種別の推定
システムは、パス構造とスキーマから、リソース種別・ID パラメータ・ID 項目・所有者項目・テナント項目・親スコープを決定的なヒューリスティックで推定し、Objects に出所 `heuristic`、確度（パスとスキーマの両方が一致すれば `high`、パスのみなら `medium`、スキーマのみなら `low`）、根拠（適用した規則と位置）付きで保持しなければならない（SHALL）。リテラルのパスセグメント直後にあり名前が ID 様（`id`、`<名前>Id`、`<名前>_id`、`<名前>ID`、`uuid` など）または `format: uuid` の path パラメータを、そのセグメントのリソースの ID パラメータとしなければならない（SHALL）。種別名は小文字・単数形・snake_case に正規化しなければならず（SHALL）、各オブジェクトはそれを ID で指すエンドポイント ID と ID パラメータ名の組を列挙しなければならない（SHALL）。推定対象が無い場合、Objects は空でありエラーにしてはならない（MUST NOT）。

#### Scenario: パスと応答スキーマから推定する
- **WHEN** `GET /orders/{id}` の主たる応答スキーマが `Order`（`id`・`user_id`・`total` を持つ）である文書を正規化する
- **THEN** 種別 `order` のオブジェクトが存在し、ID 項目 `id`、所有者項目 `user_id`、確度 `high` を持つ
- **AND** そのオブジェクトは（`GET /orders/{id}`, `id`）の組を列挙する

#### Scenario: 入れ子パスから親スコープを推定する
- **WHEN** スキーマ情報の無い `GET /users/{userId}/orders/{orderId}` を持つ文書を正規化する
- **THEN** 種別 `user`（ID パラメータ `userId`）と種別 `order`（ID パラメータ `orderId`）のオブジェクトが確度 `medium` で存在する
- **AND** `order` は `userId` による親スコープ `user` を持つ

#### Scenario: テナント項目を推定する
- **WHEN** `GET /projects/{projectId}` の主たる応答スキーマが `tenant_id` を持つ文書を正規化する
- **THEN** 種別 `project` のオブジェクトはテナント項目 `tenant_id` を持つ

#### Scenario: 種別名を正規化する
- **WHEN** `GET /order-items/{itemId}` と `GET /categories/{id}` を持つ文書を正規化する
- **THEN** 種別名 `order_item` と `category` のオブジェクトが存在する

#### Scenario: ID 様でないパラメータは対象外
- **WHEN** `GET /reports/{year}` のみを持ち、`year` が `format: uuid` でない文書を正規化する
- **THEN** 種別 `report` のオブジェクトは存在しない
- **AND** 正規化は成功する

### Requirement: LLM による認可要件の補完
システムは、LLM が有効な場合に限り、認可要件の状態が `unspecified` のエンドポイントについてのみ LLM に認可要件（認証の要否、該当し得る認証方式名、ロール/スコープ、根拠）を推定させ、その結果を OpenAPI 由来の認可要件とは別の推定欄に出所 `llm` 付きで保持しなければならない（SHALL）。LLM の出力は OpenAPI 由来の認可要件およびその他の明示値を上書きしてはならない（MUST NOT）。状態が `unspecified` 以外のエンドポイントに対する推定、存在しないエンドポイント ID、AuthSchemes に存在しない方式名、形式不正な出力は破棄して警告 `llm_output_rejected` を記録しなければならない（SHALL）。LLM への送信内容はエンドポイントのメソッド・パス・summary・description・tags・パラメータ名と認証方式名・種別に限定し、例示値やスキーマ本体を含めてはならない（MUST NOT）。LLM 呼び出しはプロジェクト ID・stage `investigating`・用途 `normalize.auth_inference` を付けて LLM ゲートウェイ経由で行い、トークン計量の対象としなければならない（SHALL）。補完対象数が設定上限を超えた分は補完せず警告 `llm_inference_truncated` を記録し、LLM が無効・利用不可・タイムアウト・失敗の場合は推定欄を空のまま警告 `llm_unavailable` を記録して正規化を成功させなければならない（SHALL）。

#### Scenario: 未定義の認可要件を補完する
- **WHEN** LLM が有効で、`GET /admin/users` の認可要件が `unspecified` の文書を正規化し、フェイク LLM が「認証必須・方式 `bearerAuth`・ロール `admin`」を返す
- **THEN** `GET /admin/users` の推定欄は認証必須・方式 `bearerAuth`・ロール `admin`・出所 `llm` を持つ
- **AND** OpenAPI 由来の認可要件は状態 `unspecified` のままである
- **AND** トークン計量に stage `investigating`・用途 `normalize.auth_inference` の記録が 1 件以上追加される

#### Scenario: 明示値を上書きしない
- **WHEN** フェイク LLM が、OpenAPI で状態 `required` のエンドポイントについて「認証不要」と返す
- **THEN** そのエンドポイントの認可要件は `required` のままで推定欄は空である
- **AND** 警告 `llm_output_rejected` が記録される

#### Scenario: 存在しない方式名を破棄する
- **WHEN** フェイク LLM が AuthSchemes に存在しない方式名 `sessionCookie` を推定結果として返す
- **THEN** その推定結果は保持されず、警告 `llm_output_rejected` が記録される

#### Scenario: LLM 無効時は決定的処理のみで完了する
- **WHEN** LLM が無効な設定で、認可要件が `unspecified` のエンドポイントを含む文書を正規化する
- **THEN** LLM への呼び出しは 0 件である
- **AND** 推定欄はすべて空で、警告 `llm_unavailable` が記録され、正規化は成功する

#### Scenario: LLM のタイムアウト
- **WHEN** フェイク LLM が応答せずタイムアウトする
- **THEN** 正規化は成功し、推定欄は空で、警告 `llm_unavailable` が記録される

#### Scenario: 送信内容を限定する
- **WHEN** パラメータに例示値を持つ文書について LLM 補完が行われる
- **THEN** フェイク LLM サーバが受信した本文には例示値もスキーマ本体も含まれない

### Requirement: 正規化結果の決定性
システムは、LLM による推定欄を除き、同一バイト列の OpenAPI 文書と同一設定からは、要素の順序・ID・警告を含めて同一の正規化モデルを生成しなければならない（SHALL）。警告は位置、コードの順で整列しなければならない（SHALL）。モデルには入力文書の SHA-256 ダイジェスト、仕様版、正規化器のバージョンを記録しなければならない（SHALL）。

#### Scenario: 繰り返し正規化しても同一
- **WHEN** LLM が無効な設定で同一の文書を 2 回正規化する
- **THEN** 2 つの正規化モデルのシリアライズ結果はバイト単位で一致する

#### Scenario: キー順の違いに依存しない
- **WHEN** 内容が同じでマッピングのキー順だけが異なる 2 つの文書を正規化する
- **THEN** 2 つのモデルのエンドポイント・パラメータ・オブジェクト・警告の順序と ID は一致する
- **AND** 記録される入力文書のダイジェストは異なる

### Requirement: 正規化モデルの受け渡し
システムは、正規化に成功した場合に限り、警告を含む正規化モデルを呼び出し元（調査工程）へ返さなければならない（SHALL）。返すモデルでは各エンドポイントの実装位置（Handler）と DataFlows が未設定であることを許容し、呼び出し元がそれらを後から付与できなければならない（SHALL）。正規化モデルは JSON にシリアライズして復元した結果が元のモデルと同一内容でなければならず（SHALL）、調査工程による保存・再読込で情報が失われてはならない（MUST NOT）。

#### Scenario: Handler 未設定のモデルを返す
- **WHEN** 文書を正規化する
- **THEN** 返されたモデルのすべてのエンドポイントの Handler は未設定で、DataFlows は空である

#### Scenario: シリアライズの往復で内容を保つ
- **WHEN** 正規化モデルの `GET /orders/{id}` に Handler `internal/orders/handler.go:42` を付与し、JSON にシリアライズして復元する
- **THEN** 復元したモデルは付与後のモデルと同一内容であり、`GET /orders/{id}` は Handler `internal/orders/handler.go:42` を持つ

#### Scenario: 失敗時はモデルを返さない
- **WHEN** 正規化が `openapi_invalid_structure` で失敗する
- **THEN** 呼び出し元にはエラーのみが返り、正規化モデルは返されない
