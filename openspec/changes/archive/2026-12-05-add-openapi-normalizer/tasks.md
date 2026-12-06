# Tasks

## 1. 型・エラー・設定の骨組み

- [x] 1.1 `internal/model` の CanonicalModel の器（#4）に、design D4 の型（Endpoint / Param / Schema / AuthScheme / AuthRequirement / InferredAuth / Server / ObjectType / Warning、`Schemas` マップ、`SpecVersion` / `SourceSHA256` / `NormalizerVersion`）を追加する。既存項目の意味は変えない。あわせて循環に耐える `ResolveSchema` を実装する。検証: `go build ./...` が成功する。`go test ./internal/model -run TestResolveSchema` で、自己参照・相互参照・未解決キーのいずれも有限時間で終了する。#4 の既存テスト `go test ./internal/checks/...` も引き続き成功する。
- [x] 1.2 YAML v3 系パーサを、#2 と同一のモジュール・バージョンで依存に追加する。検証: `go mod tidy` 実行後に差分が無く、`go build ./...` が成功する。
- [x] 1.3 `internal/normalize` に `Normalizer`、`Error{Code, Message, Location}`、`IsInputError` を実装する。エラーは 1 行の文字列にする（改行を空白に置換し、文書由来の断片は 200 文字で切り詰め、`<code>: <message> (at <location>)` 形式）。検証: `go test ./internal/normalize -run 'TestErrorString_SingleLine|TestIsInputError'` が成功する。5 つのエラーコードでは `IsInputError` が真、`context.Canceled` を包んだエラーでは偽になることを確認する。
- [x] 1.4 design D3 の上限値（文書サイズ・ネスト深さ・ノード訪問総数・エンドポイント数・処理時間・`$ref` 連鎖段数・`allOf` 統合深さ・LLM 補完対象数・バッチ件数）を #1 の設定機構に追加し、既定値と不正値の検証を実装する。検証: `go test ./internal/normalize -run TestLimitsConfig` で、既定値の適用、環境変数による上書き、0 以下の値での起動エラーを確認する。

## 2. 安全な解析基盤

- [x] 2.1 サイズの事前検査と、単一ドキュメントの構文解析を実装する（UTF-8 BOM の除去、重複キー・複数ドキュメントの拒否、行番号付き `openapi_parse_error`）。検証: `go test ./internal/normalize -run 'TestParse_|TestLimits_SizeRejectedBeforeParse'` が成功する。次の 4 点を確認する。①12 行目のインデント不正で `location` が `line:12` になる。②複数ドキュメントを拒否する。③重複キーを拒否する。④サイズ上限 +1 バイトの入力で、構文解析を呼ばずに `openapi_limit_exceeded` になる。
- [x] 2.2 `walk.go` に、ノード訪問予算（エイリアス・マージキー展開を含む）、ネスト深さの検査、1,024 ノードごとの `ctx` 確認、処理時間上限の `openapi_limit_exceeded` への変換を実装する。検証: `go test ./internal/normalize -run 'TestLimits_AliasBomb|TestLimits_DeepNesting|TestLimits_Timeout|TestCancel_'` が成功する。次の 3 点を確認する。①テスト内で生成した billion laughs 型の YAML が `openapi_limit_exceeded` になり、処理時間上限内に終わる。ヒープ増加は上限に比例する範囲（`runtime.MemStats` で計測）に収まる。②深いネストを拒否する。③中断時は `IsInputError` が偽で、モデルが返らない。
- [x] 2.3 版判定を実装する（3.0.x / 3.1.x と 2 桁表記を受け付ける。`swagger: "2.0"`・`openapi` の欠落・`3.2.0` は `openapi_unsupported_version`）。検証: `go test ./internal/normalize -run TestVersion` のテーブルテストが成功し、受理した文書のモデルに `SpecVersion` が記録される。
- [x] 2.4 `ref.go` に、JSON Pointer（`~0` / `~1`）の索引、スキーマ以外の要素の参照展開、連鎖段数の上限と循環の `ref_unresolved`、`#` で始まらない参照の `external_ref_unresolved` を実装する。外部参照の場合、スキーマ位置は未解決スキーマにし、要素全体が外部参照なら除外する。検証: `go test ./internal/normalize -run TestRef_` が成功する。次の 5 点を確認する。①`#/components/parameters/OrderId` が `id`（path, integer, required）に展開される。②存在しない参照先と、実体の無い参照の循環で警告が出て、処理が終了する。③`$ref` が指すローカル TCP リスナへの接続が 0 件である（テスト側でのリスナ利用は #3 の lint のテスト除外設定に従う）。④`t.TempDir()` に実在させた `common.yaml` の内容が、モデルの JSON に現れない。⑤外部参照のパスアイテム `/orders` は除外され、`/users` は生成される。

## 3. モデル構築

- [x] 3.1 `servers.go` を実装する。ルート・パスアイテム・操作の 3 レベルを保持し、有効な servers を選ぶ。変数を既定値で置換し、ホストとベースパスを導出する。相対 URL と未定義の場合も扱う。検証: `go test ./internal/normalize -run TestServers_` で、spec「servers の保持」の 4 シナリオ（`https://api.example.com/v1` への置換、操作レベルの優先、相対 `/api`、未定義で空）が成功する。
- [x] 3.2 `security.go` を実装する。AuthSchemes の 5 種別と属性を保持し、名前順に整列する。不正な方式は警告 `security_scheme_invalid` を出して除外する。URL は文字列として保持するだけにする。検証: `go test ./internal/normalize -run TestAuthSchemes_` で、Bearer・API キー・OAuth2 スコープの各シナリオを確認する。`openIdConnectUrl` が指すローカル TCP リスナへの接続が 0 件で、URL が値のまま保持されることも確認する。
- [x] 3.3 `schema.go` を実装する。型の正規化、3.0 の `nullable` と 3.1 の型配列の同値化、複数の非 null 型の `unknown` 化、`allOf` の統合（深さ上限で `schema_truncated`）、`oneOf` / `anyOf` の保持、型の推定、制約の保持、`components.schemas` 全件のスキーマ一覧への登録、スキーマ参照のキー参照化を行う。検証: `go test ./internal/normalize -run TestSchema_` が成功する。次の 5 点を確認する。①3.0 と 3.1 の `integer` / `int64` / null 許容が同一表現になる。②`allOf` の統合結果がプロパティ `id`・`name`、required `[id]` になる。③型を省略して `properties` だけを持つスキーマが `object` になる。④再帰する `Category` が有限で、`children.items` がキー `Category` への参照になる。⑤`allOf` の深さ超過で警告 `schema_truncated` が出る。
- [x] 3.4 `endpoints.go` を実装する。パス×メソッドからエンドポイントを生成し、ID を `METHOD path` とする。メタデータを保持し、パスのバイト順とメソッドの固定順で整列する。重複テンプレートは警告 `duplicate_path_template` を出す。`webhooks` / `callbacks` は除外する。次の構造エラーを返す: `openapi_invalid_structure`（`location` 付き）、`openapi_no_endpoints`、エンドポイント数の上限超過。検証: `go test ./internal/normalize -run 'TestEndpoints_|TestStructure_'` が成功する。次の 4 点を確認する。①`GET /orders/{id}` が `DELETE /orders/{id}` より前に並ぶ。②`/orders/{orderId}` が警告付きで除外される。③パラメータに `in` が無い場合、`location` が `#/paths/~1orders~1{id}/get/parameters/0` になる。④空の `paths` と、`webhooks` だけを持つ 3.1 文書が `openapi_no_endpoints` になる。
- [x] 3.5 `params.go` を実装する。パスアイテムと操作のパラメータを統合し（操作側を優先）、path パラメータを常に required にする。未定義のテンプレート変数は補って警告 `path_param_undeclared` を出す。予約ヘッダを無視し、style / explode の既定値を適用し、例示値を spec の優先順で選んで出所を記録する。検証: `go test ./internal/normalize -run TestParams_` で、spec「パラメータの正規化」の 4 シナリオ（上書き、`userId` の補完、`Authorization` の無視、enum から `open` を選ぶ）と、優先順のテーブルテストが成功する。
- [x] 3.6 `body.go` を実装する。メディアタイプを優先順で選び、オブジェクト直下のプロパティを `body` パラメータに展開する（参照先も解決する）。非対応のメディアタイプは警告 `unsupported_media_type` を出す。主たる応答（最小の 2xx → `2XX` → `default`）と応答ステータス一覧を選ぶ。検証: `go test ./internal/normalize -run 'TestBody_|TestResponses_'` で、spec「リクエストボディの正規化」と「応答スキーマの選択」の全シナリオが成功する。
- [x] 3.7 エンドポイントの認可要件を実装する。操作の定義をルートより優先し、`none` / `optional` / `required` / `unspecified` と出所を判定し、スコープを保持する。未定義の方式名には警告 `security_scheme_undefined` を出す。検証: `go test ./internal/normalize -run TestAuthRequirement_` で、spec「エンドポイントの認可要件」の 5 シナリオと、未定義の方式名の警告が成功する。

## 4. オブジェクト種別の推定

- [x] 4.1 `naming.go` に、種別名の正規化（語の分割、snake_case、単数化の規則、不規則形の表）を実装する。検証: `go test ./internal/normalize -run TestNaming_KindName` のテーブルテストで、次の変換を確認する: `orders`→`order`、`order-items`→`order_item`、`categories`→`category`、`addresses`→`address`、`statuses`→`status`、`people`→`person`、`OrderItem`→`order_item`。
- [x] 4.2 `objects.go` を実装する。ID パラメータの判定、バージョン様セグメントの除外、スキーマとの結び付け、ID 項目、所有者・テナント辞書、親スコープ、確度、根拠、同じ種別の統合を行う。検証: `go test ./internal/normalize -run TestObjects_` で、spec「オブジェクト種別の推定」の 5 シナリオ（`order` が high、入れ子の親スコープ、`tenant_id`、種別名の正規化、`{year}` は対象外）が成功する。スキーマのみの場合に `low` になること、推定対象が無い場合に Objects が空で成功することも確認する。

## 5. 決定性とモデルの受け渡し

- [x] 5.1 整列と確定処理を実装する（警告は位置・コードの順、`SourceSHA256`・`SpecVersion`・`NormalizerVersion` を記録）。検証: `go test ./internal/normalize -run TestDeterminism_` が成功する。同一文書を 2 回正規化して JSON がバイト単位で一致すること、キー順だけが異なる 2 文書で順序と ID が一致し、ダイジェストは異なることを確認する。
- [x] 5.2 正規化モデルの JSON 往復を保証する。検証: `go test ./internal/normalize -run TestModel_JSONRoundTrip` が成功する。正規化直後は全エンドポイントの Handler が nil で DataFlows が空であることを確認する。`GET /orders/{id}` に Handler `internal/orders/handler.go:42` を付与してからシリアライズ・復元し、`cmp.Diff` が空になることを確認する。失敗時にモデルが nil であることも確認する。
- [x] 5.3 3.0 と 3.1 の代表 fixture（Petstore 相当、参照・servers・security・オブジェクトを含む）を `internal/normalize/testdata/` に置き、golden JSON と比較するテストを追加する（`-update` フラグで再生成）。検証: `go test ./internal/normalize -run TestGolden` が成功し、golden ファイルがリポジトリに含まれる。

## 6. LLM による認可要件の補完

- [x] 6.1 `normalize` 側の `AuthLLM` インタフェースと、#5 ゲートウェイへの適合 `internal/normalize/llmadapter` を実装する（stage は `investigating`、用途は `normalize.auth_inference`、`unavailable` を判定）。検証: `go test ./internal/normalize/llmadapter` が成功する。#5 のフェイク OpenAI 互換サーバと実 DB（testcontainers）に対して呼び出し、工程 `investigating`・用途 `normalize.auth_inference` の使用量記録が 1 件作成されることを確認する。
- [x] 6.2 `llmauth.go` を実装する。`unspecified` だけを対象に選び、上限で切り詰め（警告 `llm_inference_truncated`）、20 件ずつのバッチにする。プロンプトは最小限の項目で組み立て、description は 500 文字で切り詰める。出力は厳格にデコード・検証し、書き込むのは `AuthInferred` と警告だけにする。検証: `go test ./internal/normalize -run TestLLMAuth_` が成功する。フェイク `AuthLLM` を使い、次の 6 点を確認する。①`GET /admin/users` の推定欄が `bearerAuth` / `admin` / 出所 `llm` になり、明示欄は `unspecified` のまま。②`required` のエンドポイントへの「認証不要」を破棄し、警告 `llm_output_rejected` を出す。③存在しない方式名 `sessionCookie` を破棄する。④不正な JSON のバッチ全体を破棄する。⑤上限超過で `llm_inference_truncated` を出す。⑥受信したプロンプトに例示値の文字列とスキーマのプロパティ定義が含まれない。
- [x] 6.3 LLM の失敗時の扱いを実装する。無効時は呼び出さずに警告 `llm_unavailable` を出す。失敗分類が返ったら以降のバッチを打ち切って警告を出す。`canceled` は正規化を中断する。検証: `go test ./internal/normalize -run 'TestLLMAuth_Disabled|TestLLMAuth_Timeout|TestLLMAuth_Canceled'` が成功する。次の 3 点を確認する。①無効時は呼び出しが 0 件で正規化が成功し、警告以外は LLM を使わない場合のモデルと `cmp.Diff` で一致する。②タイムアウト時も正規化が成功し、推定欄が空になる。③中断時は `IsInputError` が偽のエラーになる。

## 7. 安全性の機械的検証と結合確認

- [x] 7.1 「通信しない・原本以外を読まない」ことを検査するテストを追加する。`go list -deps ./internal/normalize` に `net`・`net/http`・`os/exec` が無いこと、および `internal/normalize` の非テストコードに `os.Open*` / `os.ReadFile` / `os.ReadDir` / `os.DirFS` の呼び出しが無いこと（`go/ast` で走査）を確認する。検証: `go test ./internal/normalize -run 'TestNoNetworkDeps|TestNoFileReads'` が成功する。
- [x] 7.2 #7 の取り込み後に、`testdata/targets/{go-echo,node-express,python-fastapi}/{vulnerable,fixed}/openapi.yaml` を正規化する結合テストを追加する。検証: `go test ./internal/normalize -run TestValidationTargetsOpenAPI` が成功する。6 文書すべてで次の 3 点を確認する。①`GET /orders/{id}` エンドポイントと、そのエンドポイントの ID パラメータを列挙する種別 `order` のオブジェクトが得られる。②検索系エンドポイントの query パラメータが抽出される。③`external_ref_unresolved` と `ref_unresolved` の警告が 0 件である。
- [x] 7.3 パッケージ全体の品質ゲートを通す。検証: `go test -race ./internal/normalize/... ./internal/model/...` と `golangci-lint run ./internal/normalize/... ./internal/model/...` がいずれもエラー 0 で終わる。
