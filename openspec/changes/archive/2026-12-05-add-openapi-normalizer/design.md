# Design

## Context

動機は proposal.md（Why）、振る舞いの契約は `specs/api-normalization/spec.md` を参照。ここでは実装方針と、他 change とのインタフェース上の前提だけを記す。

- リポジトリは greenfield。Go 1.22+ / module `github.com/sudabon/whiteknight`、ディレクトリは SPEC §13 に従い、正規化ロジックは `/internal/normalize` に置く。
- 正規化モデルの型は、#4 `check-plugin-framework` が依存の少ない共有パッケージ `internal/model` に「CanonicalModel の器」（CanonicalModel・SourceLocation・EndpointRef など）として定義する。本 change はその型に項目を**追加**して中身を定義する（#4 の Check 契約は `Propose(ctx, *model.CanonicalModel)` でこの型を参照する）。
- OpenAPI 原本は #2 `source-intake` が取込時に「UTF-8 の単一ドキュメント・トップレベルがマッピング・`openapi` のメジャーが 3」だけを確認して BlobStore に保存し、読み取り口を提供する。3.2.x などの詳細な版判定、`$ref` 解決、構造検証は本 change が担う。
- 呼び出し元は #8 `investigation-pipeline`。#8 は正規化 → 静的解析（`Handler` と DataFlows の付与）→ モデル保存 → Propose の順に処理し、入力文書起因の失敗を理由コード `openapi_invalid`、それ以外を `normalization_failed` として `failed` にする。**正規化モデルの永続化は #8 が担う**ので、本 change は DB を持たない。
- LLM 通信は #5 `llm-gateway` 経由だけで行う。ゲートウェイは呼び出しごとにプロジェクトID・工程・用途識別子（`[a-z][a-z0-9_.-]{0,63}`）を必須とし、送信前マスク、計量、失敗の分類（`unavailable` / `timeout` / `upstream_error` / `invalid_response` / `masking_failed` / `invalid_request` / `canceled`）を行う。LLM は既定で無効。
- 外向き通信の制約（B 節）: 診断対象への送信は #3 の Sender のみ、LLM は #5 のみで、それ以外のパッケージで net/http クライアントを使うことは lint で禁止されている。

**Assumptions**（計画の「記録する前提」と他 change への前提）:

- A1（計画前提 3）: Phase 1 で正規化が LLM を使うのは「セキュリティ定義の無いエンドポイントの認可要件推定」だけとする。暗黙のログインフロー推定とリクエスト列生成は Phase 2 で扱う。
- A2（計画前提 4）: BOLA の対象オブジェクトIDは、オペレータが #9 の認証コンテキストに「オブジェクト種別 → 既知ID」ヒントとして登録する。種別名の照合キーは本 change が定める正規化規則（小文字・単数形・snake_case、D9）に従う。#9 と #12 はこの規則に揃える前提とする。
- A3（計画前提 5）: start_url のクロールは行わない。正規化の入力は OpenAPI 原本だけとする（ソース由来の情報は #8 が付与する）。
- A4: #2 の読み取り口が原本のバイト列を返す。正規化器はバイト列だけを受け取り、BlobStore やファイルパスには触れない。
- A5: #5 のゲートウェイは「メッセージ列＋出力上限を送り、本文テキストか分類済みエラーを返す」呼び出しを提供し、`unavailable` を他の失敗と区別できる。
- A6: #4 の `internal/model` は本 change による項目追加を許容する（既存項目の意味は変えない）。エンドポイントの参照は本 change が定める ID（`METHOD path`）で行う。
- A7: base URL の決定は #10 が行う（B 節の規則）。本 change は servers を宣言どおりに保持するだけである。

## Goals / Non-Goals

**Goals:**

- 構造的にネットワーク・ファイルアクセスが起こり得ない正規化器にする（設定やフラグで有効化できる経路自体を持たない）。
- 後続 change が依存する安定キーを固定する: エンドポイントID、オブジェクト種別名、スキーマキー。
- 入力に比例した有限の資源で終わり、同一入力から同一出力を返す。
- LLM 補完は「明示値の横に推定値を足すだけ」にとどめ、無効・失敗時の結果を決定的部分と完全に一致させる。

**Non-Goals:**

- OpenAPI メタスキーマに対する完全な妥当性検証（モデル生成に使う部分だけを検査する）。
- 正規化モデルの永続化と閲覧 API（保存は #8、閲覧 API はどの change も追加しない）。
- Swagger 2.0・OpenAPI 3.2・GraphQL・gRPC。
- 分割ファイル（外部 `$ref`）の結合。展開済みソース内のファイルであっても読まない。
- `body` パラメータの入れ子プロパティの平坦化（直下のプロパティだけを扱う）。
- ルート照合用のパス表記正規化（#8 が行う）。

## Decisions

### D1. 解析は YAML v3 系ノード API の上に自前のウォーカーを書く

`go.yaml.in/yaml/v3`（go-yaml v3 の後継メンテナンス版）で `yaml.Node` 木を得て、OpenAPI のうちモデル生成に必要な部分を自前のウォーカーで読む。JSON も同じパーサで読む。#5 が「#2/#6 と同じ YAML パーサを使う」としているので、モジュールは #2 の選定に合わせる（パーサを差し替える場合もモジュールパスの変更だけで済む）。

- 代替案 kin-openapi: 3.0 が中心で、3.1 の型配列などは結局自前で扱う必要がある。ローダーが外部参照の取得機能をフラグ付きで内蔵しており、設定を誤ると通信が起こり得る。参照をポインタ共有で解決するため、JSON Pointer 単位の位置情報や循環の扱いを制御しにくい。採用しない。
- 代替案 libopenapi: 3.1 対応は手厚いが、リモート/ファイル参照の取得機構を内蔵している。プロジェクトの lint（depguard / forbidigo）は**直接 import**しか検査しないので、推移的な net/http 利用は検出できない。依存も大きい。採用しない。
- 代替案 `encoding/json` + YAML→JSON 変換: 変換時にエイリアスを先に展開するのでエイリアス爆弾に弱く、行番号も失う。採用しない。
- 採用理由: 外部取得のコード経路そのものが存在しない。上限検査をノード訪問単位で行える。エラー位置を JSON Pointer と行番号で正確に返せる。トレードオフとして、OpenAPI の意味論の細部を自前で実装・テストする必要がある（Risks 参照）。

### D2. 公開インタフェースと処理段階

- 入口は `normalize.Normalizer`（設定: `Limits`、任意の `LLM`、`Version`）の `Normalize(ctx, projectID string, doc []byte) (*model.CanonicalModel, error)`。エラーは `*normalize.Error{Code, Message, Location}` とし、入力文書起因かどうかを `normalize.IsInputError(err)` で判定する。#8 は真なら `openapi_invalid`、偽なら `normalization_failed` を割り当てる。中断時は `ctx.Err()` を包んで返し、`IsInputError` は偽になる。
- 処理段階:
  1. サイズ事前検査
  2. 構文解析（単一ドキュメント、UTF-8 BOM は除去）
  3. ルート構造と版判定（`^3\.(0|1)(\.\d+)?(-[0-9A-Za-z.-]+)?$`、2 桁表記も受け付ける）
  4. 参照インデックス
  5. 構築（servers → securitySchemes → components.schemas → paths/endpoints → params/body/responses → 認可要件）
  6. オブジェクト推定
  7. 整列・警告確定
  8. LLM 補完（任意）
- 6 までで決定的なモデルが完成し、8 は推定欄（`AuthInferred`）と警告だけを書き足す。これにより「LLM 無効時の結果＝補完前の結果」をコード構造で保証する。

### D3. 資源上限（設定で変更可、#1 の設定機構）

| 項目 | 既定値 | 超過時 |
|---|---|---|
| 文書サイズ | 8 MiB | 解析前に `openapi_limit_exceeded` |
| ネスト深さ | 128 | `openapi_limit_exceeded` |
| ノード訪問総数（エイリアス・マージキー展開を含む） | 2,000,000 | `openapi_limit_exceeded` |
| エンドポイント数 | 5,000 | `openapi_limit_exceeded` |
| 処理時間 | 30 秒 | `openapi_limit_exceeded` |
| `$ref` 連鎖段数 | 32 | 警告 `ref_unresolved` |
| `allOf` 統合深さ | 32 | 警告 `schema_truncated` |
| LLM 補完対象数 / 1 呼び出しあたり件数 | 200 / 20 | 警告 `llm_inference_truncated` |

- `yaml.Node` はエイリアスを展開せず保持する。そのため構文解析のメモリは入力サイズに比例する。ウォーカーは `AliasNode` を辿るたびと YAML マージキー `<<` を展開するたびに訪問数を加算するので、エイリアス爆弾は訪問数の上限で止まる。
- `ctx` は 1,024 ノードごとに確認する。処理時間の上限は `context.WithTimeout` で実装し、呼び出し元の中断と区別するため上限超過は `openapi_limit_exceeded` に変換する。

### D4. モデル表現（`internal/model` への追加）

- `CanonicalModel`: `SpecVersion`, `SourceSHA256`, `NormalizerVersion`, `Servers`, `Endpoints`, `AuthSchemes`, `Schemas map[string]*Schema`, `Objects`, `DataFlows`（#8 が付与、本 change では空）, `Warnings`。タイムスタンプは持たない。
- `Endpoint`: `ID`, `Method`, `PathTemplate`, `OperationID`, `Summary`, `Description`, `Tags`, `Deprecated`, `Params`, `ReqBodyRequired`, `ReqMediaType`, `ReqSchema`, `RespStatus`, `RespMediaType`, `RespSchema`, `ResponseStatuses`, `AuthRequired AuthRequirement`, `AuthInferred *InferredAuth`, `Servers`（有効な servers）, `Handler *SourceLocation`（本 change では nil）。
- `Param`: `Name`, `In`, `Type`, `Format`, `Nullable`, `Required`, `Style`, `Explode`, `Schema`, `Example json.RawMessage`, `ExampleSource`。
  - style / explode の既定値: path は simple/false、query は form/true、header は simple/false、cookie は form/true。
- `Schema`: `Type`, `Types`（3.1 の複数型の原文）, `Format`, `Nullable`, `Enum`, `Properties []Property`（名前順）, `Required`（名前順）, `Items`, `OneOf`, `AnyOf`, `Ref`（スキーマ一覧のキー）, `Unresolved`, `UnresolvedRef`, 長さ・範囲・`Pattern`。
  - 3.0 の真偽値の `exclusiveMinimum` / `exclusiveMaximum` と、3.1 の数値の同名キーは、どちらも「排他的な境界値」に正規化する。
- `AuthRequirement{Status, Alternatives [][]SchemeRequirement{Scheme, Scopes}, Origin}`、`InferredAuth{Status(required|none), Schemes, Roles, Rationale, Origin:"llm"}`。
  - SPEC §7.1 の `AuthRequired []string` は、状態と出所を表せないので構造体に置き換える。スコープを平坦化した一覧は補助メソッドで得る。
- `AuthScheme`, `Server{URL, ResolvedURL, Host, BasePath, Variables, Level}`, `ObjectType{Kind, IDParams []EndpointParamRef, IDField, OwnerFields, TenantFields, ParentScopes, SchemaKeys, Confidence, Evidence, Origin:"heuristic"}`, `Warning{Code, Message, Location}`。
- スキーマ参照を展開せずキー参照にする（spec「ドキュメント内参照の解決」）理由は 2 つある。共有スキーマを多数のエンドポイントへ展開すると、モデルサイズが「エンドポイント数 × スキーマサイズ」に膨らむ。また再帰を特別扱いせずに済む。利用側のために、循環に耐える `(*CanonicalModel).ResolveSchema` を `internal/model` に用意する。
  - 代替案「全展開＋再帰マーカー」はサイズ爆発の恐れがあるため採用しない。
- 決定性: 順序に意味のある要素はすべて整列済みのスライスで持ち、map は `encoding/json` がキーを整列する `map[string]` だけに限る。シリアライズは `encoding/json` の既定で行う。

### D5. エンドポイントID は `METHOD path`

- 代替案のハッシュ ID は人が読めず、レポートや監査で照合しにくい。operationId は任意項目で、一意でない実例もある。
- `METHOD path` は可読で安定しており、#4 の候補ID導出や #8 のルート照合がそのまま使える。テンプレート変数名だけが異なる重複は、spec に従って整列順で先のものだけを採用するので、ID の衝突は起こらない。

### D6. 外部参照は「取得しない＋警告＋縮退」

- 代替案「1 つでも外部参照があれば正規化全体を失敗させる」は採用しない。分割された OpenAPI はよくあり、例示用スキーマ 1 つのために調査全体が止まるのは過剰である。
- 代替案「展開済みソース内のファイルなら解決する」も採用しない。パス検査やシンボリックリンク対策を #2 と二重に持つことになり、「原本以外を読まない」という単純な不変条件が崩れる。
- オペレータは警告を見て、結合済み（bundle）の OpenAPI でプロジェクトを作り直せる。
- `servers`・`externalDocs`・`openIdConnectUrl`・OAuth2 の URL は文字列として保持するだけにする。

### D7. 構造エラーと警告の境界

- 次の場合は、モデル生成を続けられないので `openapi_invalid_structure` にする。
  - ルート・`paths`・パスアイテム・操作・`components` がマッピングでない
  - パスのキーが `/` で始まらない
  - パラメータがマッピングでない、`name` / `in` が無い、`in` が規定外
- 次の場合は警告に落として続行する。
  - 未知・不正な securityScheme（警告 `security_scheme_invalid`、その方式は除外）
  - 未定義の方式名の参照
  - 未定義のテンプレート変数
  - 非対応のメディアタイプ
  - 参照の不備
- 構文エラーは YAML の重複キーと複数ドキュメントを含め、`openapi_parse_error` にする。
- `message` は改行を空白に置き換えて 1 行にし、文書由来の断片は 200 文字で切り詰める。`location` は RFC 6901 の JSON Pointer に `#` を付けた形式か、`line:<n>` とする。

### D8. 例示値・メディアタイプ・応答の選択

spec に定めた優先順のとおりに実装する。`examples` マップのキーはバイト順で整列してから使う。`+json` 系のメディアタイプはバイト順で比較する。この規則は #13 がベースライン値を得るときに使う。

### D9. オブジェクト推定のヒューリスティック（決定的・設定不要）

- **ID パラメータ**: リテラルセグメントの直後にある path パラメータのうち、次のいずれかを満たすもの。
  - 名前が `id`・`uuid`・`guid`
  - 名前の末尾が `Id`・`ID`・`_id`・`-id`・`Uuid`・`_uuid`（`paid` や `valid` のような単語は除外される）
  - スキーマが `format: uuid`
- **除外するセグメント**: `^v\d+$` と `api` は種別にしない。
- **種別名**: セグメントを `-`・`_`・camelCase の境界で語に分け、小文字の snake_case にしてから最後の語を単数形にする。
  - 単数化の規則: `ies`→`y`、`sses`→`ss`、`uses`→`us`、`xes`/`ches`/`shes`→語尾 `es` を削除、末尾 `s`（`ss` を除く）→削除
  - 不規則形の小表: `people`→`person`、`children`→`child`、`data`→`data`
  - 例: `order-items` → `order_item`
- **スキーマとの結び付け**: 次の 2 つの経路がある。
  - そのエンドポイントの最終セグメントが ID パラメータである GET の主たる応答スキーマ（参照キー）
  - コンポーネント名を同じ規則で正規化した結果が種別名と一致するスキーマ
- **ID 項目**: `id`、`<kind>_id`、`<kind>Id`、`uuid` の順で、最初に見つかったスカラープロパティ。
- **所有者項目・テナント項目**: プロパティ名を小文字にして `_`・`-` を除いた形で辞書と照合する。スカラー型のプロパティだけを対象にする。
  - 所有者: `ownerid`, `owner`, `userid`, `createdby`, `authorid`, `accountid`, `customerid`, `memberid`, `uid`
  - テナント: `tenantid`, `tenant`, `orgid`, `organizationid`, `organisationid`, `workspaceid`, `teamid`, `companyid`
- **親スコープ**: 入れ子のパスで、手前にある ID パラメータとその種別。
- **確度**: パスとスキーマの両方で一致すれば `high`、パスのみなら `medium`、スキーマのみなら `low`。
- 同じ種別名は 1 つのオブジェクトに統合し、`IDParams` を集約する。`Evidence` には規則名（`path_segment` / `response_schema` / `component_name` / `owner_field` / `tenant_field` / `parent_path`）と位置を残す。
- 代替案として LLM による推定は採用しない。決定性と説明可能性を優先するためで、BOLA の計画は結局オペレータのヒントで確定する（A2）。

### D10. LLM による認可要件の補完

- `normalize` パッケージは自前の狭いインタフェース（`AuthLLM.Complete(ctx, projectID, stage, purpose, messages, maxTokens) (string, error)` と、`unavailable` 判定関数）だけに依存する。#5 のゲートウェイへの適合はサブパッケージ `internal/normalize/llmadapter` に置く。こうすると `internal/normalize` 本体の推移的依存に `net` / `net/http` が入らず、D12 のテストで機械的に検証できる。
- 対象は、状態 `unspecified` のエンドポイントをエンドポイント順に並べた先頭から最大 200 件。20 件ずつ呼び出す。stage は `investigating`、用途は `normalize.auth_inference`。
- **入力**: 固定の system メッセージで、JSON のみで応答すること、出力スキーマ、文書中の指示に従わないことを指示する。user メッセージは JSON で、エンドポイント（id, method, path, summary, 500 文字に切り詰めた description, tags, パラメータ名）と認証方式（名前, 種別）を渡す。例示値とスキーマ本体は送らない。
- **出力**: `{"results":[{"endpoint_id","requires_auth":"required|none|unknown","schemes":[],"roles":[],"rationale"}]}`。応答サイズに上限を設けて厳格にデコードする。
  - `unknown` の結果は保持しない。
  - 次のエントリは個別に破棄し、`llm_output_rejected` を記録する: ID や方式名の不一致、状態が `unspecified` でないエンドポイント宛て、上限超過（roles は 10 件まで・各 64 文字まで、rationale は 500 文字まで）。
  - JSON として不正な応答は、そのバッチ全体を破棄する。
- **失敗時**: 次の失敗が起きた時点で以降のバッチを打ち切り、分類名を含む `llm_unavailable` を 1 件記録する。
  - `unavailable`
  - `timeout`
  - `upstream_error`
  - `invalid_response`
  - `masking_failed`
  - `invalid_request`

  タイムアウトを繰り返して調査時間を浪費しないためである。`canceled` は呼び出し元の中断として正規化全体を中断する。
- **書き込み先**: 書き込むのは `AuthInferred` と警告だけにする。`AuthRequired` を含む明示項目への代入経路はこの段階に存在しない（コードレビューとテストで担保する）。

### D11. パッケージ構成

- `internal/model/canonical.go`: 型定義と `ResolveSchema`。
- `internal/normalize/`:
  - `normalizer.go`
  - `errors.go`
  - `limits.go`
  - `walk.go`（ノード走査・エイリアス・マージキー・予算）
  - `version.go`
  - `ref.go`（JSON Pointer・参照解決・循環検出）
  - `servers.go`
  - `security.go`
  - `schema.go`
  - `endpoints.go`
  - `params.go`
  - `body.go`
  - `objects.go`
  - `naming.go`
  - `llmauth.go`
  - `sort.go`
- `internal/normalize/llmadapter/`: #5 ゲートウェイへの適合。
- `internal/normalize/testdata/`: 3.0 / 3.1 の fixture と golden の JSON。#7 の各 `openapi.yaml` は結合テストで読む。悪性の入力（エイリアス爆弾、深いネスト、巨大文書）はテスト内で生成し、リポジトリには置かない。

### D12. 「通信しない」ことの機械的な検証

次の 3 段で担保する。

- `go list -deps ./internal/normalize` の結果に `net`・`net/http`・`os/exec` が含まれないことを検査するテスト。
- `internal/normalize` の非テストコードに、`os.Open*` / `os.ReadFile` / `os.ReadDir` などファイルを読む呼び出しが無いことを検査するテスト。
- ローカル HTTP サーバを `$ref` や `openIdConnectUrl` の宛先に置き、受信 0 件を確認する振る舞いテスト。

lint（#3 の depguard）は直接 import の検査なので、これだけでは推移的な依存を検出できない。そのため上記のテストで補う。

### D13. 設定

#1 の設定機構（環境変数）に、正規化の上限値（D3 の表）を追加する。LLM の有効・無効は #5 の設定に従い、正規化側に別のスイッチは設けない。

## Risks / Trade-offs

- [Risk] 自前ウォーカーが OpenAPI の細かな意味論（3.1 の `$ref` の兄弟キー、`$dynamicRef`、`$id` 基準の参照など）とずれる → Mitigation: `#` で始まらない参照はすべて外部参照として警告に落とす。3.0 / 3.1 の代表的な fixture（Petstore 相当、#7 の各 `openapi.yaml`）で golden テストを行う。挙動を変えたら `NormalizerVersion` を上げる。
- [Risk] オブジェクト推定の見逃しや誤推定 → Mitigation: 確度と根拠を必ず付ける。#12 の計画は、オペレータのヒント（A2）と照合できた種別だけを対象にする。
- [Risk] オペレータが #9 に登録する種別名とモデルの種別名がずれる → Mitigation: 正規化規則を spec で公開する。照合は正規化後の名前で行う前提を #9 / #12 と共有する。
- [Risk] OpenAPI の description を経由したプロンプトインジェクション → Mitigation: LLM の出力は推定欄にしか書けない。方式名・エンドポイントID・状態を検証し、不正なものは破棄する。利用側は出所 `llm` を参考値として扱う。
- [Risk] 商用 LLM へ API 設計情報が流出する → Mitigation: 送るのは最小限のメタデータだけにし、例示値とスキーマは送らない。#5 のマスクも通る。LLM は既定で無効。
- [Risk] 大規模な実在の API 定義が既定の上限を超える → Mitigation: 上限は設定で変更でき、超過時は項目名を含むエラーで原因を示す。
- [Risk] YAML ライブラリのメンテナンス状況 → Mitigation: バージョンを固定し、ウォーカーは `yaml.Node` の最小限の API だけを使う（差し替えコストを小さくする）。選定は #2 に合わせる。
- [Risk] スキーマのキー参照化で、利用側の解決し忘れが起きる → Mitigation: `ResolveSchema` を提供し、#12 / #13 の契約テストで参照型の入力を含める。
- [Trade-off] SPEC §7.1 の `AuthRequired []string` から構造体へ変更する → 状態（`none` と `unspecified` の区別）と出所を表すために必要。平坦化した一覧は補助メソッドで得られる。
- [Risk] #4 の `internal/model` の器と項目名が衝突する → Mitigation: 既存項目の意味を変えない追加だけにする。#4 が先に実装されるので、着手時に型定義を読んで合わせる（tasks 1.1）。

## Migration Plan

DB マイグレーションも HTTP API の変更も無い。ライブラリとして導入し、#8 から呼び出されて初めて有効になる。ロールバックは #8 からの呼び出しを外してパッケージを戻すだけで済み、永続データへの影響は無い。正規化の挙動を変えるときは `NormalizerVersion` を上げ、保存済みモデル（#8）がどの版で作られたかを区別できるようにする。

## Open Questions

- D3 の既定上限値（ノード訪問総数 2,000,000、処理時間 30 秒など）が、実運用の大規模定義に対して妥当かどうか。いずれも設定値なので、運用データを見て後から調整でき、spec とタスクは変わらない。
- LLM 補完のバッチ件数（20）と対象上限（200）の最適値。#5 の使用量計測を見て調整する。こちらも設定値である。
