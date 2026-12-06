# static-hotspot-analysis Specification

## Purpose
展開済みのソースコードを外部の静的解析ツールで安全に解析し、次の2つを正規化モデルに付与する。1つはルート定義と OpenAPI エンドポイントの対応付け（ハンドラ位置 file:line）、もう1つは脆弱性クラス別のホットスポット（DataFlow）である。これらは候補提案・承認判断・レポートで根拠となるソース位置として使われる。

## Requirements

### Requirement: 静的解析ツールの隔離実行
システムは静的解析ツールを実行するとき、ルールとしてエンジン同梱のルールと登録済み Check が提供するローカルルールだけを使わなければならない（SHALL）。実行中は、ルールの遠隔取得、利用状況メトリクスの送信、バージョン確認の通信を行ってはならない。エンジンの環境変数のうち、資格情報・プロキシ設定・解析サービスのトークンを引き継いではならない。解析対象に含まれるソースコード、ビルドスクリプト、依存定義は一切実行してはならない（MUST NOT）。

#### Scenario: ローカルルールのみで起動する
- **WHEN** 調査パイプラインが静的解析を開始する
- **THEN** 解析ツールの起動引数に含まれるルール指定は、エンジンが生成したローカルのルールファイルだけである
- **AND** 起動引数には、メトリクス送信とバージョン確認を無効にする指定が含まれる

#### Scenario: エンジンのプロキシ・資格情報を引き継がない
- **WHEN** エンジンのプロセス環境に、ローカルの待受ソケットを指す `HTTP_PROXY`・`HTTPS_PROXY` と、解析サービス用トークンを設定した状態で静的解析を実行する
- **THEN** 待受ソケットへの接続は1件も発生しない
- **AND** 解析ツールのプロセス環境には、プロキシ設定もトークンも含まれない

#### Scenario: ソース内のスクリプトを実行しない
- **WHEN** 実行されるとマーカーファイルを作る `setup.py`、`package.json` の scripts、`Makefile`、`//go:generate` 指示を含むソースを解析する
- **THEN** 解析は正常に完了する
- **AND** マーカーファイルはどこにも作成されない

### Requirement: 解析対象の選定
システムは、プロジェクトの展開済みソースのうち、対応拡張子（Go、JavaScript、TypeScript、Python）を持つ通常ファイルだけを解析対象にしなければならない（SHALL）。依存ライブラリ、ビルド成果物、テストコード、VCS メタデータは既定で除外しなければならない。ソースツリーに含まれる解析ツールや VCS の無視設定ファイルによって、解析対象が変わってはならない。設定されたサイズ上限を超えるファイルは解析せず、警告 `file_too_large` として記録しなければならない。

#### Scenario: 依存ディレクトリを除外する
- **WHEN** `node_modules/` と `vendor/` の配下にルート定義や脆弱パターンを含むファイルがあるソースを解析する
- **THEN** それらのファイルに由来するルートも DataFlow も生成されない

#### Scenario: テストコードのルート定義を抽出しない
- **WHEN** `_test.go` ファイルと `tests/` 配下のファイルにルート登録コードがあるソースを解析する
- **THEN** それらに由来するルートは抽出されない

#### Scenario: 無視設定ファイルの影響を受けない
- **WHEN** 脆弱パターンを含むファイルを列挙した `.semgrepignore` と `.gitignore` がソースのルートに置かれている
- **THEN** そのファイルの検出結果は、無視設定ファイルが無い場合と同じように DataFlow として生成される

#### Scenario: サイズ上限を超えるファイル
- **WHEN** 設定されたファイルサイズ上限を超える `.go` ファイルを含むソースを解析する
- **THEN** そのファイルは解析されない
- **AND** 当該ファイルのソースルート相対パスを含む警告 `file_too_large` が記録され、他のファイルの解析は続行される

### Requirement: 静的解析の資源上限
システムは静的解析に対し、全体の実行時間上限、ファイル単位の解析時間上限、メモリ上限、出力サイズ上限を設定値として適用しなければならない（SHALL）。全体の時間上限を超えた場合は、解析ツールのプロセスを子プロセスも含めて停止し、理由 `static_analysis_timeout` で静的解析を失敗させなければならない。出力サイズ上限を超えた場合は、理由 `static_analysis_failed` で失敗させなければならない。ファイル単位の失敗（構文解析できない、ファイル単位の時間上限超過）では解析全体を失敗させず、当該ファイルを警告 `file_analysis_error` として記録しなければならない。

#### Scenario: 全体の時間上限を超える
- **WHEN** 全体の時間上限を1秒に設定し、それを超えて解析が続くソースとルールで静的解析を実行する
- **THEN** 上限到達後に解析ツールのプロセスグループが停止し、残存プロセスがない
- **AND** 静的解析は理由 `static_analysis_timeout` で失敗する

#### Scenario: 構文解析できないファイル
- **WHEN** 構文エラーを含む `.go` ファイル1つと、正常なファイルを含むソースを解析する
- **THEN** 構文エラーのファイルについて警告 `file_analysis_error` が記録される
- **AND** 正常なファイルのルートと DataFlow は通常どおり生成される

#### Scenario: 出力サイズ上限を超える
- **WHEN** 出力サイズ上限を、解析ツールの出力より小さい値に設定して静的解析を実行する
- **THEN** 解析ツールのプロセスは停止し、静的解析は理由 `static_analysis_failed` で失敗する
- **AND** ルートも DataFlow も保存されない

### Requirement: 解析ツールの可用性と異常終了
次のいずれかに該当する場合、システムは静的解析を失敗として扱い、理由コードと、秘密値やエンジンの内部絶対パスを含まない説明を返さなければならない（SHALL）。

- 解析ツールが存在しない、または設定された最小バージョンより古い（理由コード `static_analyzer_unavailable`）
- 解析ツールが致命的エラーで終了した、または出力を解釈できない（理由コード `static_analysis_failed`）

失敗した解析の結果は、一部であっても採用してはならない。

#### Scenario: 解析ツールが存在しない
- **WHEN** 設定された解析ツールの実行ファイルが存在しない環境で静的解析を開始する
- **THEN** 静的解析は理由 `static_analyzer_unavailable` で失敗する

#### Scenario: 解析ツールが致命的エラーで終了する
- **WHEN** 解析ツールが致命的エラーを示す終了コードで終了する
- **THEN** 静的解析は理由 `static_analysis_failed` で失敗する
- **AND** 対応付け結果、DataFlow、警告はいずれも保存されない

### Requirement: 解析ツール起動の監査
システムは解析ツールを起動する前に（バージョン確認のための起動も含む）、`audit-trail` に `tool_invocation` イベントを記録しなければならない（SHALL）。このイベントには、ツール名、ツールバージョン（判明している場合）、完全な起動引数、対象プロジェクト、ルール集合のダイジェストを含める。解析ツールの終了時には、終了コード、所要時間、時間上限超過の有無、検出件数を `tool_invocation` イベントとして記録しなければならない。起動前の記録に失敗した場合は、解析ツールを起動してはならない（MUST NOT）。

#### Scenario: 起動と終了が記録される
- **WHEN** 静的解析が正常に完了する
- **THEN** 当該プロジェクトの監査ログに、起動引数とルール集合ダイジェストを含む起動時の `tool_invocation` と、終了コード・所要時間・検出件数を含む終了時の `tool_invocation` が、この順で記録されている

#### Scenario: 監査記録に失敗したら起動しない
- **WHEN** 監査の保存先が書き込みエラーを返す状態で静的解析を開始する
- **THEN** 解析ツールのプロセスは起動されない
- **AND** 静的解析は理由 `static_analysis_failed` で失敗する

### Requirement: ルート定義の抽出
システムは、次のフレームワークのルート定義をソースから抽出しなければならない（SHALL）。

- Go: net/http（ServeMux パターン）、echo
- Express（JavaScript/TypeScript）
- FastAPI
- Flask

抽出した各ルートについて、フレームワーク、HTTP メソッド、パス、登録位置（file:line）、ハンドラ参照を記録しなければならない。HTTP メソッドの指定がないルートは全メソッドとして扱う。ただし Flask で `methods` の指定がない場合は GET として扱う。次のプレフィックスは、同一ファイル内で文字列リテラルとして静的に解決できる場合に限り、連結した完全パスとして記録しなければならない。

- ルーターグループ
- Blueprint の `url_prefix`
- APIRouter の `prefix`
- `include_router`・`register_blueprint`・`app.use` のマウントパス

抽出できない記法は対応付けに使わず、警告 `unsupported_route_pattern` として記録しなければならない。該当するのは、正規表現パス、ワイルドカード `*`、実行時に組み立てるパス、net/http のサブツリーパターン（末尾 `/` でパラメータを持たないもの）などである。

#### Scenario: echo のグループプレフィックスを連結する
- **WHEN** 同一関数内に `g := e.Group("/api")` と `g.GET("/orders/:id", getOrder)` があるソースを解析する
- **THEN** フレームワーク echo、メソッド GET、パス `/api/orders/:id` のルートが、`g.GET` 呼び出し行を登録位置として抽出される

#### Scenario: FastAPI のルーター prefix とデコレータ
- **WHEN** 同一ファイル内に `router = APIRouter(prefix="/v1")` と `@router.get("/orders/{order_id}")` で修飾された関数があるソースを解析する
- **THEN** メソッド GET、パス `/v1/orders/{order_id}` のルートが抽出され、ハンドラ参照は修飾された関数になる

#### Scenario: net/http のメソッド付きパターン
- **WHEN** `mux.HandleFunc("GET /orders/{id}", getOrder)` を含むソースを解析する
- **THEN** フレームワーク net/http、メソッド GET、パス `/orders/{id}` のルートが抽出される

#### Scenario: 実行時に組み立てるパス
- **WHEN** `e.GET(base+"/orders/:id", getOrder)` のように、パスが文字列リテラルでないルート登録を含むソースを解析する
- **THEN** そのルートは対応付けに使われない
- **AND** 登録位置を含む警告 `unsupported_route_pattern` が記録される

### Requirement: パス表記の正規化とエンドポイント照合
システムは、ルートと OpenAPI エンドポイントを、HTTP メソッドと正規化したパスで照合しなければならない（SHALL）。正規化と照合は次の規則に従う。

- 正規化: 次のパラメータ表記を、パラメータ名に依存しない同一表記に置き換える。`:name`、`:name(正規表現)`、`{name}`、`{name...}`、`{name:conv}`、`<name>`、`<conv:name>`
- 正規化: 末尾スラッシュの有無は同一とみなす（ルート `/` を除く）。リテラル部分は大文字小文字を区別して比較する
- 照合: OpenAPI のパスそのものに加えて、`servers` の各 URL のパス部分を前置したパスとも照合する
- 照合: 同じエンドポイントに当てはまるルートが複数ある場合は、メソッド指定のあるルートを全メソッドのルートより優先する
- 照合: 完全一致がないルートは、セグメント境界での後方一致で対応先が一意に決まる場合に限り対応付ける
- 記録: 対応付けの方法を `exact`（完全一致）または `suffix`（後方一致）として記録する
- 記録: パスパラメータは位置で対応付け、ソース側の名前と OpenAPI 側の名前の対応表を記録する

#### Scenario: echo の `:id` と OpenAPI の `{orderId}`
- **WHEN** ルート `GET /orders/:id` と、OpenAPI のエンドポイント `GET /orders/{orderId}` を照合する
- **THEN** 両者は方法 `exact` で対応付けられ、パラメータ名対応表に `id` → `orderId` が記録される

#### Scenario: Flask の型付きパラメータ
- **WHEN** `@app.route("/orders/<int:order_id>")` で登録された（methods 指定なしの）ルートと、OpenAPI の `GET /orders/{id}` を照合する
- **THEN** 両者は方法 `exact` で対応付けられる

#### Scenario: servers のベースパスを考慮する
- **WHEN** OpenAPI の `servers` が `https://api.example.com/v1`、パスが `/orders/{id}` で、ソースのルートが `GET /v1/orders/:id` である
- **THEN** 両者は方法 `exact` で対応付けられる

#### Scenario: 後方一致が一意な場合
- **WHEN** マウント先が別ファイルにある Express ルーターのルート `GET /orders/:id` があり、OpenAPI に `GET /api/orders/{id}` だけがある
- **THEN** 両者は方法 `suffix` で対応付けられる

#### Scenario: 後方一致が一意でない場合
- **WHEN** ルート `GET /orders/:id` に完全一致がなく、OpenAPI に `GET /v1/orders/{id}` と `GET /admin/orders/{id}` がある
- **THEN** ルートはどちらのエンドポイントにも対応付けられない
- **AND** 警告 `route_not_in_openapi` が記録される

#### Scenario: メソッド指定ルートの優先
- **WHEN** Express に `app.get("/orders/:id", getOrder)` と `app.all("/orders/:id", fallback)` があり、OpenAPI に `GET /orders/{id}` と `DELETE /orders/{id}` がある
- **THEN** `GET /orders/{id}` は `getOrder` のルートに、`DELETE /orders/{id}` は `fallback` のルートに対応付けられる

### Requirement: ハンドラ位置の設定
システムは、ルートと対応付いた各エンドポイントの `Handler` に、ハンドラ関数の定義位置（ソースルートからの相対パスと行番号）を設定しなければならない（SHALL）。位置は次の規則で決める。

- 関数参照で登録されたハンドラ: 同名の関数定義を、同一ファイル、同一ディレクトリ、ソース全体の順に探し、一意に決まった位置を使う
- 一意に決まらない場合: ルートの登録位置を設定し、警告 `handler_unresolved` を記録する
- インライン関数やデコレータで定義されたハンドラ: その関数定義の位置を使う
- 同じ優先度のルートが1つのエンドポイントに複数対応する場合: `Handler` を設定せず、警告 `ambiguous_route` に候補ルートをすべて列挙する

`Handler` には、エンジンの展開先の絶対パスを含めてはならない（MUST NOT）。

#### Scenario: 別ファイルのメソッドを解決する
- **WHEN** `routes.go` に `e.GET("/orders/:id", h.GetOrder)` があり、同一ディレクトリの `handler.go` に `func (h *Handler) GetOrder(c echo.Context) error` が1つだけある
- **THEN** `GET /orders/{id}` の `Handler` は `handler.go` の当該関数定義の行になる

#### Scenario: ハンドラ定義を解決できない
- **WHEN** ハンドラ参照の同名関数定義がソース内に見つからない
- **THEN** `Handler` にはルートの登録位置が設定される
- **AND** 警告 `handler_unresolved` が記録される

#### Scenario: 同一エンドポイントへの重複登録
- **WHEN** 2つのファイルがそれぞれ `GET /orders/:id` を登録している
- **THEN** `GET /orders/{id}` の `Handler` は空のままになる
- **AND** 両方の登録位置を列挙した警告 `ambiguous_route` が記録される

#### Scenario: 相対パスで記録する
- **WHEN** 任意のソースを解析して `Handler` を設定する
- **THEN** `Handler` のファイルパスはソースルートからの相対パスで、`/` や `..` で始まらない

### Requirement: 対応付け結果と警告の保存
システムは、抽出したルート、各ルートの対応付け結果、警告を、プロジェクトに紐付けて保存しなければならない（SHALL）。

- 対応付け結果: 対応するエンドポイント、対応付けの方法、パラメータ名の対応表
- 警告: 種別コード、説明、関連するソース位置またはエンドポイント
- OpenAPI にはあるが、どのルートとも対応付かないエンドポイント: 警告 `endpoint_without_handler` を記録する
- ソースにはあるが、どのエンドポイントとも対応付かないルート: 警告 `route_not_in_openapi` を記録する

ソースにしかないルートから、エンドポイントを新たに作ってはならない。警告があることを理由に調査を失敗させてはならない（MUST NOT）。

#### Scenario: OpenAPI にのみ存在するエンドポイント
- **WHEN** OpenAPI に `GET /reports` があり、対応するルートがソースにない
- **THEN** `GET /reports` の `Handler` は空のままになる
- **AND** 当該エンドポイントを指す警告 `endpoint_without_handler` が保存される

#### Scenario: ソースにのみ存在するルート
- **WHEN** ソースに `POST /internal/debug` のルートがあり、OpenAPI に対応するエンドポイントがない
- **THEN** 当該ルートの登録位置を含む警告 `route_not_in_openapi` が保存される
- **AND** 正規化モデルのエンドポイント一覧は増えない

### Requirement: ホットスポットの DataFlow 付与
システムは、Check が提供したクラス別ルールの検出結果ごとに DataFlow を生成し、正規化モデルに付与しなければならない（SHALL）。DataFlow は次の項目を持つ。

- 脆弱性クラス（ルールのクラスタグ）
- ルール ID
- シンク位置（file:line）
- 入力元（種別 `path`・`query`・`header`・`cookie`・`body`・`unknown`、名前、位置）
- 所属エンドポイント

所属エンドポイントは、シンク位置を含むハンドラ関数の範囲から決める。1つのハンドラが複数のエンドポイントに対応する場合は、エンドポイントごとに DataFlow を生成しなければならない。入力元がパスパラメータの場合は、パラメータ名の対応表を使って OpenAPI 側の名前に変換しなければならない。どのハンドラ関数の範囲にも含まれない検出結果は、所属エンドポイントを空にして保持し、警告 `dataflow_unattributed` を記録しなければならない。入力元を特定できない場合は種別を `unknown` とし、推測で埋めてはならない（MUST NOT）。

#### Scenario: パスパラメータから SQL 組み立てへの流れ
- **WHEN** echo のハンドラ内で `c.Param("id")` の値が文字列連結の SQL に渡り、クラス `injection_sqli` のテイントルールがこれを検出する。ルートは `GET /orders/:id`、OpenAPI のエンドポイントは `GET /orders/{orderId}` である
- **THEN** クラス `injection_sqli`、入力元の種別 `path`・名前 `orderId`、シンク位置が SQL 実行行、所属エンドポイント `GET /orders/{orderId}` の DataFlow が生成される

#### Scenario: クエリパラメータの入力元
- **WHEN** Express のハンドラ内で `req.query.q` がシンクに到達する検出結果がある
- **THEN** 入力元の種別 `query`、名前 `q` の DataFlow が生成される

#### Scenario: ハンドラ外の検出結果
- **WHEN** どのハンドラ関数の範囲にも含まれないヘルパー関数の中で検出結果が得られる
- **THEN** 所属エンドポイントが空の DataFlow が保持される
- **AND** 警告 `dataflow_unattributed` が記録される

#### Scenario: 入力元を特定できない検出結果
- **WHEN** 入力元の情報を持たないパターン型ルールが、ハンドラ内のシンクを検出する
- **THEN** 入力元の種別が `unknown`、名前が空の DataFlow が生成される

### Requirement: ルール提供型 Check の拡張点
システムは、Check が自身の脆弱性クラス向けの静的解析ルールを任意で提供できる拡張点を設けなければならない（SHALL）。エンジンは起動時に登録済み全 Check の提供ルールを検証し、次のいずれかに該当すれば、該当する Check とルール ID を示して起動を失敗させなければならない。

- ルールのクラスタグが、提供元 Check のクラスと一致しない
- ルール ID が、同梱ルールを含む全ルールの間で重複している
- ルールが、遠隔のルール集合、URL、ルール定義の外にあるファイルを参照している
- ルールが、対応していない言語または解析モードを指定している

静的解析では、同梱ルールと全提供ルールを1回の解析にまとめて実行しなければならない。ルールを提供しない Check も登録でき、その登録が他の Check に影響してはならない。

#### Scenario: クラスタグの不一致
- **WHEN** クラス `bola` の Check が、クラスタグ `injection_sqli` のルールを提供した状態でエンジンを起動する
- **THEN** 起動は失敗し、エラーには当該 Check のクラスとルール ID が含まれる

#### Scenario: ルール ID の重複
- **WHEN** 2つの Check が同じルール ID のルールを提供した状態でエンジンを起動する
- **THEN** 起動は失敗し、エラーには重複したルール ID が含まれる

#### Scenario: 遠隔参照を含むルール
- **WHEN** ルール集合のレジストリ参照や URL を含むルールが提供された状態でエンジンを起動する
- **THEN** 起動は失敗する

#### Scenario: 複数 Check のルールを1回で実行する
- **WHEN** クラス `bola` と `injection_sqli` の2つの Check がそれぞれルールを提供した状態で静的解析を実行する
- **THEN** 解析ツールの解析実行は1回だけ監査に記録される
- **AND** 両クラスの DataFlow が生成される

### Requirement: 静的解析結果の決定性
システムは、ソース、OpenAPI、ルール集合、解析ツールのバージョンが同じであれば、ルート、対応付け結果、`Handler`、DataFlow、警告を、内容も順序も同一に生成しなければならない（SHALL）。

#### Scenario: 同一入力での再解析
- **WHEN** 同じソースと OpenAPI に対して静的解析を2回実行する
- **THEN** 2回の結果（ルート、対応付け結果、`Handler`、DataFlow、警告）を直列化したものは、バイト単位で一致する
