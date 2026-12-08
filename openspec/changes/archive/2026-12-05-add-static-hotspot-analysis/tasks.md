# Tasks

## 1. 基盤（設定・マイグレーション・CI・依存制約）

- [x] 1.1 #1 の設定機構に D10 の論理キーを既定値付きで追加し、0 以下の値と不正なバージョン文字列は起動時エラーにする。検証: `go test ./internal/config/... -run TestStaticAnalysisConfig`（既定値の読み込みと、範囲外の値でのエラーを確認する）が成功する
- [x] 1.2 D8 のテーブル（`investigation_models`・`static_analysis_runs`・`static_routes`・`investigation_warnings`・`candidates`）を追加する埋め込みマイグレーションを up/down で作成する。検証: testcontainers の PostgreSQL で up → down → up を実行する `TestMigrationsInvestigation` が成功し、各テーブルの存在と消去を確認する
- [x] 1.3 Semgrep の固定版の定義ファイル `build/semgrep/requirements.txt` と `Makefile` の `semgrep-version` ターゲットを作成する（design D12）。CI にこのファイルからの Semgrep の導入手順を追加し、`WK_REQUIRE_SEMGREP=1` を設定する。検証: `make semgrep-version` が `semgrep==` 行と同じ版を出力する。`pip install --dry-run --require-hashes -r build/semgrep/requirements.txt` が linux/amd64 と linux/arm64 のコンテナの両方で成功する。CI のログに `semgrep --version` が出力され、`make semgrep-version` と一致する。`TestSemgrepAvailable` が CI で成功し、ローカルで Semgrep が無い状態でこの環境変数を設定すると失敗する
- [x] 1.4 golangci-lint（depguard）で、`internal/investigation`・`internal/static`・`internal/tools/semgrep` から `internal/transport` を import することを禁止する。検証: `golangci-lint run ./...` が成功する。`go list -deps` の結果に `internal/transport` が含まれないことを確かめる `TestNoTransportDependency` が成功する

## 2. Semgrep 実行アダプタ（internal/tools/semgrep）

- [x] 2.1 D3 の起動引数と許可リスト方式の環境変数を組み立てる処理を実装する。検証: `go test ./internal/tools/semgrep -run 'TestBuildArgs|TestBuildEnv'` が成功する（ゴールデンで引数の順序、`--metrics=off`、`--disable-version-check`、ローカルの `--config` 2つだけであることを確認する。親プロセスに `HTTPS_PROXY`・`SEMGREP_APP_TOKEN` を設定しても、組み立てた環境に含まれないことも確認する）
- [x] 2.2 プロセスグループで起動し、時間上限・cancel・stdout 上限のときに SIGTERM、`WaitDelay` 後に SIGKILL を送る実行処理を実装する。stderr は末尾だけ保持する。検証: 偽 Semgrep（`TestHelperProcess`）を使った `TestRunTimeoutKillsProcessGroup`（孫プロセスも残らない）、`TestRunCancelStopsWithin5s`、`TestRunOutputLimit` が成功する
- [x] 2.3 `semgrep --version` の取得と最小バージョンの比較を実装する。バイナリが無い場合や古い場合は `static_analyzer_unavailable` の型付きエラーを返す。検証: `go test ./internal/tools/semgrep -run TestVersionCheck` が成功する（バイナリなし、古い版、適合する版の3ケース）
- [x] 2.4 JSON 出力（`results`、`errors`、`extra.metavars` のオフセット、`dataflow_trace`）の解析を実装する。終了コードが 0 以外の場合と、JSON を解釈できない場合は `static_analysis_failed` にする。検証: 固定版 Semgrep で記録した出力を使うゴールデンテスト `TestParseOutput` と、`TestFatalExitIsFailure` が成功する
- [x] 2.5 起動前と終了時に `audit-trail` へ `tool_invocation`（引数、版、ルールダイジェスト、終了コード、所要時間、時間上限超過、件数）を記録する。起動前の記録に失敗した場合は起動しない。検証: `TestAuditStartThenFinish`（記録の順序と項目）と `TestAuditFailurePreventsLaunch`（偽バイナリが作るマーカーファイルが存在しない）が成功する

## 3. 解析対象の選定とルール集約（internal/static）

- [x] 3.1 D4 のステージングコピー（対応拡張子の通常ファイルだけ、除外ディレクトリとファイル、サイズ上限での `file_too_large`、権限 0600）と、終了時の削除を実装する。検証: `go test ./internal/static -run TestStageSources` が成功する（`node_modules`・`vendor`・`tests`・`_test.go`・`.semgrepignore`・`.gitignore` がコピーされないこと、上限超過の警告、一時ディレクトリが消えることを確認する）
- [x] 3.2 `RuleFile`・`RuleProvider` の IF、メタデータ規約、起動時のルール検証（D5）を実装する。検証: テーブル駆動の `TestValidateRules` が成功する（クラスの不一致、同梱ルールとの ID 重複、裸の `p/default`、トップレベルの `include`、`fix` キー、未対応の言語、未対応の mode の各ケースで、エラーにクラスとルール ID が含まれることを確認する）
- [x] 3.3 ルールの集約（`metadata.whiteknight.rule_id` の注入、`builtin.yaml`・`checks.yaml` への書き出し、ダイジェストの算出）を実装する。検証: `TestAggregateRulesDeterministic` が成功する（同じ入力から同じファイル内容とダイジェストが得られる）
- [x] 3.4 ルールテスト用ヘルパー `internal/static/statictest`（`ValidateWithSemgrep`、`Run`）を実装する。検証: `go test ./internal/static/statictest` が成功する（サンプルのテイントルールが `testdata/sample` の流れを検出すること、不正なルールを `ValidateWithSemgrep` が拒否することを確認する）

## 4. ルート抽出・パス照合・ハンドラ解決

- [x] 4.1 5フレームワーク（net/http、echo、Express、FastAPI、Flask）向けの同梱ルール（`route`・`prefix`・`mount`・`funcdef`）を `internal/static/rules/` に作成し、埋め込む。検証: `TestBuiltinRulesValidate`（`semgrep --validate`）と `TestExtractRoutes/<framework>` が成功する。後者では `internal/static/testdata/routes/<framework>` を使い、グループ、APIRouter の prefix、Blueprint、`router.route()` のチェーン、Go 1.22 パターンを確認する
- [x] 4.2 オフセットを使った本文の取得、言語別の文字列リテラルのデコード、同一ファイル内のプレフィックスとマウントの解決（循環の検出を含む）、メソッドの決定を実装する。検証: `TestDecodeLiteral`、`TestResolvePrefixes`（入れ子のグループと循環）、`TestUnsupportedRoutePattern`（連結、f-string、正規表現、`*`、サブツリー、`:id?` のそれぞれで `unsupported_route_pattern` になる）が成功する
- [x] 4.3 パスの正規化と、エンドポイント照合（`servers` のベースパスとサーバ変数の既定値、メソッド優先、一意な後方一致、位置によるパラメータ名の対応表）を実装する。検証: テーブル駆動の `TestNormalizePath` と `TestMatchEndpoints` が成功する（spec の照合シナリオ6件をすべて含む）
- [x] 4.4 ハンドラ解決（同一ファイル → 同一ディレクトリ → 全体、セレクタ、Python は `def` 行、関数範囲の保持）と、`handler_unresolved`・`ambiguous_route` を実装する。検証: `TestResolveHandler` が成功する（spec のハンドラシナリオ4件と、相対パスが `/` や `..` で始まらないことを確認する）
- [x] 4.5 `endpoint_without_handler`・`route_not_in_openapi` の警告を生成する。ソースにしかないルートからエンドポイントは追加しない。検証: `TestMappingWarnings` が成功する（エンドポイント数が変わらないことも確認する）

## 5. DataFlow 生成と結果の保存

- [x] 5.1 D7 のフレームワーク別入力元分類表を実装する。検証: テーブル駆動の `TestClassifySource` が成功する（5フレームワークの各アクセサと、`r.FormValue`・分類できない式が `unknown` になることを確認する）
- [x] 5.2 DataFlow の生成（ハンドラ範囲での帰属、複数エンドポイントへの複製、パス名の変換、`dataflow_unattributed`、パターン型ルールの `$SOURCE`・`unknown`、決定的な ID と並び）を実装する。検証: `TestBuildDataFlows` が成功する（spec の DataFlow シナリオ4件を含む）
- [x] 5.3 `static.Analyze`（ステージング → ルール集約 → 実行 → 抽出 → 照合 → Handler 設定 → DataFlow 付与）を組み上げる。検証: 実 Semgrep と、テスト専用 RuleProvider（文字列連結 SQL のテイントルール）を使う `TestAnalyzeDataFlows` が成功する。echo の `c.Param("id")` から path の `orderId` への変換と、Express の `req.query.q` から query の `q` への分類を確認する
- [x] 5.4 静的解析結果と付与後のモデルを保存・読み出すリポジトリを実装する（1トランザクション、`investigating` であることを確認してから保存）。検証: testcontainers を使う `TestResultsRepository` が成功する（保存したものと読み出したものが一致すること、状態が `cancelled` なら何も保存されないことを確認する）

## 6. 静的解析の安全性・決定性の結合検証

- [x] 6.1 プロキシと資格情報を継承しないことを確認する。検証: 親の環境にローカルの待受ソケットを指す `HTTP(S)_PROXY` とトークンを設定して実 Semgrep で解析する `TestAnalyzeDoesNotUseEngineProxy` が成功し、接続数が 0 である
- [x] 6.2 ソース内のスクリプトを実行しないことを確認する。検証: マーカーファイルを作る `setup.py`・`package.json` の scripts・`Makefile`・`//go:generate` を含む fixture で `TestAnalyzeDoesNotExecuteSourceScripts` が成功し、マーカーファイルが存在しない
- [x] 6.3 無視設定ファイルの影響を受けないことを確認する。検証: `.semgrepignore`・`.gitignore` で脆弱なファイルを列挙した fixture で、`TestAnalyzeIgnoresIgnoreFiles` が同じ DataFlow を得る
- [x] 6.4 資源上限を確認する。検証: 時間上限1秒と大きな生成ソースによる `TestAnalyzeTimeout`（`static_analysis_timeout` になり、残存プロセスがない）と、構文エラーのファイルを含む `TestAnalyzeFileParseError`（`file_analysis_error` になり、他のファイルは正常に処理される）が成功する
- [x] 6.5 複数の RuleProvider を1回の実行で処理することを確認する。検証: `bola` と `injection_sqli` のテスト用 Provider を登録した `TestAnalyzeSingleScanMultipleProviders` が成功する（監査上の解析実行が1回で、両クラスの DataFlow が得られる）
- [x] 6.6 決定性を確認する。検証: 同じ入力で2回解析し、直列化した結果がバイト単位で一致する `TestAnalyzeDeterministic` が成功する
- [x] 6.7 #7 の fixture での対応付けを確認する。検証: `TestAnalyzeValidationTargets` が成功する。対象は `go-echo`・`node-express`・`python-fastapi`・`go-nethttp`・`python-flask` の vulnerable/fixed で、`GET /orders/{id}` と検索エンドポイントの `Handler` が期待するファイルの行に設定され、`ambiguous_route` と `handler_unresolved` が出ないことを確認する

## 7. 調査パイプライン（internal/investigation）

- [x] 7.1 候補の検証（クラスの一致、SourceRef の存在、ソースルート内の相対パス、Rationale、エンドポイントの存在）と、重複の統合（Rationale は出現順に連結、重大度は最大、ルール ID は和集合、#4 が導出した決定的 ID をそのまま使用し、discriminator が異なる候補は統合しない）を実装する。検証: `TestValidateCandidates` と `TestMergeCandidates` が成功する（spec の候補シナリオ7件を含む）
- [x] 7.2 候補と `candidate_rejected` 警告のリポジトリ（1トランザクション、状態の確認、クラス・エンドポイント・SourceRef の順での読み出し）を実装する。検証: testcontainers を使う `TestCandidateRepository` が成功する（並び順と、`cancelled` のときに保存しないことを確認する）
- [x] 7.3 `PostStep` の登録（名前が重複したら起動エラー）と、パイプライン本体を実装する。パイプラインは、段階の順序、Propose の `recover` と時間上限、型付きエラー、メッセージ中の絶対パスの置換を備える。検証: `TestPipelineStageOrder`（各段階の呼び出し順を記録して確認する）、`TestProposePanicIsCheckProposeFailed`、`TestPostStepFailure`、`TestDuplicatePostStepName`、`TestFailureMessageSanitized` が成功する
- [x] 7.4 失敗理由コードの対応付けを実装する。#6 の不正 OpenAPI エラーは `openapi_invalid`、それ以外の正規化エラーは `normalization_failed`、静的解析の各エラー、`internal_error` を扱う。検証: テーブル駆動の `TestFailureCodeMapping` が成功する
- [x] 7.5 cancel への対応（コンテキストの取り消しで Semgrep を停止し、以降の段階を開始せず、CAS に失敗したら何もしない）を実装する。検証: `TestCancelDuringStaticAnalysis`（偽 Semgrep が5秒以内に停止し、Propose が呼ばれず、状態が `cancelled` のまま）と `TestCancelDuringPostStep` が成功する
- [x] 7.6 `POST /projects/{id}/investigate` の echo ハンドラ（遷移とジョブ登録を同一トランザクションで行い、202、409 `invalid_state`、404 `not_found`、401 を返す）を実装する。検証: 実 DB と httptest を使う `TestInvestigateAPI` が成功する（2件同時の要求で 202 と 409 が1件ずつになりジョブが1件であること、`state_transition` が監査に記録されることを確認する）
- [x] 7.7 サーバの起動処理に、ルール検証・パイプライン・ルート登録を組み込む。検証: `go build ./cmd/server` が成功する。`TestServerStartupFailsOnInvalidRules`（不正なルールを提供する Check があると起動できない）と `TestServerRegistersInvestigateRoute` が成功する

## 8. 結合・受け入れ

- [x] 8.1 正常系を通しで確認する。検証: #7 の go-echo vulnerable を #2 経由で取り込んだプロジェクトで、DataFlow から候補を返すテスト用 Check と PostStep を登録して実行する `TestInvestigationEndToEnd` が成功する。`awaiting_approval` への遷移、候補の保存、保存モデルと Propose 入力の一致、監査上の `tool_invocation` の起動→終了の順序を確認する
- [x] 8.2 候補が0件の場合と LLM 無効の場合を確認する。検証: `TestInvestigationNoCandidates`（`awaiting_approval` になり候補が0件）と `TestInvestigationLLMDisabled`（完了し、LLM 使用記録が増えない）が成功する
- [x] 8.3 能動送信をしないことを確認する。検証: `start_url` と `allowed_api_domains` にローカルの観測用 HTTP サーバを指定した `TestInvestigationSendsNothing` が成功する（受信0件、当該プロジェクトの `http_exchange` 監査が0件）
- [x] 8.4 失敗系を確認する。検証: `TestInvestigationFailureReasons` が成功する。不正な OpenAPI で `GET /projects/{id}` の失敗理由が `openapi_invalid` になること、静的解析の時間上限超過で `static_analysis_timeout` になること、致命的な終了の後にルート・DataFlow・警告が保存されないことを確認する
- [x] 8.5 全体の回帰確認を行う。検証: `WK_REQUIRE_SEMGREP=1 go test ./...`、`golangci-lint run ./...`、`openspec validate add-static-hotspot-analysis --strict` がすべて成功する
