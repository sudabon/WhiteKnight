# Tasks

## 1. パッケージと設定

- [x] 1.1 `internal/checks/sqli` を作り、`Class()`→`injection_sqli`・`Destructive()`→`false` を返す Check 骨格と `sqli.New(cfg)` を実装する。検証: `go test ./internal/checks/sqli -run TestCheckIdentity` が成功し、Class と Destructive の値を確認する
- [x] 1.2 設定（`sqli_time_delay_seconds` 既定3・範囲1〜10、`sqli_timing_rounds`/`sqli_boolean_rounds` 既定3・範囲2〜5、`sqli_dialects` 既定 postgresql,mysql・空不可）を #1 の規約（`WK_SQLI_*` 環境変数）で読み込む処理を `internal/config` に足し、`sqli.New(cfg)` が構築時に範囲検証してエラーを返す。検証: `TestConfigValidation` が、遅延秒11・反復1・空方言の各ケースで設定名を含むエラーを確認する
- [x] 1.3 `internal/checks/builtin.All` を SQLi 設定を受け取り構築エラーを返す形に変えて SQLi Check を追記し、`cmd/server` の `bootApp` はレジストリ構築の前に SQLi 設定を読み込んで渡す（既存の呼び出し元も更新する）。検証: レジストリ構築後の一覧にクラス `injection_sqli` が1件だけ現れる `TestBuiltinRegistersSQLi` と、遅延秒11を設定した `bootApp` が設定名と許容範囲を示して起動に失敗する起動テストが成功する

## 2. 静的解析ルール

- [x] 2.1 `internal/checks/sqli/rules/*.yaml` に、Go(database/sql・GORM)・Node(pg・mysql2・Sequelize)・Python(DB-API・SQLAlchemy text()) の SQL 文字列組み立てシンクを検出する taint ルールを書き、`embed` する。クラスタグ `metadata.whiteknight.class: injection_sqli` を付け、バインド/定数/整数変換を `pattern-not` で除外する。検証: `TestStaticRulesValidate`（`statictest.ValidateWithSemgrep`）が全ルールの妥当性を確認する
- [x] 2.2 `RuleProvider`（`StaticRules() []RuleFile`）を実装する。検証: `TestStaticRulesProvided` が、返るルール数とクラスタグ一致を確認する
- [x] 2.3 ルール単体の検出/非検出を小 fixture で確認する。検証: `statictest.Run` を使う `TestRulesDetectAndIgnore` が、文字列連結 SQL を検出し、プレースホルダ・整数変換・定数 SQL を非検出にすることを確認する

## 3. 検証用 fixture との正解一致（#7）

- [x] 3.1 #7 の5言語10変種に対しルールを適用し、`manifest.yaml` の `injection_sqli` 期待所見（シンク file・anchor、vulnerable のみ）とクラス単位で突き合わせるルールテストを書く。検証: `TestRulesMatchManifest` が、vulnerable でシンク位置に1件検出・fixed で0件・認証処理と注文取得で非検出を確認する（ルール ID に依存しない）

## 4. Propose（候補提案）

- [x] 4.1 静的解析後の `CanonicalModel` の `injection_sqli` DataFlow から、エンドポイント×パラメータ単位の候補を作る。discriminator `<種別>:<名前>`、SourceRef＝シンク位置、Rationale にルール ID・入力元・位置、暫定重大度 `high`。検証: go-echo vulnerable モデルで `GET /products/search`・`query:category` の候補が1件出る `TestProposeFromDataFlow` が成功する
- [x] 4.2 入力元 `unknown`・名前不一致の DataFlow を path/query/header/cookie の各パラメータへ展開し、所属エンドポイントが空の DataFlow から候補を作らない。検証: `TestProposeExpandUnknownSource` と `TestProposeSkipsUnattributed` が成功する
- [x] 4.3 fixed 変種モデルと同一入力での決定性を確認する。検証: `TestProposeFixedEmpty`（fixed で0件）と `TestProposeDeterministic`（2回の候補 ID・順序が一致）が成功する

## 5. ペイロード雛形と安全規則

- [x] 5.1 真偽（恒真・恒偽、文字列/数値文脈）と時間差（PostgreSQL `pg_sleep`・MySQL `SLEEP` の相関なしサブクエリ）の固定雛形テーブルを実装する。検証: `TestPayloadTemplates` が、文脈・方言・遅延秒ごとに期待する注入文字列が生成されることを確認する
- [x] 5.2 許可字句方式のペイロード検証器を実装する（許可字句以外・`;`・コメント・DML/DDL/DCL・`UNION`/`INTO`/`OR`・テーブル/カタログ名・遅延関数濫用・時間差以外の遅延を拒否）。検証: `TestPayloadValidatorRejects` が各禁止サンプルを違反種別付きで拒否する
- [x] 5.3 全雛形の網羅検証を行う。検証: `TestAllTemplatesPassValidator` が、全雛形×両文脈×両方言×遅延1〜10秒のすべてで注入値が許可字句検証を通過することを確認する

## 6. Plan（検証計画）

- [x] 6.1 計画対象の絞り込みと計画不能を実装する（GET の query/path スカラーのみ、GET 以外・header/cookie/body・配列/オブジェクト・認証必須で非匿名コンテキスト無し・対象以外の必須パラメータに cookie 位置のものがある場合は `NotPlannableError`）。検証: `TestPlanNotPlannable` が各理由で計画不能を返すことを確認する
- [x] 6.2 基準値の決定（例示値→安全でなければ型別既定値 `1`）、対象以外の必須パラメータの値（例示値、無ければ型別既定値。任意パラメータは含めない）、認証コンテキスト選択（認証必須なら非匿名名前昇順先頭、不要なら anonymous）を実装する。検証: `TestPlanBaseValue`（対象以外の必須パラメータの値と任意パラメータの除外を含む）と `TestPlanAuthContext` が成功する
- [x] 6.3 真偽段階→時間差段階の全要求を固定順で生成し、各要求に雛形から組んだ値・`AuthCtx` 名・Note（段階/ラウンド/役割/文脈/方言/遅延秒）を設定する。計画前に 5.2 の検証器で全要求を検査し、違反があれば計画全体を計画不能にする。検証: `TestPlanStructure` が、文字列 example `books` の既定設定で計18件（真偽9・時間差9）とベースライン値 `books` を確認し、整数 example で数値文脈が加わることを確認する
- [x] 6.4 方言設定の反映と計画の決定性を確認する。検証: `TestPlanDialectSubset`（postgresql のみ設定で MySQL 要求が出ない）と、`CanonicalPlan` のバイト一致を反復で確認する `TestPlanCanonicalStable` が成功する

## 7. Verify（動的検証とオラクル）

- [x] 7.1 計画順の逐次送信（並行なし）と `NewRequest` での組み立てを実装する。再試行の無効化は #11 の送信チェーン（`verify.Observer`）が担うため Check では行わず、`internal/transport` を import しない。検証: `checktest` のフェイク Sender を使う `TestVerifySequential` が、1エントリ1送信・計画順・計画一致を確認する
- [x] 7.2 真偽オラクル（同等性＝ステータス一致かつ本文バイト一致または JSON 等価、ラウンド整合）を #11 の `oracle` 基盤で適用し、陽性で時間差段階を送らず早期確定する。検証: `TestBooleanOracle` が、陽性・陰性・不安定ベースライン判定不能・早期確定を台本応答で確認する
- [x] 7.3 時間差オラクル（`oracle.Measure` 経由の計測時間取得、`M−m≥0.5D` 判定不能、陽性 `≥M+0.8D`、陰性 `<M+0.5D`、揺れは判定不能、計測不能は代用しない）を適用する。`TimingRule.MinSamples` には時間差反復回数を与える。検証: `TestTimingOracle` が、一貫遅延で陽性・無遅延で陰性・一部反復のみ遅延で判定不能・計測不能で判定不能・時間差反復2回の設定でも陽性/陰性が付くことを確認する
- [x] 7.4 判定確定（陽性→vulnerable、全陰性かつ全送信応答→not_vulnerable、他→inconclusive）と Reasoning（オラクル種別・文脈・方言・比較結果・計測統計、本文と資格情報を含めない）を実装する。検証: `TestVerdictAndReasoning` が、時間差のみ陽性→vulnerable・応答欠落→inconclusive・Reasoning に本文文字列を含めないことを確認する
- [x] 7.5 契約テストキットに合格する。検証: `checktest.Run` を使う `TestSQLiCheckContract` が、計画決定性・計画一致・証拠規則・期待判定（真偽陽性/時間差陽性/陰性/判定不能の各台本）で合格する。時間差の台本はフェイク Sender の `Handle` から `oracle.ReportTiming` で計測時間を返す（キットの送信経路には `verify.Observer` が無いため）

## 8. 統合テスト（#7 実行可能3言語）

- [x] 8.1 loopback Compose の go-echo/node-express/python-fastapi に対し、`manifest.yaml` の `injection_sqli` 期待所見を対象に計画→検証する統合テストを書く。送信は #3 の Scope Gate 経由で検証用ネットワーク限定（`allowed_internal_cidrs` をテスト側で設定）。送信チェーンは本番と同じ `verify.Observer`→認証ハーネス→Scope Gate とする（再試行無効化と計測時間の受け渡しに必要）。検証: `TestSQLiIntegration` が vulnerable→`vulnerable`（応答受信交信が証拠に1件以上）・fixed→`not_vulnerable` を3言語で確認する
- [x] 8.2 検証後のデータ不変を確認する。検証: 統合テスト末尾で、マニフェストの各ユーザーが所有注文を取得し検証前と同一本文であることを確認する `TestSQLiNoDataChange` が成功する

## 9. 仕上げ

- [x] 9.1 `internal/checks/sqli` が `internal/transport`・`internal/llm`・`internal/checks/builtin` に依存しないことを、BOLA と同じ `go list` ベースの `TestImportDirection` で固定する（`.golangci.yml` の depguard は `internal/checks` を対象にしていないため lint では検出できない）。あわせて `go test ./internal/checks/sqli/...` の全通過を確認する。検証: `TestImportDirection`、`golangci-lint run ./internal/checks/sqli/...`、当該パッケージのテストがいずれも成功する
- [x] 9.2 `openspec validate "add-sqli-check" --strict` が通ることを確認する。検証: コマンドがエラーなく終了する
