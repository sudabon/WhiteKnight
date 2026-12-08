# Tasks

## 1. 共有ドメイン型（internal/model）

- [x] 1.1 `VulnClass` 型と定数 `bola`・`injection_sqli`、形式検証（`^[a-z][a-z0-9_]*$`）を実装する。検証: `go test ./internal/model -run 'TestVulnClass'` で、`bola`・`injection_sqli` が有効、`""`・`SQLi`・`bola-check` が無効、JSON 出力が `"bola"`・`"injection_sqli"` になることを確認する
- [x] 1.2 `Severity`（`info`/`low`/`medium`/`high`/`critical`、空は無効）と検証・JSON 入出力を実装する。検証: `go test ./internal/model -run 'TestSeverity'` で5値の往復と、空・未知値の拒否を確認する
- [x] 1.3 `SourceLocation`（相対・スラッシュ区切りのファイルパス、行≥1、任意の終了行）と `EndpointRef` を実装し、検証で空・絶対パス・`..` を含むパス・バックスラッシュ・行0を拒否する。検証: `go test ./internal/model -run 'TestSourceLocationValidate'` のテーブル（`/etc/passwd`、`../secret.go`、`a/../../b`、`src\h.go`、行0 を含む）が通る
- [x] 1.4 SPEC §7.1 の `CanonicalModel`（`Endpoints`・`AuthSchemes`・`Objects`・`DataFlows`・`Servers`）と構成型の器、`EndpointByID` 参照を実装する。検証: `go test ./internal/model -run 'TestCanonicalModelEndpointByID'` が通り、`go list -f '{{join .Imports "\n"}}' ./internal/model | grep -c 'sudabon/whiteknight/internal'` が `0` を出力する

## 2. Check 契約型（internal/checks）

- [x] 2.1 `Verdict`（ゼロ値 `inconclusive`）と JSON 入出力を実装する。検証: `go test ./internal/checks -run 'TestVerdict'` で3値の往復、`"maybe"` の読み込みエラー、ゼロ値が `"inconclusive"` と出力されることを確認する
- [x] 2.2 `Check`・`Sender`・`Candidate`（`Discriminator` と `RuleIDs` を含む）・`PlannedRequest`・`Evidence`・`HTTPExchange`・`VerifyResult`・`NotPlannableError`・`ErrNotPlanned`・`Limits`（既定: 計画200件・計画本文64 KiB・応答本文1 MiB）を定義する。検証: `go test ./internal/checks -run 'TestNotPlannableErrorAs|TestDefaultLimits'` で `errors.As` による計画不能の判別と既定値を確認し、`go vet ./internal/checks` が通る
- [x] 2.3 `TargetEnv`・`AuthContextInfo`（名前・資格情報ヘッダ名・既知IDヒントのみ）と、`anonymous` を常に利用可能とする参照関数を実装する。検証: `go test ./internal/checks -run 'TestTargetEnvAnonymous|TestTargetEnvFieldSet'` で、認証コンテキスト0件でも `anonymous` が解決されること、およびリフレクションで両型のフィールド集合が設計どおり（秘密値フィールドが無い）であることを確認する

## 3. Check レジストリと起動時構築

- [x] 3.1 `NewRegistry`（重複クラス・不正クラスをエラー、構築後不変、Destructive を登録時に保持）と `List`（クラス昇順）・`Get` を実装する。検証: `go test ./internal/checks -run 'TestRegistry'` で、`bola` 重複時のエラーに `bola` が含まれること、`injection_sqli`→`bola` 登録で一覧が `bola`,`injection_sqli` 順になること、未登録 `ssrf` の取得が `false` を返すこと、0件で成功することを確認する
- [x] 3.2 `internal/checks/builtin.All()`（本 change では空）を追加し、`cmd/server` の起動処理で `NewRegistry(builtin.All()...)` を呼んで失敗時はエラーをログに出して非ゼロ終了させる。検証: `go test ./cmd/server -run 'TestStartupRegistry'` で重複リストを注入すると起動関数がクラス名入りのエラーを返すこと、および `go build ./cmd/server` 後に起動したサーバの `/healthz` が 200 を返すことを確認する

## 4. Propose 実行器

- [x] 4.1 候補検証（クラス一致、エンドポイント存在、SourceRef 必須と形式、Rationale 非空白、暫定重大度）を実装する。検証: `go test ./internal/checks -run 'TestValidateCandidate'` のテーブルで spec「候補の必須項目検証」の各違反が理由付きで拒否され、妥当な候補が通ることを確認する
- [x] 4.2 候補IDの決定的導出（長さ前置連結の SHA-256 先頭16桁＋クラス接頭辞）、同一IDの統合、導出元が異なる同一IDの衝突エラー、ID 昇順ソートを実装する。検証: `go test ./internal/checks -run 'TestCandidateID|TestRunProposeDedup|TestRunProposeIDCollision'` で、同一入力で同一ID、discriminator `q`/`name` で別ID、重複2件が1件に統合されること、ID 導出関数を差し替えた衝突でエラーになることを確認する
- [x] 4.3 `RunPropose`（不正候補が1件でもあれば候補を返さずクラス入りエラー、パニック回収）を実装する。検証: `go test ./internal/checks -run 'TestRunPropose'` で不正候補混在時に戻り値が空かつエラーにクラス名が含まれること、パニックする Check でテストプロセスが落ちずにエラーが返ることを確認する

## 5. Plan 実行器と計画正規形

- [x] 5.1 計画リクエスト検証（認証コンテキスト、メソッド、同一オリジンと base パス配下、ユーザ情報・フラグメント禁止、禁止ヘッダと環境の資格情報ヘッダ、大小文字違いのヘッダ重複、CR/LF、予約列 `{{auth:`、本文上限、Note 非空白）を実装する。検証: `go test ./internal/checks -run 'TestValidatePlannedRequest'` のテーブルで spec「計画リクエストの妥当性検証」の各シナリオ（`https://evil.example.net/orders/1`、`Authorization: Bearer abc`、本文 `{{auth:admin}}`、未知の `admin`、`\r\nX-Injected: 1`）が拒否されることを確認する
- [x] 5.2 `CanonicalPlan`（形式バージョン `v:1`、URL 正規化、ヘッダ昇順、本文 base64、nil と空本文の同一視、順序保持）を実装する。検証: `go test ./internal/checks -run 'TestCanonicalPlan'` で `https://API.Example.com:443/orders/1` と `https://api.example.com/orders/1` の正規形一致、本文・認証コンテキスト名・順序の差で不一致、`testdata/canonical_plan.golden.json` とのバイト一致を確認する
- [x] 5.3 `RunPlan`（クラス不一致は Plan を呼ばず拒否、0件は理由「計画リクエストが0件」の計画不能、Check の計画不能はそのまま伝播、件数上限、1件でも不正なら全体拒否、パニック回収）を実装する。検証: `go test ./internal/checks -run 'TestRunPlan'` で201件の計画が件数上限で拒否されること、不正1件を含む計画で戻り値が空になること、計画不能の理由文字列を `errors.As` で取得できることを確認する

## 6. Verify 実行器（送信ガード・交信レコーダ・判定確定）

- [x] 6.1 `NewRequest`（`AuthCtx` をコンテキスト値に付与、`GetBody` 設定）と `AuthContextOf` を実装する。検証: `go test ./internal/checks -run 'TestNewRequest'` で下位 Sender 側から `userA` を取得できること、`GetBody` で本文を2回読めることを確認する
- [x] 6.2 計画ガード（キャンセル済みコンテキストの拒否、正規形による未使用エントリ照合、各エントリ1回、任意順序・部分送信の許容、`PlanIndexOf` 付与、不一致時は下位を呼ばず `ErrNotPlanned` と `OnReject` 通知）を実装する。検証: `go test -race ./internal/checks -run 'TestPlanGuard'` で、計画外 `GET /orders/2`・2回目の同一送信・組み立て後のヘッダ追加・`userA`→`userB` の取り違え・キャンセル後送信がいずれも下位呼び出し0回で拒否され、5件中2件の部分送信は成功することを確認する
- [x] 6.3 交信レコーダ（送信順の連番、下位へ渡す前のリクエスト複製、応答本文の上限切り詰めと Check への同一バイト列返却、エラー記録、所要時間、排他制御）を実装する。検証: `go test -race ./internal/checks -run 'TestRecorder'` で、3 MiB 応答の記録と Check の読み取りがともに先頭 1 MiB かつ切り詰めフラグ付きになること、下位で付与した `Authorization` が記録に含まれないこと、並行送信で連番が重複しないこと、`checks.BodyTruncated(resp)` が切り詰め時だけ true を返すことを確認する
- [x] 6.4 `RunVerify`（レコーダ→ガード→下位の連結、計画外試行時の強制 `inconclusive`、証拠なし・根拠空の `vulnerable` 降格、Evidence 交信の置き換え、Check エラー時も交信記録を返す、パニック回収、交信内容をログに出さない）を実装する。検証: `go test -race ./internal/checks -run 'TestRunVerify'` で spec「証拠なしに vulnerable と判定しない」「交信記録と Evidence の構成」「実行時の障害隔離とキャンセル」の各シナリオが通り、テスト中のログ出力に応答本文の目印文字列が現れないことを確認する

## 7. 契約テストキット（internal/checks/checktest）

- [x] 7.1 記録用フェイク Sender（`PlanIndexOf` で台本を引く、台本未定義は `ErrNoScript`、ソケットを開かない）を実装する。検証: `go test ./internal/checks/checktest -run 'TestFakeSender'` で台本未定義時に `ErrNoScript` が返ること、および計画 URL を `httptest.Server` に向けてもサーバの受信件数が0のままであることを確認する
- [x] 7.2 `TB`・`Suite`・`Run` を実装し、spec「Check 契約テストキット」の検査項目（クラス形式、Destructive 不変、Propose 決定性と妥当性、別インスタンス環境での Plan 反復決定性と妥当性、Propose/Plan 中の送信0件、計画済みのみ・各1回以内の送信、証拠規則、自動生成の全送信エラーシナリオで `vulnerable` を返さないこと、期待判定一致）を実装する。検証: `go test -race ./internal/checks/checktest -run 'TestKitPassesReferenceCheck'` で準拠した参照 Check が全項目合格することを確認する
- [x] 7.3 キットの不合格検出テストをフェイク TB で実装する（計画外送信、時刻依存の計画、送信なし `vulnerable`、SourceRef 欠落、Destructive 揺れ、期待判定不一致、全送信エラー時の `vulnerable`）。検証: `go test ./internal/checks/checktest -run 'TestKitDetects'` で各違反 Check に対しフェイク TB が不合格を記録し、メッセージに違反種別（例:「計画外送信」「正規形の不一致」「証拠規則違反」）が含まれることを確認する
- [x] 7.4 Check 実装者向けのパッケージドキュメントと実行例（`ExampleRun`）を追加する。検証: `go test ./internal/checks/checktest -run 'ExampleRun'` が通り、`go doc ./internal/checks/checktest` に Suite の組み立て手順が表示される

## 8. 品質ゲート

- [x] 8.1 変更範囲全体のテスト・静的検査を通す。検証: `go test -race ./internal/model/... ./internal/checks/... ./cmd/server/...` がすべて成功し、`golangci-lint run ./...` の指摘が0件で、CI（#1 の go test / lint ジョブ）が緑になる
- [x] 8.2 依存方向と送信経路を確認する。検証: `go list -deps ./internal/checks/... | grep 'sudabon/whiteknight/internal'` の出力が `internal/model` と `internal/checks` 配下のみであること、`grep -rnE 'http\.(Client|DefaultClient|DefaultTransport|Get\(|Post\(|Head\()' internal/model internal/checks` の該当が0件であることを確認する
