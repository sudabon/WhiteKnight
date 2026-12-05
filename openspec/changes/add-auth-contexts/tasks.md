# Tasks

## 1. スキーマとモデル

- [ ] 1.1 #1 のマイグレーション基盤に `auth_contexts` のマイグレーション（タイムスタンプ版、up / down）を追加する。内容はテーブル、種別と `header_name` / `cookie_name` の整合 CHECK、削除列の整合 CHECK、`(project_id, lower(name)) WHERE deleted_at IS NULL` の部分ユニーク索引、`(project_id)` の索引である（design D2）。
  - 検証: testcontainers の PostgreSQL で `go test ./internal/authctx -run TestMigration_AuthContexts` を実行し、次を確認する。`bearer` に `header_name` を入れた行と `apikey` で `header_name` が NULL の行が拒否される。有効な `userA` があるとき `usera` の INSERT が一意制約違反になる。`userA` をソフト削除した後は `userA` を再度 INSERT できる。
- [ ] 1.2 `internal/authctx` に `Kind`、`Context`（非秘匿の項目）、`Secret` 型を定義する。`Secret` の `String` / `GoString` / `Format` / `MarshalJSON` / `LogValue` はすべて `****` を返す（design D3）。
  - 検証: `go test ./internal/authctx -run TestSecret_NeverFormatsPlaintext` で、`fmt` の `%s` `%v` `%+v` `%#v`、`json.Marshal`、slog の JSON ハンドラのどの出力にもマーカー文字列が現れないことを確認する。
- [ ] 1.3 登録・削除のトランザクションで、#1 の `Service.LockState(ctx, tx, id)` によりプロジェクト行をロックして状態を読む処理を用意する（design A5。`internal/project` には関数を追加しない）。
  - 検証: `go test ./internal/authctx -run TestLockState_` で次を確認する。存在しない ID で `ErrNotFound` が返る。ロックを保持している間、別の Tx の `Service.Transition` が待たされ、ロックを持つ Tx のコミット後に完了する。

## 2. 入力検証とプレースホルダ表示

- [ ] 2.1 要求本文を `map[string]json.RawMessage` として読み、誤りを打ち切らずにすべて集める解析器を実装する。対象は、許可キー（6 つ）、必須キー、種別に該当しないキー、型の誤り、未定義の種別、`login_flow`（`unsupported_auth_kind`）である。`secret` の誤りの理由は固定の文言にし、入力値や `encoding/json` のメッセージを含めない（design D3・D4）。
  - 検証: `go test ./internal/authctx -run 'TestParse_'` で次を確認する。`bearer` に `header_name` を付けると `details` に `header_name` が出る。未知キーが拒否される。`login_flow` で `unsupported_auth_kind` になる。`secret` に数値を入れたときの理由文字列に入力値が含まれない。
- [ ] 2.2 名前・資格情報の検証規則を実装する。名前の形式、予約名 `anonymous`（大文字小文字を区別しない）、種別ごとの `secret` の文字種と長さ（8〜4096）、CR / LF を含む制御文字の拒否、`cookie_name` と `header_name` の tchar 検査、`header_name` の禁止リストを扱う（spec「種別ごとの資格情報」「名前の規則と暗黙の anonymous」、design D5）。
  - 検証: `go test ./internal/authctx -run 'TestValidate_Name|TestValidate_Secret|TestValidate_HeaderName|TestValidate_CookieName'` の表駆動テストで次を確認する。`Anonymous`、`user A`、`1user` が拒否される。7 文字と 4097 文字の `secret` が拒否される。`tok-001\r\nX-Injected: 1` が拒否される。bearer の空白、cookie の `;`、apikey の先頭空白が拒否される。`Host` と `proxy-authorization` の `header_name` が拒否される。`wk-target-token-userA` が受理される。
- [ ] 2.3 `known_object_ids` の検証を実装する。キーは 32 個まで、キーの形式は `^[a-z][a-z0-9_]{0,63}$`、値は 1〜100 要素の文字列配列、各要素は 1〜128 文字で制御文字を含まず配列内で一意とする。誤りの項目パスは `known_object_ids.<key>[<index>]` とする。省略時は空オブジェクトにする。
  - 検証: `go test ./internal/authctx -run TestValidate_KnownObjectIDs` で次を確認する。`{"order":[2001]}` の誤りが `known_object_ids.order[0]` で報告される。`{"Orders":["1"]}`、33 キー、101 要素、要素の重複が拒否される。`{"order":["2001","2002"]}` の順序が保たれる。
- [ ] 2.4 `authctx.Preview(kind, name, headerName, cookieName)` と付与ヘッダ名の導出を実装する（design D5 の表）。
  - 検証: `go test ./internal/authctx -run TestPreview_` で次を確認する。bearer `userA` は `Authorization: Bearer {{auth:userA}}`、cookie（`sid`）は `Cookie: sid={{auth:userB}}`、apikey（`X-API-Key`）は `X-API-Key: {{auth:svc}}` になる。

## 3. リポジトリとサービス

- [ ] 3.1 リポジトリを実装する。暗号化した INSERT（AAD は `authctx:v1|<project_id>|<id>`）、有効な行を名前の昇順で読む一覧、ソフト削除、削除済みを含む全行の読み出しを持ち、いずれも DBTX を受け取る（design D2・D3）。
  - 検証: `go test ./internal/authctx -run 'TestRepo_SecretEncryptedAtRest|TestRepo_CiphertextSwapFailsDecrypt|TestRepo_ListActiveSorted'` で次を確認する。マーカー文字列が `auth_contexts` の生の列のどこにも現れない。`userA` の暗号文を `userB` の行へコピーすると復号に失敗する。一覧が削除済みを除いてバイト順に並ぶ。
- [ ] 3.2 `Service.Register` を design D4 の手順で実装する。手順は、Tx の開始、行ロックと状態の確認、解析結果の誤りの返却、件数上限（16）、名前の重複（`already_exists`）、資格情報の重複（`duplicate_credential`、定数時間比較）、INSERT、`RecordAuthContextChange`（`created`）、変更フックの呼び出し、コミットである。
  - 検証: `go test ./internal/authctx -run 'TestService_Register'` で次を確認する。`verifying` で `ErrInvalidState` になり行も監査も増えない。17 件目が拒否される。`usera` が `already_exists` になる。同じトークンの `userB` が `duplicate_credential` になる。成功時に `created` の監査が 1 件だけ記録され、その中に資格情報の値が無い。
- [ ] 3.3 `Service.Delete` を実装する。手順は、行ロックと状態の確認、`anonymous` の拒否、有効な行の検索（無ければ not found）、ソフト削除、`RecordAuthContextChange`（`deleted`）、変更フックの呼び出しである。
  - 検証: `go test ./internal/authctx -run 'TestService_Delete'` で次を確認する。`ghost` で not found になる。`anonymous` が拒否される。削除後に同名で再登録でき、一覧には新しい行だけが出る。`deleted` の監査に actor と名前が入る。
- [ ] 3.4 `ChangeHook` と `RegisterChangeHook` を実装し、変更と監査の後に同じ Tx の中で登録順に呼ぶ（design D7）。本 change ではフックを登録しない（#10 が登録する）。
  - 検証: `go test ./internal/authctx -run 'TestService_HookReceivesEventInTx|TestService_HookFailureRollsBack|TestService_AuditFailureRollsBack'` で次を確認する。テスト用フックが `awaiting_approval`・`deleted`・`userB` の通知を受け、渡された Tx で変更後の一覧を読める。フックがエラーを返すと、行も `auth_context_change` も残らない。失敗する Recorder でも同様に何も残らない。

## 4. HTTP API

- [ ] 4.1 `POST|GET /api/v1/projects/:id/auth-contexts` と `DELETE /api/v1/projects/:id/auth-contexts/:name` のハンドラを実装し、`RegisterRoutes` で登録する。本文を 64 KiB に制限し、`apierr` で 404 / 409 `invalid_state` / 409 `already_exists` / 422 `invalid_request` / 422 `unsupported_auth_kind` / 500 に写像する。応答の表現は spec「認証コンテキストの一覧取得」の項目に従う。
  - 検証: `server.New(deps)` で組んだアプリに対して `go test ./internal/authctx -run 'TestAPI_'` を実行し、spec の各シナリオを確認する。bearer・apikey・cookie の登録が 201 で、`secret` が `****`、`credential_preview` が期待どおりになる。一覧が `svc`、`userA` の順になる。`done` でも GET が 200 になる。未認証は 401、存在しないプロジェクトは 404、削除は 204、`ghost` の削除は 404 になる。
- [ ] 4.2 エラーの優先順位（404 → 409 → 422）と、状態遷移との直列化を確認するテストを追加する。
  - 検証: `go test ./internal/authctx -run 'TestAPI_ErrorPrecedence|TestAPI_ConcurrentRegisterAndTransition'` で次を確認する。`verifying` のプロジェクトに不正な本文を送ると 409 になる。`awaiting_approval` で登録と `Service.Transition(→verifying)` を並行に 50 回実行し、毎回「登録 201 が遷移より前に確定」か「登録が 409」のどちらかになる。
- [ ] 4.3 資格情報が応答・ログに出ないことを確認するテストを追加する。
  - 検証: slog の出力をバッファに向けて `go test ./internal/authctx -run TestAPI_NoSecretInResponsesOrLogs` を実行し、次を確認する。正常登録、長さ超過の 422、重複の 422、一覧、削除の各応答本文とログのどこにも、送信したマーカー文字列が現れない。

## 5. 秘密値の提供と計画向け情報

- [ ] 5.1 `Service.Secrets`（`mask.SecretSource` の実装）を実装する。削除済みを含む全行を復号して値を返し、1 件でも失敗したらエラーを返す（design D8）。
  - 検証: `go test ./internal/authctx -run 'TestSecrets_IncludesDeleted|TestSecrets_DecryptFailureReturnsError'` で次を確認する。削除した `userA` の値が含まれる。暗号文を改ざんするとエラーになり、空のスライスは返らない。
- [ ] 5.2 `cmd/server` の組み立て部で、`authctx.Service` を #3 のマスカーの `SecretSource` に注入し（`mask.NoSecrets` を置き換える）、ルートを登録する。
  - 検証: `go test ./cmd/server -run TestWiring_AuthContexts` で次を確認する。アプリが起動する。トークンなしの `GET /api/v1/projects/{id}/auth-contexts` が 401 になる。`go test ./internal/audit -run TestIntegration_AuditMasksRegisteredAuthSecret` で、`userA`（`tok-userA-001`）を登録してから本文に `tok-userA-001` を含む交信を記録すると、`GET /projects/{id}/audit` の本文で `****` に置き換わる。`userA` を削除した後に記録した交信でも同様に置き換わる。
- [ ] 5.3 `Service.PlanningInfo(ctx, q DBTX, projectID)` を実装する。有効な行を名前の昇順で読み、`checks.AuthContextInfo` と `Preview` を返し、復号はしない（design D8）。
  - 検証: `go test ./internal/authctx -run TestPlanningInfo_` で次を確認する。`userA`（`{"order":["1001"]}`）と `userB`（`{"order":["2001"]}`）が順に返り、`CredentialHeaders` が `["Authorization"]` になる。結果を JSON にしたものに両者のトークンが現れない。登録が無ければ空になる。同じ登録内容で 2 回呼んだ結果が `reflect.DeepEqual` で一致する。フックの Tx の中で呼ぶと、未コミットの変更が見える。

## 6. ハーネス

- [ ] 6.1 `Service.NewHarness(ctx, projectID, next)` と `Harness.Do` を design D6 の手順で実装する。手順は、`checks.AuthContextOf` による名前の取得、禁止ヘッダの検査、`anonymous` の素通し、`req.Clone` と `Header.Set` による付与、未知の名前の拒否である。構築時に復号に失敗したらエラーを返す。
  - 検証: `checks.NewRequest` で作った要求と記録用フェイク `next` で `go test ./internal/authctx -run 'TestHarness_'` を実行し、次を確認する。
    - `userA` で `Authorization: Bearer tok-userA-001`、cookie で `Cookie: sid=...`、apikey で `X-API-Key: ...` が付く。
    - `anonymous` では資格情報ヘッダが付かない。
    - 名前なし、`admin`（未登録）、削除済みの名前では `next` の呼び出しが 0 回でエラーになる。
    - `Cookie: sid=forged` を含む `anonymous` の要求では `next` の呼び出しが 0 回になる。
    - 本文の `{{auth:userA}}` がそのまま届く。
    - 呼び出し元の `req.Header` が変わらない。
    - 改ざんした暗号文では `NewHarness` がエラーになる。
- [ ] 6.2 ハーネスを #3 の Gate と #4 の `RunVerify` に繋いだ結合テストを追加する。
  - 検証: `httptest.Server`（127.0.0.1、`allowed_internal_cidrs: ["127.0.0.1/32"]`）を使い、`go test ./internal/authctx -run 'TestHarness_ThroughGate'` で次を確認する。
    - 受信側が `Authorization: Bearer tok-userA-001` を受け取る。
    - `http_exchange` の要求ヘッダが `****` で、イベントに `tok-userA-001` が無い。
    - `RunVerify` の Evidence に残る要求に `Authorization` が無い。
    - 未知の名前では、受信カウンタが 0 で、`scope_decision` が記録されない。

## 7. 仕上げ

- [ ] 7.1 lint と全テストを通す。
  - 検証: `make lint`（#3 の forbidigo / depguard を含む）と `go test -race ./...` がどちらも成功する。`internal/authctx` が `net/http` のクライアント（`http.Client` など）を使っていないことを lint の結果で確認する。
