# Tasks

## 1. リポジトリ基盤

- [x] 1.1 `go.mod` を作る（module `github.com/sudabon/whiteknight`、`go 1.25` 以上）。design D1 のパッケージ構成で空のパッケージと `cmd/server/main.go` を置く。検証: `go build ./...` と `go vet ./...` がともに終了コード 0 になる。
- [x] 1.2 `Makefile` に `build` / `test` / `lint` / `run` の 4 ターゲットを作る。`test` は `go test -race ./...` を実行する。検証: `make build` で `bin/server` ができ、`make test` が成功する。
- [x] 1.3 golangci-lint v2 の設定ファイル `.golangci.yml` を作る（design D12 の linter とフォーマッタ）。検証: `golangci-lint config verify` と `golangci-lint run ./...` がともに終了コード 0 になる。
- [x] 1.4 CI のワークフロー `.github/workflows/ci.yml` を作る。実行内容は `go mod tidy -diff`、`go build ./...`、golangci-lint、`go test -race ./...` とする。検証: `actionlint .github/workflows/ci.yml` がエラーを出さず、PR 上で全ジョブが成功する。

## 2. 設定とログ

- [x] 2.1 `internal/config` に環境変数（design D2 の表）の読み込みと検証を実装する。必須項目がない場合、KEK が 32 バイトでない場合、`WK_ACTIVE_KEK_ID` が `WK_KEKS` にない場合はエラーにする。`String()` は秘密を伏せる。検証: `go test ./internal/config/ -run 'TestLoad_|TestConfigString_RedactsSecrets'` が通る（既定値の適用・必須項目の欠落・鍵の不正・秘密を伏せることの各ケースを含む）。
- [x] 2.2 オペレータ設定ファイル（YAML）の読み込みと検証を実装する。拒否するのは、ID の形式不正、ID の重複、予約値 `system`、64 桁の 16 進でないハッシュ、ハッシュの重複、0 人の場合である。検証: `go test ./internal/config/ -run TestLoadOperators_` が通る。各エラーメッセージに、設定されたハッシュ値や値そのものが含まれないことも同じテストで確かめる。
- [x] 2.3 `log/slog` の JSON ハンドラによるロガー初期化を実装する（`WK_LOG_LEVEL` を反映する）。検証: `go test ./internal/server/ -run TestLogger_JSONLevel` で、`debug` 設定時だけ debug ログが出ることを確かめる。

## 3. DB とマイグレーション

- [x] 3.1 テスト用の DB ヘルパを作る。パッケージごとに testcontainers-go の `postgres:16-alpine` を起動し、テストごとにマイグレーション済みのテンプレート DB を複製する。`WK_TEST_DATABASE_URL` があれば、その DB を使う。検証: `go test ./internal/db/ -run TestHelper_IsolatedDatabases` が、Docker 環境と `WK_TEST_DATABASE_URL` 指定の両方で通る。
- [x] 3.2 `internal/db` に pgxpool の初期化と `WithTx` / `OnRollback` / `AfterCommit` を実装する。検証: `go test ./internal/db/ -run 'TestWithTx_'` が通る。確かめる点は次の 2 つ。
  - ロールバック時は補償処理だけが走り、AfterCommit は走らない。
  - コミット時は AfterCommit だけが走る。
- [x] 3.3 goose v3 の Provider API で、埋め込みマイグレーションを起動時に適用する処理を実装する。タイムスタンプ版、順不同適用の許可、セッションロックを使う。検証: `go test ./internal/db/ -run 'TestMigrate_'` が通る。確かめる点は次の 3 つ。
  - 2 回続けて適用しても差分が出ない。
  - 後から追加した古い版番号のファイルも適用される。
  - 同時に 2 回適用してもエラーにならない。

## 4. 暗号化ユーティリティ

- [x] 4.1 `internal/crypto` に、`KeyProvider`（`WK_KEKS` / `WK_ACTIVE_KEK_ID` から作る）と、`Envelope.Seal` / `Envelope.Open` を実装する（design D9 の形式）。検証: `go test ./internal/crypto/ -run TestEnvelope_` が通る。確かめるケースは次のとおり。
  - `RoundTrip`: 暗号化して復号すると元に戻る。
  - `TamperDetected`: ヘッダ・包んだ DEK・本文のどこを 1 ビット反転しても、復号が失敗する。
  - `AADMismatch`: AAD が異なると復号が失敗する。
  - `UnknownKeyID`: 未知の keyID は復号が失敗する。
  - `RotationDecryptsOldKey`: active を切り替えた後も、旧鍵の暗号文を復号できる。
  - `NonceUnique`: 同じ平文を暗号化しても、結果が毎回異なる。

## 5. BlobStore

- [x] 5.1 `internal/blob` に `Store` インタフェース、`Info`、キー検証（design D10 の規則）を実装する。検証: 表駆動の `go test ./internal/blob/ -run TestValidateKey` が通る。`../x`、`/abs`、`a//b`、大文字を含むキー、513 文字のキーを拒否し、`projects/<uuid>/source.zip` を受理することを確かめる。
- [x] 5.2 `os.Root` を使ったローカル FS 実装を作る。一時ファイルへの書き込み、`fsync`、`rename` による原子的な書き込み、権限 0600 / 0700、上書き禁止（`ErrExists`）、書き込み中の SHA-256 計算を行う。検証: `go test ./internal/blob/ -run TestLocalFS_` が通る。確かめるケースは次のとおり。
  - `PutOpenStat`: 書いた内容を読み出せ、サイズと SHA-256 が正しい。
  - `NoOverwrite`: 既存のキーへの `Put` は `ErrExists` になる。
  - `Permissions`: ファイルとディレクトリの権限が設定どおりで、実行ビットがない。
  - `SymlinkEscapeRejected`: ルート内に置いた、ルート外を指すシンボリックリンクを経由した読み出しは失敗する。
  - `PartialWriteNotVisible`: 読み込み元が途中でエラーになった場合、キーが存在しない。

## 6. HTTP サーバ基盤

- [x] 6.1 `internal/apierr` と、echo のカスタム `HTTPErrorHandler` を実装する。対応付けは、404 → `not_found`、405 → `method_not_allowed`、それ以外の未知のエラー → 500 `internal_error`、422 → `details` 付き、とする。検証: `go test ./internal/server/ -run TestErrorHandler_` が通る。500 応答の本文に、元のエラー文字列・SQL・ファイルパスが含まれないことも確かめる。
- [x] 6.2 `server.New(deps)` でアプリを組み立てる。ミドルウェアは RequestID、Recover、要求ログとする。要求ログには、メソッド、パス（クエリなし）、状態コード、所要時間、request_id、operator_id だけを出す。検証: `go test ./internal/server/ -run 'TestRecover_NoStackInResponse|TestRequestLog_'` が通る。パニックを起こすテスト用ルートが汎用の 500 を返すこと、クエリやヘッダに入れた目印の文字列がログバッファに現れないことを確かめる。
- [x] 6.3 `GET /healthz` を実装する（DB に ping する。応答は `{"status":"ok"}` / 503 `{"status":"unavailable"}`）。検証: `go test ./internal/server/ -run 'TestHealthz_'` が通る。DB 停止時（プールを閉じる）の本文が `{"status":"unavailable"}` と完全に一致することを確かめる。

## 7. オペレータ認証

- [x] 7.1 `internal/auth` に、トークン照合を実装する。照合では SHA-256 を計算し、全エントリと `subtle.ConstantTimeCompare` で比較して、途中で打ち切らない。32 文字未満は拒否する。あわせて `WithOperator` / `OperatorID` を実装する。検証: `go test ./internal/auth/ -run 'TestVerify_'` が通る（一致、未登録、31 文字のトークン（ハッシュは登録済み）の拒否）。gosec が警告を出さないことも確かめる。
- [x] 7.2 echo の `Pre` ミドルウェアで `/api/v1` の認証を実装する。
  - `Bearer` は大文字小文字を区別しない。
  - 失敗時はどの理由でも同じ 401 応答（`WWW-Authenticate: Bearer` 付き）を返す。
  - クエリと Cookie のトークンは無視する。

  検証: `go test ./internal/server/ -run 'TestAuth_'` が通る。確かめる点は次のとおり。
  - ヘッダなし・Basic・未登録・空トークンの応答が、状態コード・ヘッダ・本文の各点で互いに一致する。
  - `?access_token=` だけでは 401 になる。
  - 未認証で次の要求をすると、いずれも 401 になり、DB に行が増えない。
    - 未定義のルート
    - 存在しない ID への `GET /projects/{id}`
    - 不正な `POST /projects`
- [x] 7.3 `server gen-operator-token --id <id>` サブコマンドを実装する。検証: `go test ./cmd/server/ -run TestGenOperatorToken` が通る。確かめる点は次の 3 つ。
  - 出力トークンが 43 文字以上の base64url である。
  - 出力ハッシュがトークンの SHA-256 と一致する。
  - 出力したスニペットで構成したサーバに、生成したトークンで認証できる。
- [x] 7.4 トークンが外に出ないことを検証するテスト `TestAuth_TokenNeverLogged` を追加する。有効・無効のトークンで要求したとき、ログバッファと応答の全体にトークン文字列が出現しないことを確かめる。検証: `go test ./internal/server/ -run TestAuth_TokenNeverLogged` が通る。

## 8. プロジェクト設定の検証

- [x] 8.1 `metadata` の読み取りを実装する。まず `map[string]json.RawMessage` として読み、未知のキー・JSON でない・オブジェクトでない・64 KiB 超を検出し、誤りをすべて集める。検証: `go test ./internal/project/ -run TestParseMetadata_` が通る。`allowed_domains` を未知の項目として報告すること、`name` の欠落と `max_concurrency` の範囲外が同時に 2 件報告されることを確かめる。
- [x] 8.2 allowlist の解析を実装する。`HostPattern`（Exact / Suffix / IP）、正規化（小文字化、末尾のドット除去、重複除去）、公開サフィックスの判定を含む。検証: 表駆動の `go test ./internal/project/ -run TestParseHostPattern` が通る。spec の受理例と拒否例をすべて含める。
  - 拒否例: `https://…`、`:8443`、`*`、`*.com`、`*.co.jp`、`api.*.example.com`、`*api.example.com`、ゾーン付き IPv6、64 文字のラベル、254 文字の名前、非 ASCII
  - 受理例: `xn--` の名前、IPv4、IPv6
  - その他: 要素数が 0 件と 101 件の場合を拒否する
- [x] 8.3 `allowed_internal_cidrs` の検証を実装する（ホスト部のゼロ化、重複除去、`/0` の拒否、プレフィックス長なしの拒否、33 件以上の拒否）。検証: `go test ./internal/project/ -run TestParseInternalCIDRs` が通る。
- [x] 8.4 `name`・`start_url`・数値 3 項目の検証と既定値の適用を実装する。検証: `go test ./internal/project/ -run 'TestValidateName|TestValidateStartURL|TestNumericSettings'` が通る。確かめる点は次の 3 つ。
  - `start_url` について、`ftp:`、`javascript:`、userinfo 付き、2049 文字、ホストなしを拒否する。userinfo 付きの場合は、誤りのメッセージにパスワードが含まれない。
  - 数値の境界値（0.1 / 50 / 1 / 16 / 1 / 300）を受理し、その外側を拒否する。
  - `2.5` と文字列型を拒否する。

## 9. 状態機械と永続化

- [x] 9.1 `projects` と `project_state_transitions` のマイグレーションを作る（design D6 の列、CHECK 制約、索引）。検証: `go test ./internal/project/ -run TestSchema_` が通る。`state='failed'` で `failure_code` が NULL の行と、未定義の状態値の行が、それぞれ挿入時に制約違反になることを確かめる。
- [x] 9.2 `State` の定数と遷移表を実装する。検証: `go test ./internal/project/ -run TestTransitionTable` が通る。8×8 の全組み合わせについて、spec の表と許可・拒否が一致することを網羅的に確かめる。
- [x] 9.3 リポジトリを実装する（挿入、取得、`(created_at, id)` のキーセットによる一覧、カーソルの符号化と復号）。検証: `go test ./internal/project/ -run 'TestRepo_List'` が通る。3 件のデータで `limit=2` の 2 ページを辿れること、状態で絞り込めること、改ざんしたカーソルがエラーになることを確かめる。
- [x] 9.4 `Service.Transition` を実装する（`FOR UPDATE`、`From` と遷移表の検査、履歴の挿入、`TransitionHook` を同じトランザクションで呼ぶ）。`failed` への遷移では理由コードを必須とし、メッセージを 1000 文字で切り詰める。検証: `go test ./internal/project/ -run 'TestTransition_'` が通る。確かめる点は次のとおり。
  - 許可された遷移が成立する。
  - 拒否時に `ErrInvalidState` が現在の状態を含む。
  - 終端状態からの遷移を拒否する。
  - フックがエラーを返すと、状態と履歴が変わらない。
  - 10 ゴルーチンが同時に取り消しを要求しても、成功は 1 件で、履歴も 1 件になる。
  - 1001 文字のメッセージが切り詰められる。
- [x] 9.5 `Service.TransitionTx`（呼び出し元トランザクションで遷移）を実装し、`Transition` をその上に載せる。検証: `go test ./internal/project/ -run TestTransitionTx_` が通る。呼び出し側がロールバックすると状態・履歴・同じ Tx で投入したジョブがいずれも残らないことを確かめる。
- [x] 9.6 `Service.LockState` を実装する（呼び出し側トランザクションで `FOR UPDATE` し現在の状態を返す）。検証: `go test ./internal/project/ -run TestLockState_` が通る。存在しない ID で `ErrNotFound` を返すこと、ロック保持中に並行する `Transition` がコミットまで待たされることを確かめる。

## 10. 非同期ジョブ基盤

- [x] 10.1 `jobs` テーブルのマイグレーションを作る（status の CHECK 制約と、有効なジョブに対する部分ユニーク索引）。検証: `go test ./internal/jobs/ -run TestJobs_OneActivePerProject` が通る。同じプロジェクトに 2 件目の queued を投入するとエラーになることを確かめる。
- [x] 10.2 `Register` / `Enqueue`（呼び出し側のトランザクション）と Runner を実装する。Runner は `FOR UPDATE SKIP LOCKED` でジョブを取得し、コミット後の通知と 1 秒ごとのポーリングで動く。検証: `go test ./internal/jobs/ -run 'TestRunner_RunsEnqueuedJob|TestRunner_EnqueueRolledBackNotRun'` が通る。ロールバックしたトランザクションで投入したジョブが実行されないことも確かめる。
- [x] 10.3 結果の扱いを実装する。`nil` → `succeeded`、`jobs.Failure` → プロジェクトをその理由で `failed`（actor `system`）、その他のエラーとパニック → `internal_error`。検証: `go test ./internal/jobs/ -run 'TestRunner_FailureTransitionsProject|TestRunner_PanicInternalError'` が通る。`failure.message` にスタックトレースや元のエラー文字列が含まれないことも確かめる。
- [x] 10.4 取り消しを実装する。`CancelProject` で context を取り消す。終端状態のプロジェクトの queued ジョブは実行しない。取り消し後に失敗しても、状態は変えない。検証: `go test ./internal/jobs/ -run 'TestRunner_Cancel'` が通る。確かめる点は次の 3 つ。
  - 止めたままの Handler が `ctx.Done()` を受け取る。
  - 取り消し済みのプロジェクトの queued ジョブが実行されない。
  - Handler が取り消し後に `jobs.Failure` を返しても、`state` が `cancelled` のままである。
- [x] 10.5 起動時の回復とグレースフル停止を実装する（design D8）。検証: `go test ./internal/jobs/ -run 'TestRecover_|TestShutdown_'` が通る。確かめる点は次の 3 つ。
  - queued / running のジョブが `interrupted` になり、プロジェクトは `failed` / `interrupted`（actor `system`）になる。
  - Handler が再実行されない。
  - `created` と `awaiting_approval` のプロジェクトが変化しない。停止時には、ジョブが `running` のまま残る。

## 11. プロジェクト API

- [x] 11.1 `POST /projects` を実装する（design D5）。手順は、`Intake.Receive`、メタデータの検証（誤りなら `Discard`）、`Intake.Prepare`、トランザクション内での作成・最初の遷移・`TransitionHook`・`Staged.Commit`、コミット後の `Finalize`（失敗時は `Abort`）の順とし、`metadata` だけを読む既定の `Intake` 実装も用意する。201、`Location`、`created_by` を返す。検証: `go test ./internal/project/ -run TestCreateProject_` が通る。確かめるケースは次のとおり。
  - `Success`: 既定値、`created_by`、`transitions` が正しい。
  - `UnknownKey`: 未知のキーを 422 で拒否する。
  - `NoMetadata`: `metadata` パートがないと 422 になる。
  - `NotMultipart`: multipart でないと 422 になる。
  - `HookFailureLeavesNothing`: テスト用のフックが `apierr` 422 を返すと、その応答がそのまま返り、プロジェクトと遷移の行が 0 件で、補償処理が呼ばれる。
  - `TempFilesRemoved`: 一時ディレクトリに残骸が残らない。
- [x] 11.2 `GET /projects/{id}` を実装する（spec の全項目と `transitions`、未知の ID と形式不正の ID には 404）。検証: `go test ./internal/project/ -run TestGetProject_` が通る。作成直後に `failure` が `null` で、`transitions` が 1 件であることを確かめる。
- [x] 11.3 `GET /projects` を実装する（`state` / `limit` / `cursor`、要約の項目、パラメータ不正は 422）。検証: `go test ./internal/project/ -run TestListProjects_` が通る。確かめる点は次の 3 つ。
  - `limit=2` のページングで、最後のページの `next_cursor` が `null` になる。
  - `state=cancelled` で絞り込める。
  - `state=running` と `limit=0` は 422 になる。
- [x] 11.4 `POST /projects/{id}/cancel` を実装する（`Service.Transition` を呼んだ後、`AfterCommit` で `JobCanceller.CancelProject` を呼ぶ）。検証: `go test ./internal/project/ -run TestCancelProject_` が通る。確かめるケースは次のとおり。
  - `Created`: 200 が返り、`cancelled` になり、actor がオペレータ ID になる。
  - `Running`: 止めたままのジョブがある場合、応答時点で `cancelled` になり、Handler が `ctx.Done()` を受け取り、Handler が終わった後も `cancelled` のままである。
  - `Terminal409`: `done` / `failed` / `cancelled` は 409 になる。
  - `Concurrent`: 同時の 2 要求は 200 が 1 件と 409 が 1 件になる。
  - `NotFound`: 存在しない ID は 404 になる。

## 12. 起動と結合

- [x] 12.1 `cmd/server serve` を組み立てる。起動順は、設定 → ロガー → DB → マイグレーション → 回復 → ジョブ Runner → HTTP とする。SIGTERM / SIGINT でグレースフル停止する。検証: `go test ./cmd/server/ -run 'TestServe_'` が通る。確かめる点は次の 3 つ。
  - オペレータ設定なし・KEK なし・`system` という ID の場合、終了コードが 1 になり、待受ポートを開かない。
  - 標準エラーにハッシュや鍵の値が出ない。
  - 正常に起動すると `/healthz` が 200 を返す。
- [x] 12.2 再起動の結合テスト `TestRestart_InterruptsRunningJob` を追加する（design D12 の手順で、同じ DB にアプリ A とアプリ B を順に起動する）。検証: `go test ./cmd/server/ -run TestRestart_InterruptsRunningJob` が通る。アプリ B の起動後、`GET /projects/{id}` が `failed` と `failure.code` `interrupted` を返すことを確かめる。
- [x] 12.3 README に、起動に必要な環境変数、`gen-operator-token` によるトークン生成、トークンの交換と KEK の追加の手順を記載する。検証: 空の PostgreSQL に対して README の手順だけを実行し、次の 4 つが期待どおりになることを確かめる。
  - `curl /healthz` が 200 を返す。
  - 生成したトークンでの `POST /api/v1/projects` が 201 を返す。
  - `POST /api/v1/projects/{id}/cancel` が 200 を返す。
  - トークンを付けない要求が 401 を返す。
- [x] 12.4 最終確認を行う。検証: `make lint` と `make test` がローカルで成功し、PR 上で CI の全ジョブが成功する。
