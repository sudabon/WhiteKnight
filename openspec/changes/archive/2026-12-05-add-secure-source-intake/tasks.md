# Tasks

## 1. 設定・スキーマ・lint 制約

- [x] 1.1 #1 の設定構造体に intake 設定（design D12 の全項目と既定値、正の値・`MAX_FILE_BYTES ≤ MAX_TOTAL_BYTES`・`MAX_SEGMENT_BYTES ≤ MAX_PATH_BYTES` の起動時検証）を追加する — 検証: `go test ./internal/intake/... -run TestConfig` で既定値の読み込み、環境変数による上書き、`WK_INTAKE_SOURCES_DIR` の未設定・0・負値・大小関係違反で起動用の検証エラーになることが通る
- [x] 1.2 `project_sources` テーブルを作成する埋め込みマイグレーション（up/down、FK `ON DELETE CASCADE`、SHA-256 長 32 の CHECK、`openapi_format IN ('yaml','json')` の CHECK）を追加する — 検証: testcontainers の実 PostgreSQL で `go test ./internal/intake/... -run TestMigrationProjectSources` が up 後の列・制約の存在（不正な形式値・31 バイトの SHA-256 の INSERT が失敗）と down 後のテーブル消滅を確認して通る
- [x] 1.3 golangci-lint の depguard に `internal/intake` から `os/exec` の import を禁止するルールを追加する — 検証: `golangci-lint run ./...` が成功し、`internal/intake` に `os/exec` を import する一時ファイルを置くと depguard 違反で失敗することを確認して一時ファイルを削除する

## 2. テスト用 zip 生成ヘルパ

- [x] 2.1 テスト内で悪性・正常 zip をバイト列として生成するヘルパ `internal/intake/internal/ziptest` を実装する（`..` / 絶対パス / ドライブ指定 / バックスラッシュ / NUL / 非 UTF-8 名、重複名と `./` 経由の重複、ファイルとディレクトリの衝突、深すぎる階層、シンボリックリンク / キャラクタデバイス / ブロックデバイス / FIFO / ソケット、暗号化フラグ、BZIP2 メソッド、CRC 不一致、宣言サイズ偽装、高圧縮率、エントリ数過多、空 zip とディレクトリのみの zip、`0755`・setuid 付きファイル、入れ子 zip、`repo-main/` 配下の正常ツリー、実行されればマーカーを作る `Makefile` / `package.json` postinstall / `.git/hooks/post-checkout`）。fixture ファイルはリポジトリにコミットしない — 検証: `go test ./internal/intake/internal/ziptest/... -run TestBuilders` で各生成物を `archive/zip` で開き、意図した名前・`Mode().Type()`・フラグ・圧縮方式・宣言サイズ・CRC を持つことが通る

## 3. 受信とステージング

- [x] 3.1 ステージングディレクトリ（`<sources_root>/.staging/<128bit 乱数>`、`0700`）の作成と削除を実装する — 検証: `go test ./internal/intake/... -run TestStaging` で作成されたディレクトリのパーミッションが `0700`、名前が衝突しないこと、`Cleanup` 後に消えることが通る
- [x] 3.2 multipart のストリーム受信 `Receive` を実装する（`source_zip` / `openapi_yaml` の判定、`source_zip_missing` / `openapi_missing` / `duplicate_part` / `unexpected_file_part`、パート単位の `limit+1` 読みによる `source_zip_too_large` / `openapi_too_large`、パート数 32・非ファイルフィールド 1 MiB・`http.MaxBytesReader` 超過の `request_too_large`、受信と同時の SHA-256 計算、申告ファイル名と Content-Type の無視、非ファイルフィールドの返却） — 検証: `go test ./internal/intake/... -run TestReceive` のテーブルテストで各エラーコード、上限ちょうどでの受理、上限 +1 バイトで書き込みバイト数が上限以下かつ失敗後にステージングが空であること、申告ファイル名 `../../etc/passwd` でステージング外にファイルが作られないこと、SHA-256 が入力と一致することが通る

## 4. zip 検査と安全展開

- [x] 4.1 エントリ名の検証と正規化（design D5）を実装する — 検証: `go test ./internal/intake/... -run TestValidateEntryName` のテーブルテストで拒否対象（`..`・絶対・`C:`・`\`・制御文字・非 UTF-8・長さ/セグメント長/深さ超過）と許容対象（`./` と連続スラッシュの正規化）が期待どおりで、`go test ./internal/intake/ -run='^$' -fuzz=FuzzValidateEntryName -fuzztime=60s` が「受理された名前は常に `filepath.IsLocal` を満たし `..` セグメントを含まない」性質違反とパニックなしで完走する
- [x] 4.2 パス 1（事前検査: エントリ数、暗号化、圧縮方式、エントリ種別、名前、重複・衝突、宣言サイズ、圧縮率、通常ファイル 0 件）を実装する — 検証: `go test ./internal/intake/... -run TestPrecheck` で 2.1 の各悪性 fixture が spec の期待エラーコード（`source_zip_invalid` / `source_zip_unsafe_entry` / `source_zip_limit_exceeded`）で拒否され、いずれの場合も `tree/` ディレクトリが作成されないことが通る
- [x] 4.3 パス 2（展開: 新規 `tree/` を `0700` で作成、`O_EXCL|O_NOFOLLOW` と `Chmod(0600)` でのファイル作成、`Rel`/`IsLocal` 再確認、宣言サイズ・単一上限・残り総量・圧縮率の最小値による実バイト計数、`ErrChecksum` / `ErrFormat` の判別、1 MiB ごとの `ctx` 確認、失敗時のステージング全削除）を実装する — 検証: `go test ./internal/intake/... -run TestExtract` で正常 fixture の構造と内容がバイト一致し `repo-main/` が保持されること、全ファイル `0600`・全ディレクトリ `0700` で実行・setuid ビットが無いこと、入れ子 zip が通常ファイルのままであること、CRC 不一致が `source_zip_invalid`、宣言サイズ偽装が `source_zip_limit_exceeded` で失敗後にステージングが空であること、展開前後で `<sources_root>` の親ディレクトリのファイル一覧が変化しないことが通る
- [x] 4.4 `Prepare` の処理時間上限（`WK_INTAKE_TIMEOUT`）と拒否メッセージの組み立て（エントリ名の `%q` エスケープと 256 バイト切り詰め、上限名と設定値の付与、ファイル内容を含めない）を実装する — 検証: `go test ./internal/intake/... -run 'TestPrepareTimeout|TestErrorMessage'` でタイムアウト 1ms 設定時に `source_zip_limit_exceeded` かつステージングが空、`../../evil.txt` のメッセージにエントリ名と理由が含まれること、エントリ数超過のメッセージに上限名と設定値が含まれること、長大な名前が 256 バイト以下に切り詰められること、マーカー文字列がメッセージに含まれないことが通る
- [x] 4.5 zip 取込全体の fuzz テストを追加する — 検証: `go test ./internal/intake/ -run='^$' -fuzz=FuzzPrepareZip -fuzztime=60s`（2.1 の生成物をシードに使用、小さな上限で `t.TempDir()` 内に実行）がパニックなし、かつ「一時ルートの外にファイルが作られない」「失敗時にステージングが空」の性質違反なしで完走し、シードコーパスは通常の `go test` でも実行される

## 5. OpenAPI 最小確認

- [x] 5.1 OpenAPI の最小確認（BOM 除去、UTF-8 検査、`{` 始まりは `encoding/json` で単一値、それ以外は `go.yaml.in/yaml/v3` の `yaml.Node` で単一ドキュメント・ルートがマッピング・`openapi` がスカラーで `^3\.[0-9]+(\.[0-9]+)?$`、形式とバージョンの返却）を実装し依存を `go.mod` に追加する — 検証: `go test ./internal/intake/... -run TestCheckOpenAPI` で 3.0.3 YAML（形式 `yaml`）・3.1.0 JSON（形式 `json`）・BOM 付きが受理され、Swagger 2.0・`openapi` 欠落・`4.0.0`・非マッピング・複数ドキュメント・壊れた YAML・JSON の後続データが `openapi_invalid` になること、エイリアス爆発文書が 1 秒以内に判定を返すこと、外部 `$ref` が `httptest.Server` を指す文書の判定後にサーバの受信件数が 0 であることが通る

## 6. 原本保存・確定・読み取り口・起動時回収

- [x] 6.1 `Staged.Commit`（rename → BlobStore `Put` → `project_sources` INSERT）、`Abort`（Blob `Delete` → 展開先削除 → ステージング削除）、`Finalize` を実装する（design D9） — 検証: 実 PostgreSQL と #1 の BlobStore ローカル FS 実装を使う `go test ./internal/intake/... -run TestCommit` で、成功時に `<sources_root>/<id>` と 2 つの Blob と行が揃い Blob の SHA-256・サイズ・ファイル数・総展開バイト数が記録値と一致すること、`Put` を失敗させるフェイク BlobStore と tx ロールバックの各ケースで `Abort` 後に展開先・Blob・行・ステージングがすべて無いこと、展開先が既に存在する場合に `Commit` が失敗することが通る
- [x] 6.2 下流向け読み取り口 `Sources`（`Get` / `OpenOpenAPI` / `OpenSourceZip`、未登録は `ErrNotFound`）を実装する — 検証: `go test ./internal/intake/... -run TestSources` で取得した原本バイト列がアップロード時と完全一致し記録済み SHA-256 と一致すること、`Dir` が当該プロジェクトの展開先を指すこと、存在しない ID で `ErrNotFound`、別プロジェクトの入力が返らないことが通る
- [x] 6.3 起動時回収（`.staging/` 全削除、ID 形式で `projects` 行の無いディレクトリと対応 Blob の削除、ID 形式でない名前は無視、行があるのにディレクトリが無い場合はエラーログ）を実装し、#1 のサーバ起動処理でマイグレーション後・HTTP 受付前に呼ぶ — 検証: `go test ./internal/intake/... -run TestReconcile` で配置した残骸と孤児が消え、正規プロジェクトの展開物・Blob と ID 形式でないディレクトリが残ること、`go test ./cmd/server/... -run TestStartupRunsIntakeReconcile` で起動後に残骸が消えていることが通る

## 7. POST /projects への組み込み

- [x] 7.1 #1 の `POST /projects` ハンドラに intake を組み込む（認証ミドルウェア通過後のみ本文読み取り、ルート専用の本文上限、サーバ読み取り/書き込みタイムアウトを処理時間上限以上に調整、セマフォ獲得 → `Receive` → #1 メタデータ検証 → `Prepare` → tx 内でプロジェクト挿入と `Commit` → 確定 → `Finalize`、失敗時 `Abort`、`intake.Error` を B 節形式の 422 へ、その他を 500 `internal_error` へ変換） — 検証: echo + 実 PostgreSQL の API テスト `go test ./internal/project/... -run TestCreateProjectIntake` で、正常入力で状態 `created` のプロジェクトと `project_sources` 行ができること、spec の各エラーコードが HTTP 422 で返ること、拒否後に `GET /projects` の件数とステージング・展開先ルート・Blob 保存先の内容が送信前と同一であること、未認証で 401 かつステージングに何も作られないこと、`Put` 失敗注入で 500 かつ残骸が無いことが通る
- [x] 7.2 同時取込数の制限（セマフォ、`ctx` 連動の待機解除）を検証する — 検証: `go test ./internal/project/... -run TestCreateProjectIntakeConcurrency` で `WK_INTAKE_MAX_CONCURRENT=1` のとき 2 本目の取込が 1 本目の `Prepare` 完了まで本文を読まないこと、待機中にクライアントが切断すると待機が解除されステージングが作られないことが通る
- [x] 7.3 取込のログ出力（オペレータ ID、結果コード、サイズ、SHA-256、エントリ数、所要時間、切り詰め済みエントリ名のみ）を実装する — 検証: `go test ./internal/project/... -run TestCreateProjectIntakeLogging` でテスト用 `slog` ハンドラに記録された全ログに、zip 内ファイルのマーカー文字列と OpenAPI 本文が含まれず、オペレータ ID と結果コードが含まれることが通る
- [x] 7.4 展開物が実行されないことの統合確認を追加する — 検証: `go test ./internal/project/... -run TestCreateProjectIntakeDoesNotExecute` で 2.1 の `Makefile` / postinstall / git フック入り zip から作成したプロジェクトについて、取込完了後にマーカーファイルが存在せず、展開されたそれらのファイルが `0600` であることが通る

## 8. 最終確認

- [x] 8.1 全体のテストと lint を通す — 検証: `go test -race ./...` と `golangci-lint run ./...` がいずれも成功し、`openspec validate add-secure-source-intake --strict` が成功する
