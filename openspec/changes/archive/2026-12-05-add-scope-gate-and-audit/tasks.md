# Tasks

## 1. 監査ストレージ基盤

- [x] 1.1 #1 のマイグレーション基盤に `audit_events` のマイグレーション（up / down）を追加する。内容はテーブル、`(project_id, seq)` と `(project_id, type, occurred_at)` のインデックス、`BEFORE UPDATE OR DELETE` / `BEFORE TRUNCATE` で例外を投げる不変トリガである（design D9）。
  - 検証: testcontainers の PostgreSQL で `go test ./internal/audit -run TestAuditMigration_AppendOnly` を実行する。INSERT が成功し、UPDATE・DELETE・TRUNCATE がいずれもエラーになり、行が変化しないことを確認する。
- [x] 1.2 `internal/audit` にイベント種別（6 種）、共通項目（`id`=UUIDv7、`project_id`、`type`、`occurred_at`、`actor`、`summary`、`detail`）、種別ごとの入力構造体を定義する。`auth_context_change` の構造体には秘密値のフィールドを持たせない。入力検証として、定義外の種別、必須項目の欠落、`approval` の actor がシステムの場合を拒否する。
  - 検証: `go test ./internal/audit -run 'TestEventValidation_'` で次を確認する。`custom_event`、必須項目の欠落、システム主体の `approval` がいずれもエラーになる。正常な入力は通る。

## 2. マスカー

- [x] 2.1 `internal/mask` にヘッダ規則とクエリ規則を実装する。ヘッダ規則は、`Authorization` `Proxy-Authorization` `Cookie` `Set-Cookie` と、名前に `api-key` `api_key` `apikey` `token` `secret` を含むヘッダの値を対象とする。クエリ規則は、名前が同じ規則に当たるクエリパラメータの値を対象とする。どちらも値を固定文字列 `****` に置換する。
  - 検証: `go test ./internal/mask -run 'TestMasker_Headers|TestMasker_QueryParams'` で次を確認する。対象の値が `****` になる。元の値の長さに関係なく置換文字列が同一である。非対象のヘッダは不変である。
- [x] 2.2 `mask.SecretSource` インタフェースと既定実装 `mask.NoSecrets` を実装する。登録済み秘密値は、生の値、URL エンコード形（Query / Path）、JSON エスケープ形の 3 形で、長い値から順にヘッダ・URL・本文・任意文字列から置換する。`SecretSource` がエラーを返した場合はマスク失敗としてエラーを返す。
  - 検証: `go test ./internal/mask -run 'TestMasker_RegisteredSecrets|TestMasker_SecretSourceErrorFailsClosed'` で次を確認する。`tok-userA-001` が JSON 本文と URL クエリから消え、他の文字列が不変である。ソースのエラー時にエラーが返る。

## 3. 監査 Recorder

- [x] 3.1 `audit_events` に INSERT と SELECT だけを持つストアを実装する。`detail` は #1 の暗号化 API で暗号化し、AAD を `audit:v1|<id>|<project_id>|<type>` とし、key ID を保存する（design D10）。
  - 検証: `go test ./internal/audit -run 'TestStore_DetailEncryptedAtRest|TestStore_CiphertextSwapFailsDecrypt'` で次を確認する。マーカー文字列が DB の生の列のどこにも現れない。暗号文を別の行へ移すと復号に失敗する。
- [x] 3.2 型付き Recorder を実装する。メソッドは `RecordScopeDecision` `RecordExchange` `RecordApproval` `RecordAuthContextChange` で、いずれも `audit.DBTX` を受け取り、呼び出し元の Tx 内で記録できる。暗号化の前にマスカーを適用し、非同期バッファは持たない。永続化の失敗は `audit.ErrRecordFailed` でラップして返す。`RecordApproval` は操作種別 `granted` / `invalidated` を受け付ける。
  - 検証: `go test ./internal/audit -run 'TestRecorder_MasksBeforePersist|TestRecorder_RollbackDiscardsEvent|TestRecorder_AuthContextChangeHasNoSecret|TestRecorder_FailureIsErrRecordFailed'` で次を確認する。INSERT を失敗させると `errors.Is(err, audit.ErrRecordFailed)` が真になる。復号した保存内容に `Bearer abc123` が無い。Tx をロールバックするとイベントが残らない。`secret-token-B` がイベントに現れない。
- [x] 3.3 `RecordToolStarted` / `RecordToolFinished` を実装する。`started` には、ツール名、マスク済み引数、作業ディレクトリ、起動 ID を記録する。`finished` には、終了コード、所要時間、タイムアウトや強制終了の有無を記録する。両方とも任意の非秘匿属性 `Attributes`（文字列・数値・真偽値のみ、マスカー適用）を受け付け、それ以外の型はエラーにする。
  - 検証: `go test ./internal/audit -run 'TestRecorder_ToolInvocationStartedFinished|TestRecorder_ToolStartedFailureReturnsError|TestRecorder_ToolAttributes'` で次を確認する。`Attributes` の文字列・数値・真偽値は保存され、入れ子の値はエラーになる。同じ起動 ID の `started` と `finished` が順に記録される。ストア障害時には `started` がエラーを返す。
- [x] 3.4 #1 の状態遷移オブザーバ（同一 Tx、Assumption A4）に `state_transition` の記録アダプタを登録する。記録内容は、遷移前後の状態、actor、理由である。
  - 検証: `go test ./internal/audit -run TestStateTransition_` で次の 3 点を確認する。オペレータ `op-1` による cancel で、actor `op-1` の `investigating→cancelled` が記録される。ジョブ失敗で、actor `system` と理由付きの `failed` が記録される。監査の INSERT を失敗させると、状態が変わらない。

## 4. Scope Gate（Sender）

- [x] 4.1 `internal/transport` に URL 検査と `transport.Precheck(scope, rawURL)` を実装する（design D2）。URL 検査は、スキーム http/https、ホスト必須、ユーザ情報なしを確認する。ホストは、小文字化、末尾ドットの除去、IDNA の ASCII 化、IP リテラルの正規化を行ったうえで、allowlist（完全一致 / `*.` サフィックス）と照合する。
  - 検証: `go test ./internal/transport -run TestPrecheck_` の表駆動テストで次を確認する。完全一致、多階層サブドメイン、apex の不一致、`badexample.com` の不一致、大文字と末尾ドット、IDN、ポートを無視すること、`ftp:` と `file:` の拒否、`user:pw@` の拒否、IP リテラル。それぞれの期待理由コードも確認する。
- [x] 4.2 内部宛先の分類器を実装する（design D4 の表）。表には、常に遮断する範囲、CIDR で許可できる範囲、単一アドレスでのみ許可できるメタデータ、埋め込み IPv4 として展開する範囲、外部扱いの文書用レンジを含める。
  - 検証: `go test ./internal/transport -run TestIPClass_Table` で次を確認する。`169.254.169.254` が `169.254.0.0/16` では拒否され、`169.254.169.254/32` では許可される。`::ffff:127.0.0.1` が遮断される。`0.0.0.0` は設定にかかわらず遮断される。`203.0.113.10` は外部扱いになる。
- [x] 4.3 `Resolver` の注入、全 IP の検査、検査済み IP 列への固定ダイヤル（`DialContext`）、`net.Dialer.Control` による接続先の再検査、`Proxy: nil` の専用 Transport を実装する（design D3、D6）。
  - 検証: `go test ./internal/transport -run 'TestGate_MixedResolutionDenied|TestGate_DNSRebindingPinsCheckedIP|TestGate_ResolutionFailure|TestGate_IgnoresProxyEnv'` で次を確認する。
    - 混在した解決結果では拒否され、フェイクダイヤラへの接続が 0 回である。
    - リバインディングでは、接続先が検査済み IP だけで、Resolver の呼び出しが 1 回である。
    - 名前解決の失敗では `ErrResolution` と `resolution_failed` が記録される。
    - `HTTPS_PROXY` を設定しても、プロキシの受信件数が 0 である。
- [x] 4.4 `Gate.ForProject` と `Sender.Do` を design D7 の順序で実装する。順序は、Precheck → セマフォ → レートリミッタ → 名前解決と IP 検査 → `scope_decision` の記録 → タイムアウト付きの送信と本文捕捉 → `http_exchange` の記録である。あわせて次の 3 点を実装する。
  - 監査失敗時のフェイルクローズ
  - 本文の上限切り詰めと、gzip / deflate の展開後マスク
  - アクセサ `ExchangeID` `BodyTruncated` `Timing`
  - 検証: `go test ./internal/transport -run 'TestGate_RecordsDecisionAndExchange|TestGate_AuditFailureBlocksSend|TestGate_BodyTruncation|TestGate_CompressedBodyMasked'` で次を確認する。`http_exchange` が `scope_decision` の ID を参照する。監査障害時は httptest サーバの受信件数が 0 である。上限超過時に `body_truncated` が true になる。gzip 本文の秘密値がマスクされる。
- [x] 4.5 プロジェクト ID をキーとするプロセス内レジストリで、レート（burst 1）・同時実行・タイムアウトを制御し、取消時は待機中の要求を送信しないようにする。
  - 検証: `go test ./internal/transport -run 'TestGate_RateLimit|TestGate_MaxConcurrency|TestGate_Timeout|TestGate_CancelWhileQueuedNotSent|TestGate_LimitsSharedAcrossSenders'` で次を確認する。
    - rps 2 で 5 件を送ると、最初と最後の受信の差が 1.9 秒以上である。
    - 同時実行 1 では、処理中の最大数が 1 である。
    - タイムアウト 1 秒では、約 1 秒で `timeout` の交信が記録され、再試行されない。
    - 取消後は受信件数が増えない。
    - 同じプロジェクトの Sender 2 つで上限を共有する。
- [x] 4.6 リトライを実装する（design D8）。対象は GET / HEAD / OPTIONS で、条件はダイヤル失敗または 429 / 503 である。回数は既定で最大 2 回、指数バックオフにフルジッタを掛け、`Retry-After` は 5 秒を上限とする。`WithNoRetry` で無効化できるようにし、試行番号を記録する。
  - 検証: `go test ./internal/transport -run 'TestGate_Retry'` で次を確認する。
    - 503→200 の GET で 200 が返り、試行 1 と 2 が記録される。
    - POST は交信が 1 件だけである。
    - スコープ拒否では接続 0 回、判定 1 件である。
    - タイムアウトは再試行しない。
    - `WithNoRetry` では交信が 1 件だけである。
- [x] 4.7 リダイレクトを実装する（design D5）。既定は `ErrUseLastResponse` で追従しない。`WithFollowRedirects` を指定したときだけ自前のループで追従し、ホップごとに全工程をやり直す。メソッドの書き換え規則を適用し、ホストが変わるときは認証系ヘッダを除去し、最大ホップ数で打ち切る。
  - 検証: `go test ./internal/transport -run 'TestGate_Redirect'` で次を確認する。
    - 既定では 302 が返り、2 ホップ目のサーバの受信件数が 0 である。
    - 追従時にスコープ外のホップでは、1 ホップ目の交信と 2 ホップ目の `denied` が記録される。
    - 別ホストへ追従したとき、`Authorization` が届かない。
    - 最大ホップ数を超えるとエラーになる。
- [x] 4.8 エラー型と付随する API を実装する。対象は `ErrOutOfScope`、`*ScopeError{Reason, Host}`、`ErrResolution`、403・`out_of_scope` に写像するヘルパ `transport.HTTPError`、`Gate.Precheck(ctx, projectID, rawURL)` である。設定値（`sender_max_retries` `sender_max_redirects` `audit_max_body_bytes` `sender_idle_conn_timeout`）を #1 の設定機構に追加する。
  - 検証: `go test ./internal/transport -run 'TestErrors_|TestHTTPError_|TestGatePrecheck_|TestConfig_SenderDefaults'` で次を確認する。`errors.Is(err, ErrOutOfScope)` が成立する。写像の結果が `{"error":{"code":"out_of_scope",...}}` と 403 になる。事前判定で通信が発生しない。既定値が 2 / 5 / 10 MiB / 30s である。
- [x] 4.9 Gate と Recorder のログに秘密値や本文を出力しないようにする。ログに出すのは、ホスト、判定、理由、イベント ID だけである。
  - 検証: `go test ./internal/transport ./internal/audit -run TestLogs_ContainNoSecrets` で、slog のテストハンドラが捕捉した全出力に `Bearer abc123` と登録済み秘密値が含まれないことを確認する。

## 5. 送信経路の lint

- [x] 5.1 `.golangci.yml` に、forbidigo（`analyze-types: true`）の禁止パターンと、depguard のサードパーティ HTTP クライアント拒否リストを追加する（design D15）。`internal/transport/`、`internal/llm/`、`_test.go` は除外する。
  - 検証: `golangci-lint run ./...` がこの規則の違反 0 件で終了コード 0 になることを確認する。echo の `http.StatusOK` などのサーバ側の利用が誤検出されないことも確認する。
- [x] 5.2 `testdata/lint/violation.go.txt` と `scripts/lint-selftest.sh` を追加する。スクリプトは、違反コードを一時パッケージ `internal/zz_lintselftest/` に複製して lint を実行し、非ゼロで終了して forbidigo の違反が報告されることを確かめる。後始末は trap で行う。あわせて Makefile ターゲット `lint-selftest` と CI ジョブを追加する。
  - 検証: `make lint-selftest` が終了コード 0（違反を検出できたことを示す）で終わり、実行後に `internal/zz_lintselftest/` が存在しないことを確認する。CI のワークフローでジョブが成功することも確認する。

## 6. 監査閲覧 API

- [x] 6.1 `GET /api/v1/projects/:id/audit` を #1 の認証済みルータグループに登録する。`type`（カンマ区切り）、`since`（含む）、`until`（含まない）による絞り込み、`seq` の昇順、`limit`（1〜500、既定 100）、不透明カーソル（`limit+1` 件読み）を実装する。
  - 検証: `go test ./internal/audit -run 'TestAuditAPI_FilterByTypeAndSince|TestAuditAPI_Paging250'` で次を確認する。種別と期間で絞り込んだ結果だけが昇順で返る。250 件が 3 回の要求で重複・欠落なく返り、最後の `next_cursor` が null である。
- [x] 6.2 閲覧時の表示を実装する。復号した後、現時点の `SecretSource` で再マスクし、本文を 64 KiB で切り詰め、`body_encoding`（`utf8` / `base64`）を設定する。復号に失敗したイベントは `detail: null` と `detail_error: "decryption_failed"` で個別に返す。
  - 検証: `go test ./internal/audit -run 'TestAuditAPI_RemaskWithLaterSecrets|TestAuditAPI_DisplayTruncation64KiB|TestAuditAPI_BinaryBodyBase64|TestAuditAPI_DecryptionFailureIsolated'` で次を確認する。記録後に登録した秘密値が `****` で表示される。100 KiB の本文が 64 KiB に切り詰められ、`body_truncated` が true になる。改ざんしたイベントだけが `decryption_failed` になり、他のイベントは正常に返る。
- [x] 6.3 エラー応答を実装する。未認証は 401、存在しないプロジェクトは 404 `not_found`、不正なパラメータは 422 とする。不正なパラメータは、未定義の種別、RFC 3339 でない時刻、`since` ≥ `until`、範囲外の `limit`、不正なカーソルである。更新・削除メソッドにはルートを登録しない。
  - 検証: `go test ./internal/audit -run TestAuditAPI_Errors` で、各ケースのステータスコードとエラー JSON の形を確認する。`PUT` `PATCH` `DELETE` が 404 または 405 になり、イベント数が変わらないことも確認する。

## 7. Phase 0 受け入れと統合検証

- [x] 7.1 `internal/transport/acceptance_test.go` に `TestPhase0_OutOfScopeRejectedAndAudited` を実装する。testcontainers の PostgreSQL と、受信カウンタ付きの `httptest.Server`（127.0.0.1）を使い、次の 3 つを 1 つのテストで確認する。
  - (a) allowlist `["api.example.com"]` のプロジェクトからローカルサーバの URL へ送信すると、`ErrOutOfScope` が返り、カウンタが 0 で、`GET /projects/{id}/audit?type=scope_decision` に `denied` / `host_not_allowed` が見える。
  - (b) フェイク Resolver で `api.example.com` を 127.0.0.1 に解決させ、内部 CIDR を指定しないと、`internal_address_blocked` で拒否され、カウンタが 0 である。
  - (c) `allowed_internal_cidrs: ["127.0.0.1/32"]` を指定すると、カウンタが 1 になり、`http_exchange` が記録される。
  - 検証: `go test ./internal/transport -run TestPhase0_OutOfScopeRejectedAndAudited -v` が成功し、ログに 3 ケースの PASS が出ることを確認する。
- [x] 7.2 本 change のすべてのテストと静的解析を CI 相当の手順で実行する。
  - 検証: `go test ./...`（testcontainers を含む）、`golangci-lint run ./...`、`make lint-selftest` がすべて終了コード 0 になることを確認する。テストログに `Bearer abc123`、`tok-userA-001`、`secret-token-B` が出現しないことを `go test ./... -v 2>&1 | grep -E 'abc123|tok-userA-001|secret-token-B'` の結果が空であることで確認する。
