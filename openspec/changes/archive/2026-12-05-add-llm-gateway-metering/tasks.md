# Tasks

## 1. 設定と単価表

- [x] 1.1 `internal/llm` に LLM 設定（design D12 の各環境変数、既定値、検証、API キーを保持する秘密型）を実装する。検証: `go test ./internal/llm -run 'TestLoadConfig|TestAPIKey_Redacted'` が成功し、既定で無効になること、有効時の base URL・モデル欠落、`ftp://` / userinfo / クエリ / フラグメント付き base URL、非正の数値、未定義の出力上限パラメータ名がそれぞれ項目名を含むエラーになりエラー文字列に API キー値を含まないこと、秘密型を `slog` と `fmt` で出力すると `****` になることを確認する
- [x] 1.2 単価表 YAML ローダ（design D10: 未知フィールド拒否、`big.Rat` 保持、名前一意、通貨コード英大文字3文字、0 以上の単価）を実装する。検証: `go test ./internal/llm -run TestLoadPricing` が成功し、正常ファイル・未指定（空の単価表）・読めないファイル・不正 YAML・未知フィールド・名前重複・負の単価・非数値・通貨欠落/小文字の各ケースが期待どおり受理/拒否されることを確認する
- [x] 1.3 `cmd/server` の起動処理に LLM 設定と単価表の読み込みを組み込み、不正時は非 0 で終了させる。`http` スキームかつ API キー設定時は警告ログを出す。検証: `go test ./cmd/server -run TestStartup_LLMConfig` がサブプロセス起動で、不正 base URL・不正単価表では終了コード非 0 かつ標準エラーに不正項目名を含み API キー値を含まないこと、LLM 設定なしでは起動して `/healthz` が 200 を返すこと、`http`＋API キーで警告ログが出ることを確認する

## 2. 使用量テーブルとリポジトリ

- [x] 2.1 #1 の埋め込みマイグレーションに使用量テーブル（design D8 の列・CHECK 制約・`(project_id, stage)` インデックス）を追加する。検証: `go test ./internal/llm -run TestMigration_LLMUsageRecords` が実 PostgreSQL（testcontainers）上でマイグレーションを適用し、正常行の INSERT が成功し、工程 `planning`・負のトークン数・未定義の `outcome` / `token_source`・存在しない `project_id` の INSERT がいずれも制約違反で失敗することを確認する
- [x] 2.2 使用量リポジトリ（INSERT と工程別集計クエリ、design D11）を実装する。更新・削除メソッドは作らない。検証: `go test ./internal/llm -run TestUsageRepo` が実 DB 上で、investigating 100/20・200/40、reporting 50/10 の記録から工程別 300/60・0/0・50/10、合計 350/70、`estimated_calls`、`succeeded`、`duration_ms` の合計が得られることを確認する

## 3. テスト支援

- [x] 3.1 `internal/llm/llmtest` にフェイク OpenAI 互換サーバ（design D13: 本文・usage 有無・ステータス・遅延・リダイレクト・不正 JSON のシナリオ指定、受信ヘッダ/本文の記録、同時処理中リクエスト数の最大値の記録）を実装する。あわせて、フェイクの本体を `http.Handler` として返す `Handler()` を公開する（design D13）。検証: `go test ./internal/llm/llmtest -run TestFakeServer` が各シナリオの応答と記録内容（受信件数・ヘッダ・本文・最大同時数）を確認して成功する。`go test ./internal/llm/llmtest -run TestHandlerOnFixedListener` が、`net.Listen("tcp", "127.0.0.1:0")` で開いた Listener 上で `http.Serve(l, fake.Handler())` を動かし、`httptest.Server` の場合と同じ応答と記録が得られることを確認する

## 4. ゲートウェイ本体

- [x] 4.1 `Gateway` インタフェース、`Request` / `Response` / `Error` 型、工程定数、失敗種別の番兵、要求検証（プロジェクト存在・工程・用途識別子書式・空メッセージ・role）を実装する（design D1・D2）。検証: `go test ./internal/llm -run TestValidateRequest` が、未定義工程 `planning`・不正な用途識別子・空メッセージ・未定義 role・存在しないプロジェクトをいずれも `invalid_request` とし、フェイクサーバの受信が 0 件であること、`errors.Is` で全失敗種別を判別できることを確認する
- [x] 4.2 OpenAI 互換 HTTP クライアント（design D3・D4: 専用 Transport、`Proxy: nil`、リダイレクト非追従、URL の起動時確定、4 MiB 応答上限、`httptrace` による書き込み完了記録、出力上限の clamp）を実装する。検証: `go test ./internal/llm -run TestClient` が llmtest を使い、送信先が `{base}/chat/completions` で `model` と `stream:false` を含むこと、API キー有無で `Authorization` の有無が変わること、`max_tokens` / `max_completion_tokens` の切り替え、`temperature` 未指定時に送られないこと、呼び出し元 8192・設定 1024 で 1024 が送られること、`tools` / `functions` キーが無いこと、302 で `upstream_error` かつリダイレクト先が受信 0 件、`t.Setenv` で `HTTP_PROXY` / `HTTPS_PROXY` をローカルプロキシに向けてもプロキシが接続を受けないこと、500 で `upstream_error` かつ受信 1 件（再送なし）、接続拒否で `upstream_error` かつ書き込み未完了、不正 JSON・空 `choices`・非文字列本文・4 MiB 超過で `invalid_response` になることを確認する
- [x] 4.3 マスク段（design D5: #3 マスカーによる登録秘密値置換 → ヘッダ行 / JSON 形式 / `Bearer` 表記のパターン置換、#3 のマスク対象ヘッダ名との和集合、fail-closed、マスク後 UTF-8 バイト数での入力上限判定）を実装する。検証: `go test ./internal/llm -run TestMask` が、`Authorization: Bearer abc123def` と `Cookie: session=xyz789` の行、`"X-Api-Key": "k-1"` の JSON、登録秘密値 `tok-userB-0123456789` がフェイクサーバ受信本文で `****` になり元の値を含まないこと、#3 マスカーのみが対象とするヘッダ名も置換されること、マスカーがエラーを返すと `masking_failed` で受信 0 件、マスク後サイズが上限超過で `invalid_request` かつ受信 0 件になることを確認する
- [x] 4.4 タイムアウト・中断・同時実行セマフォ・応答指示の非追従を実装する（design D3・D6）。検証: `go test ./internal/llm -run 'TestGateway_(Timeout|Canceled|MaxConcurrency|CanceledWhileWaiting|IgnoresResponseInstructions)'` が、タイムアウト 1 秒・遅延 3 秒で 2 秒以内に `timeout` かつ受信 1 件、応答待ち中の `ctx` 中断で `canceled`、上限 2 で 5 件同時実行時に最大同時処理数 2 かつ全件完了、待機中の中断で `canceled` かつ送信なし、URL やツール呼び出し風文字列を含む応答で受信 1 件のまま本文がそのまま返ることを確認する
- [x] 4.5 無効化ゲートウェイを実装する（design D1）。検証: `go test ./internal/llm -run TestDisabledGateway` が、呼び出しが即座に `unavailable`（`errors.Is(err, llm.ErrUnavailable)`）を返し、フェイクサーバ受信 0 件、使用量記録 0 件であることを確認する

## 5. メータリング

- [x] 5.1 トークン推定ヒューリスティック（design D9）を実装する。検証: `go test ./internal/llm -run TestEstimateTokens` が、ASCII のみ・日本語・混在・空文字列の期待値、メッセージごとの加算値、同一入力の 2 回の推定値一致、usage 片側欠落時に有効側を採用し欠落側のみ推定することを確認する
- [x] 5.2 パイプラインに使用量記録を組み込む（design D7・D8: 送信開始時のみ記録、`context.WithoutCancel` での INSERT）。検証: `go test ./internal/llm -run TestGateway_Metering` が実 DB と llmtest で、usage 120/30 の成功が `reported` / `success` と工程・用途・要求モデル・応答モデル付きで 1 件記録されること、usage 欠落で入出力とも 1 以上の `estimated`、タイムアウトで入力推定・出力 0・`estimated`・`timeout`、接続拒否で 0/0・`upstream_error`、応答待ち中の中断で `canceled` が記録されること、`unavailable` / `invalid_request` / `masking_failed` / 待機中中断では記録 0 件であることを確認する
- [x] 5.3 記録失敗時の結果破棄を実装する（design D8）。検証: `go test ./internal/llm -run TestGateway_MeteringFailure` が、INSERT が失敗するリポジトリ（DB 接続を閉じた実リポジトリ）で LLM が正常応答しても `metering_failed` を返し `Response.Content` が空であること、エラーログに本文を含まないことを確認する
- [x] 5.4 ログ方針（design D14）を実装し、本文と API キーが残らないことを保証する。検証: `go test ./internal/llm -run TestGateway_NoBodyPersisted` が、マーカー文字列を含むプロンプトと、マーカーを含む本文を返す成功応答・マーカーを反射する 500 応答の両方で、使用量テーブル全列のテキストと捕捉した `slog` 出力にマーカー文字列と API キー値が含まれないことを確認する

## 6. 費用予測と使用量 API

- [x] 6.1 費用予測計算（design D10: `big.Rat`、小数第 6 位四捨五入、`json.Number` 出力、工程別と合計）を実装する。検証: `go test ./internal/llm -run TestForecast` が、入力 1,000,000・出力 500,000・単価 3.00/15.00 で `10.500000`、工程別の値、四捨五入境界（`0.0000005` → `0.000001`）、空の単価表で空配列になることを確認する
- [x] 6.2 `GET /projects/{id}/llm-usage` ハンドラを #1 の認証済み `/api/v1` グループに登録する（design D11）。検証: `go test ./internal/llm -run TestLLMUsageAPI` が echo と実 DB で、未認証 401、存在しないプロジェクト 404（`{"error":{"code":"not_found",...}}`）、記録なしで全 0・`has_estimated:false`・予測 0、spec の工程別集計例と予測費用例の値、`estimated` 記録を含むと `has_estimated:true` と `estimated_calls`、プロジェクトを `cancelled` に遷移させた後も同じ結果、`llm_enabled` と `model` が設定を反映することを確認する

## 7. 組み込みと全体検証

- [x] 7.1 `cmd/server` で設定に応じて `gateway` / `disabledGateway` を生成し、#3 マスカーと #1 プロジェクトリポジトリを注入して DI に登録する（#6・#11・#14 が `llm.Gateway` として受け取れる形）。検証: `go build ./...` が成功し、`go test ./cmd/server -run TestWiring_LLM` が LLM 設定なしの起動で `GET /api/v1/projects/{id}/llm-usage` が 200・`llm_enabled:false` を返すことを確認する
- [x] 7.2 統合テスト `TestLLMMeteringIntegration` を追加する。検証: `go test ./cmd/server -run TestLLMMeteringIntegration` が、llmtest を base URL に設定してエンジンを起動 → #1 API でプロジェクト作成 → 3 工程で 1 回ずつ呼び出し → 使用量 API で工程別トークンと予測費用が期待値になること、base URL とモデル名を別のフェイクサーバに変えて再起動後の呼び出しが新サーバのみに届き新モデル名で記録されること（設定のみの差し替え）を確認する
- [x] 7.3 lint 適合を確認する。検証: `golangci-lint run ./...` がエラー 0 で終了し、#3 の depguard / forbidigo 設定下で net/http クライアントの生成が `internal/llm` 内のみであること（`internal/llm` 外からの `http.Client` 利用が無いこと）を確認する
- [x] 7.4 全テストを競合検出付きで実行する。検証: `go test -race ./internal/llm/... ./cmd/server/...` が全件成功し、テストログに本文・API キーの出力が無いことを確認する
