# Design

## Context

動機は proposal.md の Why を参照。要件は `specs/llm-gateway/spec.md` と `specs/token-metering/spec.md` に定める。

現状と制約:

- リポジトリは greenfield。本 change は #1 `bootstrap-engine-foundation`（環境変数による設定基盤、pgx/v5 接続プール、埋め込みマイグレーション、`/api/v1` の echo グループとオペレータ認証ミドルウェア、共通エラー形式、プロジェクトリポジトリ）と #3 `add-scope-gate-and-audit`（マスカー、net/http クライアント利用を `internal/transport` と `internal/llm` に限定する golangci-lint 設定）の上に構築する。
- 呼び出し元は #6（正規化補完、stage `investigating`）、#11（`inconclusive` の解釈注記、stage `verifying`）、#14（修正指針の文章化、stage `reporting`）。いずれも LLM 失敗時は決定的処理へフォールバックする前提で設計されている。
- Phase 1 の LLM は DGX Spark 上の OpenAI 互換推論サーバ（vLLM / NIM / llama.cpp server / Ollama 等）。実装により `usage` の有無、出力上限パラメータ名（`max_tokens` / `max_completion_tokens`）、`temperature` の受理範囲が異なる。
- 外向き通信の規律（共通決定 B）: 診断対象へは #3 の Sender のみ、LLM へは本 change の専用クライアントのみ（設定済み base URL のみ）。

前提（Assumption）:

- **Assumption A1**（計画の記録前提 3）: Phase 1 の LLM 利用箇所は正規化補完（investigating）・オラクル補助（verifying）・レポート文章化（reporting）の 3 つ。リクエスト列生成（SPEC §9-2）は Phase 2 で扱う。工程の値はこの 3 つに固定する。
- **Assumption A2**（計画の記録前提 7）: `GET /projects/{id}/llm-usage` は SPEC §11 に未記載の追加 API として本 change が定義する。
- **Assumption A3**（計画の記録前提 1）: オペレータ認証は #1 の静的トークン方式で、本 change の API は #1 の認証済みルートグループに登録するだけで 401 を得る。存在しないプロジェクトは #1 の共通エラーヘルパで 404（code `not_found`）を返す。
- **Assumption A4**: #3 のマスカーは「プロジェクト単位で登録済み秘密値（#9 が登録）を本文から `****` に置換する機能」と「マスク対象ヘッダ名の一覧」を提供する。本 change はそのインタフェースに依存し、#9 には直接依存しない（#9 未実装時は登録値が空なだけで動作する）。マスカーの具体的な関数名は #3 の実装に合わせる。
- **Assumption A5**: 環境変数名の接頭辞は #1 の設定規約に従う。本書では `WK_` と表記する。
- **Assumption A6**: 予測費用は実際に使ったモデル（Phase 1 はローカル LLM）のトークン数を基準に算出する。商用モデルとのトークナイザ差は補正しない。

## Goals / Non-Goals

**Goals:**

- LLM 通信を `internal/llm` の単一パイプライン（検証→マスク→上限確認→同時実行制御→送信→解析→計量）に閉じ込め、呼び出し元がマスクや計量を書き忘れても安全側に倒れる構造にする。
- ローカル ↔ 商用の切り替えを環境変数のみで行えるようにし、OpenAI 互換実装間の差異（usage 欠落、パラメータ名）を設定と推定で吸収する。
- 「使われた LLM 結果は必ず計量済み」という不変条件を保ち、Phase 1 受け入れ 4（工程別トークン記録と費用予測）を満たす。
- 他 change のテストで再利用できるフェイク OpenAI 互換サーバを提供する。

**Non-Goals:**

- ストリーミング応答、関数呼び出し/ツール実行、Embeddings、`response_format` による構造化出力指定。
- 工程や用途ごとに異なるモデル・プロバイダへ振り分けるルーティング、失敗時の別プロバイダへの自動切り替え、自動リトライ。
- プロジェクト単位のトークン予算・上限による呼び出し拒否、実請求額との突合。
- プロンプト・応答本文の保存（デバッグ用のオプトインを含む）。
- プロジェクト横断の使用量集計 API、使用量の CSV 出力。
- 各用途のプロンプト設計（#6・#11・#14 が所有）。
- `/healthz` での LLM 疎通確認（LLM 停止中もエンジンは稼働し、フォールバックで継続するため）。

## Decisions

### D1. `internal/llm` の単一パイプラインとして実装する

`Gateway` インタフェース（`Complete(ctx, Request) (Response, error)`）を公開し、実装は 2 つ:

- `disabledGateway`: 常に `unavailable` を返す。ネットワーク資源（HTTP クライアント・セマフォ）を一切生成しない。
- `gateway`: 次の順で処理する。①要求検証（プロジェクト存在・工程・用途・メッセージ）→ ②マスク → ③マスク後サイズ確認 → ④同時実行セマフォ取得 → ⑤HTTP 送信 → ⑥応答解析 → ⑦トークン確定（usage または推定）→ ⑧使用量記録 → ⑨返却。

`Request` は `ProjectID`・`Stage`・`Purpose`・`Messages`（role は `system`/`user`/`assistant` のみ）・`MaxOutputTokens`（0 は設定上限）・`Temperature`（nil なら送らない）。`Response` は `Content`・`FinishReason`・`ResponseModel`・`Usage`（入力・出力・出所）。失敗は `*llm.Error{Kind, ...}` で返し、`errors.Is(err, llm.ErrUnavailable)` 等の番兵で種別判定できる。種別は spec の `unavailable` / `invalid_request` / `masking_failed` / `timeout` / `upstream_error` / `invalid_response` / `canceled` / `metering_failed`。工程定数 `llm.StageInvestigating` / `StageVerifying` / `StageReporting` を公開し、呼び出し元はこれを使う。

- 代替案: HTTP クライアントに計量デコレータを被せる構成。計量には「マスク後入力」「送信開始したか」「本文書き込み完了したか」が必要で、デコレータ境界をまたぐと情報受け渡しが複雑になるため不採用。内部では client / masker / meter を別型に分け、パイプライン順序は `gateway` が固定する。
- 代替案: 呼び出し元がマスクしてから渡す。書き忘れが即漏洩につながるため不採用。ゲートウェイを唯一の関所にする。

### D2. 工程は呼び出し元が明示し、プロジェクト状態から導出しない

レポート再生成は状態 `done` で行われ、正規化補完は `investigating` 中の一工程である。「どの工程がトークンを消費したか」は処理の種類で決まるため、呼び出し元が `Stage` を明示する。未定義値は `invalid_request`。

- 代替案: 呼び出し時のプロジェクト状態から自動決定。`done` での再生成が `reporting` に計上されず不正確になるため不採用。

### D3. LLM SDK を使わず標準ライブラリの HTTP クライアントで実装する

最小の DTO（リクエスト: `model` / `messages` / 出力上限 / 任意の `temperature` / `stream:false`、応答: `model` / `choices[].message.content` / `choices[].finish_reason` / `usage.prompt_tokens` / `usage.completion_tokens`）を自前で定義する。`tools` / `functions` / `response_format` は DTO に存在させない（spec「LLM 応答を信頼できない入力として扱う」をコード構造で担保）。

HTTP クライアントの構成:

- 専用 `http.Transport` を生成し `Proxy: nil`（環境変数プロキシ無視）、TLS 1.2 以上、証明書検証無効化オプションは提供しない。
- `CheckRedirect` で `http.ErrUseLastResponse` を返し、3xx は `upstream_error`。
- 送信 URL は起動時に `base.JoinPath("chat/completions")` で 1 度だけ確定し、以後リクエスト毎に組み立てない（設定済み URL 以外への送信経路を作らない）。
- 応答本文は `io.LimitReader` で 4 MiB を上限に読み、超過は `invalid_response`。
- タイムアウトはセマフォ取得後に `context.WithTimeout` で付与し、接続・送信・受信全体を覆う。親 `ctx` の中断は `canceled`、タイムアウト到達は `timeout` に分類する。
- `httptrace.ClientTrace.WroteRequest` で本文書き込み完了を記録し、失敗時の入力トークン計上（D7）に使う。

- 代替案: 公式/コミュニティ SDK（openai-go、go-openai）。SDK は `OPENAI_API_KEY` / `OPENAI_BASE_URL` を暗黙に読む・自動リトライする・機能面が広いなど、「設定済み base URL のみ」「本文非保存」「再送しない」の制約を外から保証しにくいため不採用。

### D4. 出力上限パラメータ名と temperature を設定・任意化で吸収する

`WK_LLM_MAX_TOKENS_PARAM`（`max_tokens` 既定 / `max_completion_tokens`）で出力上限のキー名を選ぶ。`temperature` は呼び出し元が指定した場合のみ送る。これにより `max_tokens` を拒否する商用モデルへも設定のみで切り替えられる。

- 代替案: 両方のキーを常に送る。サーバによっては未知/重複パラメータで 400 を返すため不採用。

### D5. マスクは「登録秘密値の完全一致置換」と「ヘッダ表記のパターン置換」の 2 層

1. #3 マスカーでプロジェクトの登録秘密値（#9 の資格情報を含む）を `****` に置換。取得失敗は `masking_failed` で送信しない（fail-closed）。
2. ゲートウェイ内のパターン置換（大文字小文字無視、全メッセージに適用）:
   - 行形式 `^\s*<name>\s*:\s*<value>$` → `<name>: ****`
   - JSON 形式 `"<name>"\s*:\s*"<value>"` → `"<name>": "****"`
   - `Bearer\s+<token>` → `Bearer ****`
   - `<name>` は #3 のマスク対象ヘッダ名一覧と、ゲートウェイ組み込み一覧（`Authorization` / `Proxy-Authorization` / `Cookie` / `Set-Cookie` / 名前に `api-key`・`apikey`・`api_key`・`token`・`secret` を含むヘッダ）の和集合。これにより監査のマスク対象を下回らない。

秘密値置換を先に行い（パターン置換で値の一部が変形して完全一致できなくなるのを防ぐ）、その後パターン置換を行う。入力サイズ上限はマスク後の UTF-8 バイト数合計で判定する（実際に送る量で判定するため）。

- 代替案: #3 マスカーのみ利用。自由文中のヘッダ行（呼び出し元がプロンプトに整形した HTTP 交信）を確実に捕捉できないため不採用。

### D6. 同時実行はプロセス全体のセマフォで制御し、待機時間は計量に含めない

容量 `WK_LLM_MAX_CONCURRENCY` のバッファ付きチャネルで実装する。取得は `ctx` を尊重し、待機中に中断されたら `canceled`（送信未開始のため記録しない）。`duration_ms` は HTTP 送信開始から応答読了/失敗までを測る。

- 代替案: `golang.org/x/sync/semaphore`。機能差がなく依存追加の理由がないため不採用。

### D7. 自動リトライしない・送信開始した呼び出しは必ず 1 件記録する

LLM は補助であり決定的フォールバックがあるため、再送によるコスト・遅延の増加を避ける。HTTP 送信を開始した呼び出しは結果に関わらず 1 件記録する。失敗時に応答から有効な `usage` が得られなければ、本文書き込み完了なら入力を推定値、未完了（接続拒否等）なら 0、出力 0、出所 `estimated` とする。

### D8. 使用量は専用テーブルへ同期書き込みし、失敗時は結果を破棄する

#1 の埋め込みマイグレーションに次のテーブルを追加する（ID 型・FK 先は #1 の `projects` に合わせる）:

| 列 | 型 | 制約 |
|---|---|---|
| `id` | BIGSERIAL | PK |
| `project_id` | projects.id と同型 | NOT NULL, FK |
| `stage` | TEXT | NOT NULL, CHECK IN (`investigating`,`verifying`,`reporting`) |
| `purpose` | TEXT | NOT NULL |
| `model` | TEXT | NOT NULL（要求モデル名） |
| `response_model` | TEXT | NULL 可 |
| `input_tokens` / `output_tokens` | BIGINT | NOT NULL, CHECK >= 0 |
| `token_source` | TEXT | NOT NULL, CHECK IN (`reported`,`estimated`) |
| `duration_ms` | BIGINT | NOT NULL, CHECK >= 0 |
| `outcome` | TEXT | NOT NULL, CHECK IN (`success`,`timeout`,`upstream_error`,`invalid_response`,`canceled`) |
| `http_status` | INT | NULL 可 |
| `created_at` | TIMESTAMPTZ | NOT NULL DEFAULT now() |

インデックスは `(project_id, stage)`。本文・ヘッダ・API キーを保持する列は作らない。INSERT は `context.WithoutCancel(ctx)` に短いタイムアウト（5 秒）を付けて実行し、呼び出し元が中断した `canceled` も記録できるようにする。INSERT 失敗時は内容を含まないエラーログを出し `metering_failed` を返して応答本文を破棄する（「使われた結果は必ず計量済み」）。更新・削除のコードパスは持たない。

- 代替案: 非同期バッファ書き込み。クラッシュ時に記録が欠落し不変条件を保てないため不採用。LLM 応答時間（秒オーダー）に比べ INSERT の遅延は無視できる。
- 代替案: `audit-trail` の `tool_invocation` として記録。監査イベント種別は共通決定 B で固定されており、集計には型付き列が必要なため不採用。

### D9. usage 欠落時は依存のない決定的ヒューリスティックで推定する

テキスト `s` の推定トークン数 = `ceil(ASCII バイト数 / 4) + 非 ASCII ルーン数`（空でなければ最小 1）。入力はメッセージごとに本文推定値 + 4、全体に + 3 を加える。出力は応答本文に同式を適用する。usage の片方のみ有効な場合は有効な側を採用し、欠けた側のみ推定して出所を `estimated` にする。日本語を 1 文字 1 トークンとみなすため、費用予測は過小評価より過大評価に倒れる。

- 代替案: tiktoken 系トークナイザ。モデル固有で、ローカル LLM の語彙と一致せず、語彙ファイル同梱が必要なため不採用。

### D10. 単価表は YAML ファイルを起動時に読み、費用は参照時に厳密な有理数で計算する

`WK_LLM_PRICING_FILE` で指定する（LLM 無効時も読み込む。既存記録の予測に使えるようにするため）。

```yaml
pricing:
  - name: commercial-a
    currency: USD
    input_per_1m: "3.00"
    output_per_1m: "15.00"
```

未知フィールドは拒否、単価は 10 進文字列（YAML 数値も文字列化して受理）を `math/big.Rat` で保持する。費用は API 参照時に「入力合計 × 入力単価 / 1e6 + 出力合計 × 出力単価 / 1e6」を `big.Rat` で計算し、`FloatString(6)`（四捨五入）を `json.Number` として出力する。単価表の `name` は仮想的な課金先のラベルであり、実際の要求モデル名とは照合しない（「このトークン量をこの単価で払ったら」の what-if）。

- 代替案: `float64`。2 進丸め誤差が表示に出るため不採用。
- 代替案: 記録時に費用を保存。単価表変更や複数単価表での比較のたびに再計算が必要になるため不採用。

### D11. 使用量 API は #1 の認証済みグループに登録し、1 クエリで集計する

`GET /api/v1/projects/:id/llm-usage` を #1 の認証ミドルウェア配下に登録する。プロジェクト存在を確認後、`stage` で GROUP BY し `count(*)`、`count(*) FILTER (WHERE outcome='success')`、`sum(input_tokens)`、`sum(output_tokens)`、`count(*) FILTER (WHERE token_source='estimated')`、`sum(duration_ms)` を取得、欠けた工程を 0 で補い固定順（investigating → verifying → reporting）で返す。`failed = calls - succeeded`。応答例:

```json
{
  "project_id": "p_123",
  "llm_enabled": true,
  "model": "local-model",
  "totals": {"calls": 3, "succeeded": 3, "failed": 0, "input_tokens": 350, "output_tokens": 70, "estimated_calls": 0, "duration_ms": 4200},
  "by_stage": [
    {"stage": "investigating", "calls": 2, "succeeded": 2, "failed": 0, "input_tokens": 300, "output_tokens": 60, "estimated_calls": 0, "duration_ms": 3000},
    {"stage": "verifying", "calls": 0, "succeeded": 0, "failed": 0, "input_tokens": 0, "output_tokens": 0, "estimated_calls": 0, "duration_ms": 0},
    {"stage": "reporting", "calls": 1, "succeeded": 1, "failed": 0, "input_tokens": 50, "output_tokens": 10, "estimated_calls": 0, "duration_ms": 1200}
  ],
  "has_estimated": false,
  "cost_forecasts": [
    {"pricing": "commercial-a", "currency": "USD", "input_per_1m": 3.00, "output_per_1m": 15.00,
     "total": 0.002100, "by_stage": {"investigating": 0.001800, "verifying": 0.000000, "reporting": 0.000300}}
  ]
}
```

### D12. 設定項目

| 環境変数 | 既定値 | 検証 |
|---|---|---|
| `WK_LLM_ENABLED` | `false` | bool |
| `WK_LLM_BASE_URL` | なし | 有効時必須。`http`/`https`、ホスト必須、userinfo・クエリ・フラグメント不可 |
| `WK_LLM_MODEL` | なし | 有効時必須 |
| `WK_LLM_API_KEY` | なし | 任意。ログ・エラー・設定ダンプでは常に `****` |
| `WK_LLM_TIMEOUT_SECONDS` | `60` | 正の整数 |
| `WK_LLM_MAX_CONCURRENCY` | `2` | 正の整数 |
| `WK_LLM_MAX_OUTPUT_TOKENS` | `1024` | 正の整数 |
| `WK_LLM_MAX_PROMPT_BYTES` | `262144` | 正の整数 |
| `WK_LLM_MAX_TOKENS_PARAM` | `max_tokens` | `max_tokens` / `max_completion_tokens` |
| `WK_LLM_PRICING_FILE` | なし | 指定時は読めて妥当であること |

API キーは `slog.LogValuer` と `fmt.Stringer` を実装した秘密型に保持し、誤ってログに渡しても `****` になるようにする。`http` スキームかつ API キー設定時は平文送信になる旨を起動時に警告ログへ出す（Phase 1 の compose 内部ネットワーク上のローカル推論サーバを許容するため拒否はしない）。

### D13. テスト支援 `internal/llm/llmtest`

`httptest.Server` ベースのフェイク OpenAI 互換サーバを提供する。シナリオ指定（本文・usage 有無・ステータス・遅延・リダイレクト・不正 JSON）、受信リクエスト（ヘッダ・本文）の記録、同時処理中リクエスト数の最大値の記録を持つ。本 change のテストに加え #6・#11・#14 の LLM 経路テストで再利用する。

`httptest.Server` に依存しない利用口として、フェイクの本体を `http.Handler` として取り出す `Handler()` を公開する。これを `net.Listen` で開いた任意の固定アドレス（例 `0.0.0.0:8080`）で `http.Serve` すれば、テスト外のプロセスでも同じ応答と記録が得られる。#16 の E2E 用フェイク LLM は、これを薄くラップして作る（バイナリ化は #16 の範囲）。

### D14. ログ

構造化ログには `project_id`・`stage`・`purpose`・`outcome`・`duration_ms`・トークン数・HTTP ステータスのみを出す。プロンプト・応答本文・上流エラー応答本文はログに出さない（上流エラー本文にプロンプトが反射されることがあるため）。

## Risks / Trade-offs

- [Risk] 自由文中の未登録の秘密（任意キーの JSON 値に入ったセッションID、PII 等）はパターンで検出できない → Mitigation: 呼び出し元は監査保存済みのマスク済み交信や必要最小限の抜粋のみを渡す（#11・#14 の設計で遵守）。Phase 1 の既定はホスト内のローカル LLM で、データがホスト外へ出ない。商用への切り替えはオペレータの明示的な設定変更でのみ起きる。
- [Risk] 短い登録秘密値が通常文字列を過剰にマスクする → Mitigation: 安全側の挙動として許容する。LLM 補助の品質低下は決定的処理に影響しない。
- [Risk] ローカルと商用のトークナイザ差で予測費用がずれる → Mitigation: Assumption A6 として明記し、`has_estimated` と工程別トークン数を返して利用者が補正係数を掛けられるようにする。
- [Risk] 診断対象の応答に埋め込まれたプロンプトインジェクションで LLM 出力が誘導される → Mitigation: ゲートウェイはツール実行・追加通信を構造的に持たない。#11 は LLM 出力で `vulnerable` に昇格させず、#14 は HTML 出力をエスケープする。
- [Risk] `http` の base URL に API キーを付けると平文で流れる → Mitigation: 起動時警告。商用 LLM は `https` で設定する運用とし、#16 の `.env.example` に明記する。
- [Risk] DGX 上の推論サーバ飽和で調査・検証が遅延する → Mitigation: 同時実行上限とタイムアウトで待ちを制限し、失敗時は決定的処理へフォールバックする。
- [Risk] セマフォ待機はタイムアウトの対象外のため待ちが長引く → Mitigation: 待機は呼び出し元の `ctx`（ジョブ cancel）で打ち切れる。各送信はタイムアウトで必ず終わるため、待機時間は「先行する待ち件数 ÷ 同時呼び出し上限 × タイムアウト秒数」で頭打ちになる。
- [Risk] DB 障害時は LLM が成功しても結果を捨てる（トークンは消費済み） → Mitigation: 計量の正確性を優先する意図的なトレードオフ。DB 障害時はエンジン全体が機能しないため実害は小さい。
- [Risk] 失敗時の入力推定は実際の課金と一致しない場合がある → Mitigation: 出所 `estimated` で区別し、`estimated_calls` で件数を示す。

## Migration Plan

1. マイグレーション（使用量テーブル追加）を #1 の埋め込みマイグレーションに追加。既存データは無い。
2. 既定は LLM 無効のため、デプロイしても挙動は変わらない（全機能が決定的処理）。
3. ローカル LLM を使う場合は `WK_LLM_ENABLED=true`・`WK_LLM_BASE_URL`・`WK_LLM_MODEL` を設定して再起動。商用へ切り替える場合は base URL・モデル・API キー（必要なら出力上限パラメータ名）を変更して再起動。
4. ロールバック: `WK_LLM_ENABLED=false` で再起動すれば LLM 利用は即停止する。テーブルの down マイグレーションは使用量記録を失うため、通常のロールバックでは実行しない。

## Open Questions

- 費用予測の比較対象とする商用モデルと単価の具体値。運用時に単価表ファイルへ設定する事項であり、コードに既定値を持たないため spec・設計・タスクには影響しない。
