# token-metering Specification

## Purpose
LLM 呼び出しごとの入出力トークン・所要時間・結果をプロジェクトと工程（investigating / verifying / reporting）単位で記録し、設定した単価表に基づいて商用 LLM へ移行した場合の費用を予測できるようにする。プロンプト本文は保存せず、推定値は推定であることを明示する。

## Requirements

### Requirement: 呼び出しごとの使用量記録
システムは LLM エンドポイントへの HTTP 送信を開始したすべての呼び出し（成功・失敗・中断を問わない）について、プロジェクトID・工程・用途識別子・要求モデル名・応答モデル名（得られた場合）・入力トークン数・出力トークン数・トークン数の出所（`reported` / `estimated`）・所要時間（ミリ秒）・結果（`success` / `timeout` / `upstream_error` / `invalid_response` / `canceled`）・記録時刻を1件の使用量記録として永続化しなければならない（SHALL）。失敗した呼び出しで応答から有効な `usage` が得られない場合は、リクエスト本文の書き込みを完了していれば入力トークン数をマスク後入力からの推定値、完了していなければ 0 とし、出力トークン数を 0、出所を `estimated` としなければならない（MUST）。HTTP 送信を開始しなかった呼び出し（`unavailable` / `invalid_request` / `masking_failed`、および送信開始前に中断された `canceled`）を記録してはならず、使用量記録を更新・削除する API を提供してはならない（MUST NOT）。

#### Scenario: 成功した呼び出しの記録
- **WHEN** 工程 `investigating`・用途 `normalize.auth_inference` で呼び出し、LLM 応答の `usage` が `prompt_tokens: 120`、`completion_tokens: 30` である
- **THEN** 当該プロジェクトに、工程 `investigating`、用途 `normalize.auth_inference`、入力 120、出力 30、出所 `reported`、結果 `success` の使用量記録が1件追加される

#### Scenario: 失敗した呼び出しの記録
- **WHEN** 送信後に呼び出しが `timeout` で失敗する
- **THEN** 結果 `timeout`、出力トークン 0、送信したマスク後入力からの推定入力トークン数、出所 `estimated` の使用量記録が1件追加される

#### Scenario: 接続できなかった呼び出しの記録
- **WHEN** LLM エンドポイントのポートが接続を拒否し、呼び出しが `upstream_error` で失敗する
- **THEN** 結果 `upstream_error`、入力・出力トークン 0、出所 `estimated` の使用量記録が1件追加される

#### Scenario: 送信しなかった呼び出しは記録しない
- **WHEN** 呼び出しが `unavailable`・`invalid_request`・`masking_failed` のいずれかで失敗する、または同時呼び出し上限による送信待機中に呼び出し元が中断する
- **THEN** 使用量記録は追加されない

### Requirement: usage 欠落時のトークン推定
システムは LLM 応答に `usage` が無い場合、または入力・出力いずれかのトークン数が欠落・負値・非整数の場合、送信したマスク後の入力と受信した出力本文から決定的な推定方法で該当するトークン数を算出し、その使用量記録の出所を `estimated` としなければならない（SHALL）。同一の入力・出力に対する推定値は常に同一でなければならない（MUST）。

#### Scenario: usage 欠落時は推定値を記録する
- **WHEN** LLM 応答が空でない本文を含み `usage` を含まない
- **THEN** 使用量記録の入力・出力トークン数はいずれも 1 以上の推定値であり、出所は `estimated` である

#### Scenario: 推定の決定性
- **WHEN** 同一のメッセージ列と同一の応答本文で `usage` 欠落の呼び出しを2回行う
- **THEN** 2件の使用量記録の入力・出力トークン数はそれぞれ一致する

### Requirement: 記録できない呼び出し結果の不使用
システムは使用量記録の永続化に失敗した場合、その呼び出しの応答本文を呼び出し元へ返さず、失敗 `metering_failed` を返さなければならない（SHALL）。

#### Scenario: 記録失敗時は結果を返さない
- **WHEN** LLM エンドポイントが正常に応答したが、使用量記録の永続化が失敗する
- **THEN** 呼び出しは `metering_failed` で失敗し、応答本文は呼び出し元に返らない

### Requirement: プロンプト・応答本文と API キーの非保存
システムは使用量記録・アプリケーションログのいずれにも、プロンプト本文・応答本文・LLM の API キーを保存または出力してはならない（MUST NOT）。

#### Scenario: 本文が残らない
- **WHEN** 一意なマーカー文字列を含むプロンプトで呼び出し、LLM がそのマーカーを含む本文を返す
- **THEN** 使用量記録とその呼び出し中に出力されたアプリケーションログのいずれにもマーカー文字列が含まれない
- **AND** アプリケーションログに API キーの値が含まれない

### Requirement: 単価表の設定と検証
システムは設定で指定された単価表ファイルを起動時に読み込み、各エントリについて一意な名前・通貨コード（英大文字3文字）・入力 1,000,000 トークンあたり単価・出力 1,000,000 トークンあたり単価（いずれも 0 以上の10進数）を受け付けなければならない（SHALL）。単価表ファイルが指定されているが読めない・解釈できない、名前が重複する、単価が負または数値でない、通貨コードが欠落または不正のいずれかに該当する場合は起動を失敗させ、単価表ファイルが指定されていない場合は空の単価表で起動しなければならない（MUST）。

#### Scenario: 正しい単価表の読み込み
- **WHEN** 名前 `commercial-a`・通貨 `USD`・入力単価 `3.00`・出力単価 `15.00` のエントリを持つ単価表を指定して起動する
- **THEN** エンジンは起動し、使用量 API の予測費用に `commercial-a` のエントリが含まれる

#### Scenario: 不正な単価表での起動失敗
- **WHEN** 同じ名前のエントリが2件ある、または入力単価が `-1` の単価表を指定して起動する
- **THEN** エンジンは起動せず、単価表の不正箇所を示すエラーを出力する

#### Scenario: 単価表未指定
- **WHEN** 単価表ファイルを指定せずに起動する
- **THEN** エンジンは起動し、使用量 API の予測費用は空の配列になる

### Requirement: 工程別使用量と予測費用の参照 API
システムは `GET /projects/{id}/llm-usage` で当該プロジェクトの使用量記録を集計し、`project_id`、`llm_enabled`（現在の LLM 有効設定）、`model`（現在の設定モデル名、無効時は空）、`totals`（全体合計）、`by_stage`（`investigating` / `verifying` / `reporting` の3工程を記録の有無に関わらず常にこの順で含む）、`has_estimated`、`cost_forecasts` を返さなければならない（SHALL）。`totals` と `by_stage` の各要素は `calls`・`succeeded`・`failed`・`input_tokens`・`output_tokens`・`estimated_calls`・`duration_ms` を含み、`cost_forecasts` は単価表の各エントリについて `pricing`（名前）・`currency`・`input_per_1m`・`output_per_1m`・`total`・`by_stage`（工程別の予測費用）を含み、予測費用は「入力トークン合計 ÷ 1,000,000 × 入力単価 ＋ 出力トークン合計 ÷ 1,000,000 × 出力単価」を小数第6位に丸めた値でなければならない（MUST）。このエンドポイントはオペレータ認証を必須とし（未認証は 401）、存在しないプロジェクトには 404 を返し、プロジェクトの状態（`cancelled` / `failed` を含む）に関わらず参照可能でなければならない（MUST）。

#### Scenario: 工程別の集計
- **WHEN** 工程 `investigating` に入力/出力が 100/20 と 200/40 の2件、工程 `reporting` に 50/10 の1件の使用量記録があるプロジェクトの使用量を取得する
- **THEN** `by_stage` の `investigating` は `calls: 2`・`input_tokens: 300`・`output_tokens: 60`、`verifying` はすべて 0、`reporting` は `calls: 1`・`input_tokens: 50`・`output_tokens: 10` であり、`totals` は `calls: 3`・`input_tokens: 350`・`output_tokens: 70` である

#### Scenario: 予測費用の算出
- **WHEN** 入力トークン合計 1,000,000・出力トークン合計 500,000 のプロジェクトについて、単価表に `commercial-a`（`USD`、入力 3.00、出力 15.00）がある状態で使用量を取得する
- **THEN** `cost_forecasts` の `commercial-a` の `total` は 10.5、`currency` は `USD` である

#### Scenario: 推定値を含むことの明示
- **WHEN** 出所 `estimated` の使用量記録を1件以上含むプロジェクトの使用量を取得する
- **THEN** `has_estimated` は `true` であり、該当する工程と `totals` の `estimated_calls` にその件数が含まれる

#### Scenario: 記録の無いプロジェクト
- **WHEN** 使用量記録が1件も無いプロジェクトの使用量を取得する
- **THEN** `totals` と3工程の値はすべて 0、`has_estimated` は `false`、各予測費用の `total` は 0 である

#### Scenario: 終了状態のプロジェクトでも参照できる
- **WHEN** 使用量記録を持つプロジェクトが `cancelled` に遷移した後に使用量を取得する
- **THEN** 遷移前と同じ集計結果が返る

#### Scenario: 未認証と存在しないプロジェクト
- **WHEN** `Authorization` ヘッダ無しで取得する、または存在しないプロジェクトIDで取得する
- **THEN** それぞれ 401、404 がエラー形式 `{"error":{"code":"...","message":"..."}}` で返る
