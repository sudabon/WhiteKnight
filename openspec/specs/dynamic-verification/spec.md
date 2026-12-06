# dynamic-verification Specification

## Purpose
人が承認した候補についてだけ、承認時に提示した計画どおりのリクエストを許可範囲内の診断対象へ送り、決定的なオラクルで脆弱性の実在を判定して、証拠付きの所見として保存・提示する。承認されていない送信や計画から外れた送信が対象へ届かないことと、証拠の無い断定をしないことを構造的に保証する。

## Requirements

### Requirement: 検証開始 API
システムは `POST /projects/{id}/verify` を、プロジェクトが `awaiting_approval` で、かつ承認済み候補が 1 件以上あるときに限り受け付けなければならない（SHALL）。受け付けたら、`project-lifecycle` の遷移機構でプロジェクトを `verifying` へ遷移させ、検証ジョブを非同期に登録する。そのうえで、202 と `{"project_id":"<id>","state":"verifying","run_id":"<検証実行ID>","candidate_count":<件数>}` を返す。遷移とジョブ登録は、どちらか一方だけが確定してはならない（MUST NOT）。それ以外の場合はジョブを登録せず、状態も変えずに、次の応答を返さなければならない（SHALL）。

- `awaiting_approval` 以外の状態: 409（code `invalid_state`、メッセージに現在の状態を含める）
- 承認済み候補が 0 件: 409（code `no_approved_candidates`）
- 保存済み計画から再計算した計画ハッシュが承認時の計画ハッシュと一致しない候補がある: 409（code `plan_integrity_mismatch`）
- 存在しないプロジェクト: 404（code `not_found`）
- 未認証: 401

リクエストボディは不要とし、送られてきても無視しなければならない（MUST）。

#### Scenario: 承認済み候補がある状態で検証を開始する
- **WHEN** 承認済み候補を 2 件持つ `awaiting_approval` のプロジェクトに、オペレータ `op-1` が `POST /projects/{id}/verify` を送る
- **THEN** 202 と `state` `verifying`、`candidate_count` 2 が返る
- **AND** `audit-trail` に actor `op-1` の `awaiting_approval` → `verifying` の `state_transition` が記録される

#### Scenario: 承認済み候補が無い
- **WHEN** 候補はあるが 1 件も承認されていない `awaiting_approval` のプロジェクトに `POST /projects/{id}/verify` を送る
- **THEN** 409 と `{"error":{"code":"no_approved_candidates", ...}}` が返る
- **AND** プロジェクトは `awaiting_approval` のままで、検証ジョブは登録されない

#### Scenario: 状態が awaiting_approval 以外
- **WHEN** `created`、`investigating`、`verifying`、`reporting`、`done` のいずれかのプロジェクトに `POST /projects/{id}/verify` を送る
- **THEN** 409（code `invalid_state`）が返り、状態は変わらない

#### Scenario: 同時に開始要求を送る
- **WHEN** 承認済み候補を持つ同じプロジェクトに、`POST /projects/{id}/verify` を 2 件同時に送る
- **THEN** 1 件だけが 202 になり、もう 1 件は 409（code `invalid_state`）になる
- **AND** 検証ジョブは 1 件だけ登録される

#### Scenario: 未認証と存在しないプロジェクト
- **WHEN** `Authorization` ヘッダなしで送る場合と、存在しないプロジェクト ID に送る場合
- **THEN** それぞれ 401 と 404（code `not_found`）が返る

### Requirement: 検証対象の確定と承認済み候補への限定
システムは検証の開始を受け付けた時点で、その時点の承認済み候補と、各候補の承認時の計画ハッシュの組を検証対象として確定しなければならない（SHALL）。確定は状態遷移と同じトランザクションで行う。検証ジョブは、確定した候補だけに対して Check の Verify を実行しなければならない（SHALL）。確定していない候補（未承認、承認が無効化された、承認不可）について、診断対象へ送信してはならない（MUST NOT）。候補は候補 ID の昇順で 1 件ずつ実行し、ある候補の Verify が終わるまで次の候補の送信を始めてはならない（MUST NOT）。

#### Scenario: 未承認候補は送信されない
- **WHEN** 候補 `c-1`（承認済み）と `c-2`（未承認）を持つプロジェクトで検証を実行する
- **THEN** 診断対象は `c-1` の計画に含まれるリクエストだけを受信し、`c-2` の計画のリクエストは 1 件も受信しない
- **AND** 所見は `c-1` の 1 件だけが保存される

#### Scenario: 候補の逐次実行
- **WHEN** 承認済み候補 `c-a` と `c-b` を持つプロジェクトで検証を実行する
- **THEN** `c-b` の最初の送信は、`c-a` の Verify が終了した後に行われる

### Requirement: 実行前の計画ハッシュ照合と送信準備
システムは検証ジョブの最初の送信より前に、`verification-approval` の引き渡しを通じて承認済み計画を取得し直し、保存済み計画から再計算した計画ハッシュが承認時の計画ハッシュと一致すること、および取得した候補と計画ハッシュの組が検証対象の確定時の組と同一であることを確認しなければならない（SHALL）。1 件でも一致しなければ、どの候補も送信せずに検証ジョブを終了し、プロジェクトを理由コード `plan_integrity_mismatch` で `failed` に遷移させなければならない（MUST）。検証の送信には、この確認を通過した計画だけを使わなければならない（MUST）。認証コンテキストの資格情報を読み出せない場合も、1 件も送信せずに、理由コード `credentials_unavailable` で `failed` に遷移させなければならない（MUST）。候補のクラスに対応する Check が登録されていない場合は、その候補を送信せずに判定 `inconclusive`、理由コード `check_unavailable` の所見とし、残りの候補の検証を続けなければならない（SHALL）。

#### Scenario: 承認後に計画が改変されている
- **WHEN** 検証の開始を受け付けた後、検証ジョブが計画を取得する前に、承認済み候補 `c-1` の保存済み計画がデータベース上で直接書き換えられる
- **THEN** 診断対象への送信は 1 件も行われない
- **AND** プロジェクトは `failed` になり、`failure.code` は `plan_integrity_mismatch` である

#### Scenario: 開始時点で計画が改変されている
- **WHEN** 承認済み候補 `c-1` の保存済み計画が書き換えられた `awaiting_approval` のプロジェクトに `POST /projects/{id}/verify` を送る
- **THEN** 409（code `plan_integrity_mismatch`）が返り、プロジェクトは `awaiting_approval` のままで、検証ジョブは登録されない

#### Scenario: 資格情報を読み出せない
- **WHEN** 認証コンテキストの資格情報の復号に失敗する状態で検証ジョブが開始される
- **THEN** 診断対象への送信は 1 件も行われず、プロジェクトは `failed`（`failure.code` は `credentials_unavailable`）になる

#### Scenario: Check が登録されていない
- **WHEN** 承認済み候補のクラスの Check がレジストリに存在しない状態で検証を実行する
- **THEN** その候補は送信されず、所見は `inconclusive`、理由コード `check_unavailable` となる

### Requirement: 承認済み計画に一致しない送信の拒否と監査
システムは Verify 中の各送信を、その候補の承認済み計画と照合し、一致しない送信を Scope Gate へ渡さずに拒否しなければならない（SHALL）。一致の判定（メソッド、正規化した URL、ヘッダ、本文、認証コンテキスト名がすべて同一で、各計画エントリは 1 回だけ使える）は、資格情報を付与する前の要求に対して行う。拒否した送信は、`audit-trail` に `scope_decision`（判定 `denied`、理由コード `outside_approved_plan`、メソッド、ホスト、候補 ID を含む）として記録しなければならない（MUST）。計画外の送信を 1 回でも試みた候補の判定は `inconclusive`、理由コード `contract_violation` としなければならない（MUST）。計画の一部だけを送信して Verify を終えることは許容する。

#### Scenario: 計画外の送信は対象に届かない
- **WHEN** 承認済み計画に含まれない `GET /orders/999` を Check が送信しようとする
- **THEN** 診断対象はその要求を受信しない
- **AND** `audit-trail` に理由 `outside_approved_plan` の `scope_decision`（`denied`）が記録され、その候補の所見は `inconclusive`、理由コード `contract_violation` となる

#### Scenario: 計画の部分送信
- **WHEN** 6 件の計画のうち 2 件を送った時点で、Check が証拠付きで判定を返す
- **THEN** 2 件の送信はいずれも診断対象に届き、Check の判定がそのまま所見として保存される

### Requirement: 送信経路の合成順序
システムは Verify 中の送信を、必ず次の順序の経路で処理しなければならない（SHALL）。

1. 交信の記録（Check が渡した時点の要求を記録する）
2. 承認済み計画との照合
3. 送信結果の観測（監査の交信 ID と計測時間の取得）
4. 認証コンテキストの資格情報の付与
5. Scope Gate によるスコープ判定・流量制御・監査記録・送信

所見の証拠に記録される要求に、資格情報の値が含まれてはならない（MUST NOT）。承認済み計画に含まれる宛先であっても、送信時には Scope Gate の検査を省略してはならない（MUST NOT）。

#### Scenario: 証拠の要求に資格情報が入らない
- **WHEN** bearer 種別の認証コンテキスト `userA`（トークン `tok-A`）の計画リクエストを Verify が送信する
- **THEN** 診断対象は `Authorization: Bearer tok-A` 付きの要求を受信する
- **AND** 所見の証拠の要求には `Authorization` ヘッダが含まれず、認証コンテキスト名 `userA` が記録される
- **AND** `audit-trail` の `http_exchange` では `Authorization` の値が `****` になっている

#### Scenario: 承認後に宛先がスコープ外へ解決される
- **WHEN** 承認済み計画の宛先ホストが、検証時に `allowed_internal_cidrs` に含まれない内部アドレスへ解決される
- **THEN** 送信は Scope Gate により理由 `internal_address_blocked` で拒否され、診断対象に要求は届かない
- **AND** その交信は所見の証拠にエラー種別 `out_of_scope` として記録される

### Requirement: 送信の再試行と流量の扱い
システムは検証の送信を再試行してはならない（MUST NOT）。計画の 1 エントリにつき、診断対象への送信は高々 1 回とする。リダイレクトには追従してはならない（MUST NOT）。送信レートと同時送信数は、プロジェクトの `rate_limit_rps` と `max_concurrency` を超えてはならない（MUST NOT）。

#### Scenario: 503 応答でも再試行しない
- **WHEN** 診断対象が GET に 503 を返す
- **THEN** 診断対象が受信するその要求は 1 回だけで、`http_exchange` は試行番号 1 の 1 件だけが記録される

#### Scenario: レート上限の遵守
- **WHEN** `rate_limit_rps` が 2 のプロジェクトで、計画 5 件を並行して送信する Check を検証する
- **THEN** 診断対象が受信した 5 件の最初と最後の受信時刻の差は 1.9 秒以上である

### Requirement: 候補ごとの時間上限とエラーの写像
システムは候補ごとに Verify の時間上限（既定 10 分）を設け、超過した候補の判定を `inconclusive`、理由コード `verify_timeout` としなければならない（SHALL）。時間上限を過ぎた後、その候補の送信は診断対象へ渡してはならない（MUST NOT）。Check がエラーを返した場合やパニックを起こした場合は、判定を `inconclusive`、理由コード `verify_error` とし、プロセスを停止させずに次の候補へ進まなければならない（SHALL）。これらの場合も、それまでに行った交信は証拠として保存しなければならない（MUST）。

#### Scenario: Verify が時間上限を超える
- **WHEN** 時間上限を 2 秒に設定し、送信後に応答を待たずに停止し続ける Check の候補を検証する
- **THEN** 約 2 秒でその候補の所見は `inconclusive`、理由コード `verify_timeout` となり、次の候補の検証が始まる

#### Scenario: Verify 中のパニック
- **WHEN** 1 件送信した後にパニックを起こす Check の候補と、正常な候補を検証する
- **THEN** パニックした候補の所見は `inconclusive`、理由コード `verify_error` で、証拠に 1 件の交信を含む
- **AND** 正常な候補は通常どおり判定され、プロジェクトは `reporting` に遷移する

### Requirement: 取り消し時の送信停止
システムは `verifying` のプロジェクトが取り消された（`cancelled` へ遷移した）場合、検証ジョブからの新たな送信を直ちに止め、送信中の要求を中断しなければならない（SHALL）。取り消し後に所見を保存してはならず（MUST NOT）、プロジェクトの状態を `cancelled` から変えてはならない（MUST NOT）。

#### Scenario: 検証中の取り消し
- **WHEN** 応答に 2 秒かかる診断対象への計画を 10 件持つ候補の検証中に、`POST /projects/{id}/cancel` を送る
- **THEN** cancel の応答以降、診断対象は新たな要求を受信しない
- **AND** プロジェクトは `cancelled` のままで、検証ジョブの終了後も所見は保存されていない

### Requirement: 監査を記録できない場合の失敗
システムは、検証中の送信に伴う監査記録（Scope Gate の記録、または計画外送信の拒否の記録）が失敗した場合、それ以降の送信を行わずに検証ジョブを終了し、プロジェクトを理由コード `audit_unavailable` で `failed` に遷移させなければならない（SHALL）。監査に記録されていない送信が診断対象へ届いてはならない（MUST NOT）。

#### Scenario: 監査ストア障害時の検証
- **WHEN** 監査ストアへの書き込みが失敗する状態で検証ジョブが送信を試みる
- **THEN** 診断対象は要求を受信しない
- **AND** プロジェクトは `failed` になり、`failure.code` は `audit_unavailable` である

### Requirement: 検証の完了と遷移
システムは、確定したすべての候補について所見を 1 件ずつ保存した後に、プロジェクトを `verifying` から `reporting` へ遷移させなければならない（SHALL）。判定が `vulnerable` の所見が 0 件でも完了として扱う。LLM が無効化されている場合も、決定的な処理だけで完了しなければならない（MUST）。所見の保存に失敗した場合は、プロジェクトを `failed` に遷移させなければならない（SHALL）。

#### Scenario: すべての候補を処理して reporting へ
- **WHEN** 承認済み候補 3 件のプロジェクトで検証を実行する
- **THEN** 所見が 3 件保存され、プロジェクトは `reporting` に遷移する

#### Scenario: LLM 無効で完了する
- **WHEN** LLM を無効化した設定で、`inconclusive` になる候補を含む検証を実行する
- **THEN** プロジェクトは `reporting` まで遷移し、当該プロジェクトに stage `verifying` の LLM 呼び出しの記録は追加されない

### Requirement: 所見の内容と判定の確定
システムは、所見ごとに次の内容を保存しなければならない（SHALL）: 所見 ID、候補 ID、脆弱性クラス、対象エンドポイント ID、ソース位置（file:line）、暫定重大度、破壊性、判定（`vulnerable` / `not_vulnerable` / `inconclusive`）、判定根拠、理由コード（本 capability が判定を決めた場合のみ。それ以外は null）、承認時の計画ハッシュ、開始・終了時刻、証拠交信。`vulnerable` の所見は、応答を受信した交信を 1 件以上含み、判定根拠が空でないものに限らなければならない（MUST）。判定根拠と証拠は、マスク後に暗号化して保存しなければならない（MUST）。

#### Scenario: 証拠付きの vulnerable
- **WHEN** Check が、応答を受信した交信に基づき、判定根拠付きで `vulnerable` を返す
- **THEN** 所見の判定は `vulnerable` で、証拠に応答付きの交信が含まれ、理由コードは null である

#### Scenario: 証拠の無い vulnerable は保存されない
- **WHEN** Check が 1 件も送信せずに `vulnerable` を返す
- **THEN** 所見の判定は `inconclusive` となり、判定根拠に証拠不足による降格が記録される

#### Scenario: 生データに証拠が平文で残らない
- **WHEN** 応答本文に一意のマーカー文字列を含む交信を持つ所見を保存し、データベースの所見関連テーブルを直接読み出す
- **THEN** どの列にもマーカー文字列は含まれない

### Requirement: 証拠交信の記録と監査との対応付け
システムは、Verify 中に Check が行ったすべての送信試行（拒否されたものを含む）を、送信順に所見の証拠として保存しなければならない（SHALL）。各交信には、送信順の番号、一致した計画エントリの位置（計画外なら null）、認証コンテキスト名、要求（メソッド・URL・ヘッダ・本文）、応答（ステータス・ヘッダ・本文）またはエラー種別（`outside_approved_plan` `out_of_scope` `timeout` `connection_error` `cancelled` `send_error`）、送信開始時刻、所要時間、ネットワーク計測時間を含めなければならない（MUST）。Scope Gate を通って送信された交信には、対応する `audit-trail` の `http_exchange` のイベント ID を含めなければならない（MUST）。保存する本文は 64 KiB を上限に切り詰め、切り詰めたことを示さなければならない（SHALL）。秘密情報は `audit-trail` と同じ規則でマスクしなければならない（MUST）。

#### Scenario: 監査の交信との突合
- **WHEN** 検証が完了したプロジェクトで、`GET /projects/{id}/audit?type=http_exchange` の全イベントと全所見の証拠を突き合わせる
- **THEN** 各 `http_exchange` のイベント ID は、ちょうど 1 つの所見の、計画エントリ位置を持つ証拠交信に含まれている
- **AND** その所見の候補は検証開始時に承認済みだった

#### Scenario: 拒否された送信の記録
- **WHEN** Check が 3 件送信し、そのうち 1 件が計画外として拒否される
- **THEN** 証拠には送信順に 3 件の交信が含まれ、拒否された 1 件は計画エントリ位置と監査の交信 ID が null で、エラー種別 `outside_approved_plan` を持つ

#### Scenario: 応答に含まれる登録済み秘密値のマスク
- **WHEN** 登録済みの秘密値 `tok-userB-001` が応答本文に現れる交信を証拠として保存し、所見詳細を取得する
- **THEN** 本文の該当箇所は `****` で表示される

### Requirement: オラクルの共通結果形式
システムは Check が判定に使う汎用のオラクル部品として、応答の観測と比較、差分、真偽差、時間差、ステータス/スキーマ乖離を提供しなければならない（SHALL）。各オラクルは「兆候あり（`signal`）」「兆候なし（`no_signal`）」「判定不能（`indeterminate`）」の 3 値と、人が読める判定根拠を返す。判定根拠は入力が同じなら同じ文字列でなければならない（MUST）。入力となる応答が欠けている（エラーで応答なし）、比較に使う応答本文が記録上限で切り詰められている、計測時間を取得できない、または必要な標本数に満たない場合は、`indeterminate` を返さなければならない（MUST）。オラクルは診断対象へ送信してはならず（MUST NOT）、脆弱性クラスごとの最終判定（`vulnerable` など）を返してはならない（MUST NOT）。最終判定への写像は各 Check が行う。

#### Scenario: 応答欠落は判定不能
- **WHEN** いずれかのオラクルに、エラーで応答を得られなかった交信を入力する
- **THEN** 結果は `indeterminate` で、判定根拠に応答欠落が示される

#### Scenario: 切り詰められた本文は判定不能
- **WHEN** 記録上限で切り詰められた応答本文を差分オラクルの比較に入力する
- **THEN** 結果は `indeterminate` で、判定根拠に切り詰めが示される

### Requirement: 応答の観測と比較の部品
システムは Check が受け取った応答から、ステータスコード、本文、記録上限による切り詰めの有無、応答の有無を観測値として取り出す手段を提供しなければならない（SHALL）。ステータスは `2xx`、`3xx`、拒否（401・403・404）、その他の `4xx`、`5xx`、応答なしに分類できなければならない（MUST）。2 つの観測値について、次の比較を提供しなければならない（SHALL）。

- 本文の同等性: 両方の本文が JSON として解釈できる場合は、キー順と空白を除いた値の一致とする。どちらかが JSON として解釈できない場合は、バイト列の一致とする。Check は、比較から除外する項目と、比較に使う項目だけを、JSON Pointer で指定できる。
- 応答の同等性: ステータスコードが一致し、かつ本文が同等であること。
- どちらかの本文が切り詰められている、またはどちらかが応答なしの場合は、同等とせず、比較不能である旨を返す。

#### Scenario: キー順と空白だけが異なる JSON
- **WHEN** 2 つの 200 応答の本文が `{"id":2001,"owner":"userB"}` と `{ "owner": "userB", "id": 2001 }` である
- **THEN** 本文の同等性と応答の同等性は、どちらも同等と判定される

#### Scenario: 指定した項目だけを比較する
- **WHEN** 比較に使う項目として `/id` と `/owner` を指定し、2 つの本文が `fetched_at` の値だけ異なる
- **THEN** 本文は同等と判定される

#### Scenario: JSON でない本文
- **WHEN** 2 つの本文が JSON として解釈できず、1 バイトだけ異なる
- **THEN** 本文は同等でないと判定される

#### Scenario: 切り詰めの検出
- **WHEN** 応答本文が記録上限で切り詰められた交信から観測値を取り出す
- **THEN** 観測値は切り詰めありを示し、その観測値を使う比較は比較不能を返す

### Requirement: 差分オラクル
システムは、基準応答（例: 所有者自身による取得）と試行応答（例: 他主体による取得）を受け取る差分オラクルを提供しなければならない（SHALL）。既定の規則は次のとおりとする。Check はこの結果と比較の部品を組み合わせ、クラス固有の判定表を適用できる。

- 基準応答が 2xx で、試行応答が 2xx かつ基準応答と本文が同等: `signal`
- 基準応答が 2xx で、試行応答が拒否（401・403・404）: `no_signal`
- 上記以外（基準応答が 2xx でない、2xx だが本文が同等でない、比較不能、応答なし、3xx など）: `indeterminate`

#### Scenario: 他主体が同じオブジェクトを取得できる
- **WHEN** 基準応答が 200 `{"id":"o-B1","owner":"userB","total":10}`、試行応答が 200 `{"total":10,"owner":"userB","id":"o-B1"}` である
- **THEN** 差分オラクルは `signal` を返す

#### Scenario: 他主体の取得が拒否される
- **WHEN** 基準応答が 200、試行応答が 404 である
- **THEN** 差分オラクルは `no_signal` を返す

#### Scenario: 基準応答が失敗している
- **WHEN** 基準応答が 500、試行応答が 200 である
- **THEN** 差分オラクルは `indeterminate` を返す

#### Scenario: 2xx だが内容が異なる
- **WHEN** 基準応答が 200 `{"id":"o-B1"}`、試行応答が 200 `{"id":"o-A1"}` である
- **THEN** 差分オラクルは `indeterminate` を返す

### Requirement: 真偽差オラクル
システムは、1 ラウンドを「ベースライン応答・真条件応答・偽条件応答」の組とし、2 ラウンド以上を受け取る真偽差オラクルを提供しなければならない（SHALL）。同等の判定には「応答の同等性」を使う。判定は次のとおりとしなければならない（MUST）。

- `signal`: すべてのベースライン応答が 2xx で互いに同等、偽条件応答が互いに同等であり、すべてのラウンドで真条件応答がそのラウンドのベースラインと同等、かつ偽条件応答がベースラインと同等でない
- `no_signal`: すべてのベースライン応答が 2xx で互いに同等であり、すべてのラウンドで真条件応答がそのラウンドのベースラインと同等でない
- `indeterminate`: 上記以外（ベースラインが不安定または 2xx でない、応答なし、比較不能、ラウンド間で結果が揺れるなど）

#### Scenario: 偽条件だけが一貫して異なる
- **WHEN** 3 ラウンドのすべてで、ベースラインと真条件が同じ 1 件の検索結果を返し、偽条件が空配列を返す
- **THEN** 真偽差オラクルは `signal` を返す

#### Scenario: 真条件がベースラインを再現しない
- **WHEN** 3 ラウンドのすべてで、ベースラインが 1 件の検索結果を返し、真条件と偽条件が空配列を返す
- **THEN** 真偽差オラクルは `no_signal` を返す

#### Scenario: ベースラインが不安定
- **WHEN** ラウンドごとにベースラインの本文が変わる
- **THEN** 真偽差オラクルは `indeterminate` を返し、判定根拠にベースラインが不安定である旨が示される

#### Scenario: ラウンド間で結果が揺れる
- **WHEN** 1 ラウンド目は真条件がベースラインと同等、2 ラウンド目は同等でない
- **THEN** 真偽差オラクルは `indeterminate` を返す

### Requirement: 時間差の計測と時間差オラクル
システムは Check が送信と同時に計測時間を得る手段を提供しなければならない（SHALL）。計測時間は Scope Gate が測った接続開始から本文受信完了までの時間とし、流量制御や同時実行制御の待機時間を含めてはならない（MUST NOT）。Scope Gate の計測値を取得できない場合は、「計測不能」として返さなければならず、送信前後の経過時間などで代用してはならない（MUST NOT）。

時間差オラクルは、ベースラインの計測時間と時間差要求の計測時間をそれぞれ 3 件以上と、遅延秒数 D を受け取る。ベースラインの最大値を M、最小値を m として、既定の規則は次のとおりとする（係数 0.5・0.8・0.5 は Check が指定できる）。

- `indeterminate`: `M − m` が `0.5 × D` 以上、計測不能の標本がある、時間差要求に応答の無いもの（タイムアウトを含む）がある
- `signal`: すべての時間差要求の計測時間が `M + 0.8 × D` 以上
- `no_signal`: すべての時間差要求の計測時間が `M + 0.5 × D` 未満
- 上記以外は `indeterminate`

#### Scenario: 一貫した遅延
- **WHEN** ベースラインが 100ms・120ms・110ms、D が 3 秒、時間差要求が 3150ms・3200ms・3120ms である
- **THEN** 時間差オラクルは `signal` を返す

#### Scenario: 遅延が観測されない
- **WHEN** ベースラインが 100ms・120ms・110ms、D が 3 秒、時間差要求が 125ms・118ms・130ms である
- **THEN** 時間差オラクルは `no_signal` を返す

#### Scenario: 遅延が一部だけ
- **WHEN** ベースラインが 100ms・120ms・110ms、D が 3 秒、時間差要求が 130ms・115ms・3200ms である
- **THEN** 時間差オラクルは `indeterminate` を返す

#### Scenario: ベースラインの揺らぎが大きい
- **WHEN** D が 3 秒で、ベースラインが 100ms・2000ms・150ms である
- **THEN** 時間差オラクルは `indeterminate` を返し、判定根拠にベースラインの揺らぎが示される

#### Scenario: 流量待ちは計測時間に含まれない
- **WHEN** `rate_limit_rps` が 0.5 のプロジェクトで、応答に約 100ms かかる診断対象へ、計測付きで 3 件を順に送信する
- **THEN** 3 件の計測時間はいずれも 1 秒未満である（各送信前の約 2 秒の流量待ちを含まない）

#### Scenario: 計測不能
- **WHEN** Scope Gate を経由しない送信手段（テスト用の送信手段など）で計測付きの送信を行い、その計測値を時間差オラクルに入力する
- **THEN** 計測値は計測不能を示し、時間差オラクルは `indeterminate` を返す

### Requirement: ステータス/スキーマ乖離オラクル
システムは、応答と、期待するステータスコードの集合と、任意の応答スキーマを受け取るステータス/スキーマ乖離オラクルを提供しなければならない（SHALL）。応答が期待集合に無い 2xx である場合、またはスキーマが与えられ、JSON 本文にスキーマで宣言されていないプロパティが含まれる場合は、乖離の内容（予期しないステータス、宣言外プロパティのパス）を添えて `signal` を返さなければならない（MUST）。応答が期待集合に含まれ、宣言外プロパティが無ければ `no_signal` を返す。スキーマが与えられているのに本文を JSON として解釈できない場合、および期待集合に無い 2xx 以外の応答は `indeterminate` とする。

#### Scenario: 拒否を期待した要求に 2xx が返る
- **WHEN** 期待集合が `{401, 403}` で、匿名の要求に 200 が返る
- **THEN** オラクルは予期しないステータス 200 を示して `signal` を返す

#### Scenario: スキーマ外のプロパティの露出
- **WHEN** スキーマが `id` と `name` だけを宣言し、200 の本文が `{"id":1,"name":"a","password_hash":"x"}` である
- **THEN** オラクルは宣言外プロパティ `password_hash` を示して `signal` を返す

#### Scenario: 期待どおりの応答
- **WHEN** 期待集合が `{200}` で、本文がスキーマで宣言されたプロパティだけを含む 200 応答である
- **THEN** オラクルは `no_signal` を返す

### Requirement: LLM による inconclusive の注記
システムは LLM が有効な場合に限り、判定が `inconclusive` の所見に対して、LLM による解釈の注記を付けることができなければならない（SHALL）。注記は出所 `llm` として判定根拠と区別して保存し、判定値を変えてはならない（MUST NOT）。LLM の出力に基づいて判定を `vulnerable` または `not_vulnerable` に変更する経路を持ってはならない（MUST NOT）。LLM 呼び出しは stage `verifying` として計量し、送信する内容はマスク済みの判定根拠と証拠の抜粋に限らなければならない（MUST）。LLM が無効、利用不可、または失敗した場合は、注記を付けずに処理を続けなければならない（SHALL）。判定が `vulnerable` または `not_vulnerable` の所見には LLM を呼び出してはならない（MUST NOT）。

#### Scenario: LLM が脆弱と述べても判定は変わらない
- **WHEN** `inconclusive` の所見について、LLM が「この応答は脆弱性を示している」と返す
- **THEN** 所見の判定は `inconclusive` のままで、LLM の文章は出所 `llm` の注記として保存される
- **AND** トークン使用量に stage `verifying` の呼び出しが 1 件記録される

#### Scenario: LLM の失敗
- **WHEN** `inconclusive` の所見について LLM 呼び出しがタイムアウトする
- **THEN** 所見は注記なし（`llm_note` が null）で保存され、検証は `reporting` まで完了する

#### Scenario: 確定判定には LLM を使わない
- **WHEN** 判定が `vulnerable` と `not_vulnerable` の所見だけが生じる検証を、LLM 有効の設定で実行する
- **THEN** stage `verifying` の LLM 呼び出しは記録されない

### Requirement: 所見一覧 API
システムは `GET /projects/{id}/findings` で、プロジェクトの所見を返さなければならない（SHALL）。

- `reporting` / `done`: `{"project_id","state","progress":{"total","completed"},"summary":{"vulnerable","not_vulnerable","inconclusive"},"findings":[...]}` を返す。`findings` は候補 ID の昇順で、各要素は所見 ID、候補 ID、クラス、エンドポイント ID、ソース位置、暫定重大度、破壊性、判定、理由コード、マスク済みの判定根拠、LLM 注記（無ければ null）、計画ハッシュ、証拠交信の件数、開始・終了時刻を含む。キーは順に `id`、`candidate_id`、`class`、`endpoint_id`、`source_ref`（`{file, line}`）、`tentative_severity`、`destructive`、`verdict`、`reason_code`、`reasoning`、`llm_note`、`plan_hash`、`exchange_count`、`started_at`、`finished_at` とする。証拠交信の本文は含めない。
- `verifying`: 進捗だけを返す。`progress` に確定した候補数と完了した候補数を入れ、`summary` と `findings` は null とする。
- 上記以外の状態: 409（code `invalid_state`）

クエリ `verdict`（`vulnerable` `not_vulnerable` `inconclusive` のカンマ区切り）で `findings` を絞り込めなければならない（SHALL）。`summary` は絞り込みに関係なく全件の内訳を返す。未定義の判定値は 422 としなければならない（MUST）。存在しないプロジェクトは 404、未認証は 401 とする。

#### Scenario: 判定で絞り込む
- **WHEN** `vulnerable` 1 件、`not_vulnerable` 1 件、`inconclusive` 1 件の所見を持つ `reporting` のプロジェクトで `GET /projects/{id}/findings?verdict=vulnerable,inconclusive` を要求する
- **THEN** `findings` には 2 件が返り、`summary` は 1・1・1 である

#### Scenario: 検証中は進捗だけを返す
- **WHEN** 承認済み候補 3 件のうち 1 件の検証が終わった `verifying` のプロジェクトで `GET /projects/{id}/findings` を要求する
- **THEN** 200 と `progress` `{"total":3,"completed":1}` が返り、`findings` は null である

#### Scenario: 検証前の状態
- **WHEN** `awaiting_approval` のプロジェクトで `GET /projects/{id}/findings` を要求する
- **THEN** 409（code `invalid_state`）が返る

#### Scenario: 未定義の判定値
- **WHEN** `GET /projects/{id}/findings?verdict=maybe` を要求する
- **THEN** 422 とエラー JSON が返る

### Requirement: 所見詳細 API
システムは `GET /projects/{id}/findings/{finding_id}` で、所見一覧の項目に加えて証拠交信のすべて（送信順）を返さなければならない（SHALL）。交信は `exchanges` 配列に入れ、各交信は、送信順の番号、計画エントリ位置、認証コンテキスト名、監査の交信 ID、要求、応答またはエラー種別、送信開始時刻、所要時間、ネットワーク計測時間を含む。キーは順に `seq`、`plan_index`、`auth_ctx`、`audit_exchange_id`、`request`、`response`（応答が無ければ `null`）、`error_kind`、`started_at`、`duration_ms`、`network_duration_ms` とする。本文は `body`、`body_encoding`（`utf8` / `base64`）、`body_truncated` で表す。表示時には現時点の登録済み秘密値で再マスクしなければならない（MUST）。所見一覧 API と同じ状態の条件（`reporting` / `done` のみ。`verifying` 中は 409）を適用し、存在しない所見 ID は 404（code `not_found`）としなければならない（SHALL）。

#### Scenario: 証拠交信の取得
- **WHEN** 交信 3 件を持つ所見の詳細を要求する
- **THEN** 3 件の交信が送信順に返り、各交信に計画エントリ位置と監査の交信 ID が含まれる

#### Scenario: 存在しない所見
- **WHEN** 別プロジェクトの所見 ID、または存在しない所見 ID を指定して要求する
- **THEN** 404（code `not_found`）が返る
