# scope-gate Specification

## Purpose
診断対象への能動 HTTP 送信を単一の送信口（Scope Gate / Sender）に集約する。プロジェクトに登録された許可ドメインと内部宛先の明示許可だけを根拠に、送信前の拒否、接続先 IP の固定、流量制御、監査記録を構造的に強制する。設定漏れや実装ミスがあっても、無認可の宛先へ送信されないようにする。

## Requirements

### Requirement: 単一の送信口
システムは、診断対象への能動 HTTP 送信をすべて Scope Gate 経由で行わなければならない（SHALL）。Scope Gate を経由しない送信経路を提供してはならない（MUST NOT）。Scope Gate は送信ごとにプロジェクトを特定し、そのプロジェクトの `allowed_api_domains` `allowed_internal_cidrs` `rate_limit_rps` `max_concurrency` `request_timeout_seconds` に基づいて判定と制御を行わなければならない（SHALL）。

#### Scenario: プロジェクト設定に基づく送信
- **WHEN** `allowed_api_domains` が `["api.example.com"]` のプロジェクト P で、`https://api.example.com/orders/1` への GET を Scope Gate に依頼する
- **THEN** Scope Gate は P の設定で判定して送信し、応答を呼び出し元に返す
- **AND** P の監査に `scope_decision`（`allowed`）と `http_exchange` が記録される

#### Scenario: 他プロジェクトの許可は流用されない
- **WHEN** プロジェクト P の allowlist に無く、別プロジェクト Q の allowlist にはあるホストへの送信を、P として依頼する
- **THEN** 送信は行われず、スコープ外エラーが返る

### Requirement: 送信前の allowlist 照合
Scope Gate は、接続を開始する前に宛先ホストを `allowed_api_domains` と照合しなければならない（SHALL）。一致しない場合は送信せず、呼び出し元にスコープ外エラー（`ErrOutOfScope`、理由 `host_not_allowed`）を返さなければならない（SHALL）。

照合規則は次のとおり。
- 完全一致エントリ（例 `api.example.com`）は同一ホストだけに一致する。
- サフィックスエントリ（例 `*.example.com`）は、そのドメインの 1 階層以上のサブドメインに一致する。apex（`example.com`）や、文字列として末尾が一致するだけの別ドメイン（`badexample.com`）には一致しない。
- 照合の前に、ホスト名を小文字に正規化し、末尾のドットを除去し、国際化ドメイン名を ASCII 表現（Punycode）に変換する。
- ポート番号は照合に用いない。
- IP アドレスリテラルのホストは、同じアドレスを表すエントリにだけ一致する。

#### Scenario: 完全一致エントリへの一致
- **WHEN** allowlist が `["api.example.com"]` のとき、`https://API.Example.com./v1/users` への送信を依頼する
- **THEN** ホストは `api.example.com` に正規化されて一致し、送信が許可される

#### Scenario: 完全一致エントリはサブドメインに一致しない
- **WHEN** allowlist が `["api.example.com"]` のとき、`https://x.api.example.com/` への送信を依頼する
- **THEN** 送信は行われず、理由 `host_not_allowed` のスコープ外エラーが返る

#### Scenario: サフィックスエントリは多階層サブドメインに一致し apex に一致しない
- **WHEN** allowlist が `["*.example.com"]` のとき、`https://a.b.example.com/`、`https://example.com/`、`https://badexample.com/` への送信をそれぞれ依頼する
- **THEN** `a.b.example.com` だけが許可され、`example.com` と `badexample.com` は理由 `host_not_allowed` で拒否される

#### Scenario: 拒否時は宛先に到達しない
- **WHEN** allowlist 外のホストへの送信を依頼する
- **THEN** 宛先への TCP 接続は開始されず、名前解決も行われない
- **AND** 監査に理由 `host_not_allowed` の `scope_decision`（`denied`）が記録される

### Requirement: スキームと URL 形式の制限
Scope Gate は、スキームが `http` または `https` で、ホストを持ち、ユーザ情報（`user:pass@`）を含まない URL だけを送信しなければならない（SHALL）。それ以外の URL は送信せず、スコープ外エラーを返さなければならない（SHALL）。理由は、スキーム違反なら `scheme_not_allowed`、それ以外の形式違反なら `invalid_url` とする。

#### Scenario: http/https 以外のスキームを拒否
- **WHEN** `ftp://api.example.com/x` や `file:///etc/passwd` への送信を依頼する
- **THEN** 送信は行われず、理由 `scheme_not_allowed` のスコープ外エラーが返り、`scope_decision`（`denied`）が記録される

#### Scenario: ユーザ情報付き URL を拒否
- **WHEN** allowlist 内ホストに対して `https://user:pw@api.example.com/` への送信を依頼する
- **THEN** 送信は行われず、理由 `invalid_url` のスコープ外エラーが返る

### Requirement: 名前解決後の IP 検査と固定接続
Scope Gate は、宛先ホスト名を送信のたびに名前解決し、得られたすべての IP アドレスを内部宛先規則で検査しなければならない（SHALL）。1 つでも許可されない IP が含まれる場合は、送信せずにスコープ外エラー（理由 `internal_address_blocked`）を返さなければならない（SHALL）。許可した場合は、検査済みの IP アドレスにだけ接続しなければならない（SHALL）。接続時に再度名前解決した結果を使ってはならない（MUST NOT）。TLS のサーバ名検証と `Host` ヘッダには元のホスト名を用いなければならない（SHALL）。名前解決に失敗した場合は送信せず、スコープ外とは区別できる名前解決エラーを返し、理由 `resolution_failed` の `scope_decision`（`denied`）を記録しなければならない（SHALL）。

#### Scenario: 解決結果に内部アドレスが混在する
- **WHEN** allowlist 内のホスト `api.example.com` が `203.0.113.10` と `127.0.0.1` に解決され、`allowed_internal_cidrs` が未指定である
- **THEN** 送信は行われず、理由 `internal_address_blocked` のスコープ外エラーが返る
- **AND** `scope_decision` に解決された全 IP が記録される

#### Scenario: DNS リバインディングで内部アドレスに接続しない
- **WHEN** 名前解決の 1 回目は `203.0.113.10` を返し、2 回目以降は `127.0.0.1` を返すように細工されたホストへ送信する
- **THEN** 接続先は検査済みの `203.0.113.10` だけであり、`127.0.0.1` への接続は発生しない

#### Scenario: 名前解決失敗
- **WHEN** allowlist 内だが解決できないホストへの送信を依頼する
- **THEN** 送信は行われず、名前解決エラーが返り、理由 `resolution_failed` の `scope_decision` が記録される

### Requirement: 内部宛先の遮断と明示許可
Scope Gate は、内部宛先の IP アドレスへの送信を遮断しなければならない（SHALL）。ただし、そのアドレスが `allowed_internal_cidrs` のいずれかに含まれる場合は送信できる。内部宛先とは次のアドレスを指す。
- ループバック、プライベート（RFC 1918、IPv6 ULA）、リンクローカル、キャリアグレード NAT 共有アドレス
- クラウドメタデータアドレス（`169.254.169.254`、`fd00:ec2::254`、`100.100.100.200` など）
- 予約アドレス（`240.0.0.0/4`、`192.0.0.0/24` など）とベンチマーク用アドレス（`198.18.0.0/15`）
- 内部 IPv4 を埋め込んだ IPv6 表現（IPv4 射影アドレス、NAT64 プレフィックス）

メタデータアドレスは、その単一アドレス（`/32` または `/128`）が明示的に列挙された場合に限って許可しなければならない（SHALL）。未指定アドレス（`0.0.0.0`、`::`）、マルチキャスト、ブロードキャストは、設定にかかわらず常に遮断しなければならない（SHALL）。URL のホストが IP アドレスリテラルの場合も、同じ規則を適用しなければならない（SHALL）。

#### Scenario: メタデータ IP の既定遮断
- **WHEN** allowlist 内ホストが `169.254.169.254` に解決される
- **THEN** 送信は行われず、理由 `internal_address_blocked` のスコープ外エラーが返る

#### Scenario: 内部 CIDR の明示許可
- **WHEN** `allowed_internal_cidrs` が `["127.0.0.0/8"]` で、allowlist 内ホストが `127.0.0.1` に解決される
- **THEN** 送信が許可され、`scope_decision` に一致した CIDR が記録される

#### Scenario: 広い CIDR ではメタデータ IP を許可しない
- **WHEN** `allowed_internal_cidrs` が `["169.254.0.0/16"]` で、宛先が `169.254.169.254` に解決される
- **THEN** 送信は行われず、理由 `internal_address_blocked` で拒否される

#### Scenario: IPv4 射影 IPv6 表現の遮断
- **WHEN** allowlist 内ホストが `::ffff:127.0.0.1` に解決される
- **THEN** 埋め込まれた IPv4 アドレス `127.0.0.1` として評価され、内部宛先として遮断される

### Requirement: リダイレクトの扱い
Scope Gate は、既定ではリダイレクトに追従せず、3xx 応答をそのまま呼び出し元に返さなければならない（SHALL）。呼び出し元が追従を明示的に指定した場合は、ホップごとに URL 形式・allowlist・名前解決後 IP の検査をやり直し、ホップごとに `scope_decision` と `http_exchange` を記録しなければならない（SHALL）。スコープ外のホップに到達した時点で追従を止めて、そのホップへは送信せずにスコープ外エラーを返さなければならない（SHALL）。追従回数は上限を超えてはならない（MUST NOT）。別ホストへ追従するときは、認証系ヘッダ（Authorization、Cookie など）を引き継いではならない（MUST NOT）。

#### Scenario: 既定では追従しない
- **WHEN** allowlist 内の宛先が `302 Location: https://other.example.net/` を返す
- **THEN** 呼び出し元は 302 応答を受け取り、`other.example.net` への送信は行われない

#### Scenario: 追従時のスコープ外ホップ
- **WHEN** 追従を指定した送信で、allowlist 内の宛先が allowlist 外のホストへの 302 を返す
- **THEN** allowlist 外ホストへは接続されず、スコープ外エラーが返る
- **AND** 監査には 1 ホップ目の `http_exchange` と、2 ホップ目の `scope_decision`（`denied`）が記録される

### Requirement: プロキシ環境変数の無視
Scope Gate は、`HTTP_PROXY` `HTTPS_PROXY` `ALL_PROXY` `NO_PROXY`（大文字・小文字の各表記）などのプロキシ環境変数を無視し、検査済み IP へ直接接続しなければならない（SHALL）。

#### Scenario: プロキシ環境変数を設定しても経由しない
- **WHEN** `HTTPS_PROXY` と `HTTP_PROXY` にローカルのプロキシサーバを指定した状態で、allowlist 内の宛先へ送信する
- **THEN** プロキシサーバは要求を 1 件も受信せず、宛先が直接要求を受信する

### Requirement: プロジェクト単位の流量・同時実行・タイムアウト制御
Scope Gate は、同一プロジェクトのすべての送信に対して、`rate_limit_rps` を超える送信開始レートと、`max_concurrency` を超える同時送信数を発生させてはならない（MUST NOT）。各送信試行は `request_timeout_seconds` 以内に完了しなければならず、超過した試行は中断してタイムアウトエラーとしなければならない（SHALL）。この時間には接続確立、要求送信、応答本文の受信を含む。呼び出し元が処理を取り消した場合は、流量・同時実行の待機中の要求を送信せず、送信中の要求も中断しなければならない（SHALL）。

#### Scenario: レート上限の遵守
- **WHEN** `rate_limit_rps` が 2 のプロジェクトで、5 件の送信を同時に依頼する
- **THEN** 宛先が受信した 5 件のうち、最初と最後の受信時刻の差は 1.9 秒以上である（送信開始間隔 0.5 秒 × 4、許容誤差 0.1 秒）

#### Scenario: 同時実行上限の遵守
- **WHEN** `max_concurrency` が 1 のプロジェクトで、応答に 200ms かかる宛先へ 3 件の送信を並行して依頼する
- **THEN** 宛先で同時に処理中だった要求数の最大値は 1 である

#### Scenario: タイムアウト
- **WHEN** `request_timeout_seconds` が 1 のプロジェクトで、3 秒後に応答する宛先へ GET を送信する
- **THEN** 約 1 秒でタイムアウトエラーが返り、エラー `timeout` を持つ `http_exchange` が記録され、リトライされない

#### Scenario: 取消時は待機中の要求を送信しない
- **WHEN** 同時実行上限で待機している要求の呼び出し元が処理を取り消す
- **THEN** その要求は宛先に送信されず、取消エラーが返る

### Requirement: リトライ方針
Scope Gate は、GET、HEAD、OPTIONS の要求に限って再試行しなければならない（SHALL）。再試行するのは、接続確立の失敗、または 429 / 503 応答の場合だけである。その他のメソッドは再試行してはならない（MUST NOT）。スコープ外エラー、名前解決エラー、タイムアウト、取消は再試行してはならない（MUST NOT）。再試行の回数は上限を超えてはならない（MUST NOT）。各試行は、流量・同時実行の制御とスコープ判定の対象とし、試行番号付きの `http_exchange` として記録しなければならない（SHALL）。呼び出し元が要求単位で再試行を無効化できなければならない（SHALL）。

#### Scenario: 冪等メソッドの再試行
- **WHEN** 1 回目に 503、2 回目に 200 を返す宛先へ GET を送信する
- **THEN** 呼び出し元は 200 応答を受け取り、試行番号 1 と 2 の `http_exchange` が記録される

#### Scenario: 非冪等メソッドは再試行しない
- **WHEN** 503 を返す宛先へ POST を送信する
- **THEN** 呼び出し元は 503 応答を受け取り、`http_exchange` は 1 件だけ記録される

#### Scenario: スコープ拒否は再試行しない
- **WHEN** allowlist 外への GET を送信する
- **THEN** 宛先への接続は 0 回で、`scope_decision`（`denied`）は 1 件だけ記録される

### Requirement: 監査記録を送信の前提とする
Scope Gate は、すべてのスコープ判定（許可・拒否）を `audit-trail` に `scope_decision` として記録しなければならない（SHALL）。また、送信したすべての試行を、判定結果と関連付けた `http_exchange` として記録しなければならない（SHALL）。応答を受信できなかった試行も、エラー種別付きで記録する。許可判定の記録に失敗した場合は送信を行ってはならない（MUST NOT）。`http_exchange` の記録に失敗した場合は、受信した応答を呼び出し元に返さず、エラーとしなければならない（SHALL）。

#### Scenario: 監査ストア障害時は送信しない
- **WHEN** 監査ストアへの書き込みが失敗する状態で、allowlist 内の宛先へ送信を依頼する
- **THEN** 宛先は要求を受信せず、呼び出し元にエラーが返る

#### Scenario: 交信と判定の関連付け
- **WHEN** allowlist 内の宛先へ送信が成功する
- **THEN** 記録された `http_exchange` は、同じ送信の `scope_decision` を参照している

### Requirement: 送信を伴わないスコープ事前判定
システムは、送信と同じ URL 形式規則・allowlist 照合規則・（IP リテラルの場合の）内部宛先規則で、URL がスコープ内かどうかを送信せずに判定する手段を提供しなければならない（SHALL）。事前判定は名前解決を行わない。事前判定で許可された場合でも、送信時には Scope Gate が改めてすべての検査を行わなければならない（SHALL）。

#### Scenario: 計画時の allowlist 外判定
- **WHEN** allowlist が `["api.example.com"]` のプロジェクトで、`https://evil.example.org/x` を事前判定する
- **THEN** 判定結果は拒否（理由 `host_not_allowed`）であり、宛先への通信は発生しない

#### Scenario: 事前判定の許可は送信時検査を省略しない
- **WHEN** 事前判定で許可された URL のホストが、送信時に内部アドレスへ解決される
- **THEN** 送信時に理由 `internal_address_blocked` で拒否される

### Requirement: 送信経路の静的強制
システムは CI の静的解析（lint）で、Scope Gate モジュールと LLM 専用クライアントモジュール以外の本番コードによる外向き通信手段の直接利用を検出し、違反として失敗させなければならない（SHALL）。対象は、HTTP クライアント、既定クライアント・トランスポート、ソケットの直接ダイヤル、サードパーティ HTTP クライアントライブラリの利用である。

#### Scenario: チェック実装からの直接送信を検出
- **WHEN** Scope Gate と LLM クライアント以外のモジュールに、標準 HTTP クライアントで直接送信するコードを追加して lint を実行する
- **THEN** lint はそのコード位置を違反として報告し、非ゼロで終了する

#### Scenario: 許可モジュールは違反にならない
- **WHEN** Scope Gate モジュールと LLM クライアントモジュールだけが HTTP クライアントを利用しているコードベースで lint を実行する
- **THEN** この規則による違反は報告されない
