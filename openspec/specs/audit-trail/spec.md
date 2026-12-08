# audit-trail Specification

## Purpose
診断で行ったすべての能動送信、スコープ判定、承認、ツール起動、状態遷移、認証コンテキスト変更を、プロジェクト単位の追記専用証跡として永続化する。秘密情報はマスクし、証跡本文は暗号化して保存する。オペレータはこの証跡を API で閲覧し、「全送信が許可範囲内かつ承認済みだったか」を事後に検証できる。

## Requirements

### Requirement: 監査イベントの種別と共通項目
システムは、監査イベントとして `http_exchange` `scope_decision` `approval` `tool_invocation` `state_transition` `auth_context_change` の 6 種別だけを受け付け、永続化しなければならない（SHALL）。各イベントは次の共通項目を持たなければならない（SHALL）。
- `id`: 不変の一意識別子
- `project_id`: 所属プロジェクト
- `type`: 種別
- `occurred_at`: 発生時刻（UTC、ミリ秒精度）
- `actor`: 実行主体。オペレータ起因なら `{"kind":"operator","id":"<オペレータID>"}`、システム起因なら `{"kind":"system"}`
- `summary`: 検索・一覧用の非秘匿要約
- `detail`: マスク済みの詳細

定義外の種別や、必須項目が欠けた記録要求は、永続化せずにエラーとしなければならない（SHALL）。

#### Scenario: 定義済み種別の記録
- **WHEN** プロジェクト P について `scope_decision` イベントの記録を要求する
- **THEN** 共通項目を備えたイベントが P に永続化される

#### Scenario: 定義外種別の拒否
- **WHEN** 種別 `custom_event` の記録を要求する
- **THEN** 記録はエラーとなり、何も永続化されない

### Requirement: 追記専用の保存
システムは、監査イベントを追記専用で保存しなければならない（SHALL）。監査イベントを更新・削除する API を提供してはならない（MUST NOT）。永続化層でも、既存イベントの更新・削除・一括消去を拒否しなければならない（SHALL）。

#### Scenario: 更新・削除 API が存在しない
- **WHEN** 認証済みオペレータが `PUT`、`PATCH`、`DELETE` で `/projects/{id}/audit` 配下を要求する
- **THEN** システムは 404 または 405 を返し、監査イベントは変化しない

#### Scenario: 永続化層での更新拒否
- **WHEN** データベース上で既存の監査イベント行に対して UPDATE、DELETE、TRUNCATE を直接実行する
- **THEN** その操作はエラーで失敗し、イベントは変化しない

### Requirement: 秘密情報のマスク
システムは、監査イベントを永続化する前と表示する前の両方で、秘密情報を `****` に置き換えなければならない（SHALL）。置換後の文字列から元の値の長さを推測できてはならない（MUST NOT）。置換の対象は次のとおり。
- ヘッダ `Authorization` `Proxy-Authorization` `Cookie` `Set-Cookie` の値
- 名前に `api-key` `api_key` `apikey` `token` `secret` を含むヘッダの値（大文字小文字を区別しない）
- URL クエリのうち、名前が同じ規則に当たるパラメータの値
- プロジェクトに登録された秘密値（認証コンテキストの資格情報など）の出現箇所。ヘッダ、URL、本文、ツール起動引数のいずれも対象で、そのままの形、URL エンコード形、JSON エスケープ形を含む

同じマスク規則は、他の capability（LLM 送信前、dry-run 表示、証拠、レポート）からも利用できなければならない（SHALL）。登録済み秘密値を取得できない場合は、マスクできたものとして扱わず、記録をエラーとしなければならない（SHALL）。

#### Scenario: 認証ヘッダのマスク
- **WHEN** `Authorization: Bearer abc123` と `Cookie: sid=xyz` を含む交信を記録する
- **THEN** 永続化された交信と API の表示の両方で、両ヘッダの値は `****` となり、`abc123` と `xyz` はどこにも現れない

#### Scenario: 登録済み秘密値の本文出現のマスク
- **WHEN** 登録済み秘密値 `tok-userA-001` が応答 JSON 本文と URL クエリに現れる交信を記録する
- **THEN** 本文と URL の該当箇所は `****` に置き換えられ、秘密に該当しない他の文字列は変更されない

#### Scenario: 記録後に登録された秘密値も表示時にマスク
- **WHEN** 交信を記録した後に、その交信に含まれていた値が秘密値として登録され、監査ログを取得する
- **THEN** 表示ではその値が `****` に置き換えられている

### Requirement: 証跡本文の暗号化保存
システムは、各監査イベントの `detail` をマスク後に暗号化して保存しなければならない（SHALL）。暗号文は、暗号鍵の識別子とともに保存する。データベースの生データに `detail` の平文が現れてはならない（MUST NOT）。暗号文を別イベントへ移し替えた場合は、復号に失敗しなければならない（SHALL）。復号できないイベントは、閲覧時に `detail` の代わりに復号失敗を示さなければならない（SHALL）。この場合も、一覧全体を失敗させてはならない（MUST NOT）。

#### Scenario: 生データに平文が残らない
- **WHEN** 応答本文に一意のマーカー文字列を含む交信を記録し、データベースの監査テーブルを直接読み出す
- **THEN** 読み出したどの列にもマーカー文字列は含まれない
- **AND** API 経由の取得では、マーカー文字列を含む本文が表示される

#### Scenario: 復号失敗の表示
- **WHEN** 暗号文が改ざんされたイベントを含む期間の監査ログを取得する
- **THEN** 該当イベントは `detail` が null で `detail_error` が `decryption_failed` となり、他のイベントは通常どおり返る

### Requirement: 交信記録の内容
システムは、`http_exchange` イベントに次の内容をマスク済みで含めなければならない（SHALL）。
- `summary`: メソッド、ホスト、応答ステータス、エラー種別（`timeout` `connection_error` `cancelled` など）、試行番号、所要時間、対応する `scope_decision` のイベント ID
- `detail`: 要求（メソッド、URL、ヘッダ、本文）と応答（ステータス、ヘッダ、本文）

本文は、UTF-8 として妥当ならテキスト、そうでなければ Base64 で表現し、どちらかを `body_encoding`（`utf8` / `base64`）で示す。保存上限を超える本文は上限で切り詰め、切り詰めたことを示さなければならない（SHALL）。

#### Scenario: 成功交信の記録
- **WHEN** allowlist 内の宛先へ POST を送信し、201 応答を受信する
- **THEN** `http_exchange` の `summary` にメソッド、ホスト、ステータス 201、試行番号、所要時間、`scope_decision` の ID が含まれる
- **AND** `detail` に要求と応答のヘッダおよび本文が含まれる

#### Scenario: 応答なし交信の記録
- **WHEN** 送信がタイムアウトする
- **THEN** 応答ステータスが null で、エラー種別が `timeout` の `http_exchange` が記録される

#### Scenario: 大きな本文の切り詰め
- **WHEN** 保存上限を超える応答本文を受信する
- **THEN** 記録された本文は上限の長さで、`body_truncated` が true である

### Requirement: スコープ判定記録の内容
システムは、`scope_decision` イベントに次の内容を含めなければならない（SHALL）。
- `summary`: 判定結果（`allowed` / `denied`）、拒否理由コード（`host_not_allowed` `scheme_not_allowed` `invalid_url` `internal_address_blocked` `resolution_failed`、および dynamic-verification capability の計画ガードが記録する `outside_approved_plan`）、メソッド、ホスト、リダイレクトのホップ番号
- `detail`: マスク済み URL、名前解決で得た全 IP、接続先として固定した IP、一致した allowlist エントリまたは内部 CIDR

#### Scenario: 拒否判定の記録
- **WHEN** allowlist 外ホスト `evil.example.org` への送信が拒否される
- **THEN** `summary` に `denied`、理由 `host_not_allowed`、ホスト `evil.example.org` を持つ `scope_decision` が記録される

#### Scenario: 許可判定の記録
- **WHEN** `*.example.com` に一致する `a.example.com` への送信が許可される
- **THEN** `detail` に一致エントリ `*.example.com`、解決された全 IP、固定した接続先 IP が記録される

### Requirement: ツール起動の記録
システムは、外部ツールの起動を `tool_invocation` イベントとして記録する手段を提供しなければならない（SHALL）。記録は 2 件ある。
- 起動前（`phase` = `started`）: ツール名、マスク済み起動引数、作業ディレクトリ
- 終了後（`phase` = `finished`）: 終了コード、所要時間、タイムアウトや強制終了の有無
- どちらの記録にも、呼び出し元が任意の非秘匿属性（`attributes`。文字列・数値・真偽値の平坦なキーと値。例: ツールバージョン、ルール集合ダイジェスト、検出件数）を付けられる。属性値にもマスカーを適用する

起動前の記録が確定しない限り、ツールを起動してはならない（MUST NOT）。

#### Scenario: 起動と終了の記録
- **WHEN** 外部ツールを引数付きで起動し、終了コード 0 で終了する
- **THEN** 同じ起動を指す `started` と `finished` の `tool_invocation` が順に記録され、`started` にマスク済み引数が含まれる

#### Scenario: 起動前記録の失敗
- **WHEN** 監査ストア障害で `started` の記録が失敗する
- **THEN** 記録手段はエラーを返し、ツールは起動されない

### Requirement: 状態遷移の記録
システムは、プロジェクトの状態遷移をすべて `state_transition` イベントとして記録しなければならない（SHALL）。イベントには、遷移前の状態、遷移後の状態、実行主体、理由（`failed` と `cancelled` への遷移では必須）を含める。記録は状態の更新と同じトランザクションで確定させなければならない（SHALL）。どちらか一方だけが永続化されてはならない（MUST NOT）。

#### Scenario: オペレータによる取消の記録
- **WHEN** オペレータ `op-1` が `investigating` のプロジェクトを cancel する
- **THEN** 遷移前 `investigating`、遷移後 `cancelled`、actor `{"kind":"operator","id":"op-1"}` の `state_transition` が記録される

#### Scenario: システムによる失敗遷移の記録
- **WHEN** 実行中ジョブの失敗により、プロジェクトが `failed` へ遷移する
- **THEN** actor `{"kind":"system"}` と失敗理由を持つ `state_transition` が記録される

#### Scenario: 記録失敗時は遷移しない
- **WHEN** 状態遷移と同じトランザクション内で監査記録が失敗する
- **THEN** 状態遷移はロールバックされ、プロジェクトの状態は変わらない

### Requirement: 承認と認証コンテキスト変更の記録
システムは、`approval` と `auth_context_change` を記録する手段を提供しなければならない（SHALL）。この記録は、呼び出し元の操作と同じトランザクションで確定できなければならない（SHALL）。
- `approval`: 操作種別（`granted`＝承認、`invalidated`＝計画の再生成による承認の無効化）、操作したオペレータ（actor は必ずオペレータ）、対象（候補 ID とクラスのいずれか、または両方）、その時点の各候補の計画ハッシュ、破壊的候補の個別確認の有無を含める
- `auth_context_change`: 操作したオペレータ、操作種別（`created` `updated` `deleted`）、コンテキスト名、種別（`bearer` など）を含める。資格情報の値は含めてはならない（MUST NOT）

#### Scenario: 承認の記録
- **WHEN** オペレータ `op-1` が候補 `c-1` を計画ハッシュ `h1` で承認する
- **THEN** actor `op-1`、対象 `c-1`、計画ハッシュ `h1` を持つ `approval` が記録される

#### Scenario: システム主体の承認記録は拒否
- **WHEN** actor がシステムの `approval` 記録を要求する
- **THEN** 記録はエラーとなり、永続化されない

#### Scenario: 認証コンテキスト変更に秘密を含めない
- **WHEN** 資格情報 `secret-token-B` を持つ認証コンテキスト `userB` が登録され、その記録を取得する
- **THEN** `auth_context_change` に名前 `userB` と種別が含まれ、`secret-token-B` はイベントのどこにも現れない

#### Scenario: 呼び出し元のロールバックに追随
- **WHEN** 承認処理のトランザクションが、監査記録の後にロールバックされる
- **THEN** その `approval` イベントは永続化されない

### Requirement: 監査ログ閲覧 API
システムは `GET /projects/{id}/audit` で、指定したプロジェクトの監査イベントをマスク済みで返さなければならない（SHALL）。この API はプロジェクトの状態にかかわらず利用でき、オペレータ認証を必須とする。

クエリパラメータは次のとおり。
- `type`: 種別（カンマ区切りで複数指定可）
- `since`: 開始時刻（RFC 3339、この時刻を含む）
- `until`: 終了時刻（RFC 3339、この時刻を含まない）
- `limit`: 取得件数（1〜500、既定 100）
- `cursor`: 続きを取得する位置

応答は `{"events":[...],"next_cursor":<文字列またはnull>}` の形で、イベントを記録順の昇順に並べる。表示時、各本文は 64 KiB を上限に切り詰め、切り詰めたことを示さなければならない（SHALL）。

#### Scenario: 種別と期間での絞り込み
- **WHEN** `GET /projects/{id}/audit?type=scope_decision,http_exchange&since=2026-01-01T00:00:00Z` を要求する
- **THEN** 指定期間内の `scope_decision` と `http_exchange` だけが記録順に返る

#### Scenario: ページング
- **WHEN** 250 件のイベントがあるプロジェクトで、`limit=100` から始めて `next_cursor` を順にたどる
- **THEN** 3 回の要求で 250 件すべてが重複・欠落なく返り、最後の応答の `next_cursor` は null である

#### Scenario: 未認証の拒否
- **WHEN** `Authorization` ヘッダなしで `GET /projects/{id}/audit` を要求する
- **THEN** 401 が返る

#### Scenario: 存在しないプロジェクト
- **WHEN** 存在しないプロジェクト ID を指定する
- **THEN** 404 が返る

#### Scenario: 不正なパラメータ
- **WHEN** 未定義の種別、RFC 3339 でない時刻、`since` ≥ `until`、範囲外の `limit`、不正な `cursor` のいずれかを指定する
- **THEN** 422 とエラー JSON `{"error":{"code":"...","message":"..."}}` が返る
