# 脆弱性診断レポート

## 診断概要

| 項目 | 値 |
|---|---|
| プロジェクト ID | 11111111\-1111\-4111\-8111\-111111111111 |
| プロジェクト名 | shop\-api |
| 開始 URL | https\:\/\/api\.example\.com |
| 許可 API ドメイン | api\.example\.com |
| 検証開始時刻 | 2026\-12\-04T08\:15\:00\.000Z |
| 検証終了時刻 | 2026\-12\-04T08\:25\:00\.000Z |
| 世代番号 | 1 |
| 生成時刻 | 2026\-12\-04T09\:00\:00\.000Z |
| 生成者 | alice |
| エンジン版 | 0\.1\.0 |
| スキーマ版 | 1\.0 |

### 件数サマリ

| 判定 | 件数 |
|---|---:|
| vulnerable | 1 |
| inconclusive | 1 |
| not\_vulnerable | 1 |

### 重大度別件数（vulnerable）

| 重大度 | 件数 |
|---|---:|
| critical | 0 |
| high | 0 |
| medium | 1 |
| low | 0 |
| none | 0 |

### クラス別件数

| クラス | vulnerable | inconclusive | not\_vulnerable |
|---|---:|---:|---:|
| bola | 1 | 0 | 1 |
| injection\_sqli | 0 | 1 | 0 |

## 所見

### 1\. bola\-order\-1 — オブジェクトレベルの認可不備 \(BOLA\)

| 項目 | 値 |
|---|---|
| 候補 ID | bola\-order\-1 |
| 判定 | vulnerable |
| 脆弱性クラス | オブジェクトレベルの認可不備 \(BOLA\) \(bola\) |
| 重大度 | medium \(CVSS v3\.1 6\.5 \/ CVSS\:3\.1\/AV\:N\/AC\:L\/PR\:L\/UI\:N\/S\:U\/C\:H\/I\:N\/A\:N\) |
| 重大度注記 | クラス別テンプレートに基づく CVSS v3\.1 基本評価の目安であり、対象環境に固有の評価ではありません。 |
| 対象エンドポイント | GET \/orders\/\{id\} \(GET \/orders\/\{id\}\) |
| 該当ソース位置 | handler\.go\:42 |
| ハンドラ位置 | handler\.go\:40 |

#### 疑わしいとした根拠（Rationale）

```text
no owner check on order lookup
```

#### 判定根拠

```text
userB accessed userA order #2 with HTTP 200
```

#### 証拠

##### 交信 1（認証: anonymous、監査イベント ID: aaaaaaaa\-aaaa\-4aaa\-8aaa\-aaaaaaaaaaaa、所要時間: 10 ms）

リクエスト:

```http
GET https://api.example.com/orders/2
```

レスポンス:

```http
HTTP 401

{"error":"unauthorized"}
```

##### 交信 2（認証: userB、監査イベント ID: bbbbbbbb\-bbbb\-4bbb\-8bbb\-bbbbbbbbbbbb、所要時間: 12 ms）

リクエスト:

```http
GET https://api.example.com/orders/2
```

レスポンス:

```http
HTTP 200

{"id":2,"owner":"userA"}
```

#### 再現手順

##### 手順 1: fetch userA order

- 認証コンテキスト: anonymous
- 観測結果: HTTP 401 \(10 ms\)

```sh
curl --globoff --path-as-is --proto '=http,https' --silent --show-error --include \
  --request 'GET' \
  'https://api.example.com/orders/2'
```

##### 手順 2: fetch userA order

- 認証コンテキスト: userB
- 観測結果: HTTP 200 \(12 ms\)

```sh
curl --globoff --path-as-is --proto '=http,https' --silent --show-error --include \
  --request 'GET' \
  --header 'Authorization: {{auth:userB}}' \
  'https://api.example.com/orders/2'
```

#### 修正指針

##### クラス別テンプレート: オブジェクトレベルの認可チェックをサーバ側で強制する

オブジェクトを取得・操作するすべてのハンドラで、要求主体とオブジェクトの所有者・テナントの一致をサーバ側で検証してください。

- 要求されたオブジェクト ID に対して、認証済み主体（所有者・テナント）が操作権限を持つことをサーバ側で必ず検証する。
- データアクセス層のクエリ条件に所有者 ID やテナント ID を組み込み、ハンドラごとの認可漏れを防ぐ。
- 別ユーザ所有のオブジェクトへのアクセスが拒否（403 または 404）される自動テストを追加する。

参照:
- CWE\-639: https\:\/\/cwe\.mitre\.org\/data\/definitions\/639\.html
- OWASP API Security Top 10 2023 API1: https\:\/\/owasp\.org\/API\-Security\/editions\/2023\/en\/0xa1\-broken\-object\-level\-authorization\/

##### LLM 補足（状態: disabled）

## 判定保留

### 1\. sqli\-search\-1 — SQL インジェクション

| 項目 | 値 |
|---|---|
| 候補 ID | sqli\-search\-1 |
| 判定 | inconclusive |
| 脆弱性クラス | SQL インジェクション \(injection\_sqli\) |
| 重大度 | high \(暫定\) |
| 重大度注記 | 判定保留のため候補の暫定重大度を使用しています（CVSS 評価ではなく目安です）。 |
| 対象エンドポイント | GET \/search \(GET \/search\) |
| 該当ソース位置 | search\.go\:18 |
| ハンドラ位置 | search\.go\:12 |

#### 判定保留の理由

- コード: verify\_timeout

```text
動的検証がタイムアウトしたため判定を保留しました。
```

#### 検証時の参考注記（LLM 生成・判定ではありません）

この注記は動的検証時に LLM により生成された参考情報であり、脆弱性の判定ではありません。

```text
verify query latency manually
```

#### 疑わしいとした根拠（Rationale）

```text
raw SQL concat
```

#### 判定根拠

```text
baseline timed out
```

#### 証拠

##### 交信 1（認証: anonymous、監査イベント ID: \-、所要時間: 5000 ms）

リクエスト:

```http
GET https://api.example.com/search?q=1
```

エラー: timeout

#### 再現手順

##### 手順 1: GET https\:\/\/api\.example\.com\/search\?q\=1 \(anonymous\)

- 認証コンテキスト: anonymous
- 観測結果: 応答なし \(timeout\, 5000 ms\)

```sh
curl --globoff --path-as-is --proto '=http,https' --silent --show-error --include \
  --request 'GET' \
  'https://api.example.com/search?q=1'
```

#### 修正指針

##### クラス別テンプレート: パラメータ化クエリを使用し SQL 文字列連結を廃止する

入力値をパラメータ化クエリ（プレースホルダ）で渡し、SQL 文の文字列連結をやめてください。

- すべての外部入力を SQL 文字列へ連結せず、DB ドライバや ORM のパラメータ化クエリ（プレースホルダ）でバインドする。
- 列名・テーブル名・ソート順などバインドできない識別子は、厳密な許可リスト（allowlist）で検証する。
- DB 接続アカウントに最小権限を適用し、データベースの内部エラー詳細を応答に含めない。

参照:
- CWE\-89: https\:\/\/cwe\.mitre\.org\/data\/definitions\/89\.html

##### LLM 補足（状態: disabled）

## 非該当

非該当（not\_vulnerable）の総件数: 1

| クラス | 非該当件数 |
|---|---:|
| bola | 1 |
| injection\_sqli | 0 |

## 診断カバレッジ

- OpenAPI エンドポイント総数: 3
- ハンドラ対応済みエンドポイント数: 2

### 調査警告の種別別件数

| 種別コード | 件数 |
|---|---:|
| endpoint\_without\_handler | 1 |
| unsupported\_route\_pattern | 1 |

### 調査警告一覧

| 種別コード | ソース位置 / エンドポイント | 説明 |
|---|---|---|
| unsupported\_route\_pattern | routes\.go\:30 | dynamic route skipped |
| endpoint\_without\_handler | GET \/reports | no handler matched |

### 候補のクラス別集計

| クラス | 総数 | 検証済み | vulnerable | inconclusive | not\_vulnerable |
|---|---:|---:|---:|---:|---:|
| bola | 3 | 2 | 1 | 0 | 1 |
| injection\_sqli | 1 | 1 | 0 | 1 | 0 |

### 未検証の候補

| 候補 ID | クラス | エンドポイント | ソース位置 | 理由区分 | 理由コード | 詳細 |
|---|---|---|---|---|---|---|
| bola\-unapproved\-1 | bola | GET \/reports | reports\.go\:5 | not\_approved | \- | 候補が承認されなかったため検証されませんでした。 |

## 認証プレースホルダ一覧

| プレースホルダ | 認証コンテキスト | 種別 | 付与ヘッダ |
|---|---|---|---|
| \{\{auth\:userB\}\} | userB | bearer | Authorization |

## 注意事項

- 本レポートに記載された重大度（CVSS v3\.1 スコアおよび暫定重大度）はクラス別テンプレート等に基づく目安であり、対象環境に固有のリスク評価ではありません。
- 診断カバレッジにおいて未検証の箇所や、非該当（not\_vulnerable）とされた箇所であっても、脆弱性が存在しないことを保証するものではありません。
- 本レポートに記載された再現手順（curl コマンド例）は、明示的に許可された診断対象に対してのみ実行してください。また、本レポートの配布・共有範囲はオペレータの責任で管理してください。
