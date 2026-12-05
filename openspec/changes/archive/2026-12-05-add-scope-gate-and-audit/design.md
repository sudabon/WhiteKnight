# Design

## Context

リポジトリは greenfield である。#1 `bootstrap-engine-foundation` が次の基盤を提供する前提で、本 change はその上に送信ゲートと監査を載せる。
- Go/echo サーバ（`/api/v1`）
- オペレータ認証
- プロジェクト設定と状態機械
- PostgreSQL（pgx/v5、埋め込みマイグレーション）
- 非同期ジョブ
- 暗号化ユーティリティ（AES-256-GCM エンベロープ、KEK は環境変数、key ID 付き）

要件は `specs/scope-gate/spec.md` と `specs/audit-trail/spec.md` を参照する。

ほぼすべての後続 change が本 change を利用する。
- #5: マスカー
- #8: `tool_invocation`
- #9: 秘密値の供給、`auth_context_change`
- #10: 事前判定、`approval`
- #11: Sender、交信 ID
- #14: マスカー
- #16: 監査に基づく E2E 検証

そのため、インタフェースの安定性を重視する。

制約は次のとおり。
- エンジンは単一プロセスで動く。
- 診断対象への通信は Sender のみ、LLM への通信は #5 の専用クライアントのみが行う。
- 状態名・イベント種別・エラー形式は規約 B に従う。

**Assumptions**（記録する前提）:

- **A1**（計画前提 1）: オペレータ認証は、設定ファイルの静的トークン（ハッシュ保存）からオペレータ ID を得る方式である。監査の `actor` には、#1 の認証ミドルウェアがリクエスト文脈に付与したオペレータ ID を使う。
- **A2**（計画前提 2）: `POST /projects/{id}/cancel` は #1 が提供する。取消による遷移も `state_transition` として記録する。
- **A3**: Phase 1 では、プロジェクトのスコープ設定（`allowed_api_domains` `allowed_internal_cidrs` `rate_limit_rps` `max_concurrency` `request_timeout_seconds`）は作成後に変更されない（更新 API が無い）。
- **A4**: #1 は次の 6 点を提供する。
  - 状態遷移と同一トランザクションで呼ばれる遷移オブザーバ（tx、from、to、actor、reason を受け取る）
  - AAD を受け取る暗号化 API（Encrypt / Decrypt と key ID）
  - マイグレーション基盤
  - エラー応答ヘルパ（401 / 404 `not_found` / 422）
  - プロジェクトリポジトリ
  - cancel 時に取り消されるジョブ context

  シグネチャが想定と異なる場合は、配線層で適合させる（spec は変わらない）。
- **A5**: allowlist の要素に IP リテラルを含めてよいかは、#1 の入力検証が決める。含められない場合、IP リテラルの URL はどの要素にも一致しない（=常に拒否）。
- **A6**（計画前提 5）: MVP では能動的な外部ツール（katana / httpx / ZAP / Nuclei / sqlmap / nmap）を使わない。`tool_invocation` を使うのは #8 の Semgrep（オフライン）だけである。SPEC §8 の「ツール起動引数のホスト検査」は、Phase 2 で事前判定 API を使って実現する。
- **A7**: エンジンは単一プロセス（規約 B）であり、流量制御はプロセス内で完結する。

## Goals / Non-Goals

**Goals:**

- `ErrOutOfScope` を、名前解決や接続より前に決定的に返す。Phase 0 受け入れをテストで保証する。
- 送信ゲートを、他 change がデコレータとして前段に重ねられる最小のインタフェースにする（#11 の plan-bound Sender、#9 の資格情報注入）。
- 監査記録の失敗時に操作を止める（フェイルクローズ）。追記専用を DB レベルでも強制する。
- マスク規則を 1 か所に集約し、全 change が同じ規則を使えるようにする。

**Non-Goals:**

- ネットワーク層の送信先制限（Network Firewall、プロジェクト単位のネットワーク分離）。これは Phase 3 で扱う。
- 監査のハッシュチェーンによる改ざん検知、INSERT / SELECT 限定の DB ロール分離、保持期間とアーカイブ。
- 承認済み計画との一致検査（#11）、資格情報のプレースホルダ置換（#9）、start_url クロールや login_flow（Phase 2）。
- 複数プロセス間で共有する流量制御。

## Decisions

### D1. Sender インタフェースと合成順序

SPEC §7.7 のとおり、`transport.Sender` を `Do(ctx, *http.Request) (*http.Response, error)` とする。実装 `transport.Gate` は、`Gate.ForProject(ctx, projectID)` でプロジェクト設定のスナップショット（A3）を読み、プロジェクト専用の Sender を返す。

要求単位のオプションは context で渡す。
- `transport.WithFollowRedirects(ctx, maxHops)`
- `transport.WithNoRetry(ctx)`

応答から読み出せる付帯情報は次の 3 つで、応答 Body を独自型で包んで提供する。
- `transport.ExchangeID(resp)`: 監査の `http_exchange` ID。#11 の Evidence と監査を結び付けるために使う。
- `transport.BodyTruncated(resp)`
- `transport.Timing(resp)`: 流量待ちを除いた、接続開始から本文受信完了までの時間。#13 の時間差オラクル用。

合成順序は「#11 plan-bound → #9 資格情報注入 → #3 Gate」とする。plan-bound はプレースホルダ形の要求で計画と照合する。Gate は実値入りの要求を受け取り、マスカーで秘匿したうえで記録する。

代替案として独自の要求型にする案を検討したが、SPEC の IF と乖離し、各 Check に学習コストがかかるため採用しない。

### D2. URL 検査とホスト照合

`net/url` でパースし、次の URL を拒否する。
- スキームが http/https 以外
- ホストが空
- ユーザ情報を含む

ホストは次の順で正規化する。
1. 小文字化
2. 末尾ドットの除去
3. `golang.org/x/net/idna` の Lookup プロファイルで ASCII 化
4. IPv6 の角括弧を除去
5. IP リテラルなら `net/netip` で解析し、`Unmap` して比較

allowlist の要素も Gate の構築時に同じ関数で正規化する。`*.example.com` は接尾辞 `.example.com` として保持し、`strings.HasSuffix` で照合する。これで apex と `badexample.com` は構造的に一致しない。

照合は純関数 `transport.Precheck(scope, rawURL) Decision` に切り出す。この関数は名前解決をせず、IP リテラルの場合だけ IP 規則も適用する。監査には記録しない。#10 の計画時判定には、プロジェクト ID から設定を引いてこの関数を呼ぶ `Gate.Precheck(ctx, projectID, rawURL)` を提供する。

代替案は次のとおり。
- glob / 正規表現: 意味が曖昧で ReDoS の恐れがあるため採用しない。
- Public Suffix List: allowlist は明示的に列挙するので不要。

### D3. 名前解決・IP 検査・固定ダイヤル

`Resolver` インタフェース（`LookupNetIP`）を注入できるようにする。既定は `net.Resolver` で、テストではフェイクを使う。

送信のたびに名前解決し、得た全アドレスを D4 の分類器で検査する。1 つでも拒否されたら送信全体を拒否する。

許可した場合は、検査済みアドレスの列を要求 context に入れる。専用 `http.Transport` の `DialContext` は、引数のアドレスを使わず、そのアドレス列へ順にダイヤルする。どれも検査済みなので、ダイヤル失敗時は次のアドレスを試してよい。`net.Dialer.Control` では実ソケットの接続先 IP を同じ分類器で再検査する（多層防御）。

要求の URL はホスト名のまま保つので、SNI・証明書検証・`Host` ヘッダは元のホスト名で行われる。

コネクションの再利用は許容する。プールされた接続は検査済み IP へのものだからである。`IdleConnTimeout` は 30 秒と短くする。

代替案として `Control` だけで検査する方式も検討した。しかし「全 IP の検査」と「解決結果の監査記録」ができず、Happy Eyeballs で試行される IP も見えないため、事前解決と併用する。

### D4. 内部宛先の分類表

分類器は `netip.Prefix` の表で実装する。

| 区分 | 範囲 |
|---|---|
| 常に遮断（設定で許可できない） | `0.0.0.0/8`、`::/128`、マルチキャスト（`224.0.0.0/4`、`ff00::/8`）、`255.255.255.255/32` |
| 内部宛先（CIDR で許可できる） | `127.0.0.0/8`、`::1/128`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`、`fec0::/10`、`169.254.0.0/16`、`fe80::/10`、`100.64.0.0/10`、`192.0.0.0/24`、`198.18.0.0/15`、`240.0.0.0/4`、Teredo `2001::/32` |
| メタデータ（同一アドレスの単一要素 `/32`・`/128` が `allowed_internal_cidrs` にある場合だけ許可） | `169.254.169.254`、`fd00:ec2::254`、`100.100.100.200` |
| 埋め込み IPv4 として展開して再評価 | IPv4 射影 `::ffff:0:0/96`、NAT64 `64:ff9b::/96` と `64:ff9b:1::/48`、6to4 `2002::/16` |

文書用レンジ（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`）は外部扱いとする。インターネットで経路を持たないため、テストで「外部アドレス」の代役に使える。

表は `ipclass_test.go` の表駆動テストで固定する。

メタデータを単一アドレスの明示に限る理由は、`169.254.0.0/16` のような広い CIDR を誤って許可したときにクラウド資格情報が漏えいする経路を塞ぐためである（SPEC §7.7「明示許可が無い限り遮断」の厳格な解釈）。

### D5. リダイレクト

`http.Client.CheckRedirect` は常に `http.ErrUseLastResponse` を返し、標準の自動追従を無効化する。`WithFollowRedirects` が指定されたときだけ、Gate が自前のループで追従する。
- 次の URL は `resp.Location()` で求める。
- メソッドは、303 なら GET にし、301 / 302 の POST も GET にする。307 / 308 は維持する。
- ホストが変わる場合は、Authorization、Cookie、API キー系ヘッダを除去する。
- 各ホップは、事前判定から交信記録までの全工程（D7 の順序）をやり直す。
- 最大ホップ数の既定は 5 とする。

代替案として標準の追従と `CheckRedirect` フックを組み合わせる案を検討した。しかし、固定 IP がホップ間で引き継がれてしまい、ホップごとの再解決・固定と、監査の原子性を保てないため採用しない。

### D6. プロキシ無視

`http.DefaultTransport` を複製せず（複製すると `ProxyFromEnvironment` を含む）、専用の `http.Transport{Proxy: nil, ...}` を構築する。テストでは `t.Setenv("HTTPS_PROXY", ...)` などでローカルのプロキシを指定し、そのプロキシの受信件数が 0 であることを確認する。

### D7. 処理順序・流量制御・タイムアウト・本文捕捉

1 試行の処理順序は次のとおり。

1. `Precheck`。拒否なら即座に `scope_decision` を記録して返す。
2. プロジェクトのセマフォを取得する（`golang.org/x/sync/semaphore`、重み `max_concurrency`）。
3. プロジェクトのレートリミッタを待つ（`golang.org/x/time/rate`、`rate_limit_rps`、burst 1）。
4. 名前解決と IP 検査を行う。
5. `scope_decision` を記録する。失敗したら送信しない。
6. `context.WithTimeout(request_timeout_seconds)` の下でダイヤル・送信・本文捕捉を行う。
7. セマフォを解放する。
8. `http_exchange` を記録する。失敗したら応答を返さずエラーにする。

セマフォとリミッタは、プロジェクト ID をキーとするプロセス内レジストリで共有する。同じプロジェクトの Sender を複数作っても上限は共有される（A7）。待機中の取消は 2・3 で検出され、送信は行われない。名前解決を待機の後に行うのは、解決から接続までの時間窓を最小にするためである。

本文捕捉の扱いは次のとおり。
- 要求本文は、再試行と記録のためにメモリへ全量バッファする。
- 応答本文は `max_body_bytes`（既定 10 MiB）+1 バイトまで読み、超過したら切り詰めて `BodyTruncated` を立てる。
- 監査用の表現では、`Content-Encoding: gzip` / `deflate` を展開してからマスクする。圧縮されたままだと秘密値の検出を回避できてしまうためである。
- 呼び出し元には、受信したままのバイト列を返す。

### D8. リトライ

再試行の対象は次のとおり。
- メソッド: GET / HEAD / OPTIONS
- 条件: ダイヤル失敗（`*net.OpError` の Op が `dial`）、または 429 / 503 応答
- 回数: 既定で最大 2 回（設定 `sender_max_retries`）
- 待機: 200ms × 2^n にフルジッタを掛ける。`Retry-After` は 5 秒を上限に尊重する。

PUT / DELETE は RFC 上は冪等だが、副作用を伴い、破壊的チェックの個別承認の趣旨（承認 1 回 = 実行 1 回）に反するため対象外とする。

各試行は D7 の全工程を通り、試行番号付きで記録する。#13 の時間差計測は `WithNoRetry` を使う。

### D9. 監査テーブル

```sql
CREATE TABLE audit_events (
  seq               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  id                uuid NOT NULL UNIQUE,           -- アプリ側で生成する UUIDv7
  project_id        <#1 の projects.id 型> NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
  type              text NOT NULL CHECK (type IN ('http_exchange','scope_decision','approval',
                                                  'tool_invocation','state_transition','auth_context_change')),
  occurred_at       timestamptz NOT NULL,
  actor_kind        text NOT NULL CHECK (actor_kind IN ('operator','system')),
  actor_id          text,
  summary           jsonb NOT NULL,                 -- マスク済み・非秘匿
  detail_ciphertext bytea NOT NULL,
  detail_key_id     text NOT NULL
);
-- インデックス: (project_id, seq)、(project_id, type, occurred_at)
```

追記専用は、`BEFORE UPDATE OR DELETE FOR EACH ROW` と `BEFORE TRUNCATE FOR EACH STATEMENT` のトリガで例外を投げて強制する。リポジトリ層にも INSERT と SELECT しか実装しない。

DB ロールを分離する案（INSERT / SELECT 限定）はより強固だが、デプロイ構成（#16）にも影響するため、Phase 3 の強化に回す（Non-Goal）。

### D10. 暗号化

`detail`（マスク済み JSON）は #1 の暗号化 API で暗号化する。AAD は `audit:v1|<id>|<project_id>|<type>` とし、暗号文を別の行へ移すと復号に失敗するようにする。`summary` には、ホスト・メソッド・ステータス・判定などの非秘匿項目だけを平文で置き、絞り込みに使う。URL、ヘッダ、本文は `detail` にだけ置く。

代替案は次のとおり。
- pgcrypto: 鍵が DB に渡るため採用しない。
- BlobStore への本文保存: 追記専用やトランザクション原子性と両立しにくく、Phase 1 の量なら DB で十分なため採用しない。

### D11. マスカー（`internal/mask`）

`mask.Masker` は、ヘッダ、URL、本文（バイト列）、任意の文字列（ツール引数など）に対して、spec の規則で `****` 置換を行う。

登録済み秘密値は `mask.SecretSource` インタフェース（`Secrets(ctx, projectID) ([]string, error)`）から取得する。#9 はこのインタフェースを実装する（= 規約 B の「マスカーへの登録」）。#9 の実装がそろうまでは `mask.NoSecrets` を使う。`SecretSource` がエラーを返した場合はマスク失敗とし、記録もエラーにする（フェイルクローズ）。

置換の手順は次のとおり。
- 置換する形は、生の値、`url.QueryEscape` / `url.PathEscape` 形、JSON エスケープ形である。
- 長い秘密値から順に置換し、部分一致で断片が残らないようにする。

マスクは 2 か所で適用する。
- Recorder: 暗号化の前に適用する。保存されるのはマスク済みの値である。
- 閲覧 API: 復号した後に、現時点の秘密値で再マスクする。

代替案として、表示時だけマスクし、生データを暗号化保存する案を検討した。しかし、SPEC §10「ログへ平文を残さない」に反し、鍵漏えい時の被害範囲も広がるため採用しない。

### D12. Recorder API（`internal/audit`）

型付きのメソッドを用意する。
- `RecordScopeDecision`
- `RecordExchange`
- `RecordToolStarted` / `RecordToolFinished`（どちらも任意の非秘匿属性 `Attributes map[string]any` を受け付ける。値は文字列・数値・真偽値に限り、保存前にマスカーを適用する。#8 がツールバージョン・ルール集合ダイジェスト・検出件数を載せる）
- `RecordStateTransition`
- `RecordApproval`
- `RecordAuthContextChange`

各メソッドは `audit.DBTX`（pgx の Tx または Pool）を受け取り、呼び出し元のトランザクション内で INSERT できる。#9 と #10 は、操作と監査を同じ Tx でコミットする。

入力検証の方針は次のとおり。
- 必須項目を検証する。
- `approval` の actor はオペレータ必須とする。
- `auth_context_change` の入力構造体には、そもそも秘密値のフィールドを持たせない（型で保証）。

非同期バッファリングはしない。クラッシュ時に記録を失うことは、監査の保証と矛盾するためである。

`state_transition` は、#1 の遷移オブザーバ（A4）にアダプタを登録し、遷移と同じ Tx で記録する。

### D13. 閲覧 API

`GET /api/v1/projects/:id/audit` を `internal/audit/httpapi.go` に実装し、#1 のルータの認証済みグループに登録する。

ページングは次の方式とする。
- カーソルは `seq` の base64url を不透明化した値とする。
- `limit+1` 件を読み、続きの有無を判定する。
- `since` / `until` は `occurred_at` で絞り込む。並び順は `seq` で決める。

本文の表示形式は次のとおり。
- `body`、`body_encoding`（`utf8` / `base64`）、`body_truncated` の 3 項目で表す。
- 表示の上限は 64 KiB（定数）とする。

エラー応答は次のとおり。
- 不正なパラメータは #1 の 422 ヘルパで返す。
- プロジェクトが無ければ 404 `not_found` を返す。

### D14. エラー型

- `transport.ErrOutOfScope`: 番兵エラー。
- `*transport.ScopeError{Reason, Host}`: `errors.Is(err, ErrOutOfScope)` を満たす。
- `transport.ErrResolution`: 名前解決エラー。スコープ外とは区別する。

- `audit.ErrRecordFailed`: 監査記録の永続化に失敗したことを示す番兵エラー。記録 API が返すエラーはすべて `errors.Is(err, audit.ErrRecordFailed)` を満たし、呼び出し側（#8・#11 など）は送信・起動を中止する判断に使う。

API で表面化させる change（#10 / #11）向けに、`ErrOutOfScope` を 403・`out_of_scope` に写像するヘルパ `transport.HTTPError(err)` を提供する。

### D15. 送信経路の lint

`.golangci.yml` に次のルールを追加する。

**forbidigo**（`analyze-types: true`、パッケージ修飾付き）で禁止するもの:
- `net/http` の `Get` `Head` `Post` `PostForm` `DefaultClient` `DefaultTransport` `Client` `Transport`
- `net` の `Dial*` `Dialer`
- `crypto/tls` の `Dial*` `Dialer`
- `net/http/httputil` の `ReverseProxy` `NewSingleHostReverseProxy`

**depguard** で拒否する主要なサードパーティ HTTP / WebSocket クライアント:
- `github.com/go-resty/resty`
- `github.com/hashicorp/go-retryablehttp`
- `github.com/valyala/fasthttp`
- `github.com/imroc/req`
- `github.com/gorilla/websocket`

**除外**: `internal/transport/`、`internal/llm/`、`_test.go`。

echo サーバ側で使う `http.Request` や `http.StatusOK` は禁止対象に含めない。

lint の自己テストとして `scripts/lint-selftest.sh` を用意する。このスクリプトは、違反を含むコード `testdata/lint/violation.go.txt` を一時パッケージ `internal/zz_lintselftest/` に複製して lint を実行し、違反が検出されて非ゼロで終了することを確かめてから後始末する。CI の `make lint-selftest` から呼ぶ。

代替案として独自の go/analysis アナライザを検討したが、精度は高い一方で保守コストも高いため、MVP では採用しない。

### D16. 設定値

設定値は #1 の設定機構（環境変数、接頭辞は #1 の規約に従う）に追加する。

| 設定 | 既定値 |
|---|---|
| `sender_max_retries` | 2 |
| `sender_max_redirects` | 5 |
| `audit_max_body_bytes` | 10 MiB |
| `sender_idle_conn_timeout` | 30s |

表示上限 64 KiB は spec で固定しているため、設定可能にしない。

### D17. テスト方針

| 種類 | 方法 |
|---|---|
| 単体 | フェイク Resolver、フェイクダイヤラ（接続先アドレスを記録する）、表駆動テスト |
| 結合 | `httptest.Server`（127.0.0.1）と `allowed_internal_cidrs: ["127.0.0.1/32"]` |
| DB | testcontainers-go の PostgreSQL |

Phase 0 受け入れテストは `internal/transport/acceptance_test.go` の `TestPhase0_OutOfScopeRejectedAndAudited` とする。ローカルサーバの受信カウンタが 0 であることと、API 経由で `scope_decision`（`denied`）が見えることを同じテストで確認する。

## Risks / Trade-offs

- [Risk] `os/exec` で curl などを起動したり、cgo を使ったりして Sender を迂回される。→ Mitigation: 外部プロセスの起動は #8 のツールアダプタに限定し、`tool_invocation` で全引数を記録する。レビューで確認し、Phase 3 で Network Firewall による二重化を行う。
- [Risk] `allowed_internal_cidrs` に広い範囲を設定して内部網を許可してしまう。→ Mitigation: メタデータは単一アドレスの明示に限る（D4）。一致した CIDR を `scope_decision` に記録し、事後監査できるようにする。
- [Risk] 秘密値が変形（Base64、独自エンコード）されて本文に現れ、マスクを逃れる。→ Mitigation: 認証系ヘッダは値ごと置換する。生・URL エンコード・JSON エスケープの 3 形を置換し、圧縮本文は展開してから置換する。表示時にも再マスクする。それでも残る残余リスクは #9 の秘密値登録で補う。
- [Risk] 監査のフェイルクローズにより、DB 障害時に診断が止まる。→ Mitigation: 安全を優先する意図的なトレードオフとする。エラーは呼び出し元に返し、ジョブは理由付きで `failed` になる。
- [Risk] 交信本文の保存で DB が肥大化する。→ Mitigation: 本文ごとに 10 MiB の上限を設け、閲覧は 64 KiB に切り詰める。保持期間とアーカイブは Phase 3 で扱う（Open Questions）。
- [Risk] 同時に挿入された行が、コミット順と `seq` 順の差によって、既に通過したカーソルの後ろに現れる。→ Mitigation: 確定済みのデータについては重複・欠落が無い。進行中のプロジェクトの閲覧は再取得で補う。この挙動は API の説明に明記する。
- [Risk] 流量待ちや再試行が、時間差オラクル（#13）の計測を歪める。→ Mitigation: `Timing(resp)` は流量待ちを除いた時間を返す。#13 は `WithNoRetry` を使う。タイムアウトは再試行しない。
- [Risk] DNS の応答が変わっても、プールされた接続が以前の IP に再利用される。→ Mitigation: プールにあるのは検査済み IP への接続だけである。`Control` でも再検査し、`IdleConnTimeout` を 30 秒にする。

## Migration Plan

1. #1 のマイグレーション基盤に `audit_events` テーブル、インデックス、不変トリガのマイグレーション（up / down）を追加する。エンジン起動時に自動で適用される。
2. 既存データは無い（greenfield）ので、データ移行は不要である。
3. ロールバックはバイナリを戻すだけで行う。down マイグレーションは開発環境でのみ使い、本番では監査データを保全するためテーブルを残す。

## Open Questions

- 監査イベントの保持期間とアーカイブ方式（例: 一定期間後に暗号化したままオブジェクトストレージへ退避する）。Phase 3 のインフラ設計で決める。本 change の spec・方針・タスクには影響しない。
