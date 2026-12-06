# Design

## Context

- 動機は proposal.md の Why を、振る舞いの契約は `specs/auth-contexts/spec.md` を参照する。本書は実装方式だけを扱う。
- 本 change は #1（基盤）と #3（Scope Gate・監査・マスカー）に依存する。#4（Check 契約）の公開型も利用する。#4 は #1 だけに依存し、`internal/checks` は `internal/model` 以外を import しないので、循環は生じない。
- 制約:
  - Go / echo、module `github.com/sudabon/whiteknight`、PostgreSQL（pgx/v5、タイムスタンプ版の埋め込みマイグレーション）、テストは実 DB で行う。
  - 秘密は #1 の AES-256-GCM エンベロープ（`crypto.Envelope`）で暗号化する。
  - エンジンは単一プロセス・単一インスタンスで動く。

本 change が採用する前提は次のとおり。

- **Assumption A1**（計画前提 1）: オペレータ認証は #1 の静的トークン方式で、`auth.OperatorID(ctx)` が返す ID を `created_by` と監査の actor に使う。
- **Assumption A2**（#4 の決定を優先）: 共通決定 B は「PlannedRequest に `{{auth:userA}}` のプレースホルダを持たせ、送信直前にハーネスが実値へ置換する」としている。しかし #4 は、主体を `PlannedRequest.AuthCtx` の名前だけで表し、資格情報ヘッダと予約列 `{{auth:` を計画から禁止すると決めた。本 change はこれに従う。ハーネスは `checks.AuthContextOf(req)` で名前を読み、ヘッダを付与する。文字列置換は行わない。`{{auth:<名前>}}` は表示専用の記法とし、#10 の dry-run と #14 の再現手順の描画にだけ使う。
- **Assumption A3**（#4 の公開型）: `checks.AuthContextOf(*http.Request) (string, bool)`、`checks.AuthContextInfo{Name, CredentialHeaders []string, KnownObjectIDs map[string][]string}`、`checks.Sender`（`Do(ctx, *http.Request) (*http.Response, error)`）を使う。
- **Assumption A4**（#3 の公開 IF）: `mask.SecretSource`（`Secrets(ctx, projectID) ([]string, error)`）、`audit.Recorder.RecordAuthContextChange`（`audit.DBTX` を受け取り、入力型は秘密のフィールドを持たない）、送信チェーンの合成順序「#11 plan-bound → #9 資格情報付与 → #3 Gate」を前提にする。
- **Assumption A5**（#1 の公開 IF）: `crypto.Envelope.Seal/Open(…, aad)`、`db.WithTx` / `db.AfterCommit`、`apierr`、`auth.OperatorID` を使う。プロジェクト行のロックは、#1 が公開する `Service.LockState(ctx, tx, id)`（#1 D6。`Service.Transition` と同じ行ロック）を使う。本 change は `internal/project` に関数を追加しない。
- **Assumption A6**（計画前提 4、#6 の決定）: BOLA の対象オブジェクト ID は、オペレータが認証コンテキストごとに既知 ID ヒントとして登録する。キーは #6 のオブジェクト種別名（小文字・単数形・snake_case。例: `/orders/{id}` → `order`）とする。本 change はキーを変換せず、形式だけを検証する。キーの食い違いは、#10 が `GET /projects/{id}/candidates` の `object_types` と、計画不能理由（不足している種別名を含む）で利用者に示す（オーケストレータ決定 D2・D3）。
- **Assumption A7**（オーケストレータ決定 D3）: #10 は本 change の変更フックを登録する。`awaiting_approval` での変更時に全候補を再計画し、計画ハッシュが変わった候補の承認を無効化する。再計画の要件は verification-approval capability が持つ。
- **Assumption A8**: #11 は、プロジェクトを `verifying` に遷移させた後でハーネスを構築し、計画ガードと Gate の間に置く。`verifying` では認証コンテキストを変更できない（spec）ので、構築時に読んだ内容が検証中の正となる。

## Goals / Non-Goals

**Goals:**

- 資格情報の平文が存在する場所を、DB の暗号文と、検証中のハーネスのメモリの 2 か所に限る。API・ログ・監査・計画・Evidence には構造的に出ないようにする。
- 資格情報を付与する方法を 1 つ（`Header.Set`）に絞り、主体の取り違えと、未知の主体での送信が起きないようにする（フェイルクローズ）。
- 変更・監査・再計画を 1 つのトランザクションで確定させ、「承認済みの計画」と「現在の認証コンテキスト」が食い違ったまま検証が始まる余地をなくす。

**Non-Goals:**

- `login_flow`（start_url 起点のログイン手順のスクリプト化）、トークンの取得・更新・期限管理。Phase 2 で扱う。
- 1 つのコンテキストに複数の Cookie や複数のヘッダを持たせること、クエリパラメータで渡す API キー。
- 認証コンテキストの更新 API（変更は削除と再登録で行う）。
- KEK のローテーションに伴う既存暗号文の再暗号化（#1 と同じく Non-Goal）。
- 認証コンテキストごとのレート制御（レートはプロジェクト単位で #3 が制御する）。

## Decisions

### D1. パッケージ構成と依存方向

```
internal/authctx/
  model.go     Kind、Context（非秘匿の項目）、Secret 型、Preview
  validate.go  要求本文の解析と検証（誤りをすべて集める）
  repo.go      auth_contexts テーブルの読み書き（DBTX を受け取る）
  service.go   Register / Delete / List / PlanningInfo / Secrets、変更フックの呼び出し
  httpapi.go   echo ハンドラと RegisterRoutes
  harness.go   資格情報を付与する Sender デコレータ
```

- `authctx` は `project`・`db`・`crypto`・`audit`・`auth`・`apierr`・`checks` に依存する。`audit` と `mask` は `authctx` に依存しない。`cmd/server` の組み立て部で `authctx.Service` を `mask.SecretSource` としてマスカーに注入する。こうして循環を避ける。
- ルートは #1 の規約どおり `RegisterRoutes(g *echo.Group)` で `/api/v1` グループに登録する。
- 代替案として、ハーネスを `internal/transport`（#3）に置く案を検討した。しかし、Gate が資格情報の保管に依存してしまい、#3 の「秘密値は `SecretSource` 経由でしか知らない」という境界が崩れるため採らない。

### D2. テーブル設計とソフト削除

```sql
CREATE TABLE auth_contexts (
  id                uuid PRIMARY KEY,               -- アプリ側で crypto/rand から生成
  project_id        uuid NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
  name              text NOT NULL CHECK (name ~ '^[A-Za-z][A-Za-z0-9_-]{0,63}$'),
  kind              text NOT NULL CHECK (kind IN ('bearer','cookie','apikey')),
  header_name       text,                           -- apikey のときだけ NOT NULL
  cookie_name       text,                           -- cookie のときだけ NOT NULL
  secret_ciphertext bytea NOT NULL,
  known_object_ids  jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by        text NOT NULL,
  created_at        timestamptz NOT NULL,
  deleted_by        text,
  deleted_at        timestamptz,
  CHECK ((kind = 'apikey') = (header_name IS NOT NULL)),
  CHECK ((kind = 'cookie') = (cookie_name IS NOT NULL)),
  CHECK ((deleted_at IS NULL) = (deleted_by IS NULL))
);
CREATE UNIQUE INDEX auth_contexts_active_name
  ON auth_contexts (project_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX auth_contexts_project ON auth_contexts (project_id);
```

- 削除は `deleted_at` / `deleted_by` を埋める**ソフト削除**とする。削除した資格情報もマスク対象に残す（spec）ためである。名前の一意性は部分ユニーク索引で有効な行だけに課すので、削除後に同じ名前で再登録できる。
- key ID は #1 のエンベロープ形式のヘッダに含まれるため、別の列を設けない。
- 代替案は次の 2 つを検討した。
  - 物理削除し、マスク用の値だけを別テーブルに残す案。テーブルと整合の規則が増えるだけで利点がないため採らない。
  - 物理削除してマスク対象からも外す案。削除後に対象の応答へ資格情報が反射した場合（管理系 API がトークンを返すなど）に、監査・Evidence・LLM 送信に平文が残るため採らない。

### D3. 資格情報の暗号化と非露出

- `secret_ciphertext = Envelope.Seal(secret, aad)`。AAD は `authctx:v1|<project_id>|<id>` とする。行 ID を含めるので、暗号文を別の行へ移すと復号に失敗する（spec「暗号文の移し替え」）。同名の再登録は別の行 ID になるため、旧行の暗号文を新行へ流用することもできない。
- メモリ上の資格情報は `authctx.Secret`（`[]byte` を包む型）で扱う。`String` / `GoString` / `Format` / `MarshalJSON` / `slog.LogValuer` はすべて `****` を返す。誤って `%v` やログに渡しても平文が出ない。
- 要求本文の解析時、`secret` に関する誤りの理由は固定の文言（`length_out_of_range` `invalid_character` など）だけにし、`encoding/json` のエラーメッセージや入力値を応答に含めない。#1 の要求ログは本文を記録しないので、ログ経路はこれで閉じる。
- 応答の表現は `secret: "****"` に固定する。末尾の数文字やハッシュの断片も返さない。長さや値を推測する手がかりを与えないためである（#3 のマスク規則と同じ方針）。
- 代替案として pgcrypto を検討したが、#1・#3 と同じ理由（鍵が SQL 文と一緒に DB へ渡る）で採らない。

### D4. API の処理順序

`POST /projects/{id}/auth-contexts` は次の順に処理する。

1. `http.MaxBytesReader` で本文を 64 KiB に制限し、`map[string]json.RawMessage` として読む。項目ごとに復号・検証し、誤りはすべて集める（#1 D7 と同じ方式）。この時点では応答を返さず、結果を保持する。
2. `db.WithTx` の中で、プロジェクト行を `FOR UPDATE` でロックして状態を読む（A5）。行が無ければ 404、状態が `created` / `awaiting_approval` 以外なら 409 `invalid_state` を返す。
3. 1 の誤りがあれば 422 `invalid_request`（`login_flow` だけのときは 422 `unsupported_auth_kind`）を返す。
4. 有効な行の数（16 件まで）、名前の重複（409 `already_exists`）、資格情報の重複（422、理由 `duplicate_credential`）を検査する。資格情報の重複は、同じ種別・ヘッダ名（または Cookie 名）の有効な行だけを復号し、`subtle.ConstantTimeCompare` で比較する。
5. 行 ID を生成し、暗号化して INSERT する。
6. `RecordAuthContextChange`（操作種別 `created`）を同じ Tx で記録する。
7. 登録済みの変更フック（D7）を登録順に呼ぶ。
8. コミットし、201 と表現を返す。

`DELETE` は 2 → 名前の検証（`anonymous` は 422）→ 有効な行の検索（無ければ 404）→ ソフト削除 → 6（操作種別 `deleted`）→ 7 → コミット → 204 の順に処理する。`GET` はロックを取らずに有効な行を `name` の昇順（バイト順）で読む。行が無いプロジェクトには 404 を返す。

- 6・7 のどこかでエラーが起きたら Tx 全体をロールバックし、500 `internal_error` を返す（spec「変更の監査記録」「変更の確定と再計画の契機」）。
- 2 の行ロックは #1 の `Service.Transition` と同じロックなので、検証開始などの遷移と認証コンテキストの変更は直列化される（spec「検証開始との競合」）。
- 新しいエラーコードは 409 `already_exists` と 422 `unsupported_auth_kind` の 2 つとする。どちらも #1 の表の状態コードの意味を変えない補助コードである。
- 代替案として、重複名を 422 の `details` で返す案を検討した。しかし、入力の形式は正しく、既存リソースとの衝突であることを状態コードで区別できるほうが #15 で扱いやすいため、409 を採る。

### D5. 種別ごとのヘッダと検証規則

| 種別 | 付与するヘッダ | `credential_headers` | `credential_preview` |
|---|---|---|---|
| `bearer` | `Authorization: Bearer <secret>` | `["Authorization"]` | `Bearer {{auth:<name>}}` |
| `cookie` | `Cookie: <cookie_name>=<secret>` | `["Cookie"]` | `<cookie_name>={{auth:<name>}}` |
| `apikey` | `<header_name>: <secret>` | `["<header_name>"]` | `{{auth:<name>}}` |

- 文字種と長さの規則は spec のとおりとする。HTTP のトークン文字は RFC 9110 の `tchar` で、Cookie 値は RFC 6265 の `cookie-octet` で判定する。CR / LF を含む値を受け付けないので、ヘッダインジェクションは登録の時点で防がれる。
- `secret` の下限を 8 文字とする理由は、短い値がマスク対象に入ると、監査や Evidence の無関係な部分まで `****` になり読めなくなるためである。#7 の固定トークン（`wk-target-token-userA` など）はこの下限を満たす。
- `header_name` は登録時の表記のまま保存して表示する。HTTP のヘッダ名は大文字小文字を区別しないので、送信時の `Header.Set` による正規化（`X-API-Key` → `X-Api-Key`）は問題にならない。#4 も比較時にヘッダ名を正規化する。
- プレースホルダの描画は、純関数 `authctx.Preview(kind, name, headerName, cookieName) []HeaderPreview` に集約する。一覧 API・#10 の dry-run・#14 の再現手順が同じ表記を使うようにするためである。

### D6. ハーネス（資格情報を付与する Sender デコレータ）

```go
func (s *Service) NewHarness(ctx context.Context, projectID uuid.UUID, next checks.Sender) (*Harness, error)
func (h *Harness) Do(ctx context.Context, req *http.Request) (*http.Response, error)
```

- `NewHarness` は有効な行をすべて読んで復号し、名前 → 付与ヘッダ（名前と値）の表と、禁止ヘッダ名の集合（`Authorization` `Proxy-Authorization` `Cookie` と、全有効行の付与ヘッダ名）を作る。復号に 1 件でも失敗したらエラーを返す。この場合、#11 は 1 件も送信しない（spec）。
- `Do` の処理は次のとおり。
  1. `checks.AuthContextOf(req)` で名前を得る。無ければ `ErrNoAuthContext` を返す。
  2. 要求が禁止ヘッダを 1 つでも含めば `ErrCredentialHeaderPresent` を返す（#4 の計画検証に加えた多層防御）。
  3. `anonymous` なら `req.Clone(ctx)` をそのまま `next` に渡す。
  4. 表にある名前なら、`req.Clone(ctx)` に `Header.Set` で付与して `next` に渡す。
  5. それ以外は `ErrUnknownAuthContext` を返す。`anonymous` には落とさない。
- エラーには認証コンテキスト名だけを含め、資格情報やヘッダの値は含めない。いずれのエラーも `next` を呼ばないので、Gate には到達せず、`scope_decision` も記録されない。拒否は #4 のレコーダにエラーとして残り、#11 が Evidence に保存する。
- `req.Clone` を使うので、呼び出し元（#4 のレコーダ・計画ガード）が持つ要求は変わらない。レコーダは受け取った時点の要求を複製して記録するので、Check の交信記録に資格情報は入らない。Gate は付与後の要求を受け取り、#3 のマスカーで `Authorization` などを `****` にしてから記録する。
- 送信チェーン全体は「Check → #4 レコーダ → #4 計画ガード（#11 の plan-bound）→ #9 ハーネス → #3 Gate」となる。#3 D1 の順序と #4 D10 の順序は、このように 1 本の鎖として両立する（#11 が組み立てる）。
- 代替案として、要求ごとに DB から資格情報を読む案を検討した。しかし、`verifying` 中は変更できないので鮮度の利点がなく、送信のたびに DB 往復と復号が増えるだけなので採らない。

### D7. 変更フック

```go
type ChangeEvent struct {
    ProjectID    uuid.UUID
    Op           string        // "created" | "deleted"
    OperatorID   string        // 変更したオペレータ（#10 が承認無効化の actor に使う）
    Name         string
    Kind         string
    ProjectState project.State // ロック下で読んだ状態
}
type ChangeHook interface {
    OnAuthContextChange(ctx context.Context, tx pgx.Tx, ev ChangeEvent) error
}
func (s *Service) RegisterChangeHook(h ChangeHook) // 起動時（HTTP 受付前）にだけ呼ぶ
```

- フックは変更と監査を書いた後、同じ Tx の中で登録順に呼ぶ。エラーが返れば全体をロールバックする。
- #10 は `ProjectState == awaiting_approval` のときに、同じ Tx で `PlanningInfo(ctx, tx, projectID)`（D8）を読み、全候補を再計画して承認を無効化する（A7）。`created` では計画がまだ無いので、何もしなくてよい。
- フックの中でネットワーク I/O をしてはならない。#4 の Plan は送信手段を持たないので、この制約は構造的に守られる。
- 代替案として、コミット後に非同期で通知する案を検討した。しかし、通知が処理されるまでの間に古い計画のまま `POST /verify` が通りうる。同じ Tx で行えば、行ロックによって「変更・再計画」と「検証開始」が直列化されるため、同期方式を採る。

### D8. 計画向け情報と SecretSource

- `PlanningInfo(ctx, q DBTX, projectID) ([]PlanningInfo, error)`（`DBTX` は pgx の Tx または Pool）は、有効な行を名前の昇順で読み、`checks.AuthContextInfo`（名前・付与ヘッダ名・既知 ID ヒント）と `Preview` を返す。復号はしない。DBTX を受け取るので、フックの Tx の中では変更後の内容が見える。同じ登録内容なら同じ出力になるので、#4 の「同一内容の対象環境 → 同一の計画」の前提を満たす。
- `Secrets(ctx, projectID) ([]string, error)` は `mask.SecretSource` の実装である。削除済みを含む全行を復号し、`secret` の値（bearer のトークン、cookie の値、apikey の値）を返す。1 件でも失敗すればエラーを返す（#3 はこれを記録エラーとして扱い、送信しない）。
- MVP ではキャッシュしない。監査記録 1 件ごとに、索引付きの SELECT 1 回と数件の AES-GCM 復号が増えるだけで、送信量は #3 のレート制御で抑えられているためである。代替案として `db.AfterCommit` で無効化するプロセス内キャッシュも検討したが、無効化漏れが「マスク漏れ」に直結する一方で利得が小さいため、計測で必要と分かるまで導入しない。

### D9. 更新 API を設けない

- 資格情報や ID ヒントを変えるときは、削除して再登録する。監査には `deleted` と `created` の 2 件が残り、フックも 2 回呼ばれる。
- #3 の `auth_context_change` は操作種別 `updated` を定義しているが、本 change では使わない。
- 代替案として `PUT /projects/{id}/auth-contexts/{name}` を検討した。部分更新の規則（秘密を省略したら維持するか）と検証が増える一方で、MVP の運用（検証前に数件を登録するだけ）での利得が小さいため採らない。必要になれば、`updated` を使う形で後から追加できる。

### D10. テスト方針

| 種類 | 方法 |
|---|---|
| 単体 | 検証規則の表駆動テスト、`Preview`、`Secret` の書式化（`%v` `%+v` `%#v`・JSON・slog）が `****` になること |
| ハーネス | `checks.NewRequest` で作った要求と、記録用のフェイク `next` を使う。付与・anonymous・未知の名前・禁止ヘッダ・置換しないこと・呼び出し元の要求が不変であることを確かめる |
| DB 結合 | testcontainers-go の PostgreSQL。生データにマーカーが無いこと、AAD による移し替えの検出、ソフト削除と再登録、`Transition` との競合 |
| HTTP | `server.New(deps)` で組んだアプリ全体に対し、201 / 204 / 401 / 404 / 409 / 422 と処理順序を確かめる |
| 横断 | #3 のマスカーに `Secrets` を注入し、監査の本文がマスクされることを確かめる。ハーネス → Gate → `httptest.Server`（`allowed_internal_cidrs: ["127.0.0.1/32"]`）で、受信側に資格情報が届き、監査では `****` になることを確かめる |
| 障害注入 | 失敗する Recorder と失敗するフックで、変更がロールバックされることを確かめる。slog をバッファに出し、秘密の文字列が含まれないことを確かめる |

## Risks / Trade-offs

- [Risk] 検証中、資格情報の平文がハーネスのメモリに残る。Go の文字列は確実に消去できない。 → Mitigation: ハーネスの寿命を 1 回の検証ジョブに限る。`Secret` 型でログへの混入を防ぐ。単一ホストでのコアダンプ無効化を #16 の運用に含める。
- [Risk] `apikey` で独自のヘッダ名（例 `X-Custom-Auth`）を使うと、#3 がホストの変わるリダイレクトで除去するヘッダ（Authorization・Cookie・API キー系の名前）に当たらない。 → Mitigation: #3 はリダイレクトを既定で追従せず、追従しても宛先は allowlist 内に限られる。値は `SecretSource` によって監査でマスクされる。#11 は資格情報付きの要求でリダイレクト追従を有効にしない前提とする。
- [Risk] 同じ名前で別の資格情報を再登録しても、計画ハッシュは名前と ID ヒントだけで決まるため変わらず、既存の承認が維持される。 → Mitigation: 承認の対象は送信内容（主体名を含む）であり、資格情報の値はオペレータ自身の登録である。`auth_context_change` の `deleted` / `created` で事後に追跡できる。ID ヒントを変えた場合は計画が変わるので、#10 の再計画で承認が無効になる。
- [Risk] ID ヒントのキーが #6 の種別名と食い違い、BOLA が計画不能になる。 → Mitigation: キーの形式を spec で固定する。#10 が `object_types` と不足している種別名を示し、#15 が入力時に提示する（A6）。
- [Risk] ソフト削除した資格情報の暗号文が残り続ける（データ最小化に反する）。 → Mitigation: 暗号化したまま保持し、平文を返す API を持たない。マスク漏れの防止を優先した意図的なトレードオフである。保持期間はプロジェクト全体の保持方針（Phase 3）で扱う。
- [Risk] 再計画のフックが失敗すると、認証コンテキストを変更できなくなる。 → Mitigation: 古い計画のまま検証が進むのを防ぐための、意図的なフェイルクローズである。エラーはサーバログに出し（秘密は含めない）、オペレータは再試行するか、プロジェクトを作り直す。
- [Risk] 再計画の間、プロジェクト行のロックを保持するので、遷移要求が待たされる。 → Mitigation: Plan はネットワーク I/O を伴わない CPU 処理であり、MVP の候補数では短時間で終わる。
- [Risk] 短い値や一般的な語を `secret` に登録すると、過剰にマスクされる。 → Mitigation: 8 文字の下限を設ける。過剰なマスクは安全側の失敗であり、監査の可読性が落ちるだけである。
- [Risk] TLS を終端しない構成では、資格情報が平文の HTTP でエンジンへ送られる。 → Mitigation: #1 の既定の待受先はループバックである。外部から使う場合は、#16 のリバースプロキシで TLS を終端する。

## Migration Plan

1. #1 のマイグレーション基盤に、`auth_contexts` テーブルと索引のマイグレーション（タイムスタンプ版、up / down）を追加する。エンジン起動時に自動で適用される。
2. 新規の機能なので、既存データの移行はない。
3. ロールバックはバイナリを戻すだけで行う。down マイグレーションは開発用とし、本番では暗号文を保全するためテーブルを残す。

## Open Questions

（なし）
