# Design

## Context

- リポジトリには SPEC.md と OpenSpec の初期化物しかなく、Go のコードはまだない（動機は proposal.md の Why を参照）。
- 本 change は依存先を持たない最初の change である。後続の change は、本 change が用意する次の土台の上に実装される。
  - プロジェクト・状態機械
  - 認証
  - API 規約
  - DB・ジョブ・暗号化・BlobStore
- 振る舞いの契約は specs/project-lifecycle と specs/operator-authentication が定める。本書は実装方式だけを扱う。
- 制約:
  - Go 1.22+ / echo
  - module `github.com/sudabon/whiteknight`
  - ディレクトリは SPEC §13 に準拠する
  - PostgreSQL（pgx/v5）
  - テストは実 DB で行う
  - 秘密は AES-256-GCM エンベロープ（KEK は環境変数、key ID 付き）で暗号化する
  - 非同期ジョブはプロセス内ワーカーと DB 上の永続状態で扱い、再起動時は `failed` にする
  - lint には golangci-lint を使う
- 実行環境は単一ホスト（DGX Spark 上の Docker、#16）で、エンジンのインスタンスは 1 つとする。

本 change が採用する前提（SPEC に記載がない、または SPEC から読み替えたもの）は次のとおり。

- **Assumption A1**: SPEC には認証方式の記載がない。オペレータ認証は、設定ファイルに置く静的 API トークン（SHA-256 ハッシュ）で行い、照合結果をオペレータ ID に対応させる。承認者・操作者は、このオペレータ ID で特定する。
- **Assumption A2**: SPEC §11 には `cancelled` へ遷移する手段がない。そのため `POST /projects/{id}/cancel` を追加する。
- **Assumption A3**: SPEC §11 には一覧 API がない。Web コンソール（#15）のために `GET /projects` を追加する。
- **Assumption A4**: SPEC §11 には `POST /projects` のメタデータの表現方法がない。メタデータは `metadata` という名前の JSON パートとして受け取る。`source_zip` と `openapi_yaml` は同じリクエストの別パートで、#2 が扱う。
- **Assumption A5**: プロジェクト設定は作成後に変更できない。`failed` / `cancelled` からの再開もしない。やり直す場合は新しいプロジェクトを作る。こうすることで、承認後に allowlist が書き換わる余地をなくす。
- **Assumption A6**: allowlist の要素には、IP アドレスリテラル（完全一致）も使える。ホスト名は LDH 規則（英小文字・数字・ハイフン）に従う。このため、検証用アプリ（#7）と Compose（#16）のサービス名はハイフン区切りで命名する必要がある（アンダースコアは使えない）。

## Goals / Non-Goals

**Goals:**
- 後続の 15 change が、共通部分を再設計せずに自分の機能を追加できる拡張点を用意する。拡張点は次のとおり。
  - ルート登録
  - 作成フック
  - 遷移フック
  - ジョブ種別の登録
  - 暗号化
  - BlobStore
  - マイグレーションの置き場所
- 状態遷移・認証・設定検証は、すべてサーバ側の 1 か所で強制する。どの入口からも迂回できないようにする。
- 起動時の設定不備・鍵不備は、すべて起動失敗とする（fail closed）。
- `make test` と `make lint`、および同じ内容の CI だけで、本 change の振る舞いをすべて検証できるようにする。

**Non-Goals:**
- RBAC と複数テナント。オペレータは全員同じ権限を持つ。
- SSO / OIDC 連携。
- プロジェクト設定の更新・削除 API、失敗したプロジェクトの再実行。
- KMS 連携、鍵ローテーション後の既存データの再暗号化ジョブ。
- S3 版の BlobStore と、複数エンジンインスタンスでの分散ジョブ実行（Phase 3）。
- エンジン自身での TLS 終端。既定の待受先はループバックとし、TLS が要る場合はリバースプロキシで終端する（#16）。
- 他の change が担う次の範囲。
  - 監査記録そのもの（#3）
  - net/http クライアントの直接利用を禁じる lint ルール（#3）
  - ソースと OpenAPI ファイルの受領（#2）

## Decisions

### D1. パッケージ構成と依存方向

```
cmd/server/            main（serve / gen-operator-token サブコマンド）
internal/config/       環境変数とオペレータ設定ファイルの読み込み・検証
internal/server/       echo の組み立て、ミドルウェア、/healthz、エラーハンドラ
internal/apierr/       API エラー型（status, code, message, details）
internal/auth/         オペレータ認証、context へのオペレータ ID 付与
internal/project/      設定検証、Project 型、状態機械、リポジトリ、サービス、ハンドラ
internal/jobs/         ジョブ登録・ワーカー・取り消し・再起動時の回復
internal/db/           pgxpool、トランザクションヘルパ、埋め込みマイグレーション
internal/crypto/       エンベロープ暗号
internal/blob/         BlobStore インタフェースとローカル FS 実装
```

- 依存の向きは次のとおりとする。
  - `server` は `project` と `auth` に依存する。
  - `project` は `db` に依存する。
  - `jobs` は `project` と `db` に依存する。
- `project` からジョブの停止通知を出すときは、`project` パッケージ内に定義した `JobCanceller` インタフェースを、起動時に `jobs.Runner` で注入する。こうして循環参照を避ける。
- 各機能パッケージは `RegisterRoutes(g *echo.Group)` を公開し、`/api/v1` グループに自分のルートを登録する。後続 change は、ルート登録を `cmd/server` の組み立て部に 1 行足すだけで済む。
- 代替案として、ハンドラを 1 パッケージに集約する方式（`internal/httpapi`）も検討した。しかし、後続 change 同士の編集衝突が増えるため採らない。

### D2. 設定

- 設定は環境変数（接頭辞 `WK_`）から読む。オペレータ一覧だけは、別のファイルから読む。
- 起動時にすべての設定を検証し、1 つでも不備があれば終了コード 1 で終了する。設定を文字列化する処理（`String()`）は秘密の値を伏せる。
- 後続 change が論理キー（snake_case。例 `semgrep_min_version`）で設定を追加する場合、環境変数名は `WK_` に論理キーを大文字にしたものを付けた名前とする（例 `WK_SEMGREP_MIN_VERSION`）。論理キーと環境変数名の対応は、設定を追加する各 change の design に示す。

| 変数 | 必須 | 既定値 | 内容 |
|---|---|---|---|
| `WK_HTTP_ADDR` | 任意 | `127.0.0.1:8080` | 待受アドレス（Compose では `0.0.0.0:8080` を指定） |
| `WK_DATABASE_URL` | 必須 | - | PostgreSQL の接続文字列 |
| `WK_OPERATORS_FILE` | 必須 | - | オペレータ設定ファイル（YAML）のパス |
| `WK_KEKS` | 必須 | - | `<keyID>:<base64 で 32 バイト>` をカンマで区切って並べたもの |
| `WK_ACTIVE_KEK_ID` | 必須 | - | 暗号化に使う keyID（`WK_KEKS` に含まれること） |
| `WK_BLOB_DIR` | 必須 | - | BlobStore のルートディレクトリ |
| `WK_WORKER_CONCURRENCY` | 任意 | `2` | ジョブワーカーの数（1〜16） |
| `WK_SHUTDOWN_TIMEOUT` | 任意 | `30s` | グレースフル停止の待ち時間 |
| `WK_LOG_LEVEL` | 任意 | `info` | `debug` / `info` / `warn` / `error` |
| `WK_WEB_DIR` | 任意 | （未設定なら静的配信しない） | Web コンソールのビルド成果物ディレクトリ。配信処理自体は #15 が追加する |

- 代替案として、設定全体を YAML ファイルにする方式も検討した。しかし、Compose の `.env` と相性が悪いため採らない。オペレータ一覧だけをファイルにする理由は、複数エントリを持ち、読み取り専用の secret としてマウントしたいからである。

### D3. オペレータ認証（A1）

- **設定ファイルの形式**: `operators: [{id: alice, token_sha256: "<64 hex>"}]`。1 オペレータにつき 1 トークンとする。トークンを替えるときは、ファイルを差し替えて再起動する。
- **照合方法**:
  1. 提示されたトークンの SHA-256 を計算する。
  2. 全エントリと `subtle.ConstantTimeCompare` で比較する。最初に一致しても途中で打ち切らない。
  3. 一致したエントリの ID を採用する。
- **長さの下限**: 32 文字未満のトークンは、ハッシュを計算する前に拒否する。
- **bcrypt / argon2 を使わない理由**: トークンは 256 ビットの乱数なので、総当たりへの耐性はハッシュの遅さに頼る必要がない。一方で、要求ごとに遅いハッシュを計算するとレイテンシが増える。
- **認証の実行位置**: echo の `Pre` ミドルウェアで実行する。`Pre` はルーティングより前に走るため、パスが `/api/v1` で始まる要求は、未定義のルートや 405 になるルートも含めて、必ず先に認証される（spec「認証を他の処理より先に評価する」）。グループの `Use` ではルート解決に依存してしまうので採らない。
- **オペレータ ID の受け渡し**: 認証が成功したら、`auth.WithOperator(ctx, id)` で `*http.Request` の context にオペレータ ID を入れる。後続の処理は `auth.OperatorID(ctx)` で取り出す。後続 change の承認者記録（#10）や監査（#3）は、この関数を使う。
- **トークン生成**: `server gen-operator-token --id <id>` で、32 バイトの `crypto/rand` を base64url（43 文字）にしたトークンを作る。トークンは標準出力に 1 回だけ出し、YAML スニペットも出力する。
- **代替案**:
  - OIDC / SSO は Phase 3 で検討する。
  - mTLS は、Web コンソールでの扱いが重いため採らない。
  - Cookie セッションは、CSRF への対策が必要になるうえ、#15 の方針（Cookie 認証にしない）とも矛盾するため採らない。

### D4. API 基盤とエラー

- echo v4 を使う。`internal/apierr.Error{Status, Code, Message, Details}` を定義し、ハンドラはこの型を返す。カスタム `HTTPErrorHandler` が spec の形式へ変換する。
- echo 自身のエラーは次のように対応付ける。
  - 404 → `not_found`
  - 405 → `method_not_allowed`（spec の表に追加する補助コード）
  - 413 → `invalid_request`
  - それ以外の未知のエラー → 500 `internal_error`
- `recover` ミドルウェアは、パニックの内容とスタックトレースをサーバログにだけ出す。応答は汎用の 500 とする。
- **ミドルウェアの順序**:
  1. RequestID（`X-Request-ID` を発行し、応答とログに入れる）
  2. 認証（`/api/v1` のみ）
  3. Recover
  4. 要求ログ
- **要求ログの内容**:
  - 記録するのは、メソッド、パス（クエリ文字列は含めない）、状態コード、所要時間、request_id、operator_id。
  - ヘッダは記録しない。トークンや秘密がクエリやヘッダ経由でログに混入しないようにするためである。
- JSON の項目名は snake_case にする。時刻は `time.Time.UTC()` を RFC 3339（ミリ秒精度）で出力する。

### D5. `POST /projects` と作成フック（A4）

- 作成処理は、ファイルパートを扱う取込処理（`project.Intake`。#2 が実装）を 2 段で呼ぶ。重い処理（受信・展開）はトランザクションの外で行い、DB への確定だけをトランザクションの中で行う。
  1. `Intake.Receive(ctx, req)` で multipart をストリームで読む。ファイルパートは取込処理がステージングへ書き出し、非ファイルフィールド（`metadata` パートを含む）を `Upload.Fields()` で返す。本文の上限・同時実行数の制御は取込処理が行う。
  2. `metadata` を検証する（D7）。誤りがあれば `Upload.Discard()` を呼んで 422 を返し、この時点で終える。
  3. `Intake.Prepare(ctx, upload)` で検証・展開を行う（DB と BlobStore には触れない）。失敗したら取込処理のエラーをそのまま応答する。
  4. 1 つのトランザクションの中で、`projects` への INSERT、最初の遷移（`null` → `created`）の INSERT、遷移フック、`Staged.Commit(ctx, tx, projectID)` を順に行う。
  5. コミットに成功したら `Staged.Finalize()` を呼んで 201 を返す。手順 4 のどこかで失敗したら、ロールバックしたうえで `Staged.Abort(ctx)` を呼ぶ。
- 取込処理のインタフェースは次のとおり。#2 が `internal/intake` で実装し、`cmd/server` で登録する。#2 の実装前（本 change 単体）は、`metadata` パートだけを 64 KiB 上限で読み、ファイルパートを受け付けない既定実装を使う。

```go
type Intake interface {
    Receive(ctx context.Context, r *http.Request) (Upload, error)
    Prepare(ctx context.Context, u Upload) (Staged, error)
}
type Upload interface {
    Fields() map[string][]string // 非ファイルフィールド（metadata を含む）
    Discard()                    // ステージングを削除する（冪等）
}
type Staged interface {
    Commit(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) error // Tx 内で確定（rename・Blob 保存・行の INSERT）
    Abort(ctx context.Context)                                         // 確定前後の失敗時に DB 外の生成物を消す（冪等）
    Finalize()                                                         // コミット後にステージングを片付ける
}
```

- 取込処理がエラーを返したときの扱いは次のとおり。
  - `*apierr.Error` であれば、そのまま応答する。それ以外のエラーは 500 にする。
  - トランザクションはロールバックし、`Abort` で DB の外に作ったもの（Blob・展開ディレクトリ）を消す（spec「作成の原子性」）。
- 代替案は次の 2 つを検討した。
  - ファイルを別のエンドポイントで後からアップロードする方式。中途半端なプロジェクトが生じるうえ、B 節の「1 リクエストの multipart」とも合わないため採らない。
  - `ParseMultipartForm` で一時ファイルへ退避し、トランザクション内のフックで展開する方式。OS の一時ディレクトリへ無制限にバッファされるうえ、重い展開の間トランザクションと行ロックを保持してしまうため採らない。

### D6. 状態機械と永続化

- **遷移表の定義場所**: 遷移表は、`internal/project/state.go` の `map[State][]State` に一元化する。API・ジョブ・起動時の回復のいずれも、同じ関数 `Service.Transition` を通す。
- **`Service.Transition(ctx, TransitionRequest{ProjectID, From []State, To, Actor, Failure})` の処理**: 1 つのトランザクションの中で次を行う。
  1. `SELECT … FOR UPDATE` でプロジェクトの行をロックする。
  2. 現在の状態が `From` に含まれ、かつ遷移表で許可されているかを検査する。満たさなければ `ErrInvalidState{Current}`、行が存在しなければ `ErrNotFound` を返す。
  3. `projects` を UPDATE する（`state`、`state_changed_at`、`updated_at`、失敗理由）。
  4. `project_state_transitions` に INSERT する。
  5. 登録済みの `TransitionHook.OnTransition(ctx, tx, Transition)` を呼ぶ。#3 は、`state_transition` の監査をここで同じトランザクションに書く。フックが 1 つでもエラーを返したら、全体をロールバックする。
- 行ロックによって、同時に届いた遷移要求は直列に処理される。そのため、成立するのは 1 件だけになる。代替案として「楽観的 CAS UPDATE（`WHERE state=$from`）」も検討したが、フックを同じトランザクションで呼ぶ点と、「現在の状態」を確実に返す点で、行ロックのほうが単純なので採らない。
- **呼び出し元トランザクションへの参加**: `Service.TransitionTx(ctx, tx, TransitionRequest)` を併せて公開する。処理内容は `Transition` と同じ（手順 1〜5）だが、トランザクションの開始・確定は呼び出し側が行う。後続 change が「遷移＋ジョブ登録」（#8 の調査開始、#11 の検証開始）や「遷移＋生成結果の保存」（#14）を 1 トランザクションで確定するために使う。`Transition` は内部で Tx を開始して `TransitionTx` を呼ぶ。
- **状態ロック API**: `Service.LockState(ctx, tx, projectID) (State, error)` を公開する。呼び出し側のトランザクション内で `SELECT state … FOR UPDATE` を行い、現在の状態を返す（行が無ければ `ErrNotFound`）。後続 change が「特定の状態でのみ許す書き込み」を遷移と直列化するために使う（#8 の調査結果保存前の確認、#9 の認証コンテキスト登録・削除、#10 の承認・再計画）。
- 取り消しは `From` に 5 つの非終端状態を渡して `Transition` を呼ぶ。コミット後（`db.AfterCommit`）に `JobCanceller.CancelProject(id)` を呼ぶ。
- **テーブル**（マイグレーション `<timestamp>_create_projects.sql`）:
  - `projects`: 次の列を持つ。
    - 主キー `id uuid`。UUIDv4 をアプリ側で `crypto/rand` から生成する（推測しにくい ID にするため）。
    - `name`、`start_url`
    - `allowed_api_domains text[]`、`allowed_internal_cidrs cidr[]`
    - `rate_limit_rps double precision`、`max_concurrency int`、`request_timeout_seconds int`
    - `state text`。CHECK で 8 状態に制限する。
    - `failure_code`、`failure_message`。CHECK で「`state='failed'` のときに限って `failure_code` が NOT NULL」を課す。
    - `created_by`、`created_at`、`updated_at`、`state_changed_at`
    - 索引は `(created_at DESC, id DESC)` と `(state)` に張る。
  - `project_state_transitions`: `id bigint identity`、`project_id`（外部キー）、`from_state`（NULL 可）、`to_state`、`actor`、`at`。索引は `(project_id, id)` に張る。
- **時刻**: 現在時刻は注入可能な `func() time.Time` から得る。テストで値を固定できるようにするためである。
- **一覧のページング**: `(created_at, id)` によるキーセット方式とする。`cursor` は base64url の JSON である。改ざんされても並び順の位置が変わるだけで、権限には影響しない。そのため署名はせず、解釈できなければ 422 を返す。
- 代替案として、遷移をイベントソーシングで扱う方式も検討した。しかし MVP には過剰で、監査は #3 の追記専用ログが担うため採らない。

### D7. 設定値の検証

- `metadata` はまず `map[string]json.RawMessage` として読み、未知のキーを検出する。その後、各項目を個別に復号・検証する。誤りは打ち切らずにすべて集め、`details` に返す。`DisallowUnknownFields` は最初の 1 件で止まってしまうため使わない。
- 整数項目は `json.Number` として受け取る。こうして小数（`2.5`）を拒否できる。
- **allowlist の解析**: 解析結果を `project.HostPattern{Kind: Exact|Suffix|IP, Value}` として公開する。#3 は照合時にこの型を再利用し、検証と照合で解釈がずれないようにする。
  - IP アドレスは `net/netip.ParseAddr` で解析する。ゾーン付きのアドレスは拒否する。
  - ホスト名は LDH の各ラベルを自前で検査する。
  - 公開サフィックスの判定には `golang.org/x/net/publicsuffix.PublicSuffix(s) == s` を使う。
- **CIDR の解析**: `netip.ParsePrefix` で解析し、`Masked()` でホスト部をゼロにする。

### D8. 非同期ジョブ基盤

- **テーブル `jobs`**:
  - 列は `id`、`project_id`、`kind`、`payload jsonb`、`status`、`error_code`、`error_message`、作成・開始・終了の時刻。
  - `status` は `queued` / `running` / `succeeded` / `failed` / `cancelled` / `interrupted` のいずれかとする。
  - `status IN ('queued','running')` を条件とする部分ユニーク索引を `project_id` に張る。これで、1 プロジェクトで同時に有効なジョブは 1 つに限られる。
- **後続 change への API**:
  - `jobs.Register(kind, Handler)`: ジョブ種別を登録する。
  - `jobs.Enqueue(ctx, tx, projectID, kind, payload)`: 呼び出し側のトランザクションで投入する。例えば #8 は、`created → investigating` の遷移と投入を同じトランザクションで行う。
  - `Handler` の型は `func(ctx context.Context, j Job) error` とする。成功時の状態遷移（例: `investigating → awaiting_approval`）は Handler 自身が `Service.Transition` で行う。
- **ワーカーの動き**:
  - `WK_WORKER_CONCURRENCY` 本のゴルーチンが、`SELECT … WHERE status='queued' ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1` でジョブを取得する。
  - 取得のきっかけは、プロセス内の通知チャネル（コミット後にジョブを投入したときに送る）と、1 秒ごとのポーリングの 2 つである。
  - 開始前にプロジェクトが終端状態なら、ジョブを実行せずに `cancelled` にする。
- **結果の扱い**:
  - Handler が `nil` を返したら、ジョブを `succeeded` にする。
  - `jobs.Failure{Code, Message}` を返したら、ジョブを `failed` にし、プロジェクトをその理由で `failed` に遷移させる（actor は `system`）。
  - それ以外のエラーやパニックが起きたら、理由コードを `internal_error` とし、詳細はログにだけ出す。
  - ジョブを `failed` にするとき、プロジェクトが既に `cancelled` なら `ErrInvalidState` になる。これは無視し、ジョブを `cancelled` にする。
- **取り消し**: 実行中ジョブの `context.CancelFunc` を、プロジェクト ID ごとに保持する。`CancelProject` はこれを呼ぶだけとする。送信を止めるのは、context を尊重する各 Handler と Sender（#3）の責務である。
- **停止と回復**:
  - グレースフル停止では、ワーカーのルート context を取り消して `WK_SHUTDOWN_TIMEOUT` まで待つ。停止に起因する終了は記録せず、ジョブを `running` のまま残す。
  - 起動時の回復処理は、HTTP の受付とワーカーの開始より前に実行する。`queued` と `running` のジョブを `interrupted` にし、対応するプロジェクトを `Service.Transition` で `failed`（理由コード `interrupted`、actor `system`）に遷移させる。
  - こうすることで、クラッシュした場合も正常に停止した場合も、同じ処理で回復できる。
- **代替案**:
  - River（PostgreSQL ベースのジョブキュー）は採らない。既定の rescue / retry による再実行が「自動再実行しない」という要件と逆で、無効化のための設定と理解のコストが、自前で書く量（数百行）を上回るためである。
  - Redis や asynq は、インフラが増えるため採らない。

### D9. 暗号化ユーティリティ

- `internal/crypto.Envelope` は次の 2 つの操作を提供する。#3 は証跡本文、#9 は認証コンテキストの秘密に使う。
  - `Seal(plaintext, aad []byte) ([]byte, error)`
  - `Open(ciphertext, aad []byte) ([]byte, error)`
- **暗号化の手順**:
  1. 呼び出しごとに 32 バイトの DEK を乱数で生成する。
  2. DEK を KEK で AES-256-GCM により包む。
  3. 本文を DEK で AES-256-GCM により暗号化する。nonce はどちらも 96 ビットの乱数とする。
- **形式**: `0x01（版） | keyID の長さ | keyID | DEK 用 nonce | 包んだ DEK | 本文用 nonce | 暗号文+tag`。ヘッダは DEK を包むときと本文を暗号化するときの両方で AAD に含める。呼び出し側の `aad` には、例えば `"audit:<project_id>"` のような文脈を渡す。こうすると、暗号文を別の行へ移し替えても復号に失敗する。
- **鍵の管理**:
  - KEK の集合は `WK_KEKS` から読む。暗号化は `WK_ACTIVE_KEK_ID` の鍵で行い、復号はヘッダの keyID で鍵を選ぶ。
  - ローテーションの手順は「新しい鍵を追加して active を切り替え、古い鍵は復号用に残す」とする。
  - KEK の供給元は `KeyProvider` インタフェースで抽象化し、後で KMS に置き換えられるようにする。
- **代替案**:
  - pgcrypto は採らない。鍵が SQL 文と一緒に DB へ渡り、ログに残る危険があるためである。
  - Tink は採らない。依存が重く、B 節で AES-256-GCM と決まっているためである。
  - KEK で本文を直接暗号化する方式は採らない。keyID の付いたエンベロープ形式にしておくほうが、将来の DEK の再ラップ（KMS への移行）が容易なためである。

### D10. BlobStore

- **インタフェース**: `blob.Store` は `Put(ctx, key, io.Reader) (Info, error)`、`Open`、`Stat`、`Delete` を持つ。`Info` は `Size` と `SHA256` を持つ。
- **キーの規則**:
  - `[a-z0-9][a-z0-9._-]*` のセグメントを `/` で連結したもので、512 文字以下とする。
  - `..`、先頭の `/`、空のセグメントは `ErrInvalidKey` として拒否する。
- **上書きの禁止**: 既に存在するキーへの `Put` は `ErrExists` とする。保存した原本や証跡を後から差し替えられないようにするためである。
- **ローカル FS 実装**:
  - ルートディレクトリを `os.Root` で開き、ルートの外へのアクセスを OS のレベルで防ぐ。`Root.Rename` と `Root.MkdirAll` を使うため、go.mod の `go` ディレクティブは 1.25 以上とする（B 節の「Go 1.22+」は満たす）。
  - 書き込みは、同じディレクトリの一時ファイルに書いて `fsync` してから `rename` する（原子的な書き込み）。
  - 権限は、ファイルを 0600、ディレクトリを 0700 とし、実行ビットは付けない。
  - SHA-256 は書き込みながら計算する。
- **代替案**:
  - PostgreSQL の bytea や large object は、サイズの大きさとバックアップの肥大化のため採らない。
  - S3 は Phase 3 で、同じインタフェースの実装として追加する。

### D11. DB とマイグレーション

- **接続**: pgx/v5 の `pgxpool` を使う。トランザクションヘルパは `db.WithTx(ctx, pool, fn)` とし、`db.OnRollback(ctx, fn)` と `db.AfterCommit(ctx, fn)` で後処理を登録できるようにする。
- **マイグレーション**:
  - goose v3 の Provider API を使う。`embed.FS` に `internal/db/migrations/*.sql` を埋め込み、起動時に自動で適用する。PostgreSQL のセッションロックで、同時に適用されないようにする。
  - ファイル名は **タイムスタンプ版**（`YYYYMMDDHHMMSS_<説明>.sql`）とし、順不同での適用を許可する。後続の change が並行して作るマイグレーションのファイル名が衝突せず、適用漏れも起きないようにするためである。
  - 一度適用したファイルは編集しない。
- **代替案**:
  - golang-migrate は採らない。golang-migrate は最新の版番号しか記録しないため、後から追加された古い版番号のマイグレーションを黙って飛ばしてしまう。並行開発との相性が悪い。
  - Atlas は採らない。宣言的なスキーマ管理は導入のコストが大きいためである。
- **DB の版**: PostgreSQL 16 を前提にする（テストのイメージは `postgres:16-alpine`）。

### D12. テスト・lint・CI

- **単体テスト**: 次を表駆動のテストで検証する。
  - 設定値の検証
  - 遷移表
  - 認証
  - 暗号化
  - BlobStore
- **結合テスト**:
  - testcontainers-go の postgres モジュールを使う。パッケージごとに `TestMain` でコンテナを 1 つ起動し、テストごとにマイグレーション済みのテンプレート DB から新しい DB を作って独立させる。
  - `WK_TEST_DATABASE_URL` が設定されていれば、コンテナを起動せず、その DB を使う。
  - HTTP の振る舞いは、`httptest` と、`server.New(deps)` で組み立てたアプリ全体に対して検証する。
- **再起動の検証**: 次の手順で確かめる。
  1. 同じ DB に対してアプリ A を起動する。
  2. 処理を止めたままにするテスト用ジョブを実行させる。
  3. アプリ A をグレースフル停止を経ずに破棄する。
  4. 同じ DB に対してアプリ B を起動する。
  5. プロジェクトが `failed` / `interrupted` になっていることを観測する。
- **lint**: golangci-lint v2 の `.golangci.yml` を置く。
  - 有効にする linter: govet、staticcheck、errcheck、ineffassign、unused、gosec、bodyclose、noctx、errorlint、misspell。
  - フォーマッタ: gofmt、goimports。
  - net/http クライアントの直接利用を禁じるルール（depguard / forbidigo）は #3 が追加する。
- **CI**: `.github/workflows/ci.yml` で次を実行する。
  - `go mod tidy -diff`
  - `go build ./...`
  - golangci-lint
  - `go test -race ./...`（ubuntu ランナーの Docker を使う）
- **Makefile**: `build` / `test` / `lint` / `run` の 4 つのターゲットを用意する。

### D13. 後続 change に提供するインタフェースの一覧

| 提供物 | 利用者 | 用途 |
|---|---|---|
| `project.Intake`（`Upload` / `Staged`） | #2 | ファイルパートの受信・検証・展開をトランザクション外で行い、確定（`Commit`）だけを作成と同じトランザクションで行う |
| `project.TransitionHook` | #3 | `state_transition` の監査を、遷移と同じトランザクションで記録する |
| `project.Service.Transition` | #8 #10 #11 #14 | 各工程の状態遷移（遷移表を強制する） |
| `project.Service.TransitionTx` | #8 #11 #14 | 呼び出し元のトランザクション内での状態遷移（遷移＋ジョブ登録、遷移＋生成結果の保存） |
| `project.Service.LockState` | #8 #9 #10 #14 | 呼び出し元のトランザクション内でのプロジェクト行ロックと状態の取得 |
| `project.HostPattern` | #3 | allowlist の照合（検証と同じ解釈を使う） |
| `jobs.Register` / `jobs.Enqueue` / `jobs.Failure` | #8 #11 | 非同期処理と、失敗理由の受け渡し |
| `auth.OperatorID(ctx)` | #3 #9 #10 | 操作者・承認者の記録 |
| `apierr` | 全 API | エラー形式の統一 |
| `crypto.Envelope` | #3 #9 | 証跡本文と秘密の暗号化 |
| `blob.Store` | #2 #3 #14 | 原本・証跡・レポートの保管 |
| `internal/db/migrations`（タイムスタンプ版） | 全 change | スキーマの追加 |

## Risks / Trade-offs

- [Risk] 静的トークンが漏えいすると、そのオペレータになりすまされる。 → Mitigation: 次の対策を組み合わせる。
  - 設定にはハッシュだけを置く。
  - ログとエラーにトークンを出さない。
  - 32 文字未満のトークンを拒否する。
  - 既定の待受先をループバックにする。
  - 漏えいしたら、設定を差し替えて再起動する（手順を README に記載する）。
  - SSO への移行は Phase 3 で行う。
- [Risk] 1 オペレータ 1 トークンなので、トークンの交換時に再起動が必要になる。 → Mitigation: 単一ホストの MVP では許容する。エントリを複数持てる形式への拡張は、後方互換の形で追加できる。
- [Risk] 環境変数の KEK は、`docker inspect` や `/proc/<pid>/environ` から読み取られうる。 → Mitigation: 次の対策を組み合わせる。
  - `.env` はコミットしない（#16）。
  - ホストへのアクセスを制限する。
  - 設定を文字列化するときは鍵を伏せる。
  - `KeyProvider` によって、ファイルや KMS へ移行できる。
- [Risk] 遷移フック（監査）の失敗で、すべての状態遷移が止まる。 → Mitigation: 監査を欠いたまま進めないこと（fail closed）を意図した設計である。失敗は 500 とサーバログに出し、DB の障害は `/healthz` の 503 で検知できる。
- [Risk] プロセス内ジョブは、クラッシュすると失われる。 → Mitigation: 起動時の回復で、確実に `failed` / `interrupted` にする。自動では再実行しないので、二重送信は起きない。オペレータはプロジェクトを作り直す（A5）。
- [Risk] 実行中ジョブの停止通知はメモリ上の対応表に依存しており、エンジンが複数インスタンスあると届かない。 → Mitigation: 単一インスタンスの前提を Context に明記した。複数インスタンス化（Phase 3）のときは、LISTEN/NOTIFY に置き換える。
- [Risk] 並行する change のマイグレーションが衝突する。 → Mitigation: タイムスタンプ版と goose の順不同適用で回避する。適用済みファイルを編集しない規約も設ける。
- [Risk] 公開サフィックスリストが古くなり、新しい公開サフィックスへのワイルドカードを通してしまう。 → Mitigation: 2 ラベル以上という規則を併用する。依存の更新（`golang.org/x/net`）でリストを追従させる。
- [Risk] multipart の一時ファイルがディスクを圧迫する。 → Mitigation: フックが申告した上限による `MaxBytesReader` で制限し、`RemoveAll` を必ず実行する。
- [Risk] テストに Docker が必要になる。 → Mitigation: `WK_TEST_DATABASE_URL` で既存の DB を使えるようにする。CI の ubuntu ランナーでは Docker を使える。

## Migration Plan

- 新規のリポジトリなので、既存データの移行はない。
- 初回の導入手順は次のとおり。
  1. `server gen-operator-token` でトークンを作る。
  2. オペレータ設定ファイルを置く。
  3. `WK_*` を設定する。
  4. エンジンを起動する。起動時にマイグレーションが自動で適用される。
- 切り戻しの手順は次のとおり。エンジンを停止して DB を破棄（または起動前のスナップショットへ復元）し、前の版で起動し直す。マイグレーションの down は開発用としてのみ用意し、起動時に自動で適用することはしない。

## Open Questions

- KEK をファイル（Docker secrets）や KMS へ移す時期。`KeyProvider` で吸収できるため、spec・方式・タスクには影響しない。
- エンジンのログの保存先と保持期間。#16 の運用設計で決める。本 change は標準出力に JSON で出すところまでとする。
