# Design

## Context

- 動機は proposal.md「Why」、要件は `specs/source-intake/spec.md` を参照。本書は実装方式のみを扱う。
- リポジトリは greenfield。本 change は #1 `bootstrap-engine-foundation` の基盤（echo サーバ、環境変数設定、PostgreSQL + 埋め込みマイグレーション、BlobStore ローカル FS、オペレータ認証、エラー応答形式）の上に載る。共通決定（B 節）により、`POST /projects` のメタデータ検証とプロジェクト作成は #1、ファイルパートの検証・保存・安全展開は本 change が担い、取込に失敗した場合はプロジェクトを作成しない。
- 下流の #6（OpenAPI 正規化）は原本 OpenAPI を、#8（静的解析）は展開済みソースディレクトリを入力とする。#8 は「展開済みソースのみを対象にし、ソース内コードを実行しない」ことを前提とするため、本 change がその前提を確定させる。
- 実行環境は Phase 1 では DGX Spark 上の単一ホスト（linux/arm64）の Docker。データはローカル FS 上の単一データディレクトリに置く。

**Assumptions**（計画の「記録する前提」と他 change のインタフェースに関するもの）:

- **A1（計画の前提 1）**: オペレータ認証は #1 の静的トークン → オペレータ ID。#1 の認証ミドルウェアはハンドラより前に実行され、401 の場合はリクエスト本文を読まない。本 change はオペレータ ID をアプリケーションログに残すのみで、監査イベントは発行しない（B 節の監査イベント種別に取込は含まれず、#2 は #3 に依存しない）。
- **A2**: #1 は以下を提供する。BlobStore インタフェース（ストリームでの `Put` / `Get`、冪等な `Delete`）、環境変数ベースの設定構造体、`POST /projects` ハンドラ内で使う pgx トランザクション、B 節形式のエラー応答ヘルパ（未分類エラーは 500 / `internal_error`）、プロジェクト ID の生成と形式検証関数、`slog` ベースのロガー。
- **A3**: #1 のグローバルなリクエスト本文上限とサーバの読み取りタイムアウトは、本 change が `POST /projects` に設定するルート専用上限（zip 上限 + OpenAPI 上限 + 1 MiB）と処理時間上限を妨げない値にできる。必要な調整は本 change の tasks で #1 の設定に対して行う。
- **A4**: SPEC §2 は zip 展開を `investigating` の工程に置くが、B 節の決定に従い展開をプロジェクト作成時（`created` になる前）へ前倒しする。`investigating`（#8）は展開済みディレクトリを読むだけとする。
- **A5**: ステージング領域と展開先は同一ファイルシステム上にあり、ディレクトリの rename が原子的に行える（単一ホスト・単一データボリューム。#16 の Compose 構成で満たす）。
- **A6**: 設定の環境変数接頭辞は `WK_` とする。#1 が異なる接頭辞を採用した場合は #1 に合わせる（キーの意味と既定値は変えない）。

## Goals / Non-Goals

**Goals:**

- 悪性 zip（トラバーサル、シンボリックリンク、デバイス、zip 爆弾、宣言サイズ偽装、破損）を、データディレクトリ外への書き込みもディスク枯渇も起こさずに拒否する。
- 検査の大部分を「1 バイトも展開しない事前検査」で終え、展開中の失敗は実バイト計数で即時に止める二段構えにする。
- #1 のプロジェクト作成トランザクションと結合し、成功時は「プロジェクト・展開物・原本・記録」が揃い、失敗時（異常終了を含む）はいずれも残らない状態を保証する。
- #6 / #8 が使う読み取り口を小さく固定する。

**Non-Goals:**

- OpenAPI の構造検証・`$ref` 解決・正規化（#6）。
- ソース内容の解析、言語判定、ルート抽出（#8）。
- ソースの暗号化保存、保持期間・削除 API、S3 BlobStore（Phase 3）。
- tar / tar.gz / 7z など zip 以外の形式、ソース無し（黒箱）プロジェクト。
- 取込イベントの監査記録（B 節の監査イベント種別に含まれない）。

## Decisions

### D1. 取込はプロジェクト作成リクエスト内で同期実行し、ステージング → 確定の二相で #1 のトランザクションと結合する

`internal/intake` は次の 3 段階を提供し、#1 の `POST /projects` ハンドラから呼ぶ。

1. `Receive(ctx, *http.Request) (*Upload, error)`: multipart をストリームで読み、`source_zip` / `openapi_yaml` をステージングへ書き出し、非ファイルフィールドを `map[string][]string` で返す（#1 がメタデータとして検証）。
2. `Prepare(ctx, *Upload) (*Staged, error)`: zip の事前検査 → ステージング内への展開 → OpenAPI 最小確認。DB・BlobStore には触れない。
3. `(*Staged).Commit(ctx, pgx.Tx, projectID)` / `Abort(ctx)` / `Finalize()`: #1 がトランザクション内でプロジェクト行を挿入した直後に `Commit` を呼び、トランザクション確定後に `Finalize`、どこかで失敗したら `Abort` を呼ぶ。

これらは #1 の `project.Intake` / `Upload` / `Staged` インタフェース（#1 design D5）を満たす形で公開する。`Upload` は非ファイルフィールドを返す `Fields()` と、メタデータ不正時にステージングを消す `Discard()` を持つ。

ハンドラ内の順序は「（認証は #1 のミドルウェアで完了済み）→ セマフォ獲得（D13）→ `Receive` → #1 のメタデータ検証 → `Prepare` → セマフォ解放 → トランザクション開始 → プロジェクト挿入（#1）→ `Commit` → トランザクション確定 → `Finalize`」。メタデータ不正は展開前に返すため、重い処理を無駄にしない。複数の不正がある場合は最初に検出したもの 1 件を返す。

- 代替案: `investigate` 時に展開する（SPEC §2 の字義どおり）→ 不正入力のプロジェクトが `created` で残り、エラーが遅れて分かるため不採用（A4）。
- 代替案: 非同期ジョブで取込 → プロジェクトに「取込中」状態が必要になり B 節の状態集合を変えるため不採用。

### D2. multipart は `mime/multipart.Reader` でストリーム処理し、上限を受信中に強制する

echo の `c.FormFile` / `ParseMultipartForm` は OS の一時ディレクトリへ無制限にバッファするため使わない。`http.MaxBytesReader` でリクエスト全体を「zip 上限 + OpenAPI 上限 + 1 MiB」に制限したうえで `Request.MultipartReader()` を使い、パートごとに次を行う。

- パート名 `source_zip` / `openapi_yaml` はファイル名の有無にかかわらずファイルとして扱う。それ以外でファイル名を持つパートは `unexpected_file_part`。同名の 2 つ目は `duplicate_part`。
- ファイルパートは `io.LimitReader(part, limit+1)` で読み、`io.MultiWriter(file, sha256)` へ書く。`limit+1` バイト目を読んだ時点で中止し、`source_zip_too_large` / `openapi_too_large`。
- 非ファイルフィールドは合計 1 MiB・パート総数 32 を上限とし、超過は `request_too_large`。`MaxBytesReader` の超過も `request_too_large` に変換する（ファイルパートの上限が先に効くため通常は到達しない）。
- クライアント申告のファイル名・Content-Type は読み捨てる。ステージング内のファイル名は固定（`upload.zip`、`openapi.raw`）。

### D3. ステージングと展開先のディレクトリ配置

- 展開先ルート: 設定 `WK_INTAKE_SOURCES_DIR`（必須）。#1 は汎用のデータディレクトリ設定を持たないため、既定値は設けない（#16 はデータルート配下の `sources/` を指定する）。以下、このディレクトリを `<sources_root>` と書く。
- ステージング: `<sources_root>/.staging/<128bit 乱数の hex>/`（`0700`）。内部に `upload.zip`・`openapi.raw`（`0600`）と展開ツリー `tree/`。
- 確定後の展開先: `<sources_root>/<project_id>/`。`tree/` をこの名前へ `os.Rename` する（A5 により原子的）。rename 前に `os.Lstat` で不存在を確認し、存在すれば `Commit` を失敗させる（空ディレクトリへの rename 上書きを防ぐ）。
- 展開先のパスは DB に保存せず、設定とプロジェクト ID から導出する（データディレクトリ移設時に DB 更新を不要にする）。

### D4. zip 検査は「事前検査（書き込みなし）」と「展開（実バイト計数）」の 2 パス

`archive/zip.NewReader` をステージングの `upload.zip` に対して開く（`io.ReaderAt` が必要なため、ファイルに落としてから扱う）。GODEBUG `zipinsecurepath` の設定には依存せず、以下を独自に検査する。

**パス 1（事前検査）**: 中央ディレクトリの全エントリについて、1 バイトも展開せずに判定する。

1. エントリ数 > `max_entries` → `source_zip_limit_exceeded`（最初に判定し、以降のループ自体を行わない）。
2. 暗号化フラグ（general purpose bit 0）→ `source_zip_invalid`。圧縮方式が Store(0) / Deflate(8) 以外 → `source_zip_invalid`。
3. エントリ種別: `File.Mode().Type()` が 0（通常ファイル）または `fs.ModeDir` 以外（`ModeSymlink` `ModeDevice` `ModeCharDevice` `ModeNamedPipe` `ModeSocket` `ModeIrregular` 等）→ `source_zip_unsafe_entry`。名前が `/` で終わるエントリはディレクトリとみなし、展開サイズが 0 でなければ `source_zip_invalid`。
4. 名前の検証と正規化（D5）→ `source_zip_unsafe_entry`。
5. 正規化後の名前で重複検出。ファイル集合とディレクトリ集合（明示エントリ＋全ての親）を構築し、同一パスがファイルとディレクトリの両方に現れたら衝突 → `source_zip_unsafe_entry`。
6. 宣言サイズ: 単一エントリの `UncompressedSize64` > `max_file_bytes`、合計 > `max_total_bytes` → `source_zip_limit_exceeded`。
7. 圧縮率: 展開サイズ 1 MiB 超のエントリについて `Uncompressed / max(Compressed, 1)` > `max_compression_ratio`、およびアーカイブ全体（合計展開サイズ 1 MiB 超）について `合計展開 / zip バイト数` > `max_compression_ratio` → `source_zip_limit_exceeded`。
8. 通常ファイル 0 件 → `source_zip_invalid`。

**パス 2（展開）**: パス 1 を通過した場合のみ実施。

- `tree/` を `os.Mkdir(0700)` で新規作成（既存なら失敗）。ディレクトリは自前で作成したものだけを集合で管理し、`os.Mkdir(0700)` で 1 段ずつ作る（`MkdirAll` は既存シンボリックリンクを辿るため使わない。もっとも新規ツリーにシンボリックリンクは存在し得ない）。
- ファイルは `os.OpenFile(path, O_WRONLY|O_CREATE|O_EXCL|syscall.O_NOFOLLOW, 0600)` で作成し、作成後に `f.Chmod(0600)`（umask 非依存）。ディレクトリも作成後に `os.Chmod(0700)`。zip のモード・所有者・mtime・拡張属性は一切反映しない。
- 書き込み先パスは `filepath.Join(tree, name)` の後に `filepath.Rel(tree, p)` が `filepath.IsLocal` を満たすことを再確認する（多重防御）。
- `File.Open()` の読み取りを自前の計数リーダで包み、エントリごとに「宣言サイズ」「`max_file_bytes`」「残り総量」「圧縮率」の最小値を上限として強制し、`ctx` のキャンセル（処理時間上限）を 1 MiB ごとに確認する。
- エラー変換: `zip.ErrChecksum` → `source_zip_invalid`。読み取り中の `zip.ErrFormat` は、計数済みバイトが宣言サイズに達している場合は宣言サイズ超過として `source_zip_limit_exceeded`、それ以外は `source_zip_invalid`（`archive/zip` 自身も宣言サイズ超過を `ErrFormat` で止めるため、この判別で仕様の「宣言サイズ超過は上限超過」を満たす）。`ctx.DeadlineExceeded` → `source_zip_limit_exceeded`（処理時間上限）。
- 失敗時は `tree/` を含むステージングディレクトリを `os.RemoveAll` する。
- 入れ子のアーカイブは通常ファイルとして書くだけで解釈しない。トップレベルの単一ディレクトリ（`repo-main/` 等）も剥がさない（決定的で、SourceRef のパスが zip と一致する）。

代替案: 1 パスで「検査しながら展開」→ 途中失敗時に部分展開の後始末が常に必要になり、宣言値だけで拒否できる大半のケースでも書き込みが発生するため不採用。

### D5. エントリ名ポリシーは「正規化で吸収できるものだけ許容、その他は拒否」

- 拒否: UTF-8 として不正（`utf8.ValidString`）、制御文字（U+0000–U+001F、U+007F）、バックスラッシュ、`/` 始まり、`X:` 形式のドライブ指定、`..` セグメント（脱出しない `a/../b` も含め一律）、正規化後に空、相対パス長 > 1,024 バイト、セグメント長 > 255 バイト、階層深さ > 64。
- 正規化で許容: `.` セグメントと連続スラッシュ（`path.Clean` で除去。結果として生じる重複はパス 1 の重複検出で拒否）。
- 代替案: Windows 由来の `\` を `/` に置換して許容 → Linux では `\` が通常の文字であり解釈が曖昧になるため不採用。CP932 等の非 UTF-8 名を変換して許容 → 変換表の選択が曖昧で、下流（JSON・レポート）でも扱いにくいため不採用。

### D6. シンボリックリンク等は「スキップ」ではなくアーカイブ全体を拒否

fail-closed かつ利用者に明示的であることを優先する。拒否メッセージに該当エントリ名を含め、利用者がリンクを除外または実体化して再アーカイブできるようにする。代替案「スキップして警告」は、静的解析対象が利用者の意図と黙って食い違うため不採用。

### D7. OpenAPI の最小確認は自前の軽量判定とし、エイリアスを展開しない

- 先頭の UTF-8 BOM を除去し、全体が UTF-8 であることを確認。
- 最初の非空白文字が `{` なら JSON: `encoding/json.Decoder` で `map[string]json.RawMessage` にデコードし、後続トークンが無いこと（単一値）を確認。`openapi` が JSON 文字列であること。
- それ以外は YAML: `go.yaml.in/yaml/v3`（`gopkg.in/yaml.v3` の後継保守版）で `yaml.Node` にデコードする。`Node` へのデコードはエイリアスを展開しないため、billion laughs 型の文書でも木の大きさは入力サイズに比例する。2 回目の `Decode` が `io.EOF` であること（単一ドキュメント）、ルートがマッピングであること、`openapi` キーの値がスカラー（エイリアス不可）であることを確認。
- バージョンは `^3\.[0-9]+(\.[0-9]+)?$` に一致すること。記録する形式は `yaml` / `json`、バージョンはスカラーの字面。
- `$ref` には一切触れず、ネットワーク・ファイル参照は行わない（`internal/intake` は HTTP クライアントを持たない）。
- 代替案: OpenAPI ライブラリで完全検証 → #6 と責務が重複し、ライブラリによっては外部 `$ref` をローダが取得しに行く危険があるため不採用。

### D8. 原本は BlobStore に無改変で保存し、メタデータは `project_sources` テーブルに記録する

- キー: `projects/<project_id>/intake/source.zip`、`projects/<project_id>/intake/openapi.yaml` または `openapi.json`（形式に応じる）。ステージングのファイルをそのままストリームで `Put` する。SHA-256 は受信時（D2）に計算済みの値を使う。
- テーブル（#1 のマイグレーション機構で追加）:

  | 列 | 型 | 備考 |
  |---|---|---|
  | `project_id` | #1 の `projects.id` と同型 | PK、`REFERENCES projects(id) ON DELETE CASCADE` |
  | `source_blob_key` / `openapi_blob_key` | `text` | NOT NULL |
  | `source_sha256` / `openapi_sha256` | `bytea` | 32 バイト（`CHECK (octet_length(...) = 32)`） |
  | `source_size_bytes` / `openapi_size_bytes` | `bigint` | NOT NULL |
  | `source_file_count` | `integer` | 展開した通常ファイル数 |
  | `source_extracted_bytes` | `bigint` | 総展開バイト数 |
  | `openapi_format` | `text` | `CHECK IN ('yaml','json')` |
  | `openapi_version` | `text` | 例 `3.0.3` |
  | `created_at` | `timestamptz` | `DEFAULT now()` |

- 原本と展開物は暗号化しない。展開物は Semgrep（#8）が平文ディレクトリとして読む必要があり、原本だけを暗号化しても保護の実効性が低いため。保護はファイル権限（`0700` / `0600`）とホストのディスク暗号化に委ねる。代替案「#1 の AES-256-GCM で原本を暗号化」は上記理由で不採用（Phase 3 の S3 ではサーバ側暗号化で扱う）。

### D9. `Commit` / `Abort` の順序と起動時の回収で異常終了にも原子性を持たせる

- `Commit(tx, id)`: ① `tree/` を `<sources_root>/<id>` へ rename → ② 原本 2 件を BlobStore へ `Put` → ③ `project_sources` を `tx` で INSERT。いずれか失敗でエラーを返し、呼び出し側が `Abort` する。
- `Abort`: ① BlobStore の 2 キーを `Delete`（冪等）→ ② `<sources_root>/<id>` を `RemoveAll` → ③ ステージングを `RemoveAll`。
- `Finalize`: ステージングディレクトリを `RemoveAll`。
- 起動時回収（マイグレーション後・HTTP 受付前に実行）: ① `.staging/` 配下をすべて削除。② `<sources_root>` 直下で #1 の ID 形式検証に合格する名前のディレクトリのうち、`projects` に行が無いものについて、対応する BlobStore キー（`source.zip` `openapi.yaml` `openapi.json`）を `Delete` してからディレクトリを削除。ID 形式でない名前には触れない。
- rename を `Put` より先に行うため、「原本だけが残りディレクトリが無い」状態は生じず、②の回収で取りこぼさない。`project_sources` 行があるのにディレクトリが無い状態は破損としてエラーログを出し、自動修復はしない。

### D10. 下流向け読み取り口

```go
package intake

var ErrNotFound = errors.New("intake: source not found")

type Source struct {
    ProjectID      string
    Dir            string // 展開先の絶対パス（読み取り専用として扱う）
    FileCount      int
    ExtractedBytes int64
    SourceSHA256   [32]byte
    OpenAPIFormat  string // "yaml" | "json"
    OpenAPIVersion string
    OpenAPISHA256  [32]byte
}

type Sources interface {
    Get(ctx context.Context, projectID string) (Source, error)              // 無ければ ErrNotFound
    OpenOpenAPI(ctx context.Context, projectID string) (io.ReadCloser, error) // 原本バイト列
    OpenSourceZip(ctx context.Context, projectID string) (io.ReadCloser, error)
}
```

#6 は `OpenOpenAPI` のバイト列と `OpenAPIFormat` を、#8 は `Dir` を使う。ファイルパスではなくバイト列で OpenAPI を渡すことで、#6 側のローダが相対 `$ref` をファイルシステムから辿る経路を作らない。

### D11. エラーコードとメッセージ

| HTTP | code | 条件 |
|---|---|---|
| 422 | `source_zip_missing` / `openapi_missing` | 必須パートなし |
| 422 | `duplicate_part` | 同名ファイルパートが複数 |
| 422 | `unexpected_file_part` | 想定外の名前のファイルパート |
| 422 | `request_too_large` | パート数・非ファイルフィールド量・本文全体の上限超過 |
| 422 | `source_zip_too_large` / `openapi_too_large` | パートのサイズ上限超過 |
| 422 | `source_zip_invalid` | 非 zip・破損・CRC 不一致・暗号化・未対応圧縮方式・通常ファイル 0 件 |
| 422 | `source_zip_unsafe_entry` | 名前不正・種別不正・重複・衝突 |
| 422 | `source_zip_limit_exceeded` | エントリ数・総展開・単一ファイル・圧縮率・宣言サイズ超過・処理時間 |
| 422 | `openapi_invalid` | 解析不能・単一ドキュメントでない・`openapi` 3.x でない |
| 500 | `internal_error`（#1） | BlobStore・DB・FS の障害 |

- 内部では `intake.Error{Code, Message, Entry string, Limit string, LimitValue int64}` を返し、#1 のエラーヘルパで B 節形式へ変換する。メッセージの言語・文体は #1 のエラー応答方針に従う。
- エントリ名は Go の `%q` 相当でエスケープしたうえで 256 バイト（rune 境界）に切り詰める。ファイル内容はメッセージにもログにも一切含めない。
- ログ（`slog`）に残すのは、オペレータ ID、結果コード、各パートのサイズと SHA-256、エントリ数、所要時間、（拒否時）切り詰め済みエントリ名と上限名のみ。

### D12. 設定項目と既定値

| 環境変数（A6） | 既定値 | 意味 |
|---|---|---|
| `WK_INTAKE_SOURCES_DIR` | なし（必須） | 展開先ルート（D3） |
| `WK_INTAKE_MAX_ZIP_BYTES` | 200 MiB | `source_zip` の上限 |
| `WK_INTAKE_MAX_OPENAPI_BYTES` | 10 MiB | `openapi_yaml` の上限 |
| `WK_INTAKE_MAX_ENTRIES` | 100,000 | エントリ数上限 |
| `WK_INTAKE_MAX_TOTAL_BYTES` | 1 GiB | 総展開上限 |
| `WK_INTAKE_MAX_FILE_BYTES` | 100 MiB | 単一ファイル展開上限 |
| `WK_INTAKE_MAX_COMPRESSION_RATIO` | 100 | 圧縮率上限（展開後 1 MiB 超のエントリとアーカイブ全体に適用） |
| `WK_INTAKE_MAX_PATH_BYTES` / `WK_INTAKE_MAX_SEGMENT_BYTES` / `WK_INTAKE_MAX_DEPTH` | 1,024 / 255 / 64 | 名前の長さ・深さ |
| `WK_INTAKE_TIMEOUT` | 5m | `Prepare` 全体の処理時間上限 |
| `WK_INTAKE_MAX_CONCURRENT` | 2 | 同時に `Prepare` を実行する取込数 |

起動時に検証する: すべて正の値、`MAX_FILE_BYTES ≤ MAX_TOTAL_BYTES`、`MAX_SEGMENT_BYTES ≤ MAX_PATH_BYTES`。不正なら起動失敗。パート数（32）・非ファイルフィールド量（1 MiB）・メッセージ中のエントリ名長（256 バイト）は定数とする。

### D13. 同時実行の抑制

本文の読み取り開始（`Receive`）から `Prepare` 完了までを容量 `MAX_CONCURRENT` のセマフォで囲み、セマフォ獲得前には本文を読まない。待機はリクエストの `ctx` に従う（クライアント切断で待機を解除し、作成済みのステージングがあれば削除）。これによりステージングの最悪ディスク使用量は「同時数 ×（zip 上限 + OpenAPI 上限 + 総展開上限）」で上から抑えられる。新たなエラーコードは設けない。

### D14. 「展開物を実行しない」を構造で担保する

`internal/intake` は `os/exec` を import せず、HTTP クライアントも使わない。golangci-lint の depguard に `internal/intake` から `os/exec` を禁止するルールを追加し、CI で強制する。HTTP クライアント利用の禁止は #3 が全パッケージ向けに追加する lint ルールで担保され、本 change 単独では「外部 `$ref` を取得しない」ことをテストで確認する。展開ファイルは実行ビットを持たない（D4）。

## Risks / Trade-offs

- [正当なリポジトリがシンボリックリンク・非 UTF-8 名・`\` 名で拒否される] → 拒否メッセージに該当エントリ名と理由を含め、利用者が除外・再アーカイブできるようにする。fail-closed を優先した意図的なトレードオフ。
- [`node_modules` 等を含む巨大 zip が上限で拒否される] → 上限は環境変数で調整可能。エラーメッセージに超過した上限名と設定値を出す。
- [同期処理のため大きな zip でリクエストが長時間化し、#1 のサーバタイムアウトに先に当たる] → 処理時間上限（既定 5 分）を設け、#1 の読み取り/書き込みタイムアウトを `POST /projects` については上限以上に設定する（A3、tasks 7.1）。
- [同時アップロードによるディスク枯渇] → D13 のセマフォと各上限で最悪使用量を有界にする。#16 でデータボリューム容量をこの値以上に確保する。
- [`archive/zip` や YAML パーサ自体の脆弱性] → 二段検査で入力を絞り、fuzz テスト（エントリ名検証・zip 取込・OpenAPI 判定）を tasks に含める。Go ツールチェーンと依存を定期更新する。
- [展開物が後段ツールや運用者の操作で実行される] → 本 change は実行ビットを付与せず実行もしない。ホスト側でも展開先ボリュームを `noexec` でマウントすることを #16 に推奨する（本 change の要件ではない）。
- [エラーメッセージが攻撃者制御のエントリ名を反射する] → 制御文字・非 UTF-8 名は拒否済み、さらに `%q` エスケープと長さ切り詰めを行い、JSON としてエンコードする。#15 はテキストとして描画する（B 節・#15 の方針）。
- [異常終了でステージング・孤児ディレクトリ・孤児 Blob が残る] → D9 の書き込み順序と起動時回収で回収する。
- [原本・展開物を暗号化しない] → ファイル権限とホストのディスク暗号化で保護する。Phase 3 の S3 移行時にサーバ側暗号化を適用する。

## Migration Plan

1. `project_sources` テーブルを作成するマイグレーション（up）と削除する down を追加する。既存データの移行は無い（greenfield）。
2. 本 change 適用前に開発環境で作成されたソース無しのプロジェクトは、`project_sources` に行を持たないため #8 の調査開始時に「ソースが見つからない」理由で `failed` となる（#8 の振る舞い）。必要に応じて作り直す。
3. ロールバック: コードを戻し、down マイグレーションを適用する。`<sources_root>` と BlobStore の `projects/*/intake/` は手動で削除できる（ほかの機能はこれらを参照しない）。

## Open Questions

- ソースと原本の保持期間、およびプロジェクト削除時の消去手順（Phase 1 にはプロジェクト削除 API が無く、本 change の仕様・タスクには影響しない）。
- Phase 3 で S3 BlobStore に移行する際のサーバ側暗号化方式（SSE-S3 / SSE-KMS）の選択。
