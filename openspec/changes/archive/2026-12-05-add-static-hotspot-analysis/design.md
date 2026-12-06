# Design

## Context

この change を始める前の状態と、設計を縛る制約をまとめる。動機は proposal.md の Why を参照。

- **前提となる change**:
  - #1 `bootstrap-engine-foundation`: 状態機械、非同期ジョブ、失敗理由の保持、cancel。
  - #2 `add-secure-source-intake`: プロジェクト専用ディレクトリへの安全な展開と OpenAPI 原本。
  - #3 `add-scope-gate-and-audit`: `audit-trail`。
  - #4 `add-check-plugin-framework`: Check 契約とレジストリ。
  - #6 `add-openapi-normalizer`: CanonicalModel。
  - #7 `add-validation-target-apps`: 各言語 fixture。
- **後続の change**:
  - #10: 後段ステップとして計画生成を登録する。
  - #12・#13: クラス別 Semgrep ルールを提供し、DataFlow と Handler を使って Propose する。
- **SPEC が定める制約**:
  - Semgrep はサブプロセスとして呼び出す（§5, §8）。
  - 展開物は信頼できない入力であり、実行してはならない（§3）。
  - ツールの起動引数は監査する（§10）。
  - 調査段階では能動送信をしない（§2 の investigating。到達性確認とクロールは Phase 2）。
- **共通技術方針**（規約 B）:
  - Go 1.22+ / echo、module `github.com/sudabon/whiteknight`。
  - PostgreSQL（pgx/v5、埋め込みマイグレーション）。テストは実 DB で行う。
  - lint は golangci-lint。
  - 非同期ジョブはプロセス内ワーカーと DB に永続化した状態で動かす。再起動時に実行中だったジョブは #1 が `failed` にする。

### Assumptions（他 change のインタフェースに置く前提）

- **A1（#1）**:
  - 状態遷移は CAS 方式の遷移 API（`from` → `to`）で行う。
  - ジョブの登録は、遷移と同じ DB トランザクションで行える。
  - cancel はジョブのコンテキストを取り消すことで通知される。
  - 失敗理由は `{code, message}` の形で保持し、`GET /projects/{id}` で返す。
  - 存在しないプロジェクトには 404（code `not_found`）を返す。
- **A2（#2）**: 展開済みソースのルートディレクトリを取得する API がある。展開物は通常ファイルとディレクトリだけで構成され、シンボリックリンクと実行権限を持たない。
- **A3（#3）**: `audit-trail` に、同期的に永続化して結果をエラーで返す記録 API がある。イベント種別 `tool_invocation` は、`RecordToolStarted` / `RecordToolFinished` の非秘匿属性 `Attributes`（平坦なキーと値）でツールバージョン・ルール集合ダイジェスト・検出件数を受け付ける。
- **A4（#4）**:
  - レジストリは、登録順に Check を列挙できる。
  - Candidate は Class・Endpoint 参照・SourceRef（`SourceLocation{File, Line}`）・Rationale・Tentative（暫定重大度。順序比較が可能）を持つ。
  - 候補 ID は #4 の Propose 実行器が決定的に導出したもの（class・エンドポイント ID・SourceRef の file と line・任意の discriminator から導出）を受け取り、本 change は再採番しない。
- **A5（#6）**:
  - `Normalize` は CanonicalModel を返す。CanonicalModel は Endpoint ごとに安定した ID、`servers`、`Params` を持ち、`Handler` は空、`DataFlows` は空スライスである。
  - OpenAPI が不正な場合は、識別できる型のエラーを返す。
  - LLM による補完は `Normalize` の内部で stage `investigating` として計量される。
  - `DataFlow` 型の項目は本 change の spec に従って `internal/normalize` で確定させる（SPEC §7.1 の `CanonicalModel.DataFlows`）。
- **A6（#7）**: fixture は `testdata/targets/<lang>/{vulnerable,fixed}` に置かれる。静的解析専用の fixture（`go-nethttp`、`python-flask`）は他の変種と同じ API 形状を持つ。`openapi.yaml` を同梱していない場合、テストでは `go-echo` 変種の `openapi.yaml` を使う。
- **A7（#16）**: エンジンの実行イメージに、本 change の D12 で固定した版の Semgrep CLI が含まれる。コンテナにはメモリ上限がかかる。外向き通信の制限は E2E 構成だけで、本番構成ではかからない（#16 D3。本番の LLM 通信のため）。
- **A8（計画の前提3・5）**:
  - Phase 1 で LLM を使うのは、調査段階では正規化補完（#6）だけである。本 change は LLM を直接呼ばない。
  - start_url のクロール、katana/httpx 連携、interfile テイントは Phase 2 で扱う。
- **A9（計画の前提6）**: Flask は Semgrep ルールテスト用の fixture として扱う。E2E 用の検証アプリには FastAPI を使う。本 change のルート抽出は、Flask も含む5種すべてに対応する。

## Goals / Non-Goals

**Goals:**
- Semgrep の実行を1か所（`internal/tools/semgrep`）に集め、通信禁止・資源上限・監査を構造的に保証する。
- ルート抽出・照合・DataFlow 生成を、Semgrep 出力に依存する部分と純粋なロジックに分ける。純粋なロジックは Semgrep なしでテーブル駆動テストできるようにする。
- #12・#13 がルールを足すだけでホットスポットを得られるようにする。そのために、ルール提供 IF・メタデータ規約・ルールテスト用ヘルパーを提供する。
- パイプラインの各段階をトランザクション境界で区切り、cancel・失敗・再起動のどの場合でも `awaiting_approval` に誤って到達しないようにする。

**Non-Goals:**
- BOLA・SQLi のクラス別ルールそのもの（#12・#13 が作る）。
- 候補・警告・ルート対応表を参照する HTTP API。この change では Go のリポジトリ IF だけを提供し、表示は #10 の candidates、#14、#15 に委ねる。
- ソースにしかないルートを、エンドポイントとして追加すること（計画対象を勝手に広げないため）。
- interfile テイント（Semgrep Pro 相当）、GraphQL・gRPC、4言語5フレームワーク以外。
- サブプロセス単位の cgroup や network namespace による隔離。コンテナ単位の制限（#16）に委ねる。

## Decisions

### D1. パッケージ構成
- `internal/tools/semgrep`: 実行アダプタ。担当は、起動引数と環境変数の組み立て、プロセスグループ管理、出力上限、JSON の解析、バージョン確認、監査の呼び出し。
- `internal/static`:
  - 解析対象の選定とステージング
  - ルールの集約と検証（`RuleProvider` IF、メタデータ規約）
  - ルート抽出、パスの正規化と照合、ハンドラ解決、入力元の分類、DataFlow の生成
  - 結果リポジトリ
  - 同梱ルートルール（`internal/static/rules/*.yaml`、`embed`）
- `internal/investigation`: パイプライン、`PostStep` の登録、候補の検証と統合、候補リポジトリ、`POST /projects/{id}/investigate` の echo ハンドラ。
- 依存の向きは `investigation` → `static` → `tools/semgrep` で、`checks` → `static`（RuleProvider 型を参照するため）。`static` は `checks` を import しない。
- 不採用案: パイプラインを `internal/project` に置く案は採らなかった。`project` → `checks` → `normalize` … という依存が `project` に戻り、循環しやすいため。

### D2. ルート抽出にも Semgrep を使う
- **決定**: ルート登録、ルーター/グループのプレフィックス、マウント、関数定義を、同梱の Semgrep ルール（search モード、メタ変数で値を取り出す）で抽出する。クラス別ルールと合わせて、1回の解析で実行する。
- **理由**: 4言語を1つのツールで扱え、対象コードを実行せずに済む。Semgrep は既に必要な依存で、実行・監査の経路も1本にできる。
- **不採用案**:
  - Go は `go/ast`、他言語は tree-sitter で解析する案。cgo と文法の依存が増え、言語ごとに実装が必要になる。
  - node や python の AST モジュールをサブプロセスで呼ぶ案。信頼できないソースツリーの近くでインタプリタを起動することになり、`sitecustomize` などで読み込み経路を乗っ取られる危険がある。
- **トレードオフ**: ファイルをまたぐマウント解決（`app.use('/api', require('./orders'))` など）はできない。後方一致での補完（D6）で補う。

### D3. Semgrep の起動方法
- **起動引数**（固定順。ユニットテストで固定する）:
  - `scan --config <run>/rules/builtin.yaml --config <run>/rules/checks.yaml`
  - `--json --dataflow-traces --metrics=off --disable-version-check --no-git-ignore`
  - `--timeout <file_timeout_s> --max-memory <MB> --max-target-bytes <bytes> --jobs <n>`
  - `<run>/src`
- **ルールファイル**: ルールの YAML は、検証済みの内容を実行ごとの一時ディレクトリへ書き出して使う。`--config` に渡すのはこの2ファイルだけである。レジストリ参照（`p/…`、`r/…`、`auto`）や URL を渡す経路は、コード上に存在しない。
- **環境変数**: 許可リストで新しく組み立て、親プロセスからは継承しない。
  - `PATH`（固定値）
  - `HOME`・`XDG_CONFIG_HOME`・`XDG_CACHE_HOME`（いずれも実行ごとの一時ディレクトリ）
  - `LANG=C.UTF-8`、`SEMGREP_SEND_METRICS=off`、`SEMGREP_ENABLE_VERSION_CHECK=0`、`PYTHONNOUSERSITE=1`
  - プロキシ設定と `SEMGREP_APP_TOKEN` は渡さない。
- **作業ディレクトリ**: 実行ごとの一時ディレクトリにする。ソースツリーは作業ディレクトリにしない。
- **プロセス管理**:
  - `SysProcAttr.Setpgid=true` を設定する。
  - 全体の時間上限・cancel・出力上限のいずれかに達したら、`cmd.Cancel` でプロセスグループに SIGTERM を送り、`WaitDelay`（2秒）後に SIGKILL を送る。
  - stdout は上限付きバッファで読み、上限を超えた時点で停止する。stderr は末尾 64KiB だけ保持する。
- **終了コード**: 0 だけを成功とする。`--strict` は付けないので、ファイル単位のエラーは JSON の `errors` に入り、`file_analysis_error` に変換する。
- **バージョン確認**: 解析のたびに `semgrep --version` を実行し（これも監査する）、設定の最小バージョンと比べる。
- **不採用案**: 起動時に一度だけバージョンを確認する案。実行時にバイナリが差し替わった場合に気付けず、監査にも実際の版が残らない。

### D4. ステージングコピーで解析対象を確定する
- **方式**: 展開済みソースを走査し、条件を満たすファイルだけを `<run>/src` に同じ相対パスでコピーしてから解析する。コピーは権限 0600 で作り、実行権限は付けない。
  - 対象: 通常ファイルで、拡張子が `.go` `.js` `.mjs` `.cjs` `.ts` `.mts` `.cts` `.py` のもの（`.d.ts` は除く）。
  - 除外ディレクトリ: `.git` `.hg` `.svn` `node_modules` `vendor` `.venv` `venv` `site-packages` `__pycache__` `dist` `build` `coverage` `__tests__` `tests` `test`
  - 除外ファイル: `*_test.go` `test_*.py` `*_test.py` `conftest.py` `*.test.{js,ts}` `*.spec.{js,ts}`
  - サイズ上限を超えるファイルはコピーせず、`file_too_large` を記録する。
  - シンボリックリンクやデバイスなど、通常ファイル以外は無視する（#2 で既に拒否されているが、多層防御として）。
- **効果**: `.semgrepignore`・`.gitignore`・`.git` はコピーされないので、ソース側の無視設定は解析対象に影響しない。結果のパスはそのままソースルートからの相対パスになる。一時ディレクトリは、成功・失敗のどちらでも削除する。
- **不採用案**: 展開ディレクトリにファイルを明示指定して直接解析する案。無視ファイルの扱いが Semgrep のバージョンによって異なり、引数長の上限にも当たる。

### D5. ルール提供 IF と検証
- **IF**（`internal/static`）:
  ```go
  type RuleFile struct{ Name string; Content []byte } // YAML、トップレベルは rules のみ
  type RuleProvider interface{ StaticRules() []RuleFile } // Check が任意で実装
  ```
  レジストリの全 Check に型アサーションを行い、実装している Check からルールを集める。
- **メタデータ規約**:
  - `metadata.whiteknight.class`（必須。提供元 Check の `Class()` と一致すること）
  - `metadata.whiteknight.sink_kind`（任意）
  - パターン型ルールでは、入力元を `$SOURCE` メタ変数で束縛する（任意）。
  - 集約するときに、エンジンが `metadata.whiteknight.rule_id`（元の `id`）を注入する。Semgrep の `check_id` は設定ファイルのパスで修飾されるため、結果の照合には使わない。
- **起動時の検証**（Go 側、純粋関数）: 次のいずれかに該当したらエラーにする。
  - YAML を解析できない、トップレベルが `rules` だけになっていない（`include`・`extends`・`imports` や、`p/default` のような裸の文字列を含む）
  - ルールのキーが許可リストにない（`fix` などのコード書き換え系キーを含む）。許可リストは `id` `message` `severity` `languages` `metadata` `mode` `options` `paths` `pattern` `patterns` `pattern-either` `pattern-not` `pattern-inside` `pattern-not-inside` `pattern-regex` `pattern-not-regex` `metavariable-regex` `metavariable-pattern` `metavariable-comparison` `focus-metavariable` `pattern-sources` `pattern-sinks` `pattern-sanitizers` `pattern-propagators` とし、`fix` `fix-regex` などそれ以外のキーはすべて拒否する
  - `languages` が {go, javascript, js, typescript, ts, python} 以外を含む
  - `mode` が {search, taint} 以外である
  - クラスタグが一致しない
  - `id` の書式が不正、または同梱ルールを含めて重複している

  エラーにはクラスとルール ID を含め、エンジンの起動を失敗させる。
- **ルールテスト用ヘルパー**: `internal/static/statictest` に次の2つを用意し、#12・#13 のルールテストで使う。
  - `ValidateWithSemgrep(t, rules)`: `semgrep --validate` を同じ隔離条件で実行する。
  - `Run(t, rules, srcDir) []DataFlow`
- **不採用案**: Check がルールファイルのパスや config 文字列を返す案。遠隔参照やファイル外参照を入れる余地が生まれる。

### D6. ルート抽出とパス照合のアルゴリズム
- **ルールの種別**（`metadata.whiteknight.kind`）:
  - `route`: `$PATH`、`$HANDLER`、受け手 `$RECV`、メソッド（識別子またはメタデータ）
  - `prefix`: `$VAR`、`$PREFIX`、`$PARENT`
  - `mount`: `$PREFIX`、`$ROUTER`
  - `funcdef`: `$NAME` と関数の範囲
- **値の取り出し**: メタ変数の文字列は、JSON の `start/end` オフセットを使ってステージング済みファイルから読む。Semgrep が返すコード断片（`extra.lines` など）は使わない。文字列リテラルは言語ごとにデコードする。テンプレートリテラルの `${}`、f-string、連結、変数を含む場合は `unsupported_route_pattern` とする。
- **プレフィックス解決**: Go と JS は囲む関数、Python はモジュールの範囲内で、受け手の変数から `prefix` の連鎖をたどる（循環は検出して打ち切る）。同一ファイル内の `mount` も連結する。
- **メソッド**: Go 1.22 の ServeMux パターン（`"[METHOD ]/path"`）は自前で構文解析する。扱いは次のとおり。
  - ホスト付きのパターンと、パラメータを持たない末尾 `/` のパターンは `unsupported_route_pattern` にする。
  - `{$}` は取り除く。
  - `Any`・`all`・メソッド指定なしは `*` にする。
  - Flask の `methods=[...]` はリテラルの場合だけ解析する。指定がなければ `GET` とする。
  - Express の `router.route(p).get(h).post(h2)` のようなチェーンにも対応する。
- **正規化**:
  - 各セグメントのパラメータ表記を `{}` に置き換える（`{}.json` のようにセグメント内で混在してもよい）。
  - Express の `:id(\\d+)` は制約部分を取り除く。`:id?` は未対応とする。
  - 末尾 `/` を取り除く。
  - パラメータの元の名前は位置とともに保持する。
- **照合**:
  - OpenAPI 側は、各エンドポイントについて「パスそのもの」と「`servers` の各 URL のパス部分（サーバ変数は既定値で展開）＋パス」の両方を索引に入れる。
  - エンドポイントごとに、メソッド一致かつ完全一致 → `*` かつ完全一致 → 後方一致、の順に探す。後方一致は、ルート側から見ても対応エンドポイントが一意な場合に限る。
  - 最上位の優先度で複数のルートが当てはまる場合は `ambiguous_route` とする。
- **不採用案**: 照合にパラメータ名を使う案。ソースと OpenAPI で名前が違うことはよくある（`:id` と `{orderId}` など）ため、位置で対応付ける。

### D7. ハンドラ解決と DataFlow の生成
- **ハンドラ解決**: `funcdef` の結果を名前 → 位置一覧の索引にする。セレクタ（`h.GetOrder`）は末尾の識別子で引く。探す順は、同一ファイル → 同一ディレクトリ → 全体。Python のデコレータ付き関数は `def` の行を使う。`Handler` には定義の開始行を記録し、関数の範囲（終了行）は DataFlow の帰属判定のために内部で保存する。
- **入力元**: テイントルールでは `--dataflow-traces` の `taint_source` の位置から本文を読み、フレームワーク別の分類表で種別と名前に変換する。分類表の内容は次のとおり。
  - echo: `c.Param`→path、`c.QueryParam`→query、`c.FormValue`/`c.Bind`→body、`Header.Get`→header、`c.Cookie`→cookie
  - net/http: `r.PathValue`→path、`URL.Query().Get`→query、`r.Header.Get`→header、`r.Cookie`→cookie、`r.Body`→body、`r.FormValue`→unknown（クエリと本文が混在するため）
  - Express: `req.params`→path、`req.query`→query、`req.body`→body、`req.headers`/`req.get`→header、`req.cookies`→cookie
  - FastAPI: パスに含まれる引数→path、`Query()`/`Header()`/`Cookie()`/`Body()` の既定値→それぞれの種別、それ以外→unknown
  - Flask: ビュー関数の引数のうちパスに含まれるもの→path、`request.args`→query、`request.form`/`request.json`/`get_json()`→body、`request.headers`→header、`request.cookies`→cookie

  パターン型ルールでは、`$SOURCE` が束縛されていればその本文を分類し、束縛されていなければ `unknown` とする。分類表に当てはまらない場合も `unknown` とする。
- **帰属**: シンク位置を含むハンドラ範囲に対応するすべてのエンドポイントに DataFlow を作る。パスパラメータの名前は、D6 の対応表で OpenAPI 側の名前に変換する。
- **DataFlow の ID と並び**: ID は SHA-256（ルール ID、ファイル、シンク行、入力元の位置、エンドポイント ID）の先頭16桁（16進）とする。結果は（エンドポイント ID、クラス、ファイル、行、ルール ID）の順に並べる。警告とルートも安定キーで並べ、JSON を決定的に直列化する。

### D8. 永続化
- **追加するテーブル**（マイグレーション1本）:
  - `investigation_models`: project_id、schema_version、model（jsonb）
  - `static_analysis_runs`: ツール版、ルールダイジェスト、走査・除外・検出の件数、所要時間、状態
  - `static_routes`: フレームワーク、メソッド、元のパス、正規化したパス、登録位置、ハンドラの範囲、endpoint_id、match_kind、param_map
  - `investigation_warnings`: code、message、file、line、endpoint_id、detail（jsonb）。静的解析の警告と `candidate_rejected` の両方を入れる
  - `candidates`: (project_id, id) を主キーとし、class、endpoint_id、source_file、source_line、discriminator、rationale、tentative_severity、rule_ids
- **トランザクション境界**: 次の2つを、それぞれ1トランザクションで保存する。どちらも、保存の直前に `SELECT … FOR UPDATE` でプロジェクトが `investigating` であることを確かめ、違えば保存せずに打ち切る（cancel との競合対策）。
  - 静的解析結果と付与後のモデル
  - 候補と `candidate_rejected` の警告
- **候補 ID**: #4 の導出規則（D6: `<class>-` に SHA-256 の先頭16桁を付けたもの。discriminator を含む）で得た ID をそのまま主キーに使う。統合キーもこの ID とする。
- **リポジトリ IF**: `static.Results(projectID)` と `investigation.Candidates(projectID)` を後続 change 向けに公開する。

### D9. パイプラインと後段ステップ
- **開始 API**: echo ハンドラが、#1 の遷移 API（`created`→`investigating`）とジョブ登録を、同じトランザクションで実行する。同時に要求が来た場合は、CAS に負けた側が 409 になる。
- **ジョブの流れ**:
  1. `Normalize`（#6）
  2. `static.Analyze`
  3. モデルと結果を保存
  4. 各 Check の `Propose`（`recover` 付き。Check ごとの時間上限を設定可能）
  5. 候補を検証・統合して保存
  6. `PostStep` を順に実行
  7. 遷移（`investigating`→`awaiting_approval`）。CAS に失敗した場合は（cancel 済みとみなして）何もしない
- **後段ステップの IF**:
  ```go
  type PostStep interface {
      Name() string
      Run(ctx context.Context, in PostStepInput) error // ProjectID, Model, Candidates
  }
  func (p *Pipeline) RegisterPostStep(s PostStep) // 起動時のみ。名前の重複は起動エラー
  ```
- **失敗時の処理**: 型付きエラー `investigation.Error{Code, Message}` を、#1 の失敗遷移（`investigating`→`failed`）に渡す。メッセージに含まれる作業ディレクトリと展開先の絶対パスは、`<work>`・`<src>` に置き換える。
- **能動送信の禁止**: パイプライン・Propose・PostStep の入力型に Sender を持たせない。さらに golangci-lint（depguard）で、`internal/investigation`・`internal/static`・`internal/tools/semgrep` からの `internal/transport` の import を禁止する。
- **不採用案**: Propose のエラーを警告にして先へ進む案。あるクラスの候補が欠けていることに気付けず、見逃しの原因になる。そのため調査を失敗させる（spec の `check_propose_failed`）。一方、個々の候補が不正な場合は、その候補だけを拒否して警告にする。不正な候補は承認の判断材料として使えないからである。

### D10. 設定値
#1 の設定機構に、次の論理キーを追加する（環境変数名は #1 D2 の命名規約に従う）。

| 論理キー | 環境変数 | 既定値 |
|---|---|---|
| `semgrep_path` | `WK_SEMGREP_PATH` | `semgrep` |
| `semgrep_min_version` | `WK_SEMGREP_MIN_VERSION` | — |
| `static_timeout` | `WK_STATIC_TIMEOUT` | 10分 |
| `static_file_timeout` | `WK_STATIC_FILE_TIMEOUT` | 30秒 |
| `static_max_memory_mb` | `WK_STATIC_MAX_MEMORY_MB` | 2048 |
| `static_max_output_bytes` | `WK_STATIC_MAX_OUTPUT_BYTES` | 64MiB |
| `static_max_file_bytes` | `WK_STATIC_MAX_FILE_BYTES` | 1MiB |
| `static_jobs` | `WK_STATIC_JOBS` | 2 |
| `propose_timeout` | `WK_PROPOSE_TIMEOUT` | 2分 |

- テスト専用の環境変数 `WK_REQUIRE_SEMGREP`: `1` のとき、実 Semgrep を使うテスト（本 change と #12・#13 のルールテスト・結合テスト）は、Semgrep が見つからなければ skip せずに失敗する。エンジンの設定機構には含めない（D11）。

### D11. テスト戦略
- **ユニットテスト**（Semgrep 不要）:
  - パスの正規化と照合、ハンドラ解決、入力元の分類、ルールの検証、起動引数と環境変数の組み立て、候補の統合。いずれもテーブル駆動で書く。
- **偽 Semgrep を使うテスト**（`TestHelperProcess` 方式で自分自身を再実行する）:
  - 時間上限、致命的な終了、出力上限、子プロセスの停止、監査の失敗。
- **実 Semgrep を使う結合テスト**:
  - ビルドタグは付けない。CI では `WK_REQUIRE_SEMGREP=1` を設定し、Semgrep がなければ失敗させる。
  - #7 の fixture と、本 change の `internal/static/testdata/` に置く小さな fixture を使う。
- **パイプラインのテスト**: 実 DB（testcontainers-go）で、テスト用 Check と PostStep を登録して行う。

### D12. Semgrep の固定版の定義元
- 本 change が `build/semgrep/requirements.txt` を作り、Semgrep の固定版の唯一の定義元とする。中身は `semgrep==<固定版>` と、依存を含む全パッケージのハッシュ（linux/amd64・linux/arm64 の両方の wheel）である。値は実装時点の最新安定版を 1 つ選ぶ。
- `Makefile` に `semgrep-version` ターゲットを追加し、`semgrep==` 行の版を出力する。CI の導入（`pip install --require-hashes -r build/semgrep/requirements.txt`）と `semgrep_min_version` の値は、この版に揃える。
- #16 のエンジンイメージは同じファイルから Semgrep を導入し、新たに版を定義しない。
- **不採用案**: 版の定義を #16 の配備ファイルに置く案。本 change の CI が先に固定版を必要とするので、後から作られる change に定義元を置くと依存の向きが逆になる。

## Risks / Trade-offs

- [Semgrep CE の JSON では、未ログインのとき `extra.lines` などの断片が伏せられることがある] → 断片は一切使わず、オフセットを使ってステージング済みファイルから本文を読む（D6）。
- [Semgrep の版が変わると、フラグや JSON 形式が変わる可能性がある] → D12 の定義ファイルで、CI とイメージ（#16）のバージョンを固定する。実行時に最小バージョンを確認する。起動引数のユニットテストと、fixture の結果のゴールデンテストで変化を検知する。
- [フラグや環境変数を設定していても、Semgrep が外部へ通信する可能性が残る] → 遠隔の config を渡す経路を持たない。トークンとプロキシを継承しない。E2E 構成（#16）は外向き通信のできないネットワークで調査を完了させ、通信が不要なことを継続的に確かめる。本番構成のネットワーク層の制限は Phase 2・3 で扱う。待受ソケットによる結合テストで、接続が起きないことを確かめる。
- [`--max-memory` はファイル単位の上限で、RSS の厳密な上限ではない] → コンテナのメモリ上限（#16）を外側の上限とし、spec の「メモリ上限」は設定値の適用として満たす。cgroup による個別隔離は将来の課題にする。
- [ファイルをまたぐマウントを解決できず、対応付けが漏れたり誤ったりする] → 後方一致は一意な場合に限り、`suffix` と記録して区別する。未対応のものは警告として残し、後続（#14・#15）で利用者に見えるようにする。
- [テイント解析は関数内に限られるため、ヘルパー関数をまたぐ流れを見逃す] → `dataflow_unattributed` として結果を残す。interfile 解析は Phase 2 で検討する。
- [Semgrep Registry のルールは利用許諾（Semgrep Rules License）に制約がある] → 同梱ルールと #12・#13 のルールは独自に書き、Registry からは複製しない。この方針をレビューの観点に加える。
- [Propose や PostStep が応答しなくなる] → Check ごとの時間上限とコンテキストの取り消しで止める。時間上限を超えた場合は `check_propose_failed` とする。
- [処理の途中でクラッシュし、部分的な行が残る] → 段階ごとにトランザクションで保存する。再起動時には #1 がプロジェクトを `failed` にする。調査は `created` からしか始められないので、行が重複することはない。

## Migration Plan

1. マイグレーションを追加する（D8 のテーブル。down で削除する）。greenfield なので、移行が必要なデータはない。
2. CI のジョブに、D12 の定義ファイルから固定バージョンの Semgrep を導入する手順を追加する。エンジンの実行イメージへの同梱は #16 が担当し、同じ定義ファイルを使う。
3. ロールバック手順: ルート登録（`POST /projects/{id}/investigate`）を外してから、down マイグレーションを実行する。`investigating` のまま残ったプロジェクトは、#1 の再起動処理で `failed` になる。

## Open Questions

- なし（Semgrep の固定版の値は、D12 の手順で実装時に決める）。
