# Design

## Context

- 動機は proposal.md の Why を、外部から観測可能な振る舞いは `specs/sqli-check/spec.md` を参照する。
- 本 change は `internal/checks/sqli` に `injection_sqli` クラスの Check を1つ足すだけで、HTTP API・DB スキーマ・マイグレーションを追加しない。候補・計画・承認・所見の保存と API は #8・#10・#11 が持つ。
- 依存する change とその公開インタフェース:
  - #4 `check-plugin-framework`: `checks.Check` 契約、`model.VulnClass`、`Candidate`（`Discriminator` 付き）、`PlannedRequest`、`TargetEnv`・`AuthContextInfo`（`CredentialHeaders`・`KnownObjectIDs`、資格情報の値は持たない）、`NotPlannableError`、`NewRequest`、`CanonicalPlan`、`RunVerify`/`VerifyResult`、契約テストキット `checktest`、組み込み一覧 `internal/checks/builtin.All()`。
  - #6 `api-normalization`: `Endpoint`（`ID` は `METHOD path`、`Method`、`Params`、`AuthRequired`・`AuthInferred`）、`Param`（`In`・`Type`・`Required`・`Example json.RawMessage`・`ExampleSource`）。
  - #8 `static-hotspot-analysis`: `RuleProvider` IF（`StaticRules() []RuleFile`）、メタデータ規約 `metadata.whiteknight.class`/`sink_kind`、起動時ルール検証、ルールテスト用ヘルパー `internal/static/statictest`（`ValidateWithSemgrep`・`Run`）、`DataFlow`（クラス・ルール ID・シンク位置・入力元〈種別/名前/位置〉・所属エンドポイント）。
  - #11 `dynamic-verification`: オラクル基盤 `internal/verify/oracle`（差分・真偽差・時間差・ステータス/スキーマ乖離、3値＋根拠）と計測ヘルパ。送信は #11 が組む送信チェーン越しに `RunVerify` 経由で行われ、本 Check は Verify に渡された `Sender` だけを使う。
  - #3 `scope-gate`: `transport.WithNoRetry(ctx)`、`transport.Timing`（流量待ちを除いた接続開始〜本文受信完了の時間）。本 Check はこれらを直接呼ばず、`internal/transport` を import しない（D8）。再試行の無効化は #11 の送信チェーン（`verify.Observer`）が、すべての要求に `transport.WithNoRetry` を適用して行う。#4 のレコーダが応答本文を差し替えるため Check は応答から直接 `Timing` を読めない。計測時間は #11 の `oracle.Measure(ctx, send, req)` 経由で取得する（`verify.Observer` が #3 の `Timing` を `oracle.ReportTiming` で Check に届け、取れなければ「計測不能」を返す）。本 Check は Sender の実体を知らない。
  - #7 `validation-targets`: 5言語10変種の fixture、`manifest.yaml`、実行可能3言語の Compose。SQLi は完全一致の文字列文脈、DB は PostgreSQL（SELECT 専用ロール、`statement_timeout` 15秒、`pg_sleep` 可）。
- **Assumption（計画の前提5）**: sqlmap 委譲、UNION/エラーベース、マーカー反射オラクルは Phase 2。本 change はルール由来の DataFlow と、事前に全確定した非破壊の真偽・時間差ペイロードだけで判定する。
- **Assumption（計画の前提3）**: Phase 1 で verifying 段階の LLM は `inconclusive` の解釈注記にだけ使われ（#11 が担う）、本 Check は LLM を呼ばない。判定は決定的オラクルだけで確定する。
- **Assumption（#7）**: 実行可能変種の `GET /products/search?category=` は完全一致の文字列文脈で、vulnerable は真条件でベースライン・偽条件で空配列・PostgreSQL の相関なしサブクエリで遅延する。この性質を統合テストの正解に使う。

## Goals / Non-Goals

**Goals:**
- 送信するすべての値を Check 内蔵の固定雛形から組み立て、OpenAPI・ソース・応答・LLM 由来の文字列を雛形に混ぜない。これにより信頼できない値が注入ペイロードへ紛れ込む経路を断つ。
- 計画を返す前に、全要求の注入部を許可字句方式で検証し、参照系・上限付き遅延以外を構造的に排除する。
- 真偽・時間差の判定を、ラウンド反復と閾値で決定的にし、CI でも安定させる。
- #7 の実行可能3言語で vulnerable→`vulnerable`、fixed→`not_vulnerable` を再現する。

**Non-Goals:**
- 数値文脈が必要な #7 以外のエンドポイント網羅（#7 の search は文字列のみ）。数値文脈の雛形は用意するが、MVP の統合テストは文字列文脈で判定が付く。
- LIKE 文脈・エラーベース・UNION・2次注入・スタッククエリ（安全規則で排除）。
- 候補の並列検証（#11 の方針どおり逐次）。
- MySQL を使う検証用アプリ（#7 は PostgreSQL のみ。MySQL 方言は雛形として持つが、統合テストは PostgreSQL の性質で判定が付く）。

## Decisions

### D1. パッケージ構成と Check 登録
- `internal/checks/sqli`: Check 本体（`Class()`→`injection_sqli`、`Destructive()`→`false`）、`Propose`/`Plan`/`Verify`、ペイロード雛形テーブル、計画生成、ペイロード検証器、オラクル適用。
- `internal/checks/sqli/rules/*.yaml`: `embed` する Semgrep ルール。`StaticRules()` が `[]static.RuleFile` を返す（#8 の `RuleProvider`）。
- `internal/checks/builtin.All` に `sqli.New(cfg)` を追記する。現状の `All()` は引数を取らず、`cmd/server` の `bootApp` は `config.LoadFrom` より前にレジストリを構築する。このため `All` を SQLi 設定（D7）を受け取り構築エラーを返す形に変え、`bootApp` はレジストリ構築の前に SQLi 設定だけを #1 の規約で読み込んで `All` に渡す。既存の呼び出し元（`cmd/server`、`internal/checks/builtin` のテスト）も合わせて更新する。
- 不採用: `config.LoadFrom` 全体をレジストリ構築より前に移す案。起動順の変更を SQLi 設定の読み込みだけに限り、他の起動手順への影響を避ける。
- 不採用: ルールを #8 の同梱ルールに置く案。クラス固有ルールの所有は Check 側（#8 のルール提供 IF）であり、#8 は BOLA/SQLi のルールを持たないと決めている。

### D2. 静的ルール（RuleProvider 経由）
- クラスタグ `metadata.whiteknight.class: injection_sqli` を全ルールに付ける。多くは taint モードで、`$SOURCE`（リクエスト由来）→ SQL 文字列組み立て → DB 実行シンク、を表す。入力元の分類は #8 の分類表に委ね、ルールは `$SOURCE` を束縛する。
- 言語・ライブラリ別に次を1ルールずつ程度で用意する（spec「SQL 組み立てシンクの静的解析ルール」の範囲）。
  - Go: database/sql（`Query`/`QueryContext`/`Exec`/`ExecContext`/`QueryRow`）、GORM（`Raw`/`Exec`/`Where`/`Order` 等）。組み立ては `+` 連結・`fmt.Sprintf`。
  - Node: pg（`client.query`/`pool.query`）、mysql2（`query`/`execute`）、Sequelize（`sequelize.query`）。組み立てはテンプレートリテラル・`+` 連結。
  - Python: DB-API `cursor.execute`/`executemany`、SQLAlchemy `text()`。組み立ては f-string・`%`・`.format`。
- バインド（`$1`/`?`/`%s`/`:name`）や定数 SQL、整数変換後の値は `pattern-not` で除外し、fixed 変種を非検出にする。
- 起動時検証は #8 が行う（クラスタグ一致・ID 一意・遠隔参照禁止・対応言語/モード）。本 change はルールテスト `ValidateWithSemgrep` でも事前に検証する。
- **トレードオフ**: taint がヘルパー関数をまたぐ流れを取りこぼす場合がある。#7 は同一ハンドラ内に書くため影響しないが、取りこぼしは #8 の `dataflow_unattributed` 側で可視化される。

### D3. ルールテストの正解合わせ（#7）
- `internal/checks/sqli` のルールテストで `statictest.Run(t, rules, srcDir)` を5言語10変種に適用し、`manifest.yaml` の `injection_sqli` 期待所見（クラス・エンドポイント・パラメータ・シンク file:line、vulnerable のみ）とクラス単位で突き合わせる。ルール ID には依存しない。
- 検出位置はマニフェストの `sink.file`・`sink.anchor` と照合する。行番号はアンカー整合（#7 のテストが別途保証）に委ね、ここでは file とアンカーを含む行に DataFlow が載ることを確認する。
- **Assumption（#7）**: fixture 内のコード・識別子に `sqli`/`injection` 等の答えを示す語が無い（#7 の禁止語方針）。ルールは語ではなくシンク構造で検出する。

### D4. Propose（DataFlow → 候補）
- 入力は静的解析後の `model.CanonicalModel`。クラス `injection_sqli` で所属エンドポイントを持つ DataFlow ごとに、エンドポイント×入力パラメータを単位に候補化する（spec「候補の提案」）。
- discriminator は `<入力元種別>:<パラメータ名>`（例 `query:category`）。#4 の候補 ID 導出が discriminator を含むため、同一シンクでもパラメータごとに別 ID になる。パラメータ名 discriminator を使う方針は横断決定どおり。
- 入力元が `unknown`、またはパラメータ名がエンドポイントのパラメータに一致しない場合は、`path`/`query`/`header`/`cookie` の各パラメータへ展開する。SourceRef（シンク位置）は同じでも discriminator が異なるため候補は区別される。
- Rationale にはルール ID・入力元・シンク位置を書く。暫定重大度 `high`。
- 不採用: エンドポイント単位で1候補にまとめる案。パラメータごとに計画・判定・承認・レポートの粒度を保つ方が、#10 の承認と #14 のレポートで扱いやすい。

### D5. Plan（事前全確定・2段階・方言）
- 計画対象は GET の `query`/`path` スカラーパラメータに限る（spec「検証計画の対象範囲」）。範囲外は `*NotPlannableError`（#4）で理由付きに返す。POST 等を除くのは非破壊性を Check 内でも担保するため。
- 基準値は対象パラメータの例示値（#6 の `Example`）。安全でない例示値（許可文字集合外・64字超）や未設定なら型別既定値 `1` を使う。基準値自体も許可字句の範囲に正規化する。
- 計画は真偽段階→時間差段階の順で、送信する全要求を列挙する（spec「検証計画の構成と決定性」）。各要求は1つの `PlannedRequest`。
  - 文字列文脈は常に、数値文脈は基準値が10進整数なら追加。
  - 真偽: 各ラウンドで ベースライン＋（文脈ごとに 真条件・偽条件）。真条件は恒真（`' AND '1'='1` 相当）、偽条件は恒偽（`' AND '1'='2` 相当）。文脈差で引用符の有無を切り替える。
  - 時間差: 各ラウンドで ベースライン＋（文脈×有効方言ごとに 遅延要求）。PostgreSQL は `pg_sleep`、MySQL は `SLEEP`、ともに相関なしサブクエリ（`(SELECT 1 FROM <delay>(D)) IS NOT NULL`）で1回だけ評価させる。
- 認証: 認証必須なら非匿名コンテキストの名前昇順先頭を全要求に使い、不要なら `anonymous`。`AuthCtx` 名のみを載せ、資格情報ヘッダは付けない（#4 が計画検証で拒否する）。
- `PlannedRequest.Note` に段階・ラウンド・役割・文脈・方言・遅延秒を書く。これは #10 の dry-run 表示に出る（応答・資格情報は含めない）。
- 決定性: map を使わず固定順で組み立てる。`CanonicalPlan`（#4）のバイト一致で #10 の計画ハッシュが安定する。
- 不採用: 送信時に乱数マーカーを混ぜる案。計画が非決定的になり #4 の決定性検査と計画ハッシュに反する。マーカー反射は Phase 2。

### D6. ペイロード安全規則（許可字句方式）
- 注入値は Check 内蔵の固定雛形＋基準値だけから生成する。雛形に外部文字列を差し込まない。
- 計画を返す前に、全要求の注入部（基準値へ付加した部分）を許可字句方式で検証する（spec「注入値の安全規則」）。許可するのは数値/英数字引用符リテラル、`=`、括弧・カンマ、`AND`/`IS`/`NOT`/`NULL`/`SELECT`/`FROM`、方言の遅延関数名のみ。`;` `--` `/*` `#` `OR` `UNION` `INTO`・DML/DDL/DCL・テーブル/カタログ名・遅延関数の濫用（2個以上・非数値引数・設定外の秒数）・時間差要求以外の遅延関数は違反。
- 違反が1件でもあれば計画全体を `*NotPlannableError` にする（部分採用しない）。これは #4 の「計画の一部だけを採用しない」とも整合する。
- ペイロード検証テストで、全雛形×両文脈×両方言×遅延1〜10秒を網羅して許可を確認し、禁止構文サンプルの拒否も確認する。
- **理由**: ブラックリストではなく許可リストにすることで、新しい雛形を足したときの事故（データ抽出・破壊・複文）を構造的に防ぐ。SPEC §10 の「破壊的でないこと」を Check 内でも二重化する。

### D7. 設定値と上限
- #1 の設定機構に論理キーを足す（キー名は #1 の規約に従う）。遅延秒数 `sqli_time_delay_seconds`（1〜10、既定3）、時間差反復 `sqli_timing_rounds`（2〜5、既定3）、真偽反復 `sqli_boolean_rounds`（2〜5、既定3）、有効方言 `sqli_dialects`（`postgresql`/`mysql` の空でない部分集合、既定両方）。環境変数名は #1 D2 の規約どおり `WK_SQLI_TIME_DELAY_SECONDS`・`WK_SQLI_TIMING_ROUNDS`・`WK_SQLI_BOOLEAN_ROUNDS`・`WK_SQLI_DIALECTS`（カンマ区切り。例 `postgresql`）とする。範囲外は起動失敗とする。`sqli.New(cfg)` が構築時に検証して設定名と許容範囲を含むエラーを返し、`builtin.All` がそれを返して `bootApp` が起動を中止する（D1）。
- 遅延上限10秒は #7 の DB `statement_timeout` 15秒の内側で、横断決定「遅延上限 ≤ 10 秒」にも合う。計画に載せる遅延秒は設定値と一致させ、安全規則でも照合する。

### D8. Verify（逐次・再試行なし・計測時間・早期確定）
- `Check.Verify(ctx, cand, env, send)` は #11 が `RunVerify` 経由で呼ぶ。本 Check は計画順に1件ずつ `send.Do` する。並行送信しない。
- 再試行の無効化は Check では行わない。#11 の送信チェーン（`verify.Observer`）がすべての要求に `transport.WithNoRetry` を適用する（計画1エントリ＝対象へ1送信、#11 の方針）。本 Check は `internal/transport` を import せず、BOLA と同じ `go list` ベースの `TestImportDirection` でこれを固定する（`.golangci.yml` の depguard は `internal/checks` を対象にしていないため lint では検出できない）。
- 時間差判定の計測時間は `oracle.Measure` が返す `Measurement` から取得する。取得できない要求がある文脈×方言は時間差オラクルを判定不能にし、壁時計やラウンドトリップ総時間で代用しない。
- 真偽段階で陽性が確定したら時間差段階の要求は送らずに `vulnerable` を返す（送信最小化）。
- 送信は #4 の計画ガードに照合される。雛形から `NewRequest`（#4）で組み立てた要求だけを送るので、計画外送信は起こさない設計にする。
- 証拠（交信）は #4 の `RunVerify` レコーダが構成する。本 Check は Evidence を自前で作らない（作っても #4 が破棄する）。Reasoning だけを設定する。

### D9. オラクル適用（#11 基盤の利用）
- 真偽オラクル: #11 `oracle` の差分/真偽差を使い、spec「真偽オラクル」の同等性（ステータス一致かつ本文バイト一致または JSON 等価）とラウンド整合で陽性/陰性/判定不能を出す。切り詰め応答（`BodyTruncated`）を比較に使う場合は判定不能にする。
- 時間差オラクル: #11 `oracle` の時間差（反復計測・ベースライン比較・閾値）に、spec「時間差オラクル」の閾値（ベースライン揺らぎ `M−m ≥ 0.5D` で判定不能、陽性 `≥ M+0.8D`、陰性 `< M+0.5D`）を与える。`oracle.TimeDelay` の `TimingRule.MinSamples` は既定3のため、時間差反復回数（2〜5）を明示的に与える（既定のままだと反復2回の設定で常に判定不能になる）。
- 判定確定と Reasoning は spec「判定の確定と判定根拠」のとおり。Reasoning に応答本文そのものと資格情報を入れない（本文長・同等性・計測時間のみ）。
- **Assumption（#11）**: `oracle` 基盤は本文バイト比較・JSON 等価・反復計測の統計を提供する。提供形が異なる場合も、本 Check は同じ閾値規則を自前のヘルパーで満たす（spec は観測可能な判定だけを定める）。

### D10. テスト戦略
- 契約テスト: `checktest.Run`（#4）に、台本応答を与えた参照シナリオ（真偽陽性・時間差陽性・陰性・判定不能）で合格することを確認する。計画の決定性・計画一致・証拠規則はキットが検査する。キットの送信経路（レコーダ→計画ガード→フェイク Sender）には `verify.Observer` が無いため、時間差陽性・陰性の台本はフェイク Sender の `Handle` から `oracle.ReportTiming` で計測時間を返す。
- ルールテスト: D3。`statictest`（#8）＋ 実 Semgrep（#8 と同じ固定版、`WK_REQUIRE_SEMGREP=1`）。
- ペイロード検証テスト: D6。
- 計画テスト: 件数・順序・Note・認証コンテキスト選択・数値文脈追加・安全でない例示値のフォールバック・方言設定の反映・`CanonicalPlan` 反復一致。
- 統合テスト: #7 の実行可能3言語（loopback Compose）。vulnerable→`vulnerable`、fixed→`not_vulnerable`、検証後のデータ不変。送信は #3 の Scope Gate 経由で検証用ネットワークのみ（`allowed_internal_cidrs` 設定は #16/テスト側）。送信チェーンは本番と同じく `verify.Observer`→認証ハーネス→Scope Gate とする（`Observer` が無いと再試行が無効にならず、計測時間も届かないため、時間差オラクルが判定不能になり fixed で `not_vulnerable` が出ない）。ビルドタグで DB/Compose 必須を分離する。

## Risks / Trade-offs

- [Risk] CI 上で時間差計測がぶれて誤判定する → Mitigation: 閾値をベースライン統計に対する相対値（`0.5D`/`0.8D`）にし、揺らぎが大きいベースラインは判定不能にする。#7 の vulnerable は真偽オラクルで早期確定するため、時間差は主に #7 以外・真偽が付かない対象の補助。遅延秒は既定3秒で十分な差を取る。
- [Risk] MySQL 方言の遅延雛形を PostgreSQL の #7 に送ると構文エラーで 500 になる → Mitigation: 500 は応答ありとして記録され、時間差オラクルは当該方言を陰性/判定不能にするだけで、PostgreSQL 方言か真偽オラクルで判定が付く。データは変わらない（参照のみ・SELECT 専用ロール）。統合テストは方言既定（両方）でも成立するが、必要なら `sqli_dialects=postgresql` に絞れる。
- [Risk] 許可字句方式が厳しすぎて必要な雛形を弾く → Mitigation: ペイロード検証テストで全雛形が通ることを先に保証し、雛形追加時はテストで検知する。許可語は最小限に保ち、新パターンは語の追加と雛形追加を同時にレビューする。
- [Risk] taint ルールが #7 以外の実装（ヘルパー経由）を取りこぼす → Mitigation: 入力元不明・未帰属は #8 の警告と Propose の展開で候補化し、見逃しを承認画面（#10）とレポート（#14）のカバレッジに可視化する。interfile は Phase 2。
- [Risk] OpenAPI の例示値に悪性文字が入っていると注入ペイロードが汚染される → Mitigation: 基準値は許可文字集合（英数字・`_`・`-`・`.`・空白、64字以内）に限り、外れたら既定値 `1`。雛形には外部文字列を差し込まない。
- [Trade-off] 全要求を事前確定するため、応答から得た値を次要求に使う多段注入は表現できない → MVP の真偽・時間差では不要。多段は #4 の正規形バージョン更新を伴う Phase 2 とする。

## Open Questions

- 時間差の閾値係数（`0.5D`/`0.8D`）と遅延既定3秒が #7 の3言語すべてで安定余裕を持つかは、統合テストの実測で確認する。変わるのは係数・既定値だけで、spec の判定規則（陽性/陰性/判定不能の構造）と tasks は変わらない。
