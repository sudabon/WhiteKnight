# Design

## Context

- 動機は proposal.md の Why を、要求は `specs/bola-check/spec.md` を参照する。
- 本 change は Check を1つ追加するだけで、API・DB・状態遷移を持たない。候補の保存（#8）、計画ハッシュと承認（#10）、送信チェーン・所見の保存・監査（#11・#3）は既存の仕組みに乗る。
- 依存 change の成果物から、次を前提にする。
  - **Assumption A1（#4）**:
    - Check 契約・`Candidate.Discriminator`・候補 ID の決定的導出（クラス・エンドポイント ID・SourceRef・discriminator から導出。オーケストレータ決定 D4 により #4 の規則が正）
    - `TargetEnv{BaseURL, Model, AuthContexts []AuthContextInfo{Name, CredentialHeaders, KnownObjectIDs}}`。`anonymous` は暗黙に利用できる。
    - `NotPlannableError`、`NewRequest`・`AuthContextOf`、`RunPropose`・`RunPlan`・`RunVerify`、計画正規形、契約テストキット `checktest`、組み込み一覧 `builtin.All()`
    - レコーダが Check に返す応答から、本文が切り詰められたかを取得できる（例 `checks.BodyTruncated(resp)`）。
  - **Assumption A2（#6）**:
    - `ObjectType{Kind, IDParams []EndpointParamRef, IDField, OwnerFields, TenantFields}`
    - `Endpoint.AuthRequired.Status`（`required`・`optional`・`none`・`unspecified`）
    - `Param{Name, In, Required, Example}`
    - 種別名は小文字・単数形・snake_case で、#9 の ID ヒントのキーと同じ値になる。
  - **Assumption A3（#8）**:
    - `RuleProvider{StaticRules() []RuleFile}` と、メタデータ規約 `metadata.whiteknight.class`・`sink_kind`
    - 起動時のルール検証。キーの許可リストに、標準の演算子（`patterns`・`pattern-either`・`pattern-inside`・`pattern-not-inside`・`metavariable-regex`・`focus-metavariable`・`pattern-sources`・`pattern-sinks`）が含まれる。
    - DataFlow はクラス・ルール ID・シンク位置・入力元（種別と OpenAPI 側の名前）・所属エンドポイントを持つ。
    - テスト用に `statictest.ValidateWithSemgrep`・`statictest.Run`・`static.Analyze` を呼べる。
  - **Assumption A4（#9）**:
    - ID ヒントは文字列の配列で、登録順を保つ。
    - 認証コンテキスト情報は名前の昇順で並ぶ。
    - ハーネスは `AuthContextOf` の名前で資格情報ヘッダを付ける。資格情報ヘッダを既に含む要求は拒否する。
  - **Assumption A5（#11）**:
    - `internal/verify/oracle` が差分オラクルの部品を提供する。内容は、ステータスの分類、JSON を正規化した比較とバイト比較、切り詰めの検出である。
    - `RunVerify` のエラーを、`inconclusive` と理由に写像する。
    - LLM による注記は `inconclusive` にだけ付け、判定を `vulnerable` へ上げない。
    - 証拠のマスクと保存、監査は #11 と #3 が行う。
  - **Assumption A6（#7）**:
    - `manifest.yaml` の `bola` シンク行は、DB 取得呼び出しの開始行である。
    - fixed の「コードで比較」は、名前付きの項目（例 `user_id`・`UserID`）同士を比べる。行の位置添字では比べない。
    - admin に追加権限は無い。fixed は他人の注文に 404 を返す。
    - トークン・所有 ID・ループバックポートは manifest から取得する。
  - **Assumption A7（#3）**:
    - Sender は既定でリダイレクトを追従しない。
    - テストでは `allowed_internal_cidrs: ["127.0.0.1/32"]` と allowlist `127.0.0.1` を設定したプロジェクトの `Gate.ForProject` で、ループバックへ送信できる。
- 計画の前提も Assumption として扱う。
  - 前提4: BOLA の対象 ID は、オペレータが ID ヒントとして登録する。自動発見は Phase 2 で扱う。
  - 前提3: 本 Check は LLM を使わない。
  - 前提5: マーカー反射オラクルと外部ツール連携は対象外。
  - 前提6: Flask は静的ルールのテスト fixture でだけ担保し、動的テストは実行可能な3言語で行う。
- オーケストレータ決定 D3 に従い、計画不能の理由に不足しているオブジェクト種別名を含める。認証コンテキストが変わったときに #10 が再計画しても、同じ入力からは同じ計画になる（決定性）。

## Goals / Non-Goals

**Goals:**
- 静的ルール・Propose・Plan・Verify を1つのパッケージにまとめる。Plan と Verify が同じ純関数から計画を作るようにして、承認した dry-run と実際の送信が構造的に一致するようにする。
- 判定ロジック（同等性・分類・判定表）を純関数に分け、表駆動テストと契約テストキットで網羅する。
- #7 の正解（manifest）と自動照合し、静的検出と動的判定の両方を回帰テストにする。

**Non-Goals:**
- クエリ・本文・ヘッダ由来の ID による BOLA、一覧系の取りこぼしの検出、ハンドラ外（リポジトリ層・ミドルウェア）の所有者チェックの解析。いずれも Phase 2 で扱う。
- 書き込み系メソッドの BOLA 検証（破壊的になるため。Phase 2 で個別承認つきで扱う）。
- ID の自動発見（一覧 API の探索など）、BFLA（admin 専用機能）、多段リクエスト。
- 判定オラクルの基盤そのもの（#11 が所有する）と、所見の保存・レポート（#11・#14）。

## Decisions

### D1. パッケージ構成と登録
- `internal/checks/bola` に、次のファイルを置く。
  - `check.go`（`Class`・`Destructive`・`StaticRules`）
  - `propose.go`
  - `plan.go`（計画の純関数 `buildPlan`）
  - `verify.go`
  - `oracle.go`（同等性・分類・判定表・判定根拠）
  - `rules/*.yaml`（`embed`）
  - `testdata/`
- Check 本体は `checks.Check` と `static.RuleProvider` の両方を実装する。`builtin.All()` に追記して登録する（#4 D4）。
- import の向きは `bola` → `checks`・`model`・`static`・`verify/oracle` とする。逆向きの import は作らない。`verify/oracle` が `checks/builtin` を推移的に import すると循環するので、`go list -deps` で検査する（tasks 7.1）。
- 代替案: ルールを `internal/static/rules` に同梱する案は採らない。#8 は同梱ルールをルート抽出用に限っている。また、クラスのルールと判定が別の場所に分かれると、変更の単位がずれる。

### D2. 静的ルールの構成（taint モード＋関数スコープの除外）
- 言語ごとにルールファイルを分ける（`bola-go.yaml`・`bola-js.yaml`・`bola-python.yaml`）。
  - ルール ID: `wk-bola-<lang>-<lib>`
  - メタデータ: `whiteknight.class: bola`、`sink_kind: db_fetch`
  - JS 系の `languages` は `[javascript, typescript]` とする。
- **sources**（パスパラメータだけ）:
  - echo: `$C.Param(...)`
  - net/http: `$R.PathValue(...)`
  - Express: `$REQ.params.$X`、`$REQ.params[...]`、`const { $X } = $REQ.params`
  - Flask: ルートデコレータを持つ関数の引数
  - FastAPI: パスに `{` を含むルートデコレータを持つ関数の引数。ただし既定値が `Depends(...)`・`Query(...)`・`Header(...)`・`Cookie(...)`・`Body(...)` のものは除く。
- **sinks**: DB 取得呼び出しの全体。`focus-metavariable` は使わず、呼び出しの開始行がシンク行になるようにする（A6 と対応）。
  - database/sql: `Query`・`QueryContext`・`QueryRow`・`QueryRowContext`
  - GORM: `First`・`Take`・`Find`・`Where`・`Raw`
  - pg・mysql2: `query`・`execute`
  - Sequelize: `findByPk`・`findOne`・`findAll`
  - DB-API・psycopg: `execute`
  - SQLAlchemy: `execute`・`get`・`filter`・`filter_by`・`scalars`
- **除外**: シンクに `pattern-not-inside` を付け、次の所有者チェックを本体に含む関数の中にあるシンクを除く。
  - (a) 比較: `$L == $R`・`!=`・`===`・`!==`・`is`・`is not`。一方の辺の末端の名前（識別子、フィールド、属性、文字列の添字キー）が所有者・テナント名に一致し、両辺ともリテラルではないもの。
  - (b) SQL 文字列: 所有者・テナント列とバインドプレースホルダの等価条件を含むもの（`(?i)\b<名前>\s*=\s*(\$\d+|\?|:\w+|%s|%\(\w+\)s)`）。プレースホルダ側を必須にするので、`o.user_id = u.id` のような JOIN 条件は一致しない。
  - (c) ORM のフィルタ: `filter_by(<名前>=...)`、`where: { <名前>: ... }`、GORM の `Where(&T{<名前>: ...})`・`Where(map[string]any{...})`。フィルタの文脈に限るので、応答を組み立てるオブジェクトのキー（`{ owner: row.owner }`）は一致しない。
- 所有者・テナント名は、`metavariable-regex` の1つの正規表現で照合する。大文字小文字を区別せず、`_`・`-` は任意とする。語彙は #6 D9 の所有者・テナント辞書と同じにする（spec に列挙）。
- 代替案:
  - search モードだけで書く案は採らない。パスパラメータから取得呼び出しまでの値の流れを追えず、検索系エンドポイント（クエリ由来）を誤検出する。
  - 「取得」と「所有者チェック」を別々のルールで報告し、Go 側で差し引く案も採らない。#8 は DataFlow をすべてホットスポットとして扱うので、所有者チェックの印が DataFlow として保存され、意味が崩れる。
  - LLM で判断する案は採らない。決定性と説明可能性を失う。

### D3. ルールテストと正解照合
- 自前の fixture は `testdata/rules/<lang>-<lib>/{positive,negative}/` に置く。#7 に無いライブラリ（mysql2・Sequelize・SQLAlchemy ORM）と、spec の境界例を最小のソースで用意する。境界例は、JOIN 条件、応答キー、クエリパラメータ、`Depends`、比較・クエリ条件・ORM フィルタの各形式である。
  - fixture に `# ruleid:` の注釈は書かない。期待値はテスト側の表に持つ。
- #7 との照合: `statictest.Run` で10変種を解析し、`bola` の DataFlow のシンク位置 `(file, line)` の集合を manifest と比べる。
  - vulnerable では `{manifest の bola シンク}` と一致すること、fixed では空であることを確かめる。
  - ルール ID は比較に使わない（#7 の決定）。
  - manifest の読み込みは、本パッケージの `_test.go` に置く小さなローダで行う（manifest の schema `version: 1` だけを受け付ける）。
- エンドポイントへの帰属: `normalize`（#6）→ `static.Analyze`（#8）→ `checks.RunPropose` を10変種に通し、次を確かめる。
  - vulnerable では `GET /orders/{id}` の候補がちょうど1件で、SourceRef が manifest のシンクと一致する。
  - fixed では候補が0件である。

### D4. Propose
- `model.Objects` から、`(endpointID, paramName) → *ObjectType` の索引を作る。同じキーが複数ある場合は、モデルの並びで先のものを使う。
- `bola` の DataFlow を spec の条件で絞り込み、`(endpointID, sink.File, sink.Line, paramName)` ごとにまとめてから候補を作る。ルール ID は昇順にして Rationale に入れる。#8 の候補にルール ID 欄があれば、そこにも同じ集合を入れる。
- Rationale は固定テンプレートで組み立てる（日本語、決定的）。例:
  「パスパラメータ `id`（オブジェクト種別 `order` の ID）が `main.go:57` の DB 取得に渡っているが、同一ハンドラ内に所有者/テナント一致チェックが見当たらない。根拠ルール: wk-bola-go-database-sql。推定所有者項目: owner」
- 暫定重大度は `high` に固定する。CVSS の目安は #14 が決める。
- 候補 ID は #4 の実行器が導出するので、Check では設定しない。

### D5. Plan（純関数 `buildPlan(cand, env) ([]PlannedRequest, *NotPlannableError)`）
- 処理の順序:
  1. メソッドを確認する。
  2. 種別を解決する（D4 の索引）。
  3. 適格コンテキストを抽出する（名前の昇順、上限5件）。
  4. 被害者 ID を選ぶ（登録順で、他の適格コンテキストと共有していない最初の ID）。
  5. 被害者ごとに URL を組み立てる。
  6. 要求を並べる（ベースライン → 他主体（名前の昇順）→ `anonymous`）。
- URL の組み立て:
  - `BaseURL` のパスとパステンプレートを `/` 1つで連結する。
  - パスパラメータは `url.PathEscape` で置き換える。
  - 必須クエリは、パラメータ名の昇順で `url.Values.Encode` する。
  - 例示値は JSON のスカラーだけを使う（文字列はそのまま、数値と真偽値はリテラルの表記）。オブジェクトや配列は「値を決められない」として計画不能にする。
- ヘッダ: 必須のヘッダパラメータのうち、いずれかの認証コンテキストの `CredentialHeaders` に含まれる名前は付けない（ハーネスが付ける）。それ以外は例示値で付ける。`Accept` などの補助ヘッダは足さない。
- Note は `"[ベースライン] userB が自身の order 2001 を取得"`、`"[他主体] userA が userB 所有の order 2001 を要求"`、`"[匿名] 資格情報なしで userB 所有の order 2001 を要求"` の形式にする。
- 計画不能の理由は、固定の書式に名前を埋め込む。名前は昇順に並べる。例: 「`order` の ID ヒントを持つ非匿名の認証コンテキストが2つ未満（該当: userA）」
- 代替案:
  - 名前順の先頭2主体だけを使う案は採らない。主体名の付け方で結果が変わり、`admin` が先頭に来やすい。
  - 全組み合わせを上限なしで使う案も採らない。要求数が主体数の2乗で増え、#4 の上限（200件）で計画全体が拒否される。上限を5にすると、要求は最大30件になる。

### D6. Verify
- `buildPlan` を再実行して計画を得る（Plan と同じ関数）。対象環境が承認時と変わった場合は、#4 の計画ガードが拒否し、判定は `inconclusive` に落ちる。
- 計画の順に `checks.NewRequest` → `send.Do` を1件ずつ実行する（並行送信しない。判定と記録の順序を決定的にするため）。
  - 応答本文はすべて読み、切り詰めの有無を A1 の手段で取得して、観測値 `obs{status, body, truncated, err, sent}` に詰める。
  - ベースラインが無効な被害者については、残りの要求を飛ばす（`sent=false`）。
  - 送信のたびに `ctx.Err()` を確認し、キャンセルされていれば送信をやめて `inconclusive` を返す。
- 送信エラー（`ErrNotPlanned`・スコープ外・タイムアウトなど）は、その主体の結果を「不明」として扱い、処理を続ける。Verify 自体はエラーを返さない（判定根拠に理由を残す）。

### D7. 同等性と判定表
- 次をすべて `oracle.go` の純関数にする。
  - `baselineValid(method, obs)`
  - `equivalent(method, base, other, obj, requestedID)`
  - `classify(...) {exposed, denied, unknown}`
  - `decideVictim(...)`
  - `decide(...)`
- 一般的な比較（JSON の正規化比較・バイト比較・ステータスの分類）には、#11 の差分オラクルの部品を使う（A5）。BOLA 固有の規則（ID 項目と所有者・テナント項目による同一性、匿名による公開判定、被害者ごとの集約）は本パッケージで実装する。同等性の正は spec とし、#11 の部品の意味が spec とずれる場合は、その部分を本パッケージで補う。
- ID 項目の比較では、JSON のスカラーを文字列表記に直してから要求 ID と比べる（`2001` と `"2001"` は等しい）。
- 代替案:
  - バイト一致だけで判定する案は採らない。時刻や要求 ID を含む実 API で `inconclusive` が多発する。
  - ステータスだけで判定する案も採らない。200 で別のオブジェクトやエラー封筒を返す API で誤検知する。

### D8. 判定根拠の書式
- 被害者の昇順、主体の計画順で、1行ずつ記録する: `"被害者 userB（order 2001）: ベースライン 200 有効 / userA 200 露出 / admin 404 拒否 / anonymous 401 拒否"`
- 最後に、適用した規則（例「規則3: 非所有主体の露出」）と最終判定を書く。
- 本文・ヘッダは書かない。主体名・種別名・ID・ステータスだけを書く。送信エラーは種別名（`not_planned`・`out_of_scope`・`timeout`・`network`）だけにする。

### D9. テスト戦略
- 単体テスト（Semgrep・ネットワーク不要）: Propose・`buildPlan`・同等性・判定表を表駆動でテストする。spec のシナリオを1対1でテスト名に対応させる。
- 契約テストキット: `checktest.Run` で、決定性・計画のみの送信・証拠規則・期待判定を検査する。シナリオは次のとおり。
  - vulnerable 相当、fixed 相当、ベースライン失敗、公開リソース、匿名で露出（`required`）、HEAD、302
  - 全送信エラーのシナリオはキットが自動で生成する。
- ルールテスト（実 Semgrep）: D3 のとおり。CI では `WK_REQUIRE_SEMGREP=1` で必須にする（#8 と同じ）。
- 実ターゲット統合テスト（ビルドタグ `targets`）: 次の手順で行う。
  1. #7 の Compose（loopback）を起動する。
  2. testcontainers の PostgreSQL 上に、#1 でプロジェクト（allowlist `127.0.0.1`、`allowed_internal_cidrs: ["127.0.0.1/32"]`）を作る。
  3. #9 で、manifest のユーザーを `bearer` と `order` ヒントで登録する。
  4. 下位 Sender を「#9 ハーネス → #3 Gate」として `checks.RunVerify` を実行する。
  5. 判定・交信件数・監査の `http_exchange`（全件が GET で宛先が allowlist 内）を確かめる。
  - #10・#11 のオーケストレーション（承認・ジョブ）は通さない。一気通貫は #16 の E2E が担う。

## Risks / Trade-offs

- [Risk] 所有者チェックがミドルウェア・サービス層・ヘルパーにあると、静的には未チェックに見えて候補が過剰になる → Mitigation: Rationale を「同一ハンドラ内に見当たらない」と限定して書く。動的検証で `not_vulnerable` に落ちる。過剰な候補は承認画面で除外できる。
- [Risk] 取得がリポジトリ関数の中にあると、関数をまたぐ流れを追えず見逃す → Mitigation: Non-Goal として明記する。#8 の `dataflow_unattributed` とカバレッジ警告（オーケストレータ決定 D1）で利用者に見えるようにする。interfile 解析は Phase 2 で扱う。
- [Risk] 辞書に無い独自の所有者名（例 `creator`）を使うと、fixed でも検出される → Mitigation: 動的検証で判別できる。辞書は #6 と共通なので、拡張するときは両方を同時に更新する。
- [Risk] 所有権と無関係な比較（例 `if userID == other`）を所有者チェックとみなして見逃す → Mitigation: リテラルとの比較は除外する。見逃しは自前 fixture の負例で監視する。
- [Risk] 正当に他者のオブジェクトを読める特権主体に ID ヒントを登録すると、`vulnerable` と誤判定する → Mitigation: dry-run の Note と判定根拠に主体の組を明記する。オペレータは承認時と結果の確認時に判別できる。#7 では admin に追加権限を与えない（A6）。
- [Risk] 主体ごとに変わる項目（`can_edit` など）を含む応答で、同等と判定できない → Mitigation: ID 項目・所有者項目による同一性規則で救う。救えない場合は `inconclusive` とし、`vulnerable` と断定しない。
- [Risk] ヒントの ID が古く（削除済みなど）ベースラインが 404 になる → Mitigation: 判定根拠に「ベースライン 404 無効」を残し、`inconclusive` とする。オペレータはヒントを直して再計画できる（オーケストレータ決定 D3）。
- [Risk] #7 の manifest のシンク行が「呼び出しの開始行」と一致しない（A6） → Mitigation: 照合テストが変種・ファイル・行を示して失敗するので、すぐに気付ける。調整は #7 の manifest 側で行う。
- [Risk] Semgrep の版の違いで、taint の挙動や `pattern-not-inside` の範囲が変わる → Mitigation: #8 と同じ固定版を使う。ルールテストを CI で必須にする。
- [Trade-off] 被害者ごとに要求を1件ずつ順に送るので、並行送信より遅い → 最大30件で、プロジェクトのレート上限の範囲に収まる。順序が決定的になる利点を優先する。

## Migration Plan

新規追加だけで、DB や API の移行は無い。`builtin.All()` に追記すると、次回の起動から有効になる。ロールバックは追記を外すだけでよい。ただし、すでに `bola` 候補を保存したプロジェクトでは、レジストリに Check が無くなる。そのため、ロールバックは `awaiting_approval` 以降のプロジェクトが無いときに行う。

## Open Questions

- 実運用の API で `inconclusive` がどの程度の割合で出るかと、同等性規則（ID 項目・所有者項目）で足りるかは、Phase 1 の運用で測る。規則の拡張は Phase 2 の判断事項で、本 change の spec・方針・タスクは変わらない。
