# Design

## Context

- 動機は proposal.md の Why を参照。要求は `specs/check-plugin-framework/spec.md` を参照。
- 本 change は #1（Go/echo 骨組み、`cmd/server`、設定、golangci-lint・CI）のみに依存し、#3（Sender）、#6（正規化）、#9（認証コンテキスト）より先に、または並行して実装される。したがって Check 契約は #3・#6・#9 のコードを import せずにコンパイル・テストできなければならない。
- 利用側: #8（Propose の呼び出し）、#10（Plan の呼び出しと計画ハッシュ）、#11（承認済み計画に基づく Verify）、#12・#13（Check 実装と契約テスト）。
- 共通技術方針（Go 1.22+、module `github.com/sudabon/whiteknight`、SPEC §13 のディレクトリ）に従う。本 change は DB・HTTP API・外部ライブラリを追加しない。
- **Assumption（計画の前提4）**: BOLA の対象オブジェクトIDは、オペレータが認証コンテキストごとに既知IDヒントとして登録する（#9）。フレームワークは対象環境の認証コンテキスト情報としてこれを Check に渡す。
- **Assumption（計画の前提3・5）**: フレームワーク自身は LLM を呼ばず、Check にも LLM クライアントを渡さない（LLM による inconclusive の解釈注記は #11）。オラクル（差分・真偽・時間差・ステータス/スキーマ乖離）は #11 が提供し、マーカー反射オラクルは Phase 2。

## Goals / Non-Goals

**Goals:**
- Check 契約・関連型・レジストリを、下流 change が同一の意味論で使える単一の実装として提供する。
- 「承認した計画＝送信内容」を、計画の正規形・一致判定・送信ガードという共有部品で担保し、契約テストキットと本番（#11）で同じ判定ロジックを使う。
- Check 実装の不備（必須項目欠落、非決定的計画、計画外送信、証拠なし vulnerable、パニック）を、実行時の防御と契約テストの両方で検出する。

**Non-Goals:**
- Semgrep ルールを提供する任意インタフェース（#8 が定義）。
- 判定オラクル、Findings の永続化、監査記録、証拠のマスクと暗号化保存（#11・#3）。
- 資格情報の保管と付与、計画ハッシュの算出と保存、承認（#9・#10）。
- 個別の Check（BOLA・SQLi は #12・#13）。本 change ではレジストリに Check を1件も登録しない。
- 前段応答の値を後段リクエストに注入する多段計画（Phase 2）。
- 上限値のサーバ設定項目化（実行器のオプションで上書き可能にするのみ）。

## Decisions

### D1. パッケージ構成と共有ドメイン型の置き場所
- `internal/model`: 内部パッケージを一切 import しない葉パッケージ。`VulnClass`、`Severity`、`SourceLocation`、`EndpointRef`、および SPEC §7.1 の `CanonicalModel`（`Endpoints`、`AuthSchemes`、`Objects`、`DataFlows`、`Servers`）と構成型（`Endpoint`、`Param`、`Schema`、`AuthScheme`、`ObjectType`、`DataFlow`）の「器」のみを定義する。
- `internal/checks`: Check 契約、`Candidate`・`PlannedRequest`・`Verdict`・`Evidence`・`HTTPExchange`・`TargetEnv`・`Sender`、レジストリ、実行器（Propose/Plan/Verify）、計画正規形、一致判定、送信ガード、交信レコーダ。
- `internal/checks/checktest`: 契約テストキット（本番コードから import しない）。
- **Assumption**: #6 は `model.CanonicalModel` を生成し、#8 は `Endpoint.Handler` と `DataFlows` を埋める。両 change は既存フィールドの意味を変えず、フィールドの追加のみ行う。
- 代替案: CanonicalModel を `internal/normalize`（#6）に置く案は、本 change が #6 より先に実装できず、さらに `DataFlow` のクラスタグ（`VulnClass`）を通じて `normalize`→`checks`→`normalize` の循環 import を招くため不採用。すべてを `internal/checks` に置く案は、正規化層が Check パッケージに依存する逆転構造になるため不採用。

### D2. Check インタフェースと Sender
SPEC §6 のシグネチャをそのまま採用する。

```go
type Check interface {
    Class() model.VulnClass
    Destructive() bool
    Propose(ctx context.Context, m *model.CanonicalModel) ([]Candidate, error)
    Plan(ctx context.Context, c Candidate, env *TargetEnv) ([]PlannedRequest, error)
    Verify(ctx context.Context, c Candidate, env *TargetEnv, send Sender) (Verdict, Evidence, error)
}
type Sender interface {
    Do(ctx context.Context, req *http.Request) (*http.Response, error)
}
```

- `Sender` は SPEC §7.7 と同じメソッド集合を `internal/checks` に定義する。Go の構造的型付けにより #3 の Sender 実装は import 無しでこれを満たす。**Assumption**: #3 の Sender は `Do(ctx context.Context, req *http.Request) (*http.Response, error)` を持つ。スコープ拒否（`ErrOutOfScope`）を含むエラーは、フレームワーク上はすべて「応答なし」として同一に扱う。
- 代替案: #3 の `transport.Sender` を直接参照する案は、本 change の依存を #1 のみに保てないため不採用。

### D3. 対象環境（TargetEnv）に資格情報を含めない

```go
type TargetEnv struct {
    BaseURL      *url.URL
    Model        *model.CanonicalModel
    AuthContexts []AuthContextInfo // anonymous は暗黙に利用可（ここに含めなくてよい）
}
type AuthContextInfo struct {
    Name              string
    CredentialHeaders []string            // 付与されるヘッダ名のみ（値は持たない）
    KnownObjectIDs    map[string][]string // オブジェクト種別 → このコンテキストが所有するID
}
```

- Check は資格情報の値に一切触れない。資格情報は送信直前に #9 のハーネスが `AuthCtx` に従って付与する。これにより Check のバグや計画・証拠経由での秘密漏えい経路を構造的に断つ。
- **Assumption**: #10 が #9 の登録内容から `TargetEnv` を構築する（base URL は共通決定 B の規則で #10 が決定）。
- 代替案: SPEC §3 の `AuthContext`（Secret を含む）をそのまま渡す案は、Check が秘密を計画・ログ・証拠へ混入させうるため不採用。

### D4. 明示的なレジストリ構築（init 登録を使わない）
- `checks.NewRegistry(cs ...Check) (*Registry, error)` で一括構築し、構築後は不変（追加・削除メソッドを持たない）。重複クラス・不正なクラス識別子（`^[a-z][a-z0-9_]*$` に不一致）はエラー。`List()` はクラス昇順、`Get(class)` は `(Check, bool)`。
- 組み込み Check の一覧は `internal/checks/builtin` の `All()` が返すスライスで管理する（本 change では空。#12・#13 が追記）。`cmd/server` は起動時に `NewRegistry(builtin.All()...)` を呼び、エラー時はエラー内容をログに出して非ゼロ終了する。
- Destructive は登録時に一度読み取ってレジストリに保持し、下流はレジストリの値を使う（呼び出しごとの揺れの影響を受けない）。
- 代替案: `init()` によるグローバル登録は、登録順が import 順に依存し、テスト間でグローバル状態が汚染され、重複検出の時点も曖昧になるため不採用。

### D5. 実行器を唯一の呼び出し口にする
下流は Check のメソッドを直接呼ばず、次の実行器を使う。いずれもパニックを回収して Check のクラスを含むエラーに変換する。

- `RunPropose(ctx, chk, m) ([]Candidate, error)`: 候補検証（spec「候補の必須項目検証」）→ ID 導出（D6）→ 重複統合 → ID 昇順ソート。1件でも不正なら候補を返さずエラー。
- `RunPlan(ctx, chk, cand, env, opts...) ([]PlannedRequest, error)`: クラス一致確認 → `Plan` → 0件なら `*NotPlannableError{Reason: "計画リクエストが0件"}` → 全件検証（D8）。Check が返した `*NotPlannableError` はそのまま伝播し、`errors.As` で判別できる。
- `RunVerify(ctx, chk, cand, env, plan, downstream, opts...) (VerifyResult, error)`: D10 の送信チェーンを組み立てて `Verify` を呼び、D11 の規則で結果を確定する。Check がエラーを返した場合も、それまでの交信記録を含む `VerifyResult` を返す（#11 が inconclusive＋理由として保存できるように）。
- 代替案: Check をデコレータで包む案は、Verify に承認済み計画という追加入力が必要で、計画外試行などの付帯情報も返せないため不採用。

### D6. 候補IDの決定的導出
- `ID = <class> + "-" + hex(SHA-256(長さ前置で連結した class, endpointID, file, line, discriminator))[:16]`。`Candidate` に SPEC §6 からの拡張として任意の `Discriminator string`（例: SQLi のパラメータ名）と任意の `RuleIDs []string`（根拠となった静的解析ルール ID。#8 が統合時に和集合をとり保存する。ID の導出には使わない）を追加する。Check が設定した ID は無視して上書きする。
- 同一 ID の候補は Check が返した順で最初の1件を残す。同一 ID なのに導出元の組が異なる場合（64bit 衝突）はエラーにする。
- 代替案: ランダム UUID は再調査で ID が変わり #8 の重複統合と #10 の承認対応付けを壊すため不採用。Check に ID を任せる案は Check 間で規則がぶれるため不採用。

### D7. Verdict と Severity の表現
- `Verdict` は `int` とし、ゼロ値を `VerdictInconclusive`、他に `VerdictNotVulnerable`・`VerdictVulnerable` を置く。JSON は `"inconclusive"`・`"not_vulnerable"`・`"vulnerable"`、未知の文字列はエラー。ゼロ値が安全側（断定しない）になる。
- `model.Severity` は文字列型で `info`/`low`/`medium`/`high`/`critical` のみ有効、空は無効（暫定重大度は明示必須）。
- 代替案: `Verdict` を文字列型にする案はゼロ値 `""` が不正状態になるため不採用。

### D8. 計画リクエストの検証と資格情報の扱い
- `PlannedRequest` は SPEC §6 のフィールド（`AuthCtx`・`Method`・`URL`・`Headers map[string]string`・`Body`・`Note`）をそのまま使う。検証規則は spec「計画リクエストの妥当性検証」のとおり。ヘッダ名は `textproto.CanonicalMIMEHeaderKey` で正規化し、正規化後の重複は不正とする。
- 主体は `AuthCtx` の名前だけで表し、Check は資格情報ヘッダを設定しない。予約列 `{{auth:` を Check の出力全体で禁止することで、ハーネスや dry-run 表示が行うプレースホルダ置換に、Check 出力（OpenAPI の例値など信頼できない値を含みうる）が紛れ込んで秘密が送出される経路を断つ。
- **Assumption**: 共通決定 B の「PlannedRequest には認証情報をプレースホルダで保持」は、本設計では「計画上の主体は `AuthCtx` 名で保持し、資格情報の位置は dry-run 表示・保存時に #10 が `CredentialHeaders` に対して `{{auth:<AuthCtx>}}` として描画する」と解釈する。#9 のハーネスは `AuthCtx` に従ってヘッダを付与し、Check が設定したヘッダ・本文に対する文字列置換は行わない。
- 上限の既定値: 計画リクエスト件数 200、計画リクエスト本文 64 KiB（`checks.Limits` で上書き可）。

### D9. 計画の正規形（計画ハッシュの入力）
- `CanonicalPlan([]PlannedRequest) ([]byte, error)` を提供する。構造体（map を使わない）を `encoding/json` で出力し、先頭に形式バージョン `"v":1` を持つ。各エントリは `auth_ctx`・`method`（大文字）・`url`（スキームとホストを小文字化、既定ポート除去、空パスは `/`、`EscapedPath` と `RawQuery` は元のまま）・`headers`（正規化名で昇順の `[{name,value}]`）・`body`（base64、nil と空は同一）・`note` を持ち、計画内の順序を保持する。
- 計画ハッシュ（SHA-256）は #10 がこの出力に対して算出する（共通決定 B）。**Assumption**: #10 と #11 は計画ハッシュの算出にこの関数のみを使う。
- 代替案: gob・独自テキスト形式は安定性やエスケープの扱いが不明瞭、map を含む JSON はキー順の保証を別途要するため不採用。

### D10. 送信リクエストの組み立てと送信チェーン
- `NewRequest(ctx, pr PlannedRequest) (*http.Request, error)` が計画リクエストから `http.Request` を組み立て、`AuthCtx` をリクエストのコンテキスト値に付与する（`AuthContextOf(req) (string, bool)` で取得）。本文は `bytes.Reader` と `GetBody` を設定し、下位でのリトライに耐える。**Assumption**: #9 のハーネスは `AuthContextOf` で主体を取得する。
- `RunVerify` が Check に渡す `Sender` は「レコーダ → 計画ガード → 下位 Sender（#11 が渡す、例: ハーネス → Scope Gate）」の順に連結する。
  - レコーダ: 送信順の連番を振り、受け取った時点のリクエスト（ヘッダ複製・本文コピー）を記録してから内側へ渡す。下位でヘッダが書き換えられても記録に資格情報が入らない。応答本文は上限+1 バイトまで読み、上限で切り詰め、元の本文を閉じて記録と同一のバイト列を `resp.Body` として Check に返す。切り詰めの有無は交信記録に残し、Check からは `checks.BodyTruncated(resp) bool` で参照できるようにする（#12 の同等性判定などが `inconclusive` を選ぶ根拠に使う）。所要時間は内側呼び出し開始から本文読み取り完了まで（時間差オラクル用）。
  - 計画ガード: コンテキストが終了していれば `ctx.Err()` で拒否。送信リクエストの正規形（Note を除く D9 の各項目＋`AuthContextOf`）を未使用エントリと照合し、最初に一致したエントリを使用済みにしてその位置をコンテキスト値に付与（`PlanIndexOf(req)`。#11 の監査とキットのフェイク Sender が利用）して下位へ渡す。一致しなければ下位を呼ばず `ErrNotPlanned` を返し、`OnReject` オプション（#11 が監査に接続）を呼ぶ。
  - Check が Verify 内で並行送信しても安全なよう、ガードとレコーダは排他制御する。
- 応答本文の上限既定値は 1 MiB（`checks.Limits` で上書き可）。
- 代替案: 主体を独自ヘッダ（例 `X-WK-Auth-Ctx`）で運ぶ案は、除去漏れ時に対象へ漏れるため不採用。

### D11. 判定の確定規則
`RunVerify` は Check の返り値を次の順で確定する。

1. 計画外送信の試行が1回でもあれば `inconclusive`、Reasoning に契約違反を記録。
2. `vulnerable` で、応答を受信した交信（エラーでない記録）が0件、または Reasoning が空白のみなら `inconclusive` に降格し、降格理由を記録。
3. `Evidence.Exchanges` はレコーダの記録で常に置き換える（Check が設定した交信は破棄）。

`VerifyResult` は `Verdict`・`Evidence`・`Violations []string` を持つ。フレームワークは交信内容をログに出さない。証拠のマスクと暗号化保存は #11 が #3 の機能で行う。**Assumption**: #11 は `RunVerify` のエラーを `inconclusive`＋理由に写像し、証拠を保存前に #3 のマスカーに通す。

### D12. 契約テストキット
- `checktest.Run(t checktest.TB, chk checks.Check, s checktest.Suite)`。`TB` は `testing.TB` の部分集合で、キット自身の不合格検出テストではフェイク TB を使う。
- `Suite` は、正規化モデル、対象環境のファクトリ（呼ぶたびに同内容の別インスタンスを返す）、反復回数（既定 5）、シナリオ一覧（候補の選択、計画エントリ位置ごとの応答台本、期待判定）を持つ。
- 検査項目は spec「Check 契約テストキット」のとおり。決定性は D9 の正規形のバイト比較で判定する（map 反復順の揺れは反復実行で顕在化させる）。「全送信エラー」シナリオはキットが自動生成する。
- フェイク Sender は計画ガードの下位に置き、`PlanIndexOf` の位置で台本を引く。台本未定義は `ErrNoScript` を返し、ソケットを一切開かない。
- キット自身の検証用に、準拠した参照 Check と、意図的に契約違反する Check 群（計画外送信、時刻依存の計画、送信なし vulnerable、SourceRef 欠落、Destructive 揺れ）を `_test.go` に置く。

### D13. 送信経路の静的担保
Check パッケージは `net/http` の型（`Request`・`Response`・`Header`）のみを使い、HTTP クライアントは使わない。`http.Client`・`http.DefaultClient`・`http.Get` 等の使用禁止は #3 が導入する golangci-lint ルールで担保する（**Assumption**: #3 のルールは `internal/checks` 配下にも適用される）。`internal/model` が内部パッケージを import しないことは `go list` で検証する。

## Risks / Trade-offs

- [Risk] #6 が CanonicalModel を別の場所に定義し、型が二重化する → Mitigation: proposal と D1 で `internal/model` の所有と「#6・#8 はフィールド追加のみ」を明示し、横断整合レビューで確認する。
- [Risk] 送信内容の厳密一致により、実行時に値が決まる多段リクエスト（作成したリソースIDの再利用、CSRF トークン等）を表現できない → Mitigation: MVP の BOLA・SQLi は事前に全リクエストを確定できる。Phase 2 で正規形のバージョンを上げて対応し、バージョン変更で計画ハッシュが変わるため既存承認は自動的に無効になる。
- [Risk] 応答本文の切り詰めにより、大きな一覧応答の比較でオラクルが誤る → Mitigation: 切り詰めフラグを交信記録に残し、オラクル（#11）は切り詰めを根拠に `inconclusive` を選べる。上限はオプションで調整可能。
- [Risk] 交信記録をメモリに保持するため、最悪で「応答本文上限 × 計画件数」（既定で約 200 MiB）を1候補で消費しうる → Mitigation: #11 の同時実行上限で候補並列度を制限し、上限値は `checks.Limits` で下げられる。
- [Risk] Check が `net/http` を直接使って計画ガードを迂回する → Mitigation: D13 の lint とレビュー。加えて Check には HTTP クライアントを渡さない。
- [Risk] 候補IDの 64bit 衝突 → Mitigation: 同一IDで導出元が異なる場合はエラーとして検出する（黙って統合しない）。
- [Risk] Check が並行送信すると記録順と判定の再現性が揺れる → Mitigation: 連番は送信受付時に排他制御下で採番し、契約テストキットは `-race` 付きで実行する。

## Migration Plan

新規追加のみで、既存データ・API・DB スキーマへの影響はない。本 change 単独ではレジストリが空のため既存の振る舞いは変わらず、ロールバックはコミットを戻すだけでよい（#8 以降が依存した後は、それらと同時に戻す必要がある）。以後の Check 追加は `builtin.All()` への追記で行う。

## Open Questions

- 応答本文上限（既定 1 MiB）と計画件数上限（既定 200）の既定値が #12・#13 の統合テストで十分かは実測で確認する。変わるのは既定値のみで、仕様・方針・タスクは変わらない。
