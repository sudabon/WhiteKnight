# ホワイトボックスAPI脆弱性診断ツール 実装指示書

> 対象: 自社が保有・診断認可済みのWeb APIに対する、ソースコード＋OpenAPIを用いた白箱DAST（静的当たり付け→人間承認→動的検証→レポート）ツール。
> 本書は実装者（人・コーディングエージェント）向けの指示書。エンジン本体は **Go（echo）** で統一する。

---

## 0. 前提と適用範囲（最重要・ここを外さない）

このツールは **「診断を許可された対象」にのみ** 能動リクエストを送る。実装は以下を**構造的に強制**すること。設定漏れや運用ミスで無認可の宛先へ送信されない設計を最優先とする。

- **認可スコープ**: 1プロジェクト = 1診断対象。能動送信の許可は、プロジェクトに登録された **許可APIドメイン（allowlist）のみ**。
- **送信ゲート必須**: すべての外向きHTTPは単一の `Sender`（§7.7）を通し、宛先ホストが allowlist 外なら**送信前に拒否**する。チェックモジュールが直接 `net/http` を叩くことを禁止（lint/レビューで担保）。
- **人間承認ゲート**: 能動検証（§6 の verify）は、人が承認した候補のみ実行。破壊的チェックは候補ごとの個別承認を必須にする。
- **監査証跡**: 送信した全リクエスト/レスポンス、承認者、承認時刻、スコープ判定結果を永続化する。

---

## 1. 目的

1. ソースコードと `openapi.yaml` を解析し、脆弱性が潜みそうな箇所（ホットスポット）を静的に特定する。
2. 人が承認した項目についてのみ、実サイトへ実リクエストを送り、脆弱性の**実在**を証拠付きで確定する。
3. あらゆるAPI実装に対応できるよう、**正規化層＋チェックプラグイン**で拡張可能にする。
4. 再現手順・該当ソース位置・修正指針つきのレポートを生成する。

---

## 2. 利用フロー（状態機械）

```
created ─▶ investigating ─▶ awaiting_approval ─▶ verifying ─▶ reporting ─▶ done
   │             │                  │                │             │
   └─────────────┴──────── cancelled / failed ───────┴─────────────┘
```

| 状態 | 内容 | 能動送信 |
|---|---|---|
| created | プロジェクト設定を登録（§3） | なし |
| investigating | zip展開 → 正規化 → 静的ホットスポット抽出 → 検証計画(案)生成。安全なフィンガープリント/クロールまでは可 | 原則なし（非破壊の到達性確認のみ可） |
| awaiting_approval | 候補一覧＋各候補の**送信予定リクエスト(dry-run)**を提示、人が承認対象を選択 | なし |
| verifying | 承認済み候補のみ、allowlist内へ craft request 送信 → オラクル判定 | あり（承認・スコープ内のみ） |
| reporting | 所見を集約しレポート生成 | なし |
| done / failed / cancelled | 終了 | なし |

---

## 3. 初期設定（プロジェクト）

ユーザーが登録する項目:

- `source_zip`: ソースコードのzip
- `openapi_yaml`: OpenAPI 3.x 定義
- `start_url`: スタートページURL（クロール起点、認証前導線の把握用）
- `allowed_api_domains`: 能動送信を許可するドメイン/ホストの配列（**これが送信許可の唯一の根拠**）
- `auth_contexts`（任意・推奨）: 権限系チェック用の認証情報セット（例: anonymous / userA / userB / admin。各々トークン取得手順 or 固定トークン）

```go
type Project struct {
    ID                string
    Name              string
    SourcePath        string          // 展開先（隔離ディレクトリ）
    OpenAPIPath       string
    StartURL          string
    AllowedDomains    []string        // 送信allowlist（完全一致 or サフィックス一致を明示）
    AuthContexts      []AuthContext
    State             ProjectState
    CreatedAt, UpdatedAt time.Time
}

type AuthContext struct {
    Name     string            // "userA", "admin", ...
    Kind     string            // "bearer" | "cookie" | "apikey" | "login_flow"
    Secret   string            // 保管は暗号化（§10）
    Headers  map[string]string // 付与ヘッダ（例: Authorization）
}
```

> zip展開は**信頼できない入力**として扱う。展開先はプロジェクト専用の空ディレクトリに限定し、パストラバーサル（`../`）・シンボリックリンク・zip爆弾（展開サイズ上限）を検査する。展開物からスクリプトを実行しない。

---

## 4. 全体アーキテクチャ

```
┌─────────────────────────────────────────────────────────────┐
│ Web (React/TS/Tailwind/shadcn)  ── プロジェクトCRUD/承認/レポート │
└───────────────▲─────────────────────────────────────────────┘
                │ REST (echo/Go)
┌───────────────┴─────────────────────────────────────────────┐
│ Orchestrator (Go)                                            │
│  ┌──────────┐ ┌───────────────┐ ┌───────────┐ ┌───────────┐ │
│  │Normalizer│▶│Static Analyzer│▶│Planner    │▶│Verifier   │ │
│  │(§7.1)    │ │(§7.2)         │ │(§7.3)     │ │(§7.5)     │ │
│  └──────────┘ └───────────────┘ └───────────┘ └─────┬─────┘ │
│        ▲                              ▲ Check Registry│       │
│  ┌─────┴─────┐  ┌──────────┐    ┌─────┴──────┐  ┌─────▼─────┐ │
│  │External   │  │LLM Client│    │Scope Gate  │  │Oracle     │ │
│  │Tools (§8) │  │(§9)      │    │Sender(§7.7)│  │(§7.6)     │ │
│  └───────────┘  └──────────┘    └────────────┘  └───────────┘ │
└──────────────────────────────────────────────────────────────┘
```

- **外部OSSツール**（Semgrep / ZAP / Nuclei / sqlmap / nmap / httpx / katana）はサブプロセスとして呼び、結果を正規化して取り込む（§8）。これらの能動ツールも必ず allowlist 内の対象にのみ向ける。
- **LLM** は決定的チェックの補助（正規化の補完、リクエスト列生成、非定型レスポンス解釈、トリアージ）に使う（§9）。

---

## 5. 技術スタック

| 層 | 採用 |
|---|---|
| 診断エンジン/API | Go 1.22+ / echo |
| 静的解析 | Semgrep（サブプロセス）＋ OpenAPIパーサ |
| 動的/外部ツール | ZAP, Nuclei, sqlmap, nmap, httpx, katana |
| LLM | OpenAI互換エンドポイント抽象化（Phase1: DGX Spark上ローカルLLM、Phase2以降: 商用に差し替え可能） |
| フロント | React / TypeScript / TailwindCSS / shadcn |
| 永続化 | PostgreSQL（プロジェクト/候補/所見/監査ログ）＋ オブジェクトストレージ（zip・証跡） |
| インフラ | Phase1: DGX Spark内Docker（トークン計測）／Phase2: AWS ECS+Fargate、Network Firewallで送信先制限、プロジェクト単位ネットワーク分離 |

---

## 6. コアの抽象: Check プラグイン

「あらゆるAPI実装に対応」は、**実装依存を正規化層で吸収**し、**脆弱性クラスごとにプラグインを足す**ことで実現する。チェックは正規化モデルのみを見る（フレームワーク差を知らない）。

```go
type VulnClass string

const (
    ClassBOLA        VulnClass = "bola"            // オブジェクトレベル認可欠如 (IDOR)
    ClassInjection   VulnClass = "injection_sqli"  // SQLi
    ClassBrokenAuth  VulnClass = "broken_auth"
    ClassMassAssign  VulnClass = "mass_assignment"
    ClassBFLA        VulnClass = "function_level_auth"
    ClassSSRF        VulnClass = "ssrf"
    // ... OWASP API Security Top 10 を順次追加
)

type Candidate struct {
    ID        string
    Class     VulnClass
    Endpoint  EndpointRef
    SourceRef *SourceLocation // 静的解析由来の file:line
    Rationale string          // なぜ疑わしいか（人の承認判断材料）
    Tentative Severity
}

type PlannedRequest struct {
    AuthCtx string            // 使用する認証コンテキスト名
    Method  string
    URL     string
    Headers map[string]string
    Body    []byte
    Note    string            // 「userBのIDをuserAトークンで要求」等の説明
}

type Verdict int // Vulnerable / NotVulnerable / Inconclusive

type Evidence struct {
    Exchanges []HTTPExchange // 送受信の生ログ（証跡）
    Reasoning string         // 判定根拠（オラクル or LLM）
}

// すべてのチェックが実装するインターフェース
type Check interface {
    Class() VulnClass
    Destructive() bool // 書き込み/副作用を伴うか（個別承認必須の判定に使用）

    // 静的: 正規化モデルから候補を提案
    Propose(ctx context.Context, m *CanonicalModel) ([]Candidate, error)

    // 計画: 候補に対し「送る予定の」リクエスト列を生成（dry-runプレビュー用）
    Plan(ctx context.Context, c Candidate, env *TargetEnv) ([]PlannedRequest, error)

    // 検証: Senderを通して実行し判定（Senderがallowlistを強制）
    Verify(ctx context.Context, c Candidate, env *TargetEnv, send Sender) (Verdict, Evidence, error)
}
```

`Sender` は allowlist を強制する唯一の送信口（§7.7）。`Plan` と `Verify` の送信内容は一致させ、承認時に見たものがそのまま実行される（冪等なプレビュー）こと。

---

## 7. コンポーネント詳細

### 7.1 Normalizer（正規化層）
OpenAPI とソースを共通内部表現に落とす。実装フレームワーク/プロトコル差はここで吸収。

```go
type CanonicalModel struct {
    Endpoints   []Endpoint
    AuthSchemes []AuthScheme
    Objects     []ObjectType  // リソース種別・ID項目・所有者項目
    DataFlows   []DataFlow    // 静的解析由来: 入力パラメータ → シンク
}

type Endpoint struct {
    ID           string
    Method       string
    PathTemplate string           // 例: /users/{id}/orders
    Params       []Param          // path/query/header/body、型、required
    AuthRequired []string         // 必要な認可スコープ/ロール（分かる範囲）
    ReqSchema    *Schema
    RespSchema   *Schema
    Handler      *SourceLocation  // 実装の file:line（白箱の肝）
}
```

- OpenAPIからエンドポイント・パラメータ・スキーマ・認証要件を取得。
- ソースから、ハンドラ位置・ORMクエリ・認可チェック有無などを静的に対応付ける（§7.2）。
- OpenAPIに現れない暗黙フロー（前提となるログインやトークン発行）はLLMで補完し、`DataFlow`/`AuthScheme` に反映（§9）。

### 7.2 Static Analyzer（ホットスポット抽出）
Semgrep ルール＋軽量テイント対応で「怪しい地点」に候補クラスを付与する。例:

- **SQLi候補**: リクエスト由来の値が、プレースホルダを使わない生SQL/文字列連結クエリに到達している地点。
- **BOLA候補**: リクエスト由来のオブジェクトIDがDB取得に使われているのに、所有者/テナント一致チェックが同一ハンドラ内に見当たらない地点。
- **Mass Assignment候補**: リクエストボディを構造体/モデルへ一括バインドし、許可フィールドのホワイトリストが無い地点。

出力は各 `Candidate` に `SourceRef`（file:line）と `Rationale` を必ず付ける。これが承認画面とレポートの根拠になる。

### 7.3 Planner（検証計画）
候補 × 必要な認証コンテキストを組み、各 `Check.Plan()` を呼んで**送信予定リクエスト**を生成。破壊的候補にフラグを立て、承認粒度（§10）を決める。

### 7.4 認証コンテキスト・ハーネス
`AuthContext` ごとにトークン/クッキーを用意し、同一論理リクエストを別主体で打ち分ける。権限系（BOLA/BFLA）の判定に必須。`login_flow` 種別は start_url 起点の手順をスクリプト化（必要ならLLMで導線補完）。

### 7.5 Verifier（動的検証）
承認済み候補のみ、`Check.Verify()` を `Sender` 経由で実行。並行度・レート上限を遵守（§10）。すべての交信を `Evidence.Exchanges` に記録。

### 7.6 Oracle（判定）
「問題が実在するか」を決める。クラスごとに決定的オラクルを第一に、曖昧な場合のみLLM補助。

- **差分オラクル**: 主体Aと主体Bの応答差（BOLA: userAトークンでuserBリソースが取得できる＝脆弱）。
- **真偽/時間差オラクル**: 条件注入時の応答の真偽差・遅延差（Blind系）。
- **マーカー反射オラクル**: 無害なユニークマーカーの反射/実行痕跡。
- **ステータス/スキーマ乖離**: 期待しない 2xx やスキーマ外データの露出。

判定は `Vulnerable / NotVulnerable / Inconclusive` ＋根拠文字列で返す。証拠が無ければ `Inconclusive` とし、脆弱と断定しない（誤検知抑制）。

### 7.7 Scope Gate（Sender）
```go
type Sender interface {
    Do(ctx context.Context, req *http.Request) (*http.Response, error)
}
```
実装要件:
- リクエストの宛先ホストが Project.AllowedDomains に一致するか**送信前に検査**。不一致は `ErrOutOfScope` で即拒否＋監査記録。
- DNSリバインディング対策として、解決後IPでも検査（名前→IP 再確認）。`localhost`/メタデータIP等の内部宛先は明示許可が無い限り遮断。
- レート制御・同時実行上限・タイムアウト・リトライ方針を一元管理。
- 全交信を監査ログへ。チェックは `Sender` 以外から送信してはならない。

---

## 8. 外部OSSツール連携
各ツールはアダプタでラップし、入出力を正規化。能動ツールは必ず allowlist 内の対象にのみ向ける（ツール起動引数のホストも Scope Gate 相当で検査）。

| ツール | 役割 | 取り込み |
|---|---|---|
| Semgrep | 静的ホットスポット | `Candidate`（SourceRef付き）へ |
| katana/httpx | クロール/到達性/フィンガープリント（非破壊） | エンドポイント補完 |
| ZAP/Nuclei | 既知パターンの動的検査 | `Candidate`/`Finding` へ正規化、重複は統合 |
| sqlmap | SQLi候補の深掘り検証 | Injectionチェックの `Verify` から限定的に委譲 |
| nmap | 公開面の把握（許可範囲内） | 付帯情報 |

---

## 9. LLM 利用
OpenAI互換クライアントで抽象化し、ローカル/商用を差し替え可能に。用途:

1. **正規化補完**: OpenAPIに無い暗黙フロー・認可要件の推定。
2. **リクエスト列生成**: 多段前提（ログイン→作成→参照）の組み立て。
3. **非定型オラクル補助**: 決定的判定が曖昧なレスポンスの解釈（最終判定は証拠必須）。
4. **トリアージ**: 重複統合、重大度付け、再現手順・修正指針の文章化。

**トークン計測（Phase1目的）**: LLMクライアントにメータリングを噛ませ、プロジェクト/工程別の入出力トークンを記録 → 商用LLM単価で費用予測できるようにする。

---

## 10. 安全・監査要件（必須実装）
- **送信allowlist**: §7.7。唯一の送信許可根拠。
- **承認ゲート**: verify は承認済み候補のみ。承認は**候補単位 or クラス単位**で選択可能に。
- **破壊的チェックの個別承認**: `Destructive()==true`（書き込み/削除/リソース枯渇系）はクラス承認では足りず、候補ごとに明示承認を必須。
- **dry-runプレビュー**: 承認画面に `Plan()` の送信予定リクエストを表示。承認＝その内容の実行、と一致させる。
- **レート/同時実行制御**: プロジェクト設定で上限。リソース枯渇系は既定でレート厳格。
- **監査ログ**: 送信した全リクエスト/レスポンス、スコープ判定、承認者・時刻、ツール起動引数を永続化。
- **秘密情報**: AuthContext の資格情報・証跡は暗号化保存、ログへ平文を残さない（ヘッダ/トークンはマスク）。
- **ネットワーク分離（Phase2）**: プロジェクト単位でネットワーク経路を分離し、Network Firewall で送信先を allowlist と二重化。スケジュール起動・終了でタスク解放。

---

## 11. Web API（echo）
| Method | Path | 用途 |
|---|---|---|
| POST | /projects | プロジェクト作成（zip/openapi/start_url/allowed_domains） |
| GET | /projects/{id} | 取得（状態含む） |
| POST | /projects/{id}/investigate | 調査開始（investigating へ） |
| GET | /projects/{id}/candidates | 候補一覧＋各dry-runリクエスト |
| POST | /projects/{id}/approvals | 承認対象（候補ID配列、破壊的は個別フラグ） |
| POST | /projects/{id}/verify | 検証開始（verifying へ） |
| GET | /projects/{id}/findings | 確定所見 |
| POST | /projects/{id}/report | レポート生成（JSON/MD/HTML） |
| GET | /projects/{id}/audit | 監査ログ |

状態遷移はサーバ側で強制（例: 未承認で verify 不可）。

---

## 12. レポート
所見ごとに: 脆弱性クラス / 重大度（CVSS目安）/ 対象エンドポイント / **該当ソース位置(file:line)** / 証拠（リクエスト・レスポンス、機微はマスク）/ 再現手順 / 修正指針。出力は JSON（機械可読）＋ Markdown/HTML（人向け）。

---

## 13. ディレクトリ構成（engine）
```
/cmd/server            # echo エントリポイント
/internal/project      # Project, 状態機械, 永続化
/internal/normalize    # OpenAPI+source → CanonicalModel
/internal/static       # Semgrep連携, ホットスポット
/internal/plan         # Planner
/internal/checks       # Check実装（bola.go, sqli.go, ...）＋ registry
/internal/verify       # Verifier, Oracle
/internal/transport    # Sender（Scope Gate）, 監査
/internal/tools        # 外部ツールアダプタ
/internal/llm          # LLMクライアント抽象＋メータリング
/internal/report       # レポート生成
/web                   # React/TS/Tailwind/shadcn
```

---

## 14. 実装フェーズ（マイルストーン）

**Phase 0 — 基盤**
- Project/状態機械、PostgreSQLスキーマ、echo API骨組み、Scope Gate（Sender）、監査ログ、Checkレジストリ、zip安全展開。
- 受け入れ: allowlist外への送信が `Sender` で確実に拒否・記録される（テストで保証）。

**Phase 1 — MVP（DGX Spark上Docker、トークン計測）**
- OpenAPI正規化、Semgrepホットスポット、**BOLA**と**SQLi**の2チェック（Propose/Plan/Verify＋オラクル）、dry-run＋承認、動的検証、基本レポート、LLMメータリング。
- 受け入れ:
  1. 設定→調査→承認→検証→レポートが1本通る。
  2. 既知のBOLA/SQLiを持つ検証用アプリで Vulnerable を証拠付き検出、健全版で NotVulnerable。
  3. 全能動送信が allowlist 内・承認済みに限定される。
  4. 工程別トークン消費が記録され費用予測に使える。

**Phase 2 — 拡張**
- OWASP API Top 10 を順次プラグイン化、認証コンテキスト・ハーネス強化、ZAP/Nuclei/sqlmap オーケストレーション統合、LLMトリアージ本格化、商用LLM差し替え。

**Phase 3 — 本番インフラ/黒箱拡大**
- AWS ECS+Fargate、Network Firewall、プロジェクト単位ネットワーク分離、スケジュール起動・終了、ソース無し（黒箱）対象への拡大（allowlist内のみ）。

---

## 15. 将来拡張
- 新規CVE追随（Nucleiテンプレート/プラグイン追加で対応、コア不変）。
- GraphQL / gRPC 対応（Normalizer と Check の追加）。
- 複数プロジェクト並行実行時のスケジューラ/コスト最適化。
