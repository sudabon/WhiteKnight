# Proposal

## Why

SPEC §14 の Phase 1 受け入れ条件2は、既知の BOLA（オブジェクトレベル認可欠如、IDOR）を持つ検証用アプリで `vulnerable` を証拠付きで検出し、健全版で `not_vulnerable` と判定することを求めている。Check 契約（#4）、正規化モデル（#6）、静的解析の拡張点（#8）、認証コンテキストと既知 ID ヒント（#9）、動的検証の基盤（#11）はそろう一方で、BOLA を見つけて確かめるクラス固有のロジックがまだ無い。そのため、静的ルールから dry-run 計画、差分オラクルによる判定までを1つの Check として追加する。

## What Changes

- 脆弱性クラス `bola` の Check を追加し、起動時に組み込み Check としてレジストリへ登録する。Destructive は `false` とし、送信は GET・HEAD のみ、本文は付けない。
- 静的解析ルールを提供する（#8 のルール提供型 Check の拡張点を使う）。検出対象は、パスパラメータ由来の値が DB 取得に渡るのに、同じハンドラ内に所有者・テナントの一致チェックが無い地点とする。所有者チェックは、コードでの比較、クエリ条件、ORM のフィルタ条件の3形式を認識する。対象は次の組み合わせ。
  - Go: net/http・echo と database/sql・GORM
  - Express（JavaScript/TypeScript）: pg・mysql2・Sequelize
  - FastAPI・Flask: SQLAlchemy・DB-API
- ルールテストを追加する。#7 の5言語10変種に対して、`manifest.yaml` の期待所見（クラス単位）と一致すること（vulnerable で検出、fixed で非検出）を確かめる。#7 に無いライブラリ（mysql2・Sequelize・SQLAlchemy ORM）は、本 change で小さな fixture を用意する。
- Propose: 静的解析が付与した `bola` の DataFlow のうち、入力元が「正規化モデル上のオブジェクト ID パラメータ」であるパスパラメータのものから候補を作る。候補には、SourceRef（DB 取得位置）と、ルール・パラメータ・オブジェクト種別を説明する Rationale を付ける。
- Plan: 対象オブジェクト種別の既知 ID ヒントを持つ非匿名の認証コンテキストが2つ以上あるときだけ計画する。足りなければ、不足しているオブジェクト種別名を含む理由で計画不能を返す。被害者ごとに、本人によるベースライン（B→B）、他主体からの要求（A→B）、匿名での要求（anonymous→B）を決定的な順で計画する。
- Verify: 計画どおりに送信する。ベースラインが失敗した被害者については残りの要求を打ち切る。差分オラクルで判定する。
  - 非所有主体が 2xx でベースラインと同等のオブジェクトを得た場合は `vulnerable`
  - 全員が 401・403・404 で、ベースラインが成功している場合は `not_vulnerable`
  - それ以外は `inconclusive`
  - 匿名でも取得でき、認証が必須でないエンドポイントは、公開リソースの可能性があるので `inconclusive` とする
- 統合テストを追加する。#7 の実行可能な3言語で、vulnerable は `vulnerable`、fixed は `not_vulnerable`（admin を含む全主体の組み合わせで）になることを確かめる。

## Capabilities

### New Capabilities
- `bola-check`: 次を扱う。
  - BOLA Check の性質と登録
  - 静的ルールの検出範囲と所有者チェックの認識
  - 検証用ターゲットでの静的検出の正解一致
  - 候補提案の条件と内容
  - 計画の前提条件と計画不能の理由
  - 計画リクエストの構成
  - 送信順序と打ち切り
  - 応答の同等性
  - 差分オラクルによる判定と判定根拠
  - 検証用ターゲットでの動的判定

### Modified Capabilities
（なし。`check-plugin-framework`・`static-hotspot-analysis`・`api-normalization`・`auth-contexts`・`dynamic-verification` は他 change が所有するため、それらが公開するインタフェースを使うだけにとどめる）

## Impact

- 新規コード:
  - `internal/checks/bola`: Check 本体、Propose、Plan、Verify、判定表、`embed` した Semgrep ルール `rules/*.yaml`、ルールテスト用の小さな fixture `testdata/`
  - `internal/checks/builtin` の `All()` に BOLA Check を追記する
- API・DB: 変更なし。候補・計画・所見は #8・#10・#11 の既存の保存先と API を通じて扱われる。
- 依存する change:
  - #4: Check 契約、実行器、`NotPlannableError`、`NewRequest`、契約テストキット `checktest`
  - #6: `ObjectType`（種別名、ID パラメータ、ID 項目、所有者・テナント項目）と認可要件の状態
  - #8: `RuleProvider`、ルール検証、`statictest`、DataFlow
  - #9: 既知 ID ヒントと名前順の認証コンテキスト情報
  - #11: 差分オラクルの基盤と送信チェーン
  - #7: fixture、`manifest.yaml`、Compose 定義（テストでのみ使う）
- テスト時の外部依存: Semgrep CLI（#8 と同じ固定版）、統合テストでは Docker Compose（#7 の loopback 構成）。
- 後続への影響: #10 の dry-run 表示と計画ハッシュ、#14 のレポートには、本 Check の候補・計画・判定根拠がそのまま流れる。#16 の E2E は、本 Check が各言語の vulnerable と fixed を判別できることを前提にする。
