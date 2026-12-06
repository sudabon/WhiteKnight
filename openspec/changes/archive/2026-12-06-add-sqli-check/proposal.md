# Proposal

## Why

SPEC §14 の Phase 1 受け入れ条件2は「既知の SQLi を持つ検証用アプリで Vulnerable を証拠付き検出、健全版で NotVulnerable」を求めるが、`injection_sqli` クラスの Check はまだ存在しない。Check 契約（#4）、正規化（#6）、静的解析のルール提供 IF（#8）、動的検証基盤（#11）がそろう段階で、承認済み・allowlist 内・非破壊の範囲に限定した SQLi Check を追加し、MVP の 2 クラス目を成立させる必要がある。

## What Changes

- クラス `injection_sqli`、`Destructive=false` の Check を追加し、組み込み Check 一覧に登録する。
- 静的解析ルールを提供する（#8 のルール提供 IF を実装）。対象は、リクエスト由来の値がプレースホルダを使わずに SQL 文字列へ組み込まれ、DB 実行 API に到達する地点とし、次の組み合わせを扱う。
  - Go: database/sql の Query/Exec 系、GORM の Raw/Exec/Where 等への、文字列連結・書式化関数で組み立てた SQL
  - Node: pg・mysql2 の query/execute、Sequelize の query への、テンプレートリテラル・連結で組み立てた SQL
  - Python: DB-API の execute への f-string・`%` 演算子・format で組み立てた SQL、SQLAlchemy の text() への同様の SQL
- ルールテストを追加する。#7 の fixture と正解マニフェストを正解とし、vulnerable で検出・fixed で非検出をクラス単位で確認する。
- Propose: 静的解析の DataFlow を正規化モデルのエンドポイントとパラメータへ対応付け、パラメータ単位の候補（SourceRef・Rationale 付き）を作る。入力元を特定できない DataFlow は、エンドポイントの注入可能なパラメータごとの候補に展開する。
- Plan: ベースライン、文字列/数値文脈の真偽条件の対、上限付きの時間差（遅延上限・反復回数は設定値、PostgreSQL/MySQL 方言）を、反復分も含めてすべて事前に計画へ含める。送信内容は Check に内蔵した固定の雛形からのみ生成する。
- ペイロード安全規則: データ変更・スキーマ変更・複文（`;`）・データ抽出・コメントによる後続句の打ち切り・ファイル/OS 操作に当たる構文を計画に含めない。計画全体を送信前に検証し、違反があれば計画不能とする。全雛形を網羅するペイロード検証テストを置く。
- Verify: 真偽オラクル（真条件≒ベースライン、偽条件が一貫して異なる、反復で再現）と、時間差オラクル（反復計測でベースラインの揺らぎを超える遅延が一貫して観測される）で判定する。時間差の送信は再試行を無効にし、流量待ちを除いた計測時間を使う。証拠がそろわなければ `inconclusive` とする。
- #7 の実行可能 3 言語の vulnerable で `vulnerable`、fixed で `not_vulnerable` となる統合テストを追加する。
- sqlmap への委譲、エラーベース・UNION 系の手法、マーカー反射は Phase 2 とし、本 change には含めない。

## Capabilities

### New Capabilities
- `sqli-check`: `injection_sqli` クラスの Check。静的ルール（言語・ライブラリ別の SQL 組み立てシンク）、候補提案（DataFlow とパラメータの対応付け）、検証計画（ベースライン・真偽対・上限付き時間差の事前確定）、ペイロード安全規則、真偽・時間差オラクルによる判定と証拠、検証用アプリでの期待判定。

### Modified Capabilities
（なし。`check-plugin-framework`・`static-hotspot-analysis`・`dynamic-verification`・`scope-gate` などは他 change が所有するため、公開インタフェースを利用するだけにとどめる）

## Impact

- 新規コード: `internal/checks/sqli`（Check 本体、ペイロード雛形、計画生成、ペイロード検証器、判定ロジック）、`internal/checks/sqli/rules/*.yaml`（embed する Semgrep ルール）、ルールテスト・契約テスト・統合テスト。`internal/checks/builtin` の `All` に本 Check を追記する（`All` は SQLi 設定を受け取り構築エラーを返す形に変わり、`cmd/server` の起動処理がレジストリ構築前に SQLi 設定を読み込んで渡す）。
- 設定: 時間差の遅延秒数・反復回数・真偽の反復回数、方言の扱いを、#1 の設定機構に論理キーとして追加する（既定値あり、遅延上限は 10 秒以下に制限）。
- API・DB: 追加なし（候補・計画・承認・所見の保存と API は #8・#10・#11 が担う）。
- 依存する change: #4（Check 契約・実行器・契約テストキット）、#6（エンドポイントとパラメータ・例示値）、#7（fixture・マニフェスト・検証用アプリ）、#8（`RuleProvider`・DataFlow・ルールテスト用ヘルパー）、#11（動的検証の実行とオラクル基盤）、#3（再試行無効化と計測時間の取得。いずれも #11 の送信チェーン経由で使い、本 Check は `internal/transport` を import しない）。
- 安全性: 送信は承認済み計画と一致するものに限られ（#4・#11）、宛先は allowlist で強制される（#3）。本 Check は参照系の条件式と上限付き遅延だけを送る。
