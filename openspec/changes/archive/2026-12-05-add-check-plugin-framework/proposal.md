# Proposal

## Why

SPEC §1-3・§6 は「脆弱性クラスごとに Check プラグインを足す」ことで多様な API 実装に対応する方針を掲げ、§6・§10 は「承認時に見た dry-run がそのまま実行される」ことと「証拠が無ければ脆弱と断定しない」ことを求めている。BOLA（#12）・SQLi（#13）の各 Check、調査パイプライン（#8）、計画・承認（#10）、動的検証（#11）がいずれもこの共通契約に依存するため、Phase 0 の時点で Check 契約・レジストリ・計画と送信の一致判定・契約テストキットを先に確定させる必要がある。

## What Changes

- SPEC §6 の Check 契約（`Class` / `Destructive` / `Propose` / `Plan` / `Verify`）と、関連するデータ型（脆弱性クラス識別子、Candidate、PlannedRequest、Verdict 3値、Evidence・交信記録、TargetEnv）を定義する。
- Propose/Plan/Verify が参照する共有ドメイン型（CanonicalModel の器、SourceLocation、EndpointRef、暫定重大度）を依存の少ない共有パッケージとして定義する（値の生成は #6・#8 が担う）。
- Check レジストリを追加する。同一クラスの重複登録や不正なクラス識別子は起動時エラーとし、一覧（クラス順）と取得を提供する。この change では Check を1件も登録しない（#12・#13 が追加する）。
- 候補の必須項目（SourceRef・Rationale 等）の検証と、決定的な候補ID導出を行う Propose 実行器を追加する。
- 計画リクエストの妥当性検証（同一オリジン、資格情報ヘッダ・予約プレースホルダ列の禁止、件数・本文サイズ上限）、計画不能の明示、決定的な正規形（#10 の計画ハッシュ入力）を提供する Plan 実行器を追加する。
- Verify 実行器を追加する。計画に一致しない送信を下位 Sender に渡さず拒否するガード、実際の交信を記録して Evidence を構成するレコーダ、証拠の無い `vulnerable` を `inconclusive` に降格する規則、パニック隔離とキャンセル時の送信停止を備える。
- Check 実装者向けの契約テストキット（ネットワークに触れない記録用フェイク Sender、決定性・計画一致・証拠規則・期待判定の検証）を提供する。
- Semgrep ルールを提供する任意インタフェースは #8 が定義するため、この change には含めない。

## Capabilities

### New Capabilities
- `check-plugin-framework`: Check プラグイン契約、脆弱性クラス識別子、Candidate/PlannedRequest/Verdict/Evidence の表現と検証規則、Check レジストリ、計画の決定性と正規形、計画一致判定、証拠必須規則、交信記録、実行時の障害隔離、Check 実装者向け契約テストキット。

### Modified Capabilities
（なし）

## Impact

- コード: 新規 `internal/model`（共有ドメイン型）、`internal/checks`（契約・レジストリ・実行器・正規形・ガード・レコーダ）、`internal/checks/checktest`（契約テストキット）。`cmd/server` の起動処理にレジストリ構築を追加し、構築失敗時は起動を中止する。
- API・DB: 変更なし（HTTP API もマイグレーションも追加しない）。
- 依存: Go 標準ライブラリのみ（外部ライブラリ追加なし）。
- 他 change への影響: #6 は `internal/model` の CanonicalModel を生成する。#8 はレジストリ一覧と Propose 実行器を、#10 は Plan 実行器と計画正規形を、#11 は Verify 実行器（計画一致ガード・レコーダ）を、#12・#13 は契約と契約テストキットを利用する。#9 のハーネスは送信リクエストに付与された認証コンテキスト名を読み取り資格情報を付与する。#3 の Sender は本 change の Sender インタフェースを満たす。
