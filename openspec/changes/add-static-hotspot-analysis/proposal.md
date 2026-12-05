# Proposal

## Why

WhiteKnight の白箱診断は「ソースのどこが疑わしいか（file:line）」を根拠に候補を提示し、人が承認する流れを前提とする（SPEC §1, §7.2）。ところが現状は、OpenAPI を正規化するまでで止まっており、ソースコードのどのハンドラがどの API に対応するかも分からず、調査開始 API（`POST /projects/{id}/investigate`）も存在しない。そのため、BOLA・SQLi のチェック（#12, #13）も承認フロー（#10）も動かせない。この change では、静的ホットスポット抽出と調査パイプラインを用意し、プロジェクトを `created` から `awaiting_approval` まで進められるようにする。

## What Changes

- Semgrep をサブプロセスとして安全に実行するアダプタを追加する。使うのは同梱・登録済みのローカルルールだけで、レジストリ取得・メトリクス送信・バージョン確認は行わない。時間・メモリ・出力サイズに上限を設ける。展開済みソースのステージングコピーだけを対象にし、ソース内のコードやスクリプトは実行しない。起動引数と結果は `audit-trail` に `tool_invocation` として記録する。
- 解析対象を選ぶ規則を定める。対応拡張子だけを対象にし、依存ライブラリ・ビルド成果物・テスト・VCS メタデータは既定で除外する。ソース内の無視設定ファイルでは解析対象が変わらないようにする。
- Go（net/http・echo）、Express（JavaScript/TypeScript）、FastAPI、Flask のルート定義を抽出する。`:id`・`{id}`・`<int:id>` などのパス表記を正規化して OpenAPI のエンドポイントに対応付け、`Endpoint.Handler`（file:line）を設定する。対応付けられないルートやエンドポイント、未対応の記法は警告として保存する。
- クラス別ルールの検出結果（テイント結果を含む）を DataFlow（入力パラメータ → シンク、クラスタグ、所属エンドポイント）として正規化モデルに付与する。
- Check がクラス別 Semgrep ルールを提供できる任意の拡張点（ルール提供型 Check）を定義する。起動時にルールを検証し（クラスタグの一致、ID の一意性、リモート参照の禁止）、すべてのルールを1回の解析にまとめて実行する。
- `POST /projects/{id}/investigate` を追加する。`created` のときだけ受け付けて 202 を返し、非同期で処理する。処理は 正規化（#6）→ 静的解析 → 登録済み全 Check の Propose → 候補の検証・重複統合・保存 → 後段ステップ（#10 の計画生成を登録する拡張点）→ `awaiting_approval` の順に進む。失敗したときは理由付きで `failed` にし、cancel されたら処理を止める。調査中は診断対象へ能動送信しない。

## Capabilities

### New Capabilities
- `static-hotspot-analysis`: Semgrep の安全な実行と監査、解析対象の選定、ルート抽出とエンドポイント対応付け（Handler 設定・警告保存）、DataFlow の付与、ルール提供型 Check の拡張点、解析結果の決定性。
- `investigation-pipeline`: 調査開始 API、正規化から Propose・候補保存・後段ステップを経て `awaiting_approval` へ至る処理順序、正規化モデルの保存、候補の検証と重複統合、失敗・キャンセル時の扱い、調査中に能動送信しないこと。

### Modified Capabilities
（なし。`project-lifecycle`・`audit-trail`・`check-plugin-framework`・`api-normalization` は他 change が所有するため、それらが公開するインタフェースを利用するだけにとどめる）

## Impact

- 新規コード:
  - `internal/tools/semgrep`: Semgrep の実行アダプタ。
  - `internal/static`: 解析対象の選定、ルート抽出、パス正規化と照合、Handler 解決、DataFlow 生成、ルール集約。同梱ルートルールは `internal/static/rules/`。
  - `internal/investigation`: パイプライン本体と後段ステップの登録 IF。
  - echo ハンドラ（`POST /projects/{id}/investigate`）。
- DB: マイグレーションを追加する（正規化モデル、抽出ルート、解析警告、静的解析実行記録、候補）。
- API: `POST /projects/{id}/investigate`（SPEC §11 に記載済み）。参照系 API は追加しない。
- 依存:
  - #1: 状態遷移、非同期ジョブ、失敗理由の保持、cancel 通知。
  - #2: 展開済みソースのパスと OpenAPI 原本。
  - #3: `audit-trail` への `tool_invocation` 記録。
  - #4: Check レジストリと Candidate 型。
  - #6: CanonicalModel と正規化処理。
  - #7: 各言語 fixture（結合テストで使用）。
- 外部ツール: Semgrep CLI（バージョン固定）。固定版の定義ファイル `build/semgrep/requirements.txt` は本 change が作る。CI とエンジンの実行イメージ（#16）は、このファイルから導入する。
- 後続への提供:
  - #10: 後段ステップの登録 IF と保存済み候補。
  - #12・#13: ルール提供型 Check の IF と DataFlow・Handler。
  - #14: 保存済み正規化モデルと解析警告の読み出し IF。
