# Tasks

## 1. パッケージ骨格と登録

- [x] 1.1 `internal/checks/bola` に Check 本体（`Class()` は `bola`、`Destructive()` は `false`、Propose・Plan・Verify は未実装のスタブ）を作り、`internal/checks/builtin.All()` に追記する（design D1）。検証: `go test ./internal/checks/builtin -run TestBuiltinIncludesBOLA` で、レジストリ一覧に `bola` があり Destructive が `false` であることを確認する。`go test ./cmd/server -run TestStartupRegistry` が通ることも確認する
- [x] 1.2 import の向き（`bola` → `checks`・`model`・`static`・`verify/oracle`。逆向きと循環は禁止）を検査するテストを追加する。検証: `go test ./internal/checks/bola -run TestImportDirection` が成功する。このテストは `go list -deps` の結果に、`internal/checks/bola` から `internal/checks/builtin`・`internal/transport` への依存が無いことを確認する

## 2. 静的ルール

- [x] 2.1 ルールテスト用の自前 fixture を `internal/checks/bola/testdata/rules/<lang>-<lib>/{positive,negative}/` に作る（design D3）。範囲は次のとおり。検証: `go test ./internal/checks/bola -run TestFixturesSyntax` が成功する（Go は `go/parser`、Python は `python3 -m py_compile`、JS/TS は `statictest.Run` で解析エラーが0件であること）
  - mysql2・Sequelize・SQLAlchemy ORM の正例と負例
  - spec の境界例: JOIN 条件、応答キー、クエリパラメータ、`Depends`、比較・クエリ条件・ORM フィルタの各形式
- [x] 2.2 `rules/bola-go.yaml`・`bola-js.yaml`・`bola-python.yaml` を作成し、`embed` して `StaticRules()` で返す（design D2）。ルールは taint モードで、パスパラメータを source、DB 取得呼び出しの全体を sink、所有者チェックの3形式を `pattern-not-inside` で除外する形にする。所有者・テナント名は1つの `metavariable-regex` で照合する。メタデータは `whiteknight.class: bola`・`sink_kind: db_fetch` とする。検証: `go test ./internal/checks/bola -run TestRulesValidate` が成功する。このテストは #8 の起動時ルール検証と `statictest.ValidateWithSemgrep` の両方に合格し、すべてのルールのクラスタグが `bola` であることを確認する
- [x] 2.3 自前 fixture に対するルールテストを実装する。表で「fixture → 期待されるシンク位置の集合」を持ち、spec「静的ルールの検出範囲」の全シナリオに対応させる。検証: `WK_REQUIRE_SEMGREP=1 go test ./internal/checks/bola -run TestRuleFixtures` が成功する。正例ではシンク行（取得呼び出しの開始行）と入力元の種別 `path` が一致し、負例では `bola` の DataFlow が0件であることを確認する
- [x] 2.4 #7 の `manifest.yaml` を読むテスト用ローダ（`version: 1` だけ受け付ける）と、10変種の照合テストを実装する。検証: `WK_REQUIRE_SEMGREP=1 go test ./internal/checks/bola -run TestRulesMatchTargetManifest` が成功する。照合はルール ID を使わず、次を確認する
  - vulnerable では `bola` のシンク位置の集合が manifest の `bola` シンクと一致する
  - fixed では0件である
  - 不一致のときは変種・ファイル・行がテスト出力に表示される

## 3. Propose

- [x] 3.1 Propose を実装する（design D4）。`(endpointID, param)` から種別への索引、DataFlow の絞り込み、同一地点のまとめ、ルール ID の昇順列挙、固定テンプレートの Rationale、暫定重大度 `high`、discriminator の設定を含める。検証: `go test ./internal/checks/bola -run TestPropose` が成功する。spec「候補の提案」の4シナリオを表駆動で確認し、同じモデルで2回実行したときに結果が一致することも確認する
- [x] 3.2 正規化から候補までを通すテストを実装する。#7 の10変種で `normalize`（#6）→ `static.Analyze`（#8）→ `checks.RunPropose` を実行する。検証: `WK_REQUIRE_SEMGREP=1 go test ./internal/checks/bola -run TestProposeOnTargets` が成功する。次を確認する
  - vulnerable: `GET /orders/{id}`・discriminator `id`・SourceRef が manifest のシンクと一致する候補がちょうど1件ある
  - fixed: `bola` 候補が0件である
  - `GET /products/search` の `bola` 候補は無い

## 4. Plan

- [x] 4.1 計画の純関数 `buildPlan` と、計画不能の理由の書式を実装する（design D5）。メソッドの確認、種別の解決、適格コンテキスト（名前の昇順、上限5件）、共有されていない被害者 ID の選択、URL の組み立て（エスケープ、他のパスパラメータ、必須のクエリとヘッダ）、資格情報ヘッダ名の除外、Note の書式を含める。検証: `go test ./internal/checks/bola -run 'TestPlanLayout|TestPlanNotPlannable|TestPlanEscaping|TestPlanSharedIDs|TestPlanEligibleCap'` が成功する。次を確認する
  - 3主体で12件がこの順に並ぶ
  - 計画不能の5種の理由に、種別名・主体名・メソッド・パラメータ名・位置が含まれる
  - `a/b` が `a%2Fb` になる
  - 7主体のうち先頭5つだけが使われる
- [x] 4.2 Plan から `buildPlan` を呼び、計画不能のときは `NotPlannableError` を返すようにする。検証: `go test ./internal/checks/bola -run TestPlanThroughFramework` が成功する。次を確認する
  - `checks.RunPlan` の妥当性検証を通る（資格情報ヘッダ、`Cookie`、本文、`{{auth:` を含まない）
  - 同じ内容の別インスタンスの対象環境で5回実行したとき、`CanonicalPlan` の出力がバイト単位で一致する
  - 計画不能が `errors.As` で判別できる

## 5. 判定と Verify

- [x] 5.1 同等性と分類の純関数（`baselineValid`・`equivalent`・`classify`）を実装する。一般的な比較には #11 の差分オラクルの部品を使う（design D7）。検証: `go test ./internal/checks/bola -run 'TestEquivalence|TestClassify'` が成功する。次を確認する
  - spec「応答の同等性」の6シナリオ
  - HEAD は同等としない
  - `2001` と `"2001"` は等しい
  - 3xx と送信エラーは「不明」に分類される
- [x] 5.2 判定表（被害者ごとの判定と集約）と判定根拠の書式を実装する（design D7・D8）。検証: `go test ./internal/checks/bola -run 'TestDecide|TestReasoning'` が成功する。次を確認する
  - spec「差分オラクルによる判定」の8シナリオ
  - 判定根拠に、露出した組・ステータス・規則名が含まれる
  - 応答本文中のトークン様文字列と、資格情報の値が判定根拠に含まれない
- [x] 5.3 Verify を実装する（design D6）。`buildPlan` を再実行し、順に送信する。ベースラインが無効な被害者については残りを飛ばし、キャンセルされたら `inconclusive` にする。送信エラーは「不明」として扱い、処理を続ける。検証: `go test -race ./internal/checks/bola -run 'TestVerifySkipsAfterBaselineFailure|TestVerifyCancel|TestVerifySendErrors'` が成功する。これらは `checks.RunVerify` と台本付きのフェイク下位 Sender で実行し、次を確認する
  - `userB` のベースラインが 404 のとき、その被害者の3件が未送信で、他の被害者は送信される
  - 2件目の送信の後にキャンセルすると、送信は2件で判定が `inconclusive` になる
- [x] 5.4 契約テストキットで検査する。検証: `go test -race ./internal/checks/bola -run TestContractKit` が成功し、次のシナリオすべてで期待判定と一致する。キットが自動生成する全送信エラーのシナリオで `vulnerable` にならないことと、計画外送信が0件であることも確認する
  - vulnerable 相当 → `vulnerable`
  - fixed 相当 → `not_vulnerable`
  - ベースライン失敗 → `inconclusive`
  - 公開リソース（`none`） → `inconclusive`
  - 匿名で露出（`required`） → `vulnerable`
  - HEAD エンドポイント → `inconclusive`
  - 302 → `inconclusive`

## 6. 実ターゲット統合テスト

- [x] 6.1 統合テスト `TestBOLAAgainstTargets` を、ビルドタグ `targets` 付きで実装する（design D9）。テストは次の手順で進める。検証: `docker compose -f testdata/targets/compose.yaml -f testdata/targets/compose.loopback.yaml up -d --build --wait` の後に `WK_REQUIRE_SEMGREP=1 go test -tags targets ./internal/checks/bola -run TestBOLAAgainstTargets` が成功する。go-echo・node-express・python-fastapi の各変種について、次を確認する
  1. testcontainers の PostgreSQL 上に、#1 でプロジェクトを作る（allowlist `127.0.0.1`、`allowed_internal_cidrs: ["127.0.0.1/32"]`）。
  2. #9 で、manifest のユーザーを `bearer` と `order` ヒントで登録する。
  3. 3.2 と同じ方法で候補を得る。
  4. 計画する。base URL は `http://127.0.0.1:<loopback_port>` とする。
  5. `checks.RunVerify` を実行する。下位 Sender は「#9 ハーネス → #3 `Gate.ForProject`」とする。
  - vulnerable: `vulnerable`、交信12件、判定根拠に6組の露出がある
  - fixed: `not_vulnerable`、`admin` による他人の注文の要求がすべて 404 である
- [x] 6.2 同じ統合テストで、送信の安全性を確認する検査を追加する。検証: `TestBOLAAgainstTargets` の中で、プロジェクトの監査を照会して次を確認する。最後に `docker compose ... down -v` で後片付けする
  - `http_exchange` がすべて GET で、宛先が `127.0.0.1:<loopback_port>` である
  - `scope_decision` がすべて許可である
  - 記録された要求に資格情報の平文が含まれない（マスク済み）
- [ ] 6.3 CI ワークフローにジョブを追加する。`internal/checks/bola/**`・`testdata/targets/**` が変わったときに、Semgrep を導入し、#7 の Compose（loopback）を起動して、2.3・2.4・3.2・6.1 を実行する。検証: このジョブを含む PR で GitHub Actions が成功する。ジョブのログで `TestRulesMatchTargetManifest` と `TestBOLAAgainstTargets` が実行され（skip でない）、成功していることを確認する

## 7. 仕上げ

- [x] 7.1 静的検査と全体テストを実行する。検証: 次がいずれもエラーなく完了する
  - `golangci-lint run ./internal/checks/...`（#3 の net/http 直叩き禁止を含む）
  - `go vet ./internal/checks/...`
  - `go test -race ./internal/checks/...`
  - `go test ./internal/checks/bola -run TestImportDirection`
- [x] 7.2 OpenSpec の整合を確認する。検証: `openspec validate "add-bola-check" --strict` が成功し、spec の各シナリオに対応するテスト名が tasks 1〜6 のいずれかにあることを目視で照合する
