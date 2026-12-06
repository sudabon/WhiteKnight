# Tasks

## 1. エンジン側の静的配信（Go）

- [x] 1.1 #1 の設定機構に任意の `WK_WEB_DIR` を追加する。指定時は起動時に `os.OpenRoot` で開き、`index.html` を読めなければ起動エラーとする。検証: `go test ./internal/config -run 'TestWebDirConfig'` で、未指定は無効扱い、存在しないディレクトリと `index.html` のないディレクトリは変数名を含む起動エラーになることを確認する
- [x] 1.2 `internal/webui` に `Handler` を実装する（design D2）。`/api/` で始まるパスと `/healthz` は 404 を返す。それ以外は `path.Clean` で正規化して `os.Root` 経由でファイルを返し、ファイルがない場合とディレクトリの場合は `index.html` を返す。検証: `go test ./internal/webui -run 'TestHandler'`（httptest と一時ディレクトリ）で次を確認する
  - `/projects/x/candidates` が `index.html` を返す
  - `/assets/app-abc.js` がそのファイルを返す
  - `/../go.mod`、`/%2e%2e/go.mod`、ルート外を指すシンボリックリンクがルート外の内容を返さない
  - `/api/v2/x` が `index.html` を返さない
- [x] 1.3 design D3 のセキュリティヘッダと `Cache-Control` の出し分けを `Handler` に実装する。検証: `go test ./internal/webui -run 'TestSecurityHeaders'` で、`index.html` の応答の CSP が `script-src 'self'` だけで `'unsafe-inline'`・`'unsafe-eval'` を含まず、`connect-src 'self'` と `frame-ancestors 'none'` を含むことを確認する。あわせて、`X-Content-Type-Options: nosniff`・`Referrer-Policy: no-referrer`・`X-Frame-Options: DENY`・`Cache-Control: no-store` が付き、`/assets/` 配下が `immutable` であることを確認する
- [x] 1.4 `cmd/server` の組み立て部で、`WK_WEB_DIR` 指定時に限り、`/api/v1` グループの後に `GET /*`・`HEAD /*` を登録する。検証: `go test ./cmd/server -run 'TestServeWebConsole'` で次を確認する
  - 指定時: 未認証の `GET /api/v1/unknown-resource` が 401 の JSON（`index.html` ではない）、`GET /healthz` が 200、`GET /` が `index.html`
  - `Origin: https://evil.example.org` 付きの要求の応答に `Access-Control-Allow-Origin` がない
  - 未指定時: `GET /` が 404

## 2. web プロジェクトの基盤

- [x] 2.1 `web/` に、Vite・React・TypeScript（strict）・Tailwind CSS v4・shadcn/ui の雛形を作る。`.nvmrc`・`package-lock.json` を置き、`web/dist` を `.gitignore` に入れる。dev サーバのプロキシ（`/api`・`/healthz` → `127.0.0.1:8080`）を設定し、インラインスクリプトを出さないビルド設定にする。検証: `cd web && npm ci && npm run build` が成功し、`grep -L '<script>' web/dist/index.html` が `index.html` を出力する（インラインスクリプトなし）ことを確認する。また、`grep -rE 'https?://' web/dist/index.html` が外部 URL を出力しないことを確認する
- [x] 2.2 ESLint を設定する（design D10 の禁止規則、`approval.ts` の import 制限、`lib/download.ts` だけの `a` 要素の例外）。`npm run lint` と `npm run typecheck` を定義する。検証: `npm run lint` と `npm run typecheck` が成功する。加えて、`src/__lint_fixtures__/` に置いた違反例（`dangerouslySetInnerHTML`、`innerHTML` 代入、`<a href={url}>`、`eval`）が、`npx eslint src/__lint_fixtures__ --max-warnings=0` でそれぞれエラーになることを確認する（違反例は lint 対象の既定設定から除外する）
- [x] 2.3 Vitest（jsdom）・Testing Library・MSW と、Playwright（Chromium、`vite preview` を起動）を設定する。`npm run test` と `npm run e2e` を定義する。検証: 雛形のスモークテスト 1 件ずつが、`npm run test` と `npm run e2e` で成功する
- [x] 2.4 `Makefile` に `web-build`・`web-test`・`web-e2e` を追加し、`.github/workflows/ci.yml` に web ジョブを追加する（`npm ci`・lint・typecheck・Vitest・ビルド・Playwright・`npm audit --omit=dev --audit-level=high`）。検証: `make web-build web-test web-e2e` がローカルで成功し、`actionlint .github/workflows/ci.yml` がエラーを出さないことを確認する
- [x] 2.5 依存に Markdown・HTML のレンダラと外部送信の SDK がないことを確かめるテストを追加する。検証: `npm run test -- deps.test.ts` で、`package.json` の `dependencies` に `marked`・`markdown-it`・`react-markdown`・`dompurify`・`html-react-parser` と、分析・エラー収集の SDK が含まれないことを確認する

## 3. API クライアントと認証

- [x] 3.1 `src/api/types.ts` に、design A7 の前提で各 API の型を定義する。`src/api/__fixtures__/` に、各 API の代表的な応答を置く。対象は、プロジェクト・一覧・候補（`warnings`・`object_types`・プレースホルダ付き dry-run・承認不可・`invalidated` を含む）・承認応答・所見一覧と詳細・監査・LLM 使用量・認証コンテキスト・レポート生成である。検証: `npm run typecheck` が成功し、`npm run test -- fixtures.test.ts` で全フィクスチャが型の実行時ガード（`isProject` など）を通ることを確認する
- [x] 3.2 `apiFetch` と `ApiError` を実装する（design D5）。エラー形式の解釈、エラー形式でない本文を捨てて `http_<status>` にする処理、`credentials: 'omit'` を含む。検証: `npm run test -- client.test.ts`（MSW）で次を確認する
  - 422 の `details` が保持される
  - HTML 本文の 502 が `code` `http_502` になり、本文を保持しない
  - 要求に `Authorization` が付き、Cookie が送られない
- [x] 3.3 `tokenStore`・ログイン画面・`RequireAuth` を実装する（design D4）。401 で、トークンを破棄し、キャッシュを消し、`/login?reason=expired` へ移る。ログアウトも実装する。検証: `npm run test -- auth.test.tsx` で、spec「オペレータトークンによるログイン」の 4 シナリオを確認する。あわせて、ログイン後の `document.cookie`・localStorage・URL にトークンが含まれないことと、再マウント（再読み込み相当）でログイン状態が保たれることを確認する
- [x] 3.4 共通の `ErrorPanel` と、フォーム用の `details` 対応付けを実装する。409 `invalid_state` ではプロジェクトを再取得する。検証: `npm run test -- errors.test.tsx` で、spec「API 呼び出しとエラー表示の共通規約」の 3 シナリオ（状態の不一致、二重送信の防止、HTML のエラー本文）を確認する

## 4. プロジェクトと状態

- [x] 4.1 `src/domain/stateActions.ts` に、状態×操作の表（spec「状態に応じた操作の有効化」）を実装する。検証: `npm run test -- stateActions.test.ts` で、8 状態 × 10 操作の全組み合わせが spec の表と一致することを、表駆動で確認する。あわせて、検証の開始が「`awaiting_approval` かつ承認済み 1 件以上」のときだけ有効であることを確認する
- [x] 4.2 プロジェクト一覧画面を実装する（状態での絞り込み、`next_cursor` による続きの読み込み）。検証: `npm run test -- ProjectList.test.tsx` で、spec「プロジェクト一覧」の 2 シナリオを確認する
- [x] 4.3 プロジェクト作成フォームと multipart の組み立てを実装する（design D6、確認ダイアログを含む）。検証: `npm run test -- CreateProject.test.tsx` で、spec「プロジェクトの作成」の 4 シナリオを確認する。あわせて、`metadata` パートにファイル名がないこと（MSW で受信した multipart を解析）、任意項目のキーが省かれること、`allowed_api_domains[1]` の `details` が 2 行目に表示されることを確認する
- [x] 4.4 プロジェクト詳細画面（設定・状態・失敗理由・遷移履歴）と、ポーリング（design D7）を実装する。検証: `npm run test -- ProjectDetail.test.tsx`（偽タイマー）で次を確認する
  - `investigating` の間は 2 秒ごとに `GET /projects/{id}` が送られる
  - `awaiting_approval` に変わると反映され、以後は取得が止まる
  - `failed` の `failure` が表示される
  - 404 で見つからない旨が表示される
- [x] 4.5 取り消しの確認ダイアログと、調査の開始を実装する。検証: `npm run test -- ProjectActions.test.tsx` で、spec「プロジェクトの取り消し」の 2 シナリオと「調査の開始と進捗」の 2 シナリオを確認する

## 5. 認証コンテキスト

- [x] 5.1 認証コンテキストの一覧と登録フォーム（種別ごとの入力欄、非制御の `secret` 入力と完了時の消去、design D9）と削除を実装する。検証: `npm run test -- AuthContexts.test.tsx` で、spec「認証コンテキストの登録と削除」の 3 シナリオを確認する。あわせて、`secret` の値が React の状態・クエリキャッシュ・sessionStorage・localStorage・`console.*` の呼び出しのいずれにも現れないこと（`console` をスパイ）を確認する
- [x] 5.2 ID ヒントの入力欄を実装する。`object_types` があれば種別のセレクトと提示、`created` では自由入力と形式の説明にする。検証: `npm run test -- KnownObjectIds.test.tsx` で、spec「ID ヒント入力時のオブジェクト種別の提示」の 2 シナリオを確認する。あわせて、`created` で候補 API が呼ばれないことを確認する
- [x] 5.3 `awaiting_approval` での予告ダイアログと、変更後の `invalidated` の差分表示を実装する。検証: `npm run test -- AuthContextReplanNotice.test.tsx` で、spec「承認待ちでの認証コンテキスト変更の予告」の 2 シナリオを確認する。あわせて、`created` ではダイアログが出ないことを確認する

## 6. 候補と承認

- [x] 6.1 候補一覧と dry-run の表示（`BodyView`、プレースホルダの区別、承認不可の理由、承認状態、絞り込み）を実装する。検証: `npm run test -- Candidates.test.tsx` で、spec「候補と dry-run の表示」の 3 シナリオを確認する。あわせて、`base64` 本文が復号されずに表示され、`requests` の全要素が順序どおりに表示されることを確認する
- [x] 6.2 調査警告とオブジェクト種別の表示を実装する。検証: `npm run test -- Warnings.test.tsx` で、spec「調査警告とオブジェクト種別の表示」のシナリオと、警告 0 件の表示を確認する
- [x] 6.3 `src/domain/approval.ts`（design D8 の 3 関数）を実装する。検証: `npm run test -- approval.test.ts` で次を確認する
  - `buildCandidateApproval` が全要素に `plan_hash` を付け、破壊的候補で例外を投げる
  - `buildDestructiveApproval` が候補 1 件だけの本文を返す
  - `src/` 配下で `confirm_destructive` の文字列が `approval.ts` 以外に現れない（ソースを走査）
- [x] 6.4 クラス単位の承認（直前の再取得とハッシュ比較、`skipped` の表示、応答ハッシュとの比較）を実装する。検証: `npm run test -- ClassApproval.test.tsx` で、spec「クラス単位の承認」の 2 シナリオを確認する
- [x] 6.5 候補単位の承認（複数選択、`approval_rejected` の `details` の候補 ID への対応付け）を実装する。検証: `npm run test -- CandidateApproval.test.tsx` で、spec「候補単位の承認」の 3 シナリオを確認する
- [x] 6.6 `DestructiveApprovalDialog`（確認チェック、全リクエストと 64 文字のハッシュの表示）を実装する。検証: `npm run test -- DestructiveApproval.test.tsx` で、spec「破壊的候補の個別確認」の 3 シナリオを確認する

## 7. 検証と所見

- [x] 7.1 検証開始の確認ダイアログ、409 のコード別表示、`verifying` 中の進捗のポーリングを実装する。検証: `npm run test -- Verify.test.tsx`（偽タイマー）で、spec「検証の開始と進捗」の 2 シナリオを確認する。あわせて、`no_approved_candidates` と `plan_integrity_mismatch` と `invalid_state` で文言が異なることと、`failed` の `audit_unavailable` が表示されることを確認する
- [x] 7.2 所見の一覧（`summary`、判定の絞り込み、LLM 注記の区別）と詳細（証拠交信、`base64`・切り詰め・`detail_error` の表示）を実装する。検証: `npm run test -- Findings.test.tsx` で、spec「所見の一覧と詳細」の 3 シナリオを確認する

## 8. レポート・監査・LLM 使用量

- [x] 8.1 レポートの生成（形式の選択、生成中の表示、`report_in_progress`）と、ダウンロード（design D11 の `saveBlob` と `Content-Disposition` の解釈）を実装する。検証: `npm run test -- Report.test.tsx contentDisposition.test.ts` で、spec「レポートの生成とダウンロード」の 3 シナリオを確認する。あわせて次を確認する
  - `filename*=UTF-8''...` を優先する
  - `../x.html` の区切りを除く
  - Blob の型が `application/octet-stream` である
  - レポートの内容が DOM に挿入されない
- [x] 8.2 監査ログ画面（種別の複数選択、期間の UTC 変換、続きの読み込み、`detail` の整形表示、`detail_error`）を実装する。検証: `npm run test -- Audit.test.tsx time.test.ts` で、spec「監査ログの閲覧」の 2 シナリオを確認する。あわせて、`Asia/Tokyo` の 2026-01-01 09:00 の入力が `2026-01-01T00:00:00Z` で送られることを確認する
- [x] 8.3 LLM 使用量画面を実装する。検証: `npm run test -- LlmUsage.test.tsx` で、spec「LLM 使用量の閲覧」のシナリオを確認する。あわせて、`llm_enabled` false の表示と、工程が 3 つの固定順で並ぶことを確認する

## 9. 安全性の横断テストと E2E

- [x] 9.1 XSS フィクスチャ（`<script>alert(1)</script><img src=x onerror=alert(2)>`、`"><svg onload=alert(1)>`、`javascript:alert(1)`、`https://api.example.com/orders/1`）を全画面の表示対象に流し込むコンポーネントテストを追加する。検証: `npm run test -- xss.test.tsx` で、各画面の描画後の DOM について次を確認する
  - `script`・`svg`・`img`・`iframe` 要素が 0 件である
  - `on` で始まる属性が 0 件である
  - `href`・`src` が外部オリジンを指す要素が 0 件である
  - 元の文字列がテキストとして読める
- [x] 9.2 Playwright の状態付きモック（`e2e/mockServer.ts`、フィクスチャ利用）と、全テスト共通の「同一オリジン以外への要求が 0 件」の検査を実装する。検証: `npm run e2e` で、意図的に外部 URL を読み込むテスト用ページに対して検査が失敗し、通常のページでは成功することを確認する
- [x] 9.3 主要導線の E2E を追加する。導線は、ログイン → 作成 → 調査開始 → `awaiting_approval` → 認証コンテキスト登録（予告ダイアログ）→ クラス承認 → 破壊的候補の個別承認 → 検証開始 → 進捗 → 所見の詳細 → レポート生成と 3 形式のダウンロード → 監査と LLM 使用量の閲覧である。検証: `npm run e2e -- main-flow.spec.ts` が成功する。あわせて次を確認する
  - モックが受信した承認要求の本文が、spec のとおりである（個別承認に `plan_hash`、破壊的候補に `confirm_destructive: true` が 1 件だけ）
  - ダウンロードしたファイルの内容がフィクスチャとバイト一致する
  - 同一オリジン以外への要求が 0 件である
- [x] 9.4 401 の失効と、`secret` の非保持の E2E を追加する。検証: `npm run e2e -- session.spec.ts` で次を確認する
  - 操作中に 401 を返すとログイン画面へ戻り、sessionStorage が空になる
  - 認証コンテキストの登録後、`page.evaluate` で読んだ Cookie・localStorage・sessionStorage・`location.href` と、収集したブラウザのコンソールのログのいずれにも `tok-userA-001` が含まれない
- [x] 9.5 エンジンの配信と組み合わせたスモークテストを追加する。`make web-build` の成果物を `WK_WEB_DIR` に指定して `cmd/server` を起動し、Playwright でログイン画面を開く（API はテスト用 DB を使う #1 の起動手順に従う）。検証: `npm run e2e -- served.spec.ts` で次を確認する
  - `GET /` の CSP ヘッダの下でログイン画面が表示され、ブラウザのコンソールに CSP 違反が 0 件である
  - Radix のダイアログ（取り消し確認）を開閉できる

## 10. 品質ゲート

- [ ] 10.1 最終確認を行う。検証: `make web-test web-e2e`、`go test -race ./internal/webui/... ./cmd/server/...`、`golangci-lint run ./...` がすべて成功し、PR 上で CI の web ジョブと #1 の Go ジョブが緑になることを確認する
