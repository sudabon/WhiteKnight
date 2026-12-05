# Design

## Context

- 動機は proposal.md の Why を参照。振る舞いの契約は specs/web-console が定める。本書は実装方式だけを扱う。
- 本 change は API を追加しない。コンソールは、#1〜#14 が定める次の API を呼ぶだけである。
  - #1: `POST /projects`（`metadata` JSON パート）、`GET /projects`、`GET /projects/{id}`、`POST /projects/{id}/cancel`。エラー形式と 401
  - #2: `source_zip` / `openapi_yaml` のファイルパート、422 の固有コード
  - #3: `GET /projects/{id}/audit`
  - #5: `GET /projects/{id}/llm-usage`
  - #8: `POST /projects/{id}/investigate`
  - #9: `POST|GET /projects/{id}/auth-contexts`、`DELETE /projects/{id}/auth-contexts/{name}`
  - #10: `GET /projects/{id}/candidates`（`warnings`・`object_types` を含む）、`POST /projects/{id}/approvals`
  - #11: `POST /projects/{id}/verify`、`GET /projects/{id}/findings`、`GET /projects/{id}/findings/{finding_id}`
  - #14: `POST /projects/{id}/report`、`GET /projects/{id}/report/{format}`
- 制約:
  - SPEC §5・§13: `/web` に React / TypeScript / TailwindCSS / shadcn を置く。
  - #1: エンジンは単一インスタンスで、既定の待受は `127.0.0.1:8080` である。TLS はリバースプロキシで終端する（#16）。認証は echo の `Pre` ミドルウェアで `/api/v1` 接頭辞に対して評価する。Cookie セッションは採らない（#1 D3）。
  - #1: Go 1.25+（`os.Root` を使える）。設定は環境変数（接頭辞 `WK_`）で与え、不備は起動失敗とする。
  - 通知の仕組み（SSE / WebSocket）は API にないので、状態の追従はポーリングで行う。

本 change が採用する前提は次のとおり。

- **Assumption A1**（計画の前提 1）: オペレータ認証は、静的トークンを `Authorization: Bearer` で送る方式である（#1 A1）。自分のオペレータ ID を返す API はない。そのため、コンソールはログイン中のオペレータ ID を表示しない。承認者は、サーバが記録した値（`approval` の承認者、`transitions` の `actor`）で確かめる。
- **Assumption A2**（計画の前提 2、#1 A3）: 取り消しは `POST /projects/{id}/cancel`、一覧は `GET /projects` を使う。
- **Assumption A3**（計画の前提 3・7）: LLM の工程は `investigating` / `verifying` / `reporting` の 3 つで、`GET /projects/{id}/llm-usage` は常にこの 3 工程を返す。
- **Assumption A4**（計画の前提 4）: BOLA の対象 ID は、オペレータが認証コンテキストごとに既知 ID ヒントとして登録する。オブジェクト種別名の提示には、#10 の `object_types`（オーケストレータ決定 D2）を使う。`created` では候補 API が 409 を返すため、種別名は自由入力になる。
- **Assumption A5**（計画の前提 5）: `login_flow`・クロール・外部ツール連携は Phase 2 である。登録フォームの種別は `bearer` / `cookie` / `apikey` に限る。
- **Assumption A6**（#1 A5）: プロジェクト設定は作成後に変更できない。そのため、作成フォームでだけ設定を入力させ、送信前に確認させる。
- **Assumption A7**: 入れ子の JSON キー名は、定義元の spec が定める次の名前を使う。
  - #10: `approval` の `approved_by`・`approved_at`・`plan_hash`・`via`・`destructive_confirmed`、`warnings` の各要素の `code`・`message`・`source`・`source_ref`・`endpoint_id`、`object_types` の各要素の `kind`・`id_field`・`id_params`（`endpoint_id`・`param`）・`owner_fields`・`tenant_fields`・`confidence`・`hinted_by`
  - #11: 所見の各項目（`candidate_id`・`reason_code`・`reasoning`・`llm_note` など）と、交信の各項目（`seq`・`plan_index`・`auth_ctx`・`audit_exchange_id` など）
  - #3: 監査の `detail` はキー名に依存せず、JSON テキストとして表示する（D10）

  これらの型は `web/src/api/types.ts` と契約フィクスチャの 1 か所に閉じ込める。
- **Assumption A8**: 本文の符号化を示す `body_encoding` の値は、#10 の dry-run・#11 の所見詳細・#3 の監査のいずれも `utf8` / `base64` である。コンソールは `base64` だけを特別に扱い、それ以外の値はテキストとして表示する。
- **Assumption A9**: #16 がコンテナイメージの中で `web/dist` をビルドし、`WK_WEB_DIR` を設定する。コンソールと API は同じオリジンで提供される。

## Goals / Non-Goals

**Goals:**
- 承認ゲートの誤操作を画面の構造で防ぐ。対象は次の 3 つである。
  - 計画ハッシュを確かめない承認
  - 破壊的候補の一括承認
  - 承認無効化の見落とし
- 診断対象由来の文字列でスクリプトが動かないこと、ブラウザが診断対象へ通信しないことを、CSP・lint・テストの 3 段で担保する。
- 状態ごとの操作の可否を 1 つの表（`src/domain/stateActions.ts`）に集約し、画面ごとの判断のばらつきをなくす。
- API はモックしたままで、主要導線（ログイン→作成→調査→承認→検証→所見→レポート）を E2E で回帰検証できるようにする。

**Non-Goals:**
- API の追加・変更。足りない API は報告に挙げ、画面側で代替する。
- 実エンジンとの結合 E2E（#16 が担う）。
- 日本語以外の UI 文言、モバイル向けの最適化、ダークモード。
- 複数オペレータ間のリアルタイム同期。他者の操作は、ポーリングか再取得で反映する。
- アップロードの進捗表示、レポートのコンソール内プレビュー。
- 外部の分析・エラー収集サービスとの連携。

## Decisions

### D1. 技術構成とディレクトリ

```
web/
  package.json, package-lock.json, .nvmrc   Node.js LTS（22 以上）、npm
  vite.config.ts                            dev サーバは /api と /healthz を 127.0.0.1:8080 へプロキシ
  eslint.config.js, tsconfig.json           TypeScript strict
  src/
    api/          client.ts（apiFetch）、types.ts、endpoints/*.ts、__fixtures__/（契約フィクスチャ）
    auth/         tokenStore.ts、LoginPage.tsx、RequireAuth.tsx
    domain/       stateActions.ts（状態×操作の表）、approval.ts（承認要求の組み立て）
    components/   ui/（shadcn の生成物）、TextBlock.tsx、BodyView.tsx、ErrorPanel.tsx
    pages/        projects/、project/{Overview,AuthContexts,Candidates,Findings,Report,Audit,LlmUsage}.tsx
    lib/          download.ts（saveBlob）、contentDisposition.ts、time.ts
  e2e/            Playwright のテストとルートモック
internal/webui/   Go: 静的配信とセキュリティヘッダ
```

- UI は React 19・TypeScript・Vite・Tailwind CSS v4・shadcn/ui（Radix ベースのコンポーネントを `src/components/ui` に取り込む）で作る。
- ルーティングは React Router（ライブラリモード、ブラウザ履歴）を使う。
- サーバ状態の取得・キャッシュ・ポーリング・更新後の再取得には、TanStack Query v5 を使う。
- 代替案:
  - Next.js などの SSR フレームワーク: Node のサーバが増え、同一オリジン配信が複雑になるため採らない。静的 SPA で足りる。
  - 自前の fetch フック: ポーリング・再取得・二重送信防止を作り直すことになるため採らない。
  - pnpm: 追加のツール導入が要るため採らない。npm と lockfile で再現性を確保する。

### D2. エンジンからの静的配信（`internal/webui`）

- `WK_WEB_DIR`（任意）を #1 の設定機構に追加する。
  - 指定されていれば、起動時に `os.OpenRoot` で開く。`index.html` を読めなければ起動を失敗させる。
  - 未指定なら、何も登録しない。
- `cmd/server` の組み立て部で、`/api/v1` グループの登録の後に、echo の `GET /*` と `HEAD /*` を `webui.Handler` へ登録する。
- `webui.Handler` は、要求ごとに次の順で処理する。
  1. パスが `/api/` で始まるか `/healthz` なら、echo の 404 を返す（#1 の JSON エラー形式になる）。
  2. パスを `path.Clean` で正規化し、`os.Root` 経由で開く。`os.Root` は、`..` とシンボリックリンクによるルート外参照を拒否する。
  3. 開けない場合とディレクトリの場合は、`index.html` を返す。
- `/api/v1` の認証は #1 の `Pre` ミドルウェアで先に評価されるので、未認証の `/api/v1/...` は本ハンドラに届かず 401 になる。`/api/v2` のような接頭辞は、1 の規則で 404 になる。
- CORS ミドルウェアは使わない。
- 代替案:
  - `go:embed` で成果物を埋め込む案: Go のビルドとテストに Node のビルドが前提になり、#1 の CI（`go test`）が web なしで回らなくなるため採らない。
  - 別コンテナ（nginx）で配信する案: オリジンが分かれて CORS かプロキシ設定が要り、構成要素も増えるため採らない。
  - コンソールを `/ui/` 接頭辞の下に置く案: API との衝突は `/api/` の除外で防げる。URL が短く分かりやすいほうを採る。

### D3. セキュリティヘッダと CSP

- `webui.Handler` のすべての応答に、次のヘッダを付ける。
  - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`
  - `Cache-Control`: `index.html` は `no-store`。`/assets/` 配下（Vite のハッシュ付き名）は `public, max-age=31536000, immutable`。それ以外は `no-cache`。
- `style-src` に `'unsafe-inline'` を許す理由: Radix の Dialog などが使うスクロールロックは、実行時に `<style>` 要素を挿入する。これを nonce なしで動かすには、インラインスタイルの許可が要る。信頼できない文字列からスタイルを作らない（D9）ので、残るのは CSS 注入の低い危険だけである。スクリプトは厳格に `'self'` だけにする。
- Vite の設定で、インラインスクリプトと `eval` を使わない出力にする（`build.modulePreload.polyfill = false`）。フォントは同梱し、外部 CDN を使わない。
- 代替案:
  - nonce 方式の CSP: 静的配信で毎回 HTML を書き換える必要があり、キャッシュとも相性が悪いため採らない。

### D4. オペレータトークンの保持

- `tokenStore` は、トークンをモジュール内の変数と sessionStorage（キー `wk.operator_token`）に保持する。起動時に sessionStorage から読み戻す。
- ログイン時は、`GET /api/v1/projects?limit=1` でトークンを確認する（自分の情報を返す API がないため。A1）。
- `apiFetch` が 401 を受けたら、次を行う。
  1. `tokenStore.clear()` を呼ぶ。
  2. TanStack Query のキャッシュを消す（`queryClient.clear()`）。
  3. `/login?reason=expired` へ移る（クエリには理由だけを入れ、トークンは入れない）。
- ログアウトも同じ処理を行う。
- 代替案:
  - メモリだけに保持する案: 長い検証の監視中に再読み込みすると再ログインが要り、そのたびにトークンを貼り直して扱いが雑になりやすいため採らない。
  - localStorage: タブを閉じても残り、漏えいしたときの影響が長く続くため採らない。
  - Cookie: CSRF への対策が要り、#1 D3 とも矛盾するため採らない。

### D5. API クライアントと型

- `apiFetch(path, init)` の仕様は次のとおり。
  - 相対パス `/api/v1` に `path` をつなぎ、`Authorization` を付ける。`credentials: 'omit'` とする。
  - JSON を解釈する。
  - 失敗時は `ApiError{status, code, message, details}` を投げる。エラー形式でない本文は `code = "http_<status>"` とし、本文は捨てる。
- 型は `src/api/types.ts` に手書きで定義する（エンジン API の OpenAPI 文書はない）。A7 の前提はこのファイルにだけ置く。
- `src/api/__fixtures__/` に、各 API の代表的な応答を JSON で置く。Vitest（MSW）と Playwright のモックは、同じフィクスチャを使う。
- 422 の `details[].field` から入力欄への対応は、各フォームが `fieldPath → 入力欄 ID` の表で持つ。例: `allowed_api_domains[1]` → 2 行目、`known_object_ids.order[0]` → `order` の 1 行目。
- 状態を変える操作は `useMutation` で行い、`isPending` の間はボタンを無効にする（二重送信の防止）。

### D6. プロジェクト作成の multipart

- `FormData` に、次の順で追加する。
  1. `metadata`: `JSON.stringify(obj)` を文字列として追加する。Blob で追加すると `filename="blob"` が付き、#2 がファイルパートとみなして `unexpected_file_part` で拒否するため、文字列にする。
  2. `source_zip`: `File` として追加する。
  3. `openapi_yaml`: `File` として追加する。
- `Content-Type` はブラウザに任せる（boundary を自動で付けさせる）。
- 任意項目は、未入力ならキーごと省く。数値は `Number()` で変換し、変換できなければ送らずにフォームのエラーにする。範囲の最終判断はサーバが行う。
- 送信前の確認ダイアログには、allowlist の各要素と「作成後は変更不可」「送信許可の唯一の根拠」を表示する。
- 代替案:
  - XMLHttpRequest でアップロードの進捗を出す案: クライアントが 2 系統になるため採らない（Non-Goals）。進捗の代わりに、ファイルサイズと送信中の表示を出す。

### D7. ポーリング

- `useProject(id)` は、状態が `investigating` か `verifying` の間だけ `refetchInterval: 2000` とし、それ以外では `false` にする。
- `useFindingsProgress(id)` は、`verifying` の間だけ 2 秒間隔で取得する。
- `refetchIntervalInBackground: false` として、タブが非表示の間は止める。表示に戻ったら、`refetchOnWindowFocus` で即座に取得する。
- 状態が変わったら、関連するクエリ（候補・所見・認証コンテキスト）を無効化する。
- 代替案:
  - SSE / WebSocket: 対応する API がなく、本 change で API を追加しない方針のため採らない。

### D8. 承認の組み立て（`src/domain/approval.ts`）

- 承認要求の本文は、次の 3 つの関数だけで作る。
  - `buildClassApproval(classes)` → `{classes}`
  - `buildCandidateApproval(items)` → `{candidates:[{id, plan_hash}]}`。破壊的候補が入っていたら例外を投げる。
  - `buildDestructiveApproval(candidate, shownHash)` → `{candidates:[{id, plan_hash, confirm_destructive:true}]}`
- `buildDestructiveApproval` を import してよいのは `DestructiveApprovalDialog.tsx` だけとする。ESLint の `no-restricted-imports`（ファイル単位の override）でこれを強制する。あわせて、`confirm_destructive` という文字列が `approval.ts` 以外のソースに現れないことを、単体テストで確かめる。
- クラス単位の承認の手順:
  1. 送る直前に、`refetch()` で候補を取り直す。
  2. 対象クラスの承認可能な候補について、`plan_hash` を表示中の値と比べる。違うものが 1 件でもあれば送らない。
  3. 応答の `approved[].plan_hash` を、送る直前の表示値と比べる。違うものは警告する（#10 Risk の「一覧の後に再計画された計画まで承認する」への対策）。
- 422 `approval_rejected` の `details[].field` は `candidates[i]` 形式なので、送った配列の位置から候補 ID を引いて表示する。
- 代替案:
  - クラス単位の承認も候補 ID と計画ハッシュの列に展開して送る案: 厳密に束縛できる。しかし、監査の経路が `candidate` になり、SPEC §10 の「クラス単位で承認した」という事実が記録に残らないため採らない。直前の比較で、ずれの窓を十分に狭められる。

### D9. 認証コンテキストの変更と承認無効化の予告

- 登録・削除の `useMutation` の前に、状態が `awaiting_approval` なら予告ダイアログを挟む。承認済みの件数は、キャッシュ済みの候補から数える。キャッシュがなければ、先に取得する。
- 成功したら、変更前の候補の承認状態を控えておく。候補を取り直した後、`approved` から `invalidated` に変わった候補 ID の集合を作り、件数の表示と強調に使う。
- ID ヒントの入力欄は、`object_types` があれば種別名のセレクトにし、なければ自由入力にする（A4）。自由入力の値は `^[a-z][a-z0-9_]{0,63}$` で事前に検査する。最終判断は #9 が行う。
- `secret` の入力は非制御の `<input type="password" autocomplete="new-password">` とし、`ref` から読み出す。要求の完了時（`onSettled`）に値を空にする。React の状態・クエリキャッシュ・ログには入れない。

### D10. 信頼できない文字列の描画

- サーバ由来の文字列は、JSX のテキストノードとしてだけ描画する。複数行の値は `TextBlock`（`<pre>`、`white-space: pre-wrap`、最大高さ付きスクロール）を使う。本文は `BodyView` を使い、`base64` かどうかと、切り詰めの有無を示す。
- ESLint で次を禁止する。
  - `react/no-danger`
  - `no-restricted-properties`（`innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write`）
  - `no-restricted-globals` / `no-restricted-syntax`（`eval`、`new Function`）
  - `react/forbid-elements`（`a`・`img`・`iframe`・`object`・`embed`・`form[action]`）
- 内部の画面遷移には React Router の `Link` だけを使い、`to` には定数のルートパスと URL エンコード済みの ID だけを渡す。
- Markdown や HTML のレンダラには依存しない。`package.json` の依存に、それらが入っていないことをテストで確かめる。
- 監査の `detail` は `JSON.stringify(detail, null, 2)` の結果をテキストとして表示する。

### D11. レポートの生成とダウンロード

- 生成は `useMutation` で行い、`AbortController` による打ち切りはしない。#14 の同期生成は最長で数分かかる。画面を離れても要求は続け、戻ったときにプロジェクトを取り直す。
- ダウンロードの手順:
  1. `apiFetch` で `Response.blob()` を得る。
  2. `new Blob([data], {type: 'application/octet-stream'})` に包み直し、ブラウザが HTML として解釈しないようにする。
  3. `URL.createObjectURL` で URL を作り、`lib/download.ts` の中だけで一時的な `a[download]` 要素を作ってクリックし、URL を即座に解放する。この 1 か所だけを、D10 の `a` 要素禁止の例外にする（ファイル単位の lint override）。
- ファイル名は `Content-Disposition` の `filename*`（RFC 5987）を優先し、次に `filename` を使う。パス区切り・制御文字を除き、拡張子を形式に合わせる。得られなければ `whiteknight-<project_id>-report.<json|md|html>` とする。
- `done` では、生成応答を保持していなくても 3 形式のボタンを出し、404 を「最新世代にない」と表示する（世代のメタデータを返す API がないため）。

### D12. 時刻と表示

- サーバの時刻（UTC の RFC 3339）は、ブラウザのローカル時刻と UTC オフセットで表示する。
- 監査の期間の入力は、`datetime-local` をローカル時刻として解釈し、UTC の `Z` 付き RFC 3339 に変換して送る。
- 状態・判定・種別などの固定値は、日本語のラベルと英語の原値を併記する。

### D13. テスト

- **単体・コンポーネント**（Vitest・Testing Library・MSW、jsdom）:
  - API クライアント（エラーの解釈、401 の処理）
  - `stateActions` の表
  - 承認の組み立て
  - multipart の組み立て
  - 各画面の振る舞い（spec の各シナリオ）
  - XSS フィクスチャ（`<script>`・`onerror`・`javascript:` を含む文字列）を描画したとき、DOM に `script` 要素・`on*` 属性・外部 `href` / `src` が 0 件であること
- **E2E**（Playwright、Chromium）:
  - `vite build` → `vite preview` の成果物を、`page.route('**/api/v1/**')` で状態を持つモック（`e2e/mockServer.ts`、フィクスチャを利用）に向ける。
  - 主要導線を回す。
  - 全テストで `page.on('request')` を監視し、同一オリジン以外への要求が 0 件であることを確かめる。
- **Go**（`internal/webui`、httptest と一時ディレクトリ）:
  - フォールバック、`/api/` と `/healthz` の除外、ルート外参照の拒否
  - ヘッダ、起動時の検証、未設定時の 404
- 実エンジンとの結合は #16 の E2E が担う。

### D14. ビルド・CI

- `Makefile` に次のターゲットを追加する。
  - `web-build`: `cd web && npm ci && npm run build`
  - `web-test`: `npm run lint && npm run typecheck && npm run test`
  - `web-e2e`: `npx playwright install --with-deps chromium && npm run e2e`
- `.github/workflows/ci.yml` に、Node LTS の web ジョブを追加する。内容は `npm ci`、lint、typecheck、Vitest、ビルド、Playwright、`npm audit --omit=dev --audit-level=high` とする。
- 成果物 `web/dist` はコミットしない（`.gitignore`）。

## Risks / Trade-offs

- [Risk] XSS が起きると、sessionStorage のトークンと画面の操作権限を奪われる。 → Mitigation: D3 の厳格な `script-src`、D10 の lint とテスト、外部スクリプトを一切読み込まないことで、XSS の成立自体を防ぐ。トークンはタブ単位で、#1 の設定ファイルを差し替えれば失効できる。
- [Risk] `style-src 'unsafe-inline'` が CSS 注入の余地を残す。 → Mitigation: 信頼できない文字列からスタイル・属性を作らない（D10）。スクリプトの実行と外部への通信は CSP で別に封じる。
- [Risk] 実装された入れ子の JSON キー名が、#10・#11 の spec（A7）と食い違う。 → Mitigation: 型とフィクスチャを 1 か所に集約し、食い違いの修正範囲を局所化する。#16 の実エンジン E2E で検出する。
- [Risk] クラス単位の承認で、直前の比較の後に計画が変わる競合が残る。 → Mitigation: 窓は 1 往復分に限られる。応答の計画ハッシュとの比較で、事後に検出して警告する。監査に計画ハッシュが残り、破壊的候補はハッシュ必須の個別承認である。
- [Risk] 最大 200 MiB の zip のアップロード中に進捗が見えない。 → Mitigation: ファイルサイズと送信中を表示し、ボタンを無効にする。上限の判断はサーバ（#2）が行う。
- [Risk] レポートの同期生成が長く、途中のリバースプロキシで切られる。 → Mitigation: クライアントでは打ち切らない。#16 のプロキシの読み取り時間上限を、#14 の LLM 時間上限より長くする前提を #16 に伝える。
- [Risk] ポーリングで API の負荷が増える。 → Mitigation: 2 秒間隔、処理中の状態だけ、非表示のタブでは停止する。単一オペレータ・単一インスタンスの規模では無視できる。
- [Risk] ダウンロードした HTML をオペレータがローカルで開く。 → Mitigation: #14 が文書内 CSP とエスケープを保証する。コンソールのオリジンでは開かない（D11）。
- [Trade-off] `verifying` の途中で `failed` / `cancelled` になると、#11 が所見 API を 409 にする。そのため、途中までの所見は画面に出せず、監査ログでだけ確かめられる。

## Migration Plan

1. 新規機能なので、データ移行はない。`WK_WEB_DIR` が未設定なら、エンジンの振る舞いは変わらない。
2. 展開は、#1〜#14 を含むエンジンのイメージの中で `make web-build` を行い、`WK_WEB_DIR=/opt/whiteknight/web` を設定する（#16 D2）。
3. 切り戻しは、`WK_WEB_DIR` を外して再起動する。API の利用者には影響しない。

## Open Questions

- ポーリング間隔（2 秒）の実測による調整。spec の上限（5 秒以下）の範囲内で、既定値が変わるだけである。
- Node.js LTS の固定版（22 か 24 か）。`.nvmrc` の値が変わるだけである。
