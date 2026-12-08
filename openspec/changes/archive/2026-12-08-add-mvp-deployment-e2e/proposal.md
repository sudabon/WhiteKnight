# Proposal

## Why

#1〜#15 で診断の各工程は API と画面としてそろうが、SPEC §5・§14 の Phase 1 は「DGX Spark 上の Docker で動くこと」と、受け入れ条件 1〜4 を満たすことを求めている。現状は、エンジン・PostgreSQL・Semgrep・Web コンソール・検証用アプリ・ローカル LLM を 1 台のホストで安全に組み合わせる手順がない。受け入れ条件を一括で確かめる手段もない。各 change の単体・結合テストだけでは、承認 → 検証 → レポートの一気通貫や「全能動送信が allowlist 内かつ承認済み」を、実際の配備構成で証明できない。そこで最後に、配備構成と受け入れ E2E をまとめて用意する。

## What Changes

- DGX Spark（linux/arm64）単一ホスト向けの Docker Compose 構成を追加する（linux/amd64 でも動く）。
  - `wk-engine`: エンジン。バージョンを固定した Semgrep と Web コンソールのビルド成果物を同梱し、起動時にマイグレーションを適用する。
  - `wk-db`: PostgreSQL。
  - 任意の `tls` プロファイル: TLS を終端するリバースプロキシ。
  - 検証用アプリ（#7、3 言語×2 変種）を内部ネットワークだけで接続する重ね合わせ構成。
- ネットワークの公開範囲を固定する。
  - エンジン API はホストのループバックにだけ公開する。
  - DB・検証用アプリはホストに公開しない。
  - 外部から使う場合は `tls` プロファイルで公開する。
- ローカル LLM は、OpenAI 互換エンドポイントを環境変数で指定して接続する。DGX 上の推論サーバを想定し、推論サーバ自体は本構成で起動しない。
- 秘密情報の扱いを定める。
  - 秘密は `deploy/.env` とオペレータ設定ファイルに置き、どちらもコミットしない。
  - 秘密を含まない `.env.example` を提供する。
  - 初期化コマンドで乱数の鍵・DB パスワード・オペレータトークンを生成する。既存の秘密は上書きしない。
- エンジンコンテナに起動前検査を追加する。データ領域が書き込めない場合、noexec でマウントされていない場合、空き容量が足りない場合は、起動を拒否する。noexec の検査は明示設定でだけ無効化できる。
- エンジンコンテナの実行制約を定める。
  - 非 root で動かし、ルートファイルシステムを読み取り専用にする。
  - 権限昇格を禁止し、コアダンプを無効にする。
  - メモリと PID 数に上限を設ける。
- 運用面の設定を定める。
  - ヘルスチェックと依存順序を設定する。
  - データを永続ボリュームに保存する。
  - ログをローテーションする。
  - ログに秘密を出さないことを検査で担保する。
- Phase 1 受け入れ E2E スイートを追加する。`make e2e` の 1 コマンドで、使い捨ての隔離環境を起動して検証し、片付けまで行う。
  - (1) 設定 → 調査 → 承認 → 検証 → レポートが一気通貫で完了すること
  - (2) 各言語の vulnerable で BOLA と SQLi が証拠付きの `vulnerable` になること。fixed では `not_vulnerable` になり、fixed のソースからは候補が出ないこと
  - (3) 監査上のすべての能動送信が allowlist 内かつ承認済みであること。負のテストも含む。allowlist 外宛ての計画は承認できず、送信時のスコープ拒否も確かめる。どちらの場合も、カナリアサーバへの到達が 0 件であることを確かめる。
  - (4) 工程別のトークン消費が記録され、費用予測が得られること
  - CI ではフェイク LLM サーバを使う。DGX では実ローカル LLM でも実行できる。
  - あわせて、Web コンソールの配信と主要画面の表示を、実エンジンに対するスモークで確かめる。
- E2E を実行する CI ワークフローと、linux/arm64 イメージのビルド検証を追加する。

## Capabilities

### New Capabilities

- `single-host-deployment`: 次を扱う。
  - 単一ホスト向け Compose 構成のサービス構成と起動順序
  - ネットワークの公開範囲と検証用アプリの隔離接続
  - ローカル LLM の接続設定
  - 秘密情報の供給と非コミット
  - 起動前検査（データ領域の noexec・権限・空き容量）
  - コンテナの実行制約
  - データの永続化
  - ログの秘匿
  - Phase 1 受け入れ E2E スイートの実行方法と検証内容（受け入れ条件 1〜4）

### Modified Capabilities

（なし。`project-lifecycle`・`operator-authentication`・`source-intake`・`scope-gate`・`audit-trail`・`llm-gateway`・`token-metering`・`investigation-pipeline`・`static-hotspot-analysis`・`auth-contexts`・`verification-approval`・`dynamic-verification`・`bola-check`・`sqli-check`・`vulnerability-report`・`web-console`・`validation-targets` は他の change が所有する。本 change はそれらの公開 API・設定・成果物を使うだけで、要件は変更しない）

## Impact

- **追加ファイル**:
  - `deploy/`: `compose.yaml`、`compose.targets.yaml`、`compose.e2e.yaml`、`compose.e2e-real-llm.yaml`、`.env.example`、`pricing.example.yaml`、`engine/Dockerfile`、`proxy/Caddyfile`、`e2e/`（E2E 用イメージ定義・単価表）、`scripts/`（初期化・E2E 実行・ログ秘匿検査・配備スモーク）、`README.md`
  - `cmd/wk-entrypoint`、`internal/deploy/preflight`（起動前検査）
  - `test/e2e/`（受け入れ E2E。ビルドタグ `e2e`。フェイク LLM とカナリアの小さなコマンド、Playwright のスモークを含む）
  - ルートの `.dockerignore`、`.gitignore` への追記、`Makefile` へのターゲット追加
  - `.github/workflows/e2e.yml`
- **既存コード・API**: 変更しない。エンジンの設定は、#1・#2・#5・#8・#11・#13・#15 が定めた `WK_` 環境変数を Compose から与えるだけとする。
- **依存**:
  - 実行環境: Docker Engine、Docker Compose v2.24 以上（`include` と `!override` / `!reset` を使う）
  - イメージ: PostgreSQL 16、Python 3.12 slim（Semgrep の実行環境）、Caddy 2、Playwright 公式イメージ（E2E のみ）
  - ビルド: Go、Node.js（Web コンソール）
- **前提とする他 change**:
  - #7: `testdata/targets/compose.yaml`（ネットワーク `wk-targets`・サブネット `172.29.70.0/24`・サービス名）、`manifest.yaml`、パッケージングコマンド
  - #5: フェイク LLM `internal/llm/llmtest`（`Handler()` で固定アドレスに待ち受ける）
  - #8: Semgrep の固定版の定義ファイル `build/semgrep/requirements.txt`（本 change では版を定義しない）
  - #15: `WK_WEB_DIR` による配信
  - 全 API（#1〜#14）
- **運用**:
  - 初回はホスト側で noexec のデータディレクトリを用意し、`make deploy-init` で秘密を生成する。
  - 診断対象への外向き通信は Scope Gate（#3）だけで制御する。ネットワーク層での送信先制限（Network Firewall）は Phase 2 以降で扱う。
