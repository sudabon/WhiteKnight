# WhiteKnight の単一ホスト配備

DGX Spark（Linux arm64）または Linux amd64 ホストで、Docker Engine と Docker Compose 2.24 以上を使います。Web コンソールと Semgrep はエンジンイメージに同梱されます。

エンジンをループバックに限定するには Docker Engine 28.0.0 以上を使ってください。それ以前の版では、同一の L2 ネットワークにいる別ホストからループバックに公開したポートへ到達できる場合があります。[Docker のポート公開仕様](https://docs.docker.com/engine/network/port-publishing/#publishing-ports)

## 初回起動

1. ホストのデータ領域を UID/GID 10001 のユーザー専用にし、実行を禁止します。

   ~~~sh
   sudo install -d -o 10001 -g 10001 -m 0700 /var/lib/whiteknight
   sudo mount --bind /var/lib/whiteknight /var/lib/whiteknight
   sudo mount -o remount,bind,noexec,nosuid,nodev /var/lib/whiteknight
   findmnt -no OPTIONS --target /var/lib/whiteknight
   ~~~

   ホスト再起動時にもマウントするには、`/etc/fstab` に次の行を追加します。

   ~~~fstab
   /var/lib/whiteknight /var/lib/whiteknight none bind,noexec,nosuid,nodev 0 0
   ~~~

2. リポジトリのルートで初期化します。表示されたオペレータトークンは安全な場所へ保存します。オペレータ ID の既定値は `admin` です。

   ~~~sh
   make deploy-init
   ~~~

   `deploy/.env` に DB パスワードと暗号鍵、`deploy/secrets/operators.yaml` にトークンのハッシュが書き込まれます。別のホストディレクトリを使う場合は、`deploy/.env` の `WK_DATA_DIR` をその絶対パスに設定します。

3. 起動してヘルスチェックを確認します。

   ~~~sh
   make up
   make ps
   curl --fail http://127.0.0.1:8080/healthz
   ~~~

   両サービスが `healthy` になったら、`http://127.0.0.1:8080/` を開いてオペレータトークンでログインします。`data_root_exec_allowed` が出た場合はマウントの `noexec`、`data_root_low_space` が出た場合はデータ領域の空き容量を確認します。既定の下限は 4 GiB です。

## リモートアクセス

SSH でエンジンのループバック公開ポートを転送できます。

~~~sh
ssh -N -L 8080:127.0.0.1:8080 user@dgx-host
~~~

TLS で公開する場合は、サーバー名に対応する証明書を `deploy/secrets/tls/cert.pem`、秘密鍵を `deploy/secrets/tls/key.pem` に置き、`COMPOSE_PROFILES=tls make up` で起動します。既定の HTTPS ポートは 8443 です。`WK_TLS_BIND` と `WK_TLS_PORT` で公開先を指定できます。TLS プロファイルごと停止するには `COMPOSE_PROFILES=tls make down` を実行します。

## LLM の接続

`deploy/.env` で `WK_LLM_ENABLED=true`、`WK_LLM_MODEL`、`WK_LLM_BASE_URL` を設定し、`make up` で反映します。ホスト上の OpenAI 互換サーバーには `http://host.docker.internal:8000/v1` が既定の接続先です。推論サーバーでは Docker から到達できるホストアドレスを待ち受けてください。

商用プロバイダを使う場合は HTTPS の URL と `WK_LLM_API_KEY` を設定します。`deploy/pricing.yaml` の単価は例なので、予測費用を使う場合は実際の単価に置き換えてください。

## 停止・更新・復元

- `make logs` でログを確認し、`make down` で停止します。停止後も PostgreSQL の名前付きボリュームから再開できます。
- `make destroy` は確認後に PostgreSQL のボリュームを削除します。ホストのデータディレクトリは別途管理します。
- 更新前に、実行中のジョブを完了させてから DB と `WK_DATA_DIR` のバックアップを取ります。秘密ファイルはアクセス権を保って保管します。更新後の `make up` でマイグレーションが適用されます。

~~~sh
umask 077
docker compose -p whiteknight -f deploy/compose.yaml --env-file deploy/.env \
  exec -T wk-db pg_dump -U whiteknight -d whiteknight -Fc > whiteknight-before-upgrade.dump
~~~

保存済みイメージを起動する場合は、前のタグを指定してビルドを省略します。スキーマも戻す場合は、互換性のある DB とデータ領域のスナップショットを先に復元してください。

~~~sh
WK_IMAGE_TAG=previous-tag docker compose -p whiteknight \
  -f deploy/compose.yaml --env-file deploy/.env up -d --no-build --wait
~~~

Docker を操作できるユーザーはホストの root 相当の権限を持ち、コンテナに渡された環境変数を参照できます。Docker グループへの参加は管理者に限定し、ホスト上のアカウントも最小限にしてください（`deploy/secrets/` は 0700 で作成されます）。必要に応じて rootless Docker を使う選択肢もあります。リポジトリの検証用アプリには意図的に脆弱な変種が含まれます。検証環境は内部ネットワークに隔離してください。

## 検証用アプリの重ね合わせ

検証用アプリ（3 言語 × vulnerable / fixed の 6 アプリと `targets-db`）を内部ネットワーク `wk-targets`（`172.29.70.0/24`）で本番構成に重ねて起動できます。

~~~sh
make up-targets
~~~

`testdata/targets` の単独起動（Compose プロジェクト `wk-targets`）と同時に動かすと `wk-targets` ネットワークが衝突するため、`make up-targets` は起動前に検知して中止します。単独起動している場合は先に停止してください。

~~~sh
make -C testdata/targets down
~~~

検証用アプリへ能動送信するプロジェクトでは、`allowed_api_domains` に検証用アプリのホスト名（例: `wk-target-go-echo-a`）、`allowed_internal_cidrs` に `172.29.70.0/24` を指定します。停止時は `make down` で検証用アプリもまとめて停止します。

## 配備スモークと受け入れ E2E

- `make deploy-smoke` は使い捨ての Compose プロジェクトでエンジンの起動、公開範囲、TLS、永続化を確認します。Docker のほかに `curl`、`jq`、`openssl`、`zip` が必要です。
- `make e2e` は Phase 1 の受け入れ条件 1〜4 を 1 コマンドで検証し、結果を `.e2e/artifacts/summary.json` に出力します。実ローカル LLM に対して実行する場合は、`E2E_LLM=real E2E_LLM_BASE_URL=<推論サーバ URL> E2E_LLM_MODEL=<モデル名> make e2e` を使います。
