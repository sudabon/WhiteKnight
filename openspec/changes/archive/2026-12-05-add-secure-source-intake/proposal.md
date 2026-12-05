# Proposal

## Why

白箱診断の入力であるソース zip と OpenAPI 定義は利用者がアップロードする**信頼できない入力**であり、パストラバーサル・シンボリックリンク・zip 爆弾などによってホストのファイル改ざんやディスク枯渇を引き起こし得る（SPEC §3）。後続の正規化（#6）と静的解析（#8）が「検証済み・隔離済み」のソースと OpenAPI を前提にできるよう、プロジェクト作成時点で入力を安全に受領・検証・展開し、不正な入力ではプロジェクト自体を作らない仕組みが必要である。

## What Changes

- `POST /projects`（`multipart/form-data`）の `source_zip` / `openapi_yaml` パートを必須として受領し、パートごとのサイズ上限とリクエスト全体のパート数・非ファイルフィールド量の上限を受信中（ストリーミング）に強制する。メタデータの検証とプロジェクト作成は #1 が担い、本 change はファイルパートの検証・保存・安全展開を担う。
- zip の形式妥当性を検査する（非 zip・破損・暗号化エントリ・未対応圧縮方式・CRC 不一致・通常ファイル 0 件を拒否）。
- エントリ名の安全性を検査する（`..` セグメント・絶対パス・ドライブ指定・バックスラッシュ・制御文字・非 UTF-8・重複/衝突・長さ/深さ超過を拒否）。シンボリックリンク・デバイスファイル・FIFO・ソケットなど通常ファイル/ディレクトリ以外のエントリを含む zip を拒否する。
- zip 爆弾対策として、エントリ数・総展開サイズ・単一ファイル展開サイズ・圧縮率の上限を、ヘッダの宣言値と実際の展開バイト数の両方で強制する。取込全体に処理時間上限を設ける。
- 検証済みの zip をプロジェクト専用の新規空ディレクトリへ展開する。展開物に実行権限を付与せず、展開物を一切実行・解釈しない。
- OpenAPI 定義は「YAML/JSON として読めて `openapi: 3.x` を持つ」ことのみを確認する（詳細解析と `$ref` 解決は #6）。取込時にネットワークへアクセスしない。
- 原本（zip / OpenAPI）を BlobStore に無改変で保存し、SHA-256 ダイジェストとバイト数を記録する。下流（#6 正規化、#8 静的解析）向けに展開済みソースと原本 OpenAPI の読み取り口を提供する。
- 取込に失敗した場合は理由付きエラー（422 と固有のエラーコード）で拒否し、プロジェクト・展開物・原本を一切残さない。異常終了で残った一時物は起動時に回収する。
- 対象外: ソース内容の解析（#8）、OpenAPI の詳細検証（#6）、ソースを伴わない黒箱プロジェクト（Phase 3）、ソースの保持期間・削除ポリシー。

## Capabilities

### New Capabilities

- `source-intake`: `POST /projects` における `source_zip` / `openapi_yaml` の受領とサイズ上限、zip の形式・エントリ名・エントリ種別・展開量の検査、プロジェクト専用ディレクトリへの非実行・隔離展開、OpenAPI の最小妥当性確認、原本の保存と完全性記録、失敗時の原子的な拒否と残骸回収。

### Modified Capabilities

なし（`project-lifecycle` は #1 の所有。ファイルパートに関する振る舞いは本 change の `source-intake` 側で定義する）。

## Impact

- コード: `internal/intake`（新規: 受信・zip 検査・安全展開・OpenAPI 最小検査・原本保存・下流向け読み取り口・起動時回収）、`internal/project` の `POST /projects` ハンドラ（#1 実装）への組み込み、サーバ起動処理。
- API: `POST /projects` は `source_zip` と `openapi_yaml` が必須となり、取込失敗時のエラーコード（`source_zip_missing` `openapi_missing` `duplicate_part` `unexpected_file_part` `request_too_large` `source_zip_too_large` `openapi_too_large` `source_zip_invalid` `source_zip_unsafe_entry` `source_zip_limit_exceeded` `openapi_invalid`）が追加される。
- DB: `project_sources` テーブルを追加（#1 の埋め込みマイグレーション機構を利用）。
- ストレージ: BlobStore に原本を保存。展開先ルート（設定 `WK_INTAKE_SOURCES_DIR`、必須）の配下に展開先 `<project_id>/` とステージング領域 `.staging/` を使用。
- 依存: #1（BlobStore・設定・DB トランザクション・オペレータ認証・エラー応答形式）。新規外部依存は YAML パーサ 1 件。
- 下流: #6 は原本 OpenAPI、#8 は展開済みソースディレクトリを本 change の読み取り口から取得する。#15 は追加エラーコードの表示、#16 はデータボリューム容量と展開先のマウント方針を考慮する。
