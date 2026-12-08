# investigation-pipeline Specification

## Purpose
プロジェクトの調査（investigation）を開始する API と、その後に動く非同期パイプラインを定める。パイプラインは正規化、静的解析、候補提案、候補保存、後段ステップを順に実行し、プロジェクトを `created` から承認待ち（`awaiting_approval`）へ進める。調査段階では診断対象へ能動送信しないことも保証する。

## Requirements

### Requirement: 調査開始 API
システムは `POST /projects/{id}/investigate` を、プロジェクトが `created` 状態のときに限り受け付けなければならない（SHALL）。受け付けたら状態を `investigating` に遷移させ、調査ジョブを非同期に登録し、202 とともにプロジェクト ID と遷移後の状態を返す。それ以外の場合はジョブを登録せず、次の応答を返さなければならない。

- `created` 以外の状態: 409（code `invalid_state`）
- 存在しないプロジェクト: 404（code `not_found`）
- 未認証のリクエスト: 401

リクエストボディは不要とし、送られてきても無視しなければならない。状態遷移は `project-lifecycle` の遷移機構を通じて行わなければならない。

#### Scenario: created のプロジェクトで調査を開始する
- **WHEN** 認証済みのオペレータが、`created` 状態のプロジェクトに `POST /projects/{id}/investigate` を送る
- **THEN** 202 と `{"project_id": "<id>", "state": "investigating"}` が返る
- **AND** `GET /projects/{id}` の状態は `investigating` になり、`audit-trail` に `created` → `investigating` の `state_transition` が記録される

#### Scenario: 状態が created 以外
- **WHEN** `awaiting_approval` 状態のプロジェクトに `POST /projects/{id}/investigate` を送る
- **THEN** 409 と `{"error":{"code":"invalid_state", ...}}` が返る
- **AND** プロジェクトの状態は変わらず、調査ジョブは登録されない

#### Scenario: 同時に開始要求を送る
- **WHEN** `created` 状態の同じプロジェクトに、`POST /projects/{id}/investigate` を2件同時に送る
- **THEN** 1件だけが 202 になり、もう1件は 409（code `invalid_state`）になる
- **AND** 調査ジョブは1件だけ登録される

#### Scenario: 存在しないプロジェクト
- **WHEN** 存在しないプロジェクト ID に `POST /projects/{id}/investigate` を送る
- **THEN** 404（code `not_found`）が返る

#### Scenario: 未認証
- **WHEN** `Authorization` ヘッダを付けずに `POST /projects/{id}/investigate` を送る
- **THEN** 401 が返り、プロジェクトの状態は変わらない

### Requirement: 調査処理の実行順序と完了
システムは調査ジョブで、次の段階を順に実行しなければならない（SHALL）。

1. OpenAPI とソースを正規化する
2. 静的解析で `Handler` と DataFlow を付与する
3. 登録済みの全 Check の Propose を、レジストリの登録順に実行する
4. 候補を検証し、重複を統合して保存する
5. 登録済みの後段ステップを登録順に実行する

すべての段階が成功したときだけ、プロジェクトを `awaiting_approval` に遷移させなければならない。各 Check の Propose には、静的解析を終えた後の正規化モデルを渡さなければならない。候補が0件でも成功とみなし、`awaiting_approval` に遷移しなければならない。LLM が無効化されている場合も、決定的な処理だけで完了しなければならない。

#### Scenario: 正常に完了する
- **WHEN** 検証用アプリ（go-echo の vulnerable 変種）のソースと OpenAPI を持つ `created` のプロジェクトで調査を開始し、候補を返すテスト用 Check を登録しておく
- **THEN** プロジェクトは `investigating` を経て `awaiting_approval` に遷移する
- **AND** テスト用 Check が返した候補が保存されている

#### Scenario: Propose には静的解析後のモデルが渡る
- **WHEN** 調査中に Check の Propose が呼び出される
- **THEN** Propose に渡される正規化モデルでは、対応付いたエンドポイントに `Handler` が設定され、静的解析で生成された DataFlow が含まれている

#### Scenario: 候補が0件
- **WHEN** どの Check も候補を返さないプロジェクトで調査を実行する
- **THEN** プロジェクトは `awaiting_approval` に遷移し、保存された候補は0件である

#### Scenario: LLM が無効
- **WHEN** LLM を無効化した設定で調査を実行する
- **THEN** 調査は `awaiting_approval` まで完了する
- **AND** 当該プロジェクトに LLM 呼び出しの記録は追加されない

### Requirement: 正規化モデルの保存
システムは、静的解析で `Handler` と DataFlow を付与した後の正規化モデルを、Propose の実行前にプロジェクトに紐付けて保存しなければならない（SHALL）。保存したモデルは、後段ステップや後続の工程から、Propose に渡したものと同じ内容で読み出せなければならない。

#### Scenario: 保存したモデルを読み出す
- **WHEN** 調査が `awaiting_approval` まで完了した後に、当該プロジェクトの正規化モデルを読み出す
- **THEN** 読み出したモデルの `Handler` と DataFlow は、Propose に渡されたモデルのものと一致する

### Requirement: 候補の検証
システムは、Propose が返した各候補を、次の条件をすべて満たすか検証しなければならない（SHALL）。

- 候補のクラスが、Propose を実行した Check のクラスと一致する
- SourceRef（file:line）を持ち、そのファイルがソースルート内に存在する
- SourceRef がソースルートからの相対パスである
- 空でない Rationale を持つ
- エンドポイント参照がある場合は、正規化モデルに存在するエンドポイントを指す

条件を満たさない候補は保存してはならず、警告 `candidate_rejected` を記録しなければならない。この警告には、Check のクラスと拒否理由を含める。

#### Scenario: SourceRef がない候補
- **WHEN** Check が SourceRef を持たない候補を返す
- **THEN** その候補は保存されない
- **AND** 当該 Check のクラスと理由を含む警告 `candidate_rejected` が記録され、ほかの有効な候補は保存される

#### Scenario: クラスが一致しない候補
- **WHEN** クラス `bola` の Check が、クラス `injection_sqli` の候補を返す
- **THEN** その候補は保存されず、警告 `candidate_rejected` が記録される

#### Scenario: ソースルート外を指す候補
- **WHEN** Check が SourceRef `../../etc/passwd:1` を持つ候補を返す
- **THEN** その候補は保存されず、警告 `candidate_rejected` が記録される

#### Scenario: 存在しないエンドポイントを指す候補
- **WHEN** Check が、正規化モデルにないエンドポイントを参照する候補を返す
- **THEN** その候補は保存されず、警告 `candidate_rejected` が記録される

### Requirement: 候補の重複統合と識別子
システムは、クラス、エンドポイント、SourceRef（file:line）、Check が任意に与える識別子（discriminator。例: SQLi のパラメータ名）がすべて同じ候補を1件に統合しなければならない（SHALL）。統合後の候補は次のとおりとしなければならない。

- Rationale: 元の候補の Rationale から重複を除き、出現順に連結する
- 暫定重大度: 元の候補の最大値
- 根拠となったルール ID: 元の候補の和集合

候補 ID は check-plugin-framework capability の規則（クラス、エンドポイント、SourceRef、discriminator からの決定的導出）による ID をそのまま用い、入力が同じなら同じ ID になるようにしなければならない。保存した候補は、クラス、エンドポイント、SourceRef の順で並べて読み出せなければならない。

#### Scenario: 同一地点の候補を統合する
- **WHEN** 同じ Check が、クラス・エンドポイント・SourceRef が同じで Rationale が異なる2件の候補を返す
- **THEN** 候補は1件だけ保存され、その Rationale には2件分の Rationale が出現順に含まれる

#### Scenario: 行が異なる候補は統合しない
- **WHEN** クラスとエンドポイントが同じで、SourceRef の行だけが異なる2件の候補が返される
- **THEN** 候補は2件保存される

#### Scenario: 決定的な候補 ID
- **WHEN** 同じソース、OpenAPI、Check 構成を持つ2つのプロジェクトで調査を実行する
- **THEN** 両プロジェクトに保存された候補 ID の集合は一致する

### Requirement: 後段ステップの拡張点
システムは、候補の保存後に実行する後段ステップを、他の機能が登録できる拡張点を設けなければならない（SHALL）。登録された後段ステップは、保存済みの候補と正規化モデルを入力として、登録順に実行しなければならない。後段ステップが失敗した場合は調査を失敗とし、失敗理由にステップ名を含めなければならない。後段ステップが1つも登録されていない場合は、候補を保存した後ただちに `awaiting_approval` に遷移しなければならない。

#### Scenario: 登録順に実行される
- **WHEN** 後段ステップ A と B をこの順で登録し、調査を実行する
- **THEN** A が完了した後に B が実行され、両方が成功した後に `awaiting_approval` に遷移する

#### Scenario: 後段ステップが失敗する
- **WHEN** 登録された後段ステップがエラーを返す
- **THEN** プロジェクトは `failed` に遷移し、失敗理由のコードは `post_step_failed`、説明にはステップ名が含まれる
- **AND** プロジェクトは `awaiting_approval` に遷移しない

### Requirement: 調査失敗時の扱い
調査処理のいずれかの段階が失敗した場合、システムはプロジェクトを `failed` に遷移させ、理由コードと説明を失敗理由として保持しなければならない（SHALL）。説明には、秘密値もエンジンの内部絶対パスも含めない。理由コードは次のいずれかとする。

| 理由コード | 意味 |
|---|---|
| `openapi_invalid` | OpenAPI が不正 |
| `normalization_failed` | 正規化に失敗（`openapi_invalid` 以外） |
| `static_analyzer_unavailable` | 解析ツールを利用できない |
| `static_analysis_failed` | 静的解析に失敗 |
| `static_analysis_timeout` | 静的解析が時間上限を超過 |
| `check_propose_failed` | Propose に失敗（説明にクラスを含む） |
| `post_step_failed` | 後段ステップに失敗（説明にステップ名を含む） |
| `internal_error` | 上記以外の内部エラー |

Check の Propose がエラーを返した場合も、パニックした場合も、`check_propose_failed` として扱わなければならない。失敗したプロジェクトを `awaiting_approval` に遷移させてはならない。

#### Scenario: OpenAPI が不正
- **WHEN** 正規化で不正な OpenAPI と判定されるプロジェクトで調査を実行する
- **THEN** プロジェクトは `failed` に遷移する
- **AND** `GET /projects/{id}` の失敗理由のコードは `openapi_invalid` である

#### Scenario: Check の Propose がパニックする
- **WHEN** 登録された Check の Propose がパニックを起こす
- **THEN** エンジンのプロセスは停止しない
- **AND** プロジェクトは `failed` に遷移し、失敗理由のコードは `check_propose_failed`、説明には当該 Check のクラスが含まれる

#### Scenario: 静的解析の時間上限超過
- **WHEN** 静的解析が全体の時間上限を超える
- **THEN** プロジェクトは `failed` に遷移し、失敗理由のコードは `static_analysis_timeout` である

### Requirement: 調査中のキャンセル
調査中にプロジェクトが `cancelled` に遷移した場合、システムは次のとおり動作しなければならない（SHALL）。

- 実行中の静的解析プロセスを停止する
- まだ開始していない段階（Propose、候補保存、後段ステップ）を開始しない
- プロジェクトの状態を `cancelled` から変更しない

#### Scenario: 静的解析中のキャンセル
- **WHEN** 静的解析の実行中に、`POST /projects/{id}/cancel` でプロジェクトをキャンセルする
- **THEN** 解析ツールのプロセスは5秒以内に停止する
- **AND** Check の Propose は呼び出されず、候補は保存されず、プロジェクトの状態は `cancelled` のままである

#### Scenario: 後段ステップ実行中のキャンセル
- **WHEN** 後段ステップの実行中にプロジェクトをキャンセルする
- **THEN** 後段ステップに渡されたコンテキストは取り消される
- **AND** 以降のステップは実行されず、プロジェクトの状態は `cancelled` のままで `awaiting_approval` にも `failed` にもならない

### Requirement: 調査段階での能動送信の禁止
システムは、調査処理の間、診断対象へ HTTP リクエストを送信してはならない（MUST NOT）。調査処理（Check の Propose と後段ステップを含む）には、診断対象への送信手段を渡してはならない。調査期間中、当該プロジェクトの監査ログに `http_exchange` イベントが記録されてはならない。

#### Scenario: 調査で診断対象へ送信しない
- **WHEN** `start_url` と `allowed_api_domains` がローカルの観測用 HTTP サーバを指すプロジェクトで、調査を `awaiting_approval` まで実行する
- **THEN** 観測用 HTTP サーバが受信したリクエストは0件である
- **AND** 当該プロジェクトの監査ログに `http_exchange` イベントは記録されていない
