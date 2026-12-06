# verification-approval Specification

## Purpose
調査で得た各候補について送信予定リクエスト（検証計画）を作り、計画ハッシュ付きの dry-run としてオペレータに提示し、候補単位またはクラス単位の承認を記録する。承認した内容とだけ一致する計画を動的検証へ引き渡すことで、「承認したもの＝実行されるもの」を保証し、破壊的候補には個別承認を強制する。

## Requirements

### Requirement: 調査後段での検証計画の生成
システムは調査パイプラインの後段ステップ `verification_planning` として、保存済みの全候補について検証計画を生成しなければならない（SHALL）。各候補については次の順に処理する。

1. base URL を決める
2. 対象環境を組み立てる
3. 候補のクラスに対応する Check で計画を生成する
4. 計画の宛先をスコープ事前判定する
5. 結果を保存する

保存する内容は次のとおりとする。

- 承認可能な候補: 計画リクエスト列、base URL、計画ハッシュ、Destructive フラグ
- 承認不可の候補: Destructive フラグと承認不可理由

対象環境は、base URL、保存済み正規化モデル、`anonymous` と登録済み認証コンテキストの情報（名前、付与ヘッダ名、既知オブジェクト ID ヒント）で構成しなければならない。対象環境に資格情報の値を含めてはならない（MUST NOT）。Destructive フラグは、候補のクラスに登録された Check の値としなければならない。

全候補の計画は1回の保存でまとめて確定しなければならない。保存の時点でプロジェクトが `investigating` でなければ、何も保存してはならない。個々の候補の計画が失敗しても後段ステップは失敗させず、その候補を承認不可にしなければならない。計画の保存自体に失敗した場合は、後段ステップを失敗させなければならない。

#### Scenario: 調査完了時に計画が保存される
- **WHEN** 候補を2件返すテスト用 Check を登録したプロジェクトで、調査を `awaiting_approval` まで実行する
- **THEN** `GET /projects/{id}/candidates` の2件の候補は、いずれも計画リクエスト列、base URL、計画ハッシュ、Destructive フラグを持つ

#### Scenario: 対象環境に資格情報の値が含まれない
- **WHEN** 資格情報 `secret-token-A` を持つ bearer 種別の認証コンテキスト `userA` を登録し、受け取った対象環境を記録するテスト用 Check で調査を実行する
- **THEN** 記録された対象環境では、`anonymous`、`userA`、付与ヘッダ名 `Authorization`、`userA` の既知 ID ヒントを参照できる
- **AND** 記録された対象環境のどこにも `secret-token-A` は含まれない

#### Scenario: 候補が0件
- **WHEN** どの Check も候補を返さないプロジェクトで調査を実行する
- **THEN** 後段ステップは成功し、プロジェクトは `awaiting_approval` に遷移する

#### Scenario: 計画の保存に失敗する
- **WHEN** 計画の保存中にデータベースエラーが発生する
- **THEN** プロジェクトは `failed` に遷移し、失敗理由のコードは `post_step_failed`、説明には `verification_planning` が含まれる

#### Scenario: 計画生成中のキャンセル
- **WHEN** 後段ステップ `verification_planning` の実行中に `POST /projects/{id}/cancel` でプロジェクトをキャンセルする
- **THEN** 計画は1件も保存されず、プロジェクトの状態は `cancelled` のままである

### Requirement: base URL の決定
システムは各候補の base URL を、次の優先順で最初に条件を満たすものに決めなければならない（SHALL）。

1. 候補のエンドポイントで有効な OpenAPI `servers`。宣言順に調べ、サーバ変数を既定値で置換した URL を使う。相対 URL の server は `start_url` のオリジンを基準に解決する。
2. `start_url` のオリジン（パスを含めない）。

候補として採用できる URL は、スキームが http または https で、ユーザ情報を含まず、ホストがプロジェクトの `allowed_api_domains` に一致するものに限る。ホストの照合は送信時と同じスコープ規則で行う。base URL は、スキーム、ホスト、既定以外のポート、server のベースパス（末尾の `/` を除く）で構成しなければならない。どの URL も条件を満たさない場合は、候補を承認不可（理由コード `out_of_scope`）にしなければならず、理由の説明には調べたホストを列挙しなければならない（MUST）。

#### Scenario: allowlist に一致する server を採用する
- **WHEN** エンドポイントの有効な servers が `https://staging.other.net` と `https://api.example.com/v1` の順で宣言され、`allowed_api_domains` が `["api.example.com"]` である
- **THEN** 候補の base URL は `https://api.example.com/v1` である

#### Scenario: start_url のオリジンにフォールバックする
- **WHEN** servers がどれも allowlist に一致せず、`start_url` が `https://app.example.com/login`、`allowed_api_domains` が `["app.example.com"]` である
- **THEN** 候補の base URL は `https://app.example.com` である

#### Scenario: 相対 URL の server
- **WHEN** エンドポイントの有効な server が `/api`、`start_url` が `https://api.example.com/`、`allowed_api_domains` が `["api.example.com"]` である
- **THEN** 候補の base URL は `https://api.example.com/api` である

#### Scenario: サフィックス指定は apex に一致しない
- **WHEN** servers が `https://example.com`、`start_url` が `https://example.com/`、`allowed_api_domains` が `["*.example.com"]` である
- **THEN** 候補は承認不可となり、理由コードは `out_of_scope`、説明には `example.com` が含まれる

#### Scenario: 操作ごとに異なる server
- **WHEN** ルートの server が `https://api.example.com`、`GET /reports` の操作の server が `https://reports.example.com` で、両ホストが allowlist に含まれる
- **THEN** `GET /reports` の候補の base URL は `https://reports.example.com`、他のエンドポイントの候補の base URL は `https://api.example.com` である

### Requirement: 承認不可の判定と理由
システムは計画を承認に使えない候補を承認不可とし、理由コードと説明を保持して提示しなければならない（SHALL）。理由コードは次のいずれかとする。

| 理由コード | 条件 |
|---|---|
| `out_of_scope` | allowlist 内の base URL が決まらない、または計画のいずれかの宛先がスコープ事前判定で拒否された |
| `not_plannable` | Check が理由付きで計画不能を返した、または計画リクエストが0件だった |
| `plan_rejected` | Check の計画が妥当性検証で拒否された、Check がエラー・パニック・時間上限超過で計画を返さなかった |
| `check_unavailable` | 候補のクラスに対応する Check が登録されていない |
| `not_planned` | 計画が保存される前に調査が終了した |

`not_plannable` の説明には、Check が返した理由の文字列をそのまま含めなければならない（MUST）。承認不可の候補には、計画リクエストも計画ハッシュも提示してはならない（MUST NOT）。計画の一部だけを採用してはならない（MUST NOT）。計画工程の失敗によってエンジンのプロセスを停止させてはならない（MUST NOT）。

#### Scenario: 計画不能の理由がそのまま提示される
- **WHEN** テスト用 Check が「`order` の ID ヒントを持つ非匿名コンテキストが2つ未満」を理由に計画不能を返す
- **THEN** その候補は承認不可となり、理由コードは `not_plannable`、説明には `order` を含む理由文字列が含まれる

#### Scenario: 別ホスト宛ての計画
- **WHEN** base URL が `https://api.example.com` の候補に対し、テスト用 Check が `https://evil.example.net/orders/1` を含む計画を返す
- **THEN** その候補は承認不可となり、理由コードは `plan_rejected` で、計画リクエストは1件も提示されない

#### Scenario: Check がパニックする
- **WHEN** テスト用 Check の計画生成がパニックを起こす
- **THEN** エンジンは稼働を続け、その候補は理由コード `plan_rejected` の承認不可となる
- **AND** 他の候補の計画は保存され、プロジェクトは `awaiting_approval` に遷移する

#### Scenario: 計画生成の時間上限超過
- **WHEN** テスト用 Check の計画生成が、候補ごとの時間上限を超えても戻らない
- **THEN** その候補は理由コード `plan_rejected` の承認不可となり、後段ステップは完了する

### Requirement: 計画ハッシュ
システムは承認可能な各候補に、計画ハッシュとして SHA-256 の小文字16進64文字を付与しなければならない（SHALL）。計画ハッシュの算出には、次の2つを入力として使わなければならない。

- 計画リクエスト列の正規形（順序、認証コンテキスト名、メソッド、URL、ヘッダ、本文、説明を含む）
- 計画で使う各認証コンテキストの資格情報表示（付与ヘッダ名とプレースホルダ表示値）

入力が同じなら計画ハッシュは同じ値に、いずれかが異なれば異なる値にならなければならない（MUST）。計画ハッシュの入力に資格情報の値を含めてはならない（MUST NOT）。

#### Scenario: 同じ入力から同じハッシュ
- **WHEN** 同じソース、OpenAPI、プロジェクト設定、認証コンテキスト構成、Check 構成を持つ2つのプロジェクトで調査を実行する
- **THEN** 両プロジェクトで、同じ候補 ID の候補の計画ハッシュは一致する

#### Scenario: 送信内容が変わればハッシュも変わる
- **WHEN** 2つの計画が、1件のリクエストの本文だけ異なる
- **THEN** 2つの計画ハッシュは異なる

#### Scenario: 資格情報の値はハッシュに影響しない
- **WHEN** 名前・種別・付与ヘッダ名・ID ヒントが同じで資格情報の値だけが異なる認証コンテキストで、それぞれ計画を生成する
- **THEN** 2つの計画ハッシュは一致する

### Requirement: 候補一覧 API
システムは `GET /projects/{id}/candidates` で、プロジェクトの候補と各候補の dry-run・承認状態を返さなければならない（SHALL）。応答の各項目は次のとおりとする。

- `project_id`、`state`
- `candidates`: 候補の配列。クラス、エンドポイント ID、SourceRef のファイル、行、候補 ID の順に並べる
- `warnings`: 調査警告
- `object_types`: オブジェクト種別の要約

各候補には次を含めなければならない。

- `id`、`class`、`endpoint`（ID、メソッド、パステンプレート）、`source_ref`（ファイル、行）、`rationale`、`tentative_severity`、`destructive`
- `approvable`
- `unapprovable_reason`: 承認不可のときは `{code, message}`、それ以外は `null`
- `plan`: 承認可能なときは `{base_url, plan_hash, requests}`、それ以外は `null`
- `approval`: `{status, approved_by, approved_at, plan_hash, via, destructive_confirmed}`。`status` 以外の項目には、承認済みのときは承認者のオペレータ ID・承認時刻・承認した計画ハッシュ・経路（`candidate` または `class`）・個別確認の有無を入れ、それ以外のときは `null` とする

`approval.status` は次の3値とする。

- `none`: 未承認
- `approved`: 現在の計画ハッシュで承認済み
- `invalidated`: 承認後に計画が変わって無効化され、まだ再承認されていない

この API はオペレータ認証を必須とし、状態に応じて次のとおり応答しなければならない。

- `created`・`investigating`: 409（code `invalid_state`）
- それ以外の状態: 200 と保存済みの内容
- 存在しないプロジェクト: 404（code `not_found`）
- 未認証: 401

#### Scenario: 承認待ちの候補一覧
- **WHEN** `awaiting_approval` のプロジェクトで `GET /projects/{id}/candidates` を送る
- **THEN** 200 が返り、各候補は `rationale`、`source_ref`、`destructive`、`approvable` を持つ
- **AND** 承認可能な候補は `plan.plan_hash` と `plan.requests` を持ち、`approval.status` は `none` である

#### Scenario: 調査中は取得できない
- **WHEN** `investigating` のプロジェクトで `GET /projects/{id}/candidates` を送る
- **THEN** 409（code `invalid_state`）が返る

#### Scenario: 存在しないプロジェクト
- **WHEN** 存在しないプロジェクト ID で `GET /projects/{id}/candidates` を送る
- **THEN** 404（code `not_found`）が返る

#### Scenario: 未認証
- **WHEN** `Authorization` ヘッダを付けずに `GET /projects/{id}/candidates` を送る
- **THEN** 401 が返る

#### Scenario: 計画前に失敗したプロジェクト
- **WHEN** 候補の保存後、計画の保存前に失敗した `failed` のプロジェクトで `GET /projects/{id}/candidates` を送る
- **THEN** 200 が返り、各候補は承認不可で理由コードは `not_planned` である

### Requirement: dry-run の表示と秘匿
システムは候補一覧の `plan.requests` に、保存した計画リクエストを計画内の順序どおりにすべて含めなければならない（SHALL）。各要素には次を含める。

- `auth_ctx`、`method`、`url`、`headers`（`{name, value}` の配列。プレースホルダの要素は `placeholder` が `true`）、`body`、`body_encoding`（`utf8` または `base64`）、`note`

認証コンテキストが `anonymous` 以外のリクエストには、その認証コンテキストの付与ヘッダを、値に実値ではなくプレースホルダ `{{auth:<名前>}}` を含む表示値で加え、プレースホルダであることを示さなければならない（MUST）。計画由来の URL、ヘッダ、本文は、監査と同じマスク規則でマスクしてから返さなければならない。マスクの対象は、認証系ヘッダの値と登録済み秘密値の出現箇所である。応答のどこにも、登録済みの資格情報の値を含めてはならない（MUST NOT）。

#### Scenario: 資格情報はプレースホルダで表示される
- **WHEN** 資格情報 `secret-token-A` を持つ bearer 種別の `userA` で送る計画リクエストを含む候補を取得する
- **THEN** そのリクエストの `headers` には、名前 `Authorization`、値に `{{auth:userA}}` を含み、プレースホルダであることを示す要素が含まれる
- **AND** 応答のどこにも `secret-token-A` は含まれない

#### Scenario: anonymous のリクエスト
- **WHEN** 認証コンテキスト `anonymous` で送る計画リクエストを含む候補を取得する
- **THEN** そのリクエストの `headers` にはプレースホルダの要素が含まれない

#### Scenario: 計画に登録済み秘密値が現れる
- **WHEN** 計画リクエストの本文に、登録済みの秘密値と同じ文字列が含まれる
- **THEN** 応答の `body` では、その文字列が `****` に置き換えられている

#### Scenario: バイナリ本文
- **WHEN** 計画リクエストの本文が UTF-8 として不正なバイト列である
- **THEN** `body_encoding` は `base64` であり、`body` は本文を base64 で表した文字列である

### Requirement: 調査警告とオブジェクト種別の提示
システムは候補一覧の `warnings` に、調査で保存されたすべての警告を返さなければならない（SHALL）。対象は、正規化の警告、静的解析の警告（未対応ルート、未対応記法など）、候補拒否の警告である。各警告には、種別コード、説明、出所（`normalization`・`static_analysis`・`investigation`）、関連するソース位置またはエンドポイント ID（ある場合）を含めなければならない。キーは `code`、`message`、`source`、`source_ref`（`{file, line}` または `null`）、`endpoint_id`（または `null`）とする。

候補一覧の `object_types` には、保存済み正規化モデルのオブジェクト種別を、種別名の昇順で返さなければならない（SHALL）。各要素には次を含める。

- `kind`（種別名）、`id_field`（ID 項目）、`id_params`（ID パラメータ。`{endpoint_id, param}` の配列）、`owner_fields`（所有者項目）、`tenant_fields`（テナント項目）、`confidence`（確度）
- `hinted_by`: その種別の既知 ID ヒントを1件以上持つ認証コンテキスト名の昇順配列

警告があっても、候補一覧の取得や承認を拒否してはならない（MUST NOT）。

#### Scenario: 未対応ルートの警告
- **WHEN** 調査で警告 `route_not_in_openapi` と `endpoint_without_handler` が保存されたプロジェクトの候補一覧を取得する
- **THEN** `warnings` には両方の警告が、コード・説明・出所 `static_analysis`・関連位置付きで含まれる

#### Scenario: オブジェクト種別とヒントの対応
- **WHEN** 正規化モデルに種別 `order`（ID パラメータ `GET /orders/{id}` の `id`）があり、`userA` だけが `order` の ID ヒントを登録しているプロジェクトの候補一覧を取得する
- **THEN** `object_types` には種別 `order` の要素があり、ID パラメータ（`GET /orders/{id}`, `id`）と `hinted_by` `["userA"]` を持つ

#### Scenario: オブジェクト種別が無い
- **WHEN** 正規化モデルのオブジェクト種別が0件のプロジェクトの候補一覧を取得する
- **THEN** `object_types` は空配列である

### Requirement: 承認 API の受付条件と入力
システムは `POST /projects/{id}/approvals` を、オペレータ認証済みで、プロジェクトが `awaiting_approval` のときに限り受け付けなければならない（SHALL）。リクエスト本文は JSON で、次の2つのキーを持つ。どちらか一方は1件以上を含まなければならない。

- `candidates`: `{id, plan_hash, confirm_destructive}` の配列。`plan_hash` と `confirm_destructive` は任意
- `classes`: クラス識別子の配列

それ以外の場合は、何も承認せず次の応答を返さなければならない。

- `awaiting_approval` 以外の状態: 409（code `invalid_state`）
- 存在しないプロジェクト: 404（code `not_found`）
- 未認証: 401
- 本文が JSON として不正、未知のキーを含む、両方の配列が空または欠落、クラス識別子の形式が不正: 422（code `invalid_request`）

承認の処理と状態遷移はプロジェクト単位で直列化しなければならない（MUST）。`verifying` への遷移が先に確定した後の承認要求は、409 で拒否しなければならない。

#### Scenario: 状態が awaiting_approval 以外
- **WHEN** `verifying` のプロジェクトに `POST /projects/{id}/approvals` を送る
- **THEN** 409（code `invalid_state`）が返り、承認は記録されない

#### Scenario: 空の承認要求
- **WHEN** 本文 `{"candidates":[],"classes":[]}` で `POST /projects/{id}/approvals` を送る
- **THEN** 422（code `invalid_request`）が返る

#### Scenario: 未知のキー
- **WHEN** 本文 `{"candidate_ids":["c-1"]}` で `POST /projects/{id}/approvals` を送る
- **THEN** 422（code `invalid_request`）が返り、承認は記録されない

#### Scenario: 未認証
- **WHEN** `Authorization` ヘッダを付けずに `POST /projects/{id}/approvals` を送る
- **THEN** 401 が返り、承認は記録されない

### Requirement: 候補単位とクラス単位の承認
システムは `candidates` に指定された各候補と、`classes` に指定された各クラスの候補を承認しなければならない（SHALL）。クラス指定で承認する対象は、そのクラスの候補のうち承認可能かつ破壊的でないものに限る。クラス指定に含まれる破壊的候補と承認不可の候補は承認せず、応答の `skipped` に理由付きで列挙しなければならない。

候補指定の各要素は、次の条件をすべて満たさなければならない。満たさない要素が1件でもあれば、要求全体を 422（code `approval_rejected`）で拒否し、何も承認してはならない（MUST NOT）。`details` には違反した要素と理由をすべて列挙しなければならない。

| 条件 | 違反時の理由 |
|---|---|
| 候補がプロジェクトに存在する | `candidate_not_found` |
| 候補が承認可能である | `candidate_not_approvable` |
| `plan_hash` を指定した場合は現在の計画ハッシュと一致する | `plan_hash_mismatch` |
| 破壊的候補では `plan_hash` を指定している | `plan_hash_required` |
| 破壊的候補では `confirm_destructive` が `true` である | `destructive_confirmation_required` |

`classes` に、登録済みの Check が無いクラスが含まれる場合も、理由 `class_not_registered` で同様に拒否しなければならない。破壊的でない候補の `confirm_destructive` は無視する。同じ候補が候補指定とクラス指定の両方に該当する場合は、候補指定による承認として1回だけ扱う。

#### Scenario: クラス単位の承認は破壊的候補を含まない
- **WHEN** 破壊的でないクラス `x_safe` に承認可能な候補 `c-1` があり、破壊的なクラス `x_destructive` に承認可能な候補 `c-2` がある状態で、本文 `{"classes":["x_safe","x_destructive"]}` を送る
- **THEN** 200 が返り、`c-1` は承認され、`c-2` は承認されずに `skipped` に理由付きで列挙される

#### Scenario: クラス単位の承認は承認不可の候補を飛ばす
- **WHEN** クラス `x_safe` に承認可能な候補 `c-1` と承認不可の候補 `c-3` がある状態で、本文 `{"classes":["x_safe"]}` を送る
- **THEN** 200 が返り、`c-1` は承認され、`c-3` は `skipped` に理由付きで列挙される

#### Scenario: 破壊的候補の個別承認
- **WHEN** 破壊的な候補 `c-2` に対し、現在の計画ハッシュ `h2` を使って本文 `{"candidates":[{"id":"c-2","plan_hash":"h2","confirm_destructive":true}]}` を送る
- **THEN** 200 が返り、`c-2` の `approval.status` は `approved`、個別確認ありとして記録される

#### Scenario: 個別確認フラグが無い破壊的候補
- **WHEN** 破壊的な候補 `c-2` に対し、本文 `{"candidates":[{"id":"c-2","plan_hash":"h2"}]}` を送る
- **THEN** 422（code `approval_rejected`）が返り、`details` に `c-2` と理由 `destructive_confirmation_required` が含まれる

#### Scenario: 計画ハッシュの不一致
- **WHEN** 候補 `c-1` の現在の計画ハッシュが `h1` のときに、本文 `{"candidates":[{"id":"c-1","plan_hash":"h0"}]}` を送る
- **THEN** 422（code `approval_rejected`）が返り、`details` に理由 `plan_hash_mismatch` が含まれ、`c-1` は承認されない

#### Scenario: 不正な要素を含む要求は全体を拒否する
- **WHEN** 承認可能な候補 `c-1` と、存在しない候補 `c-9` を `candidates` に指定して送る
- **THEN** 422（code `approval_rejected`）が返り、`c-1` も承認されない

#### Scenario: 承認不可の候補を指定する
- **WHEN** 理由コード `not_plannable` の承認不可候補 `c-3` を `candidates` に指定して送る
- **THEN** 422（code `approval_rejected`）が返り、`details` に `c-3` と理由 `candidate_not_approvable` が含まれる

### Requirement: 承認の追加性と冪等性
システムの承認は追加的でなければならない（SHALL）。既存の有効な承認を、承認 API によって取り消したり置き換えたりしてはならない。現在の計画ハッシュで承認済みの候補を再度承認した場合は、承認者・時刻・経路を変更せず、`approval` の監査イベントも追加してはならない（MUST NOT）。`invalidated` の候補を承認した場合は、新しい承認として記録しなければならない。

成功応答は 200 とし、次を返さなければならない。

- `approved`: 新たに承認した候補の `{candidate_id, plan_hash, via}` の配列
- `unchanged`: 既に承認済みだった候補 ID の配列
- `skipped`: クラス指定で承認しなかった候補の `{candidate_id, reason}` の配列
- `approved_total`: 応答時点で承認が有効な候補の総数

#### Scenario: 同じ承認を2回送る
- **WHEN** 候補 `c-1` を承認する同じ要求を2回送る
- **THEN** 2回目も 200 が返り、`c-1` は `unchanged` に含まれる
- **AND** `c-1` の承認者・承認時刻は1回目のままで、`approval` の監査イベントは1件だけである

#### Scenario: 承認の追加
- **WHEN** 候補 `c-1` を承認した後に、候補 `c-4` だけを指定して承認する
- **THEN** `c-1` と `c-4` の両方が `approved` であり、`approved_total` は 2 である

### Requirement: 承認の監査記録
システムは承認で1件以上の候補を新たに承認したとき、`audit-trail` に `approval` イベントを承認と同じトランザクションで記録しなければならない（SHALL）。イベントには次を含める。

- actor: 要求したオペレータ
- 操作: `granted`
- 要求で指定された候補 ID とクラス
- 新たに承認した各候補の候補 ID、計画ハッシュ、経路、破壊的候補の個別確認の有無

監査の記録に失敗した場合は、承認を確定させてはならない（MUST NOT）。

#### Scenario: 承認者と計画ハッシュの記録
- **WHEN** オペレータ `op-1` が候補 `c-1`（計画ハッシュ `h1`）を承認する
- **THEN** actor `op-1`、操作 `granted`、候補 `c-1`、計画ハッシュ `h1` を含む `approval` イベントが記録される

#### Scenario: 監査記録の失敗
- **WHEN** 承認処理で `approval` イベントの記録に失敗する
- **THEN** 要求はエラーになり、候補 `c-1` の `approval.status` は `none` のままである

### Requirement: 認証コンテキスト変更時の再計画と承認の無効化
システムはプロジェクトが `awaiting_approval` のときに認証コンテキストが登録・変更・削除されたら、その変更と同じトランザクションで全候補の計画を作り直さなければならない（SHALL）。作り直しには、変更後の認証コンテキストで組み立てた対象環境を使う。

作り直しの結果、有効な承認を持つ候補が次のいずれかに該当したら、その承認を無効化し、`approval.status` を `invalidated` にしなければならない。

- 計画ハッシュが変わった
- 承認不可になった

無効化した候補ごとに、`audit-trail` へ `approval` イベントを記録しなければならない。イベントには次を含める。

- actor: 認証コンテキストを変更したオペレータ
- 操作: `invalidated`
- 候補 ID、無効化前の計画ハッシュ、新しい計画ハッシュ（承認不可なら無し）
- 理由（`plan_changed` または `became_unapprovable`）

計画ハッシュが変わらなかった候補の承認は維持しなければならない（MUST）。それまで承認不可だった候補が承認可能になっても、自動で承認してはならない（MUST NOT）。

作り直しを完了できない場合は、認証コンテキストの変更も、計画と承認の変更も確定させてはならない（MUST NOT）。`created` のプロジェクトで変更されても、計画の生成は行わない。

#### Scenario: 認証コンテキストの削除で承認が無効化される
- **WHEN** `userA` と `userB` の ID ヒントで計画されて承認済みの候補 `c-1` があり、オペレータ `op-2` が `userB` を削除する
- **THEN** `c-1` は承認不可となり、`approval.status` は `invalidated` である
- **AND** actor `op-2`、操作 `invalidated`、候補 `c-1`、理由 `became_unapprovable` を含む `approval` イベントが記録される

#### Scenario: 計画が変わった候補の再承認
- **WHEN** 承認済み候補 `c-1`（計画ハッシュ `h1`）の計画が、認証コンテキスト `admin` の登録によって計画ハッシュ `h2` に変わる
- **THEN** `c-1` の `approval.status` は `invalidated`、`plan.plan_hash` は `h2` である
- **AND** `c-1` を `plan_hash` `h2` で承認し直すと、`approval.status` は `approved` になる

#### Scenario: 計画に影響しない変更では承認を維持する
- **WHEN** 認証コンテキスト `anonymous` だけを使う計画で承認済みの候補 `c-5` があり、認証コンテキスト `admin` が登録される
- **THEN** `c-5` の計画ハッシュは変わらず、`approval.status` は `approved` のままである
- **AND** `c-5` について操作 `invalidated` の `approval` イベントは記録されない

#### Scenario: 承認不可から承認可能になる
- **WHEN** 理由コード `not_plannable` の承認不可候補 `c-3` が、認証コンテキスト `userB` の登録によって計画可能になる
- **THEN** `c-3` は承認可能になり、`approval.status` は `none` である

#### Scenario: 再計画を完了できない
- **WHEN** 認証コンテキスト `admin` の登録に伴う再計画で、計画の保存がデータベースエラーになる
- **THEN** 登録はエラーになり、`admin` は登録されない
- **AND** 各候補の計画ハッシュと承認状態は変更前のままである

### Requirement: 動的検証への承認済み計画の引き渡し
システムは動的検証に対し、プロジェクトのうち承認が有効な候補だけについて、次を引き渡さなければならない（SHALL）。

- 候補
- base URL
- 保存済みの計画リクエスト列
- 計画ハッシュ
- Destructive フラグ
- 承認情報

引き渡しの前に、保存済みの計画リクエスト列と資格情報表示から計画ハッシュを再計算しなければならない。再計算した値が承認時の計画ハッシュと1件でも一致しない場合は、引き渡し全体をエラーとし、どの計画も引き渡してはならない（MUST NOT）。承認が無効または未承認の候補、承認不可の候補を引き渡してはならない（MUST NOT）。

#### Scenario: 承認済みの候補だけが引き渡される
- **WHEN** 候補 `c-1` が承認済み、`c-2` が未承認、`c-3` が `invalidated` のプロジェクトで、承認済み計画を取得する
- **THEN** 引き渡される計画は `c-1` の1件だけである

#### Scenario: 保存済み計画の改ざんを検出する
- **WHEN** 承認後に、データベース上の `c-1` の計画リクエストの URL が直接書き換えられた状態で、承認済み計画を取得する
- **THEN** 取得は計画ハッシュ不一致のエラーとなり、計画は1件も引き渡されない

### Requirement: 計画と承認の工程で能動送信しない
システムは計画の生成、再計画、候補一覧、承認の処理で、診断対象へ HTTP リクエストを送信してはならない（MUST NOT）。これらの処理に、診断対象への送信手段を渡してはならない。スコープ事前判定では名前解決を行ってはならない。これらの処理で LLM を呼び出してはならず、LLM が無効化されていても決定的な処理だけで完了しなければならない（SHALL）。

#### Scenario: 計画と承認で送信しない
- **WHEN** `start_url` と `allowed_api_domains` がローカルの観測用 HTTP サーバを指すプロジェクトで、調査・候補一覧の取得・承認・認証コンテキスト変更による再計画を行う
- **THEN** 観測用 HTTP サーバが受信したリクエストは0件である
- **AND** 当該プロジェクトの監査ログに `http_exchange` イベントは記録されていない

#### Scenario: LLM 無効でも計画が完了する
- **WHEN** LLM を無効化した設定で、候補を返すテスト用 Check を登録したプロジェクトを調査する
- **THEN** 候補の計画は保存され、プロジェクトは `awaiting_approval` に遷移する

#### Scenario: 計画工程は LLM を呼ばない
- **WHEN** フェイクの LLM サーバを設定したプロジェクトで、後段ステップ `verification_planning` と再計画を実行する
- **THEN** その間にフェイクの LLM サーバが受信した呼び出しは0件である
