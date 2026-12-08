# bola-check Specification

## Purpose
オブジェクトレベル認可欠如（BOLA / IDOR）を、ソースの静的ホットスポットから候補として提案する。候補ごとに、複数の認証コンテキストで同じオブジェクトを要求する非破壊の検証計画を作り、所有者本人との応答差分を比べて、証拠付きで `vulnerable`・`not_vulnerable`・`inconclusive` のいずれかに判定する。

## Requirements

### Requirement: BOLA Check の性質と登録
システムは、脆弱性クラス `bola` の Check を組み込み Check として、サーバ起動時にレジストリへ登録しなければならない（SHALL）。この Check は次を守らなければならない。

- Destructive は常に `false` とする。
- 計画・送信するリクエストのメソッドは GET または HEAD に限り、リクエスト本文を持ってはならない（MUST NOT）。
- クラスタグ `bola` の静的解析ルールを提供する。そのルールは、静的解析の起動時検証（クラスタグの一致、ルール ID の一意性、遠隔参照の禁止、対応言語と解析モード）に合格しなければならない（MUST）。
- 提案・計画・判定のいずれにも LLM を使ってはならない（MUST NOT）。

#### Scenario: 起動時に登録される
- **WHEN** サーバを起動してレジストリの一覧を参照する
- **THEN** クラス `bola` の Check が含まれ、その Destructive は `false` である

#### Scenario: 提供ルールが起動時検証に合格する
- **WHEN** BOLA Check を含む組み込み Check を登録した状態でサーバを起動する
- **THEN** 起動は成功する
- **AND** BOLA Check が提供するすべてのルールはクラスタグ `bola` を持つ

#### Scenario: LLM が無効でも判定できる
- **WHEN** LLM を無効化した設定で、BOLA 候補の提案・計画・検証を行う
- **THEN** LLM の呼び出しは0件で、判定結果が返る

### Requirement: 静的ルールの検出範囲
システムの BOLA 静的ルールは、HTTP ハンドラの中でパスパラメータ由来の値が DB 取得処理の引数に届き、かつ同じハンドラ関数の中に所有者・テナントの一致チェックが無い地点を、検出結果として報告しなければならない（SHALL）。シンク位置は DB 取得処理の呼び出し行とする。対象とする組み合わせは次のとおり。

- Go: net/http・echo のハンドラと、database/sql・GORM による取得
- Express（JavaScript/TypeScript）: ハンドラと、pg・mysql2・Sequelize による取得
- FastAPI・Flask: ハンドラと、DB-API 準拠ドライバ・SQLAlchemy（text 文と ORM）による取得

所有者・テナントの一致チェックとして、次の3形式を認識しなければならない（MUST）。

- コード上の比較: 所有者・テナント項目名に一致する項目（フィールド、属性、添字キー）を一方の辺に持つ等価・非等価の比較
- クエリ条件: 所有者・テナント列名とバインドプレースホルダの等価条件を含む SQL 文字列
- ORM のフィルタ条件: 所有者・テナント項目名をキーとするフィルタ指定（キーワード引数、where 条件のオブジェクト、条件構造体）

所有者・テナント項目名は、区切り文字（`_`・`-`）と大文字小文字を無視して比べる。語彙は正規化モデルの所有者・テナント項目推定と同じ次の一覧とする: `owner` `ownerid` `userid` `createdby` `authorid` `accountid` `customerid` `memberid` `uid` `tenant` `tenantid` `orgid` `organizationid` `organisationid` `workspaceid` `teamid` `companyid`。

次の値は入力元として扱ってはならない（MUST NOT）。

- クエリパラメータ・リクエスト本文・ヘッダ・Cookie 由来の値
- ハンドラの依存注入で得た認証主体の値

#### Scenario: 所有者チェックの無い取得を検出する
- **WHEN** echo のハンドラで `c.Param("id")` の値を database/sql の単一行取得に渡し、所有者の比較が無いソースを解析する
- **THEN** クラス `bola`、入力元がパスパラメータ `id`、シンク位置が取得呼び出しの行の検出結果が報告される

#### Scenario: 取得後のコード比較があれば報告しない
- **WHEN** 同じハンドラで、取得後に `order.UserID != user.ID` を比較して 404 を返すソースを解析する
- **THEN** クラス `bola` の検出結果は報告されない

#### Scenario: クエリ条件の所有者条件があれば報告しない
- **WHEN** net/http のハンドラで、`r.PathValue("id")` の値を GORM の `Where("id = ? AND user_id = ?", id, uid)` に渡すソースを解析する
- **THEN** クラス `bola` の検出結果は報告されない

#### Scenario: ORM のフィルタ条件があれば報告しない
- **WHEN** Express のハンドラで、Sequelize の `findOne({ where: { id: req.params.id, userId: req.user.id } })` を呼ぶソースを解析する
- **THEN** クラス `bola` の検出結果は報告されない

#### Scenario: JOIN 条件は所有者チェックとみなさない
- **WHEN** pg で `SELECT ... FROM orders o JOIN users u ON o.user_id = u.id WHERE o.id = $1` に `req.params.id` を渡し、ほかに所有者の比較が無いソースを解析する
- **THEN** クラス `bola` の検出結果が報告される

#### Scenario: 応答組み立てに使う所有者キーはチェックとみなさない
- **WHEN** 取得結果を `{ id: row.id, owner: row.owner }` として返すだけで、所有者の比較が無いソースを解析する
- **THEN** クラス `bola` の検出結果が報告される

#### Scenario: クエリパラメータは入力元にしない
- **WHEN** `req.query.category` の値を pg の検索クエリに渡すハンドラを解析する
- **THEN** クラス `bola` の検出結果は報告されない

### Requirement: 検証用ターゲットでの静的検出の正解一致
システムは、検証用ターゲットの全10変種に BOLA 静的ルールを適用したとき、正解マニフェストの `bola` の期待所見とクラス単位で一致する結果を返さなければならない（SHALL）。全10変種とは、`go-echo`・`node-express`・`python-fastapi`・`go-nethttp`・`python-flask` のそれぞれの vulnerable と fixed である。

- vulnerable 変種: `bola` 検出結果のシンク位置の集合が、マニフェストの `bola` シンク（file:line）1件とちょうど一致しなければならない（MUST）。
- fixed 変種: `bola` 検出結果が0件でなければならない（MUST）。
- 照合はルール ID に依存してはならない（MUST NOT）。

#### Scenario: vulnerable 変種で検出する
- **WHEN** 5言語の各 vulnerable 変種にルールを適用する
- **THEN** `bola` 検出結果のシンク位置の集合は、マニフェストの `bola` シンクの file:line だけからなる
- **AND** その検出結果の所属エンドポイントは `GET /orders/{id}` である

#### Scenario: fixed 変種で検出しない
- **WHEN** 5言語の各 fixed 変種にルールを適用する
- **THEN** `bola` 検出結果は0件である

#### Scenario: 検索エンドポイントには帰属しない
- **WHEN** 5言語の各 vulnerable 変種にルールを適用する
- **THEN** `GET /products/search` に帰属する `bola` 検出結果は無い

### Requirement: 候補の提案
システムは Propose で、正規化モデルの DataFlow のうち次の条件をすべて満たすものから `bola` 候補を生成しなければならない（SHALL）。

- クラスが `bola` である
- 所属エンドポイントがある
- 入力元の種別が `path` である
- 入力元の名前（OpenAPI 側の名前）が、そのエンドポイントについて、いずれかのオブジェクト種別の ID パラメータとして正規化モデルに登録されている

所属エンドポイント・シンク位置・入力元パラメータ名が同じ DataFlow は、1件の候補にまとめなければならない（MUST）。候補の内容は次のとおりとする（MUST）。

- 対象エンドポイント: 所属エンドポイント
- SourceRef: シンク位置
- 識別子（discriminator）: 入力元パラメータ名
- 暫定重大度: `high`

Rationale には次を含めなければならない（SHALL）。

- パラメータ名
- オブジェクト種別名
- シンク位置
- 根拠となったすべてのルール ID（昇順）
- 同じハンドラ内に所有者・テナントの一致チェックが見当たらない旨
- 正規化モデルが推定した所有者・テナント項目（ある場合）

条件を満たさない DataFlow から候補を作ってはならない（MUST NOT）。同一の正規化モデルからは、同一の候補集合を返さなければならない（SHALL）。HTTP メソッドが GET・HEAD 以外のエンドポイントでも候補は生成する（静的根拠をオペレータに示すため。計画は計画不能になる）。

#### Scenario: 典型的な候補
- **WHEN** 正規化モデルに次の2つがある状態で Propose を実行する
  - `GET /orders/{id}` に帰属し、入力元がパス `id`、シンクが `main.go:57`、ルールが `R1` の `bola` DataFlow
  - 種別 `order` のオブジェクト（ID パラメータ（`GET /orders/{id}`, `id`）、所有者項目 `owner`）
- **THEN** エンドポイント `GET /orders/{id}`、SourceRef `main.go:57`、discriminator `id`、暫定重大度 `high` の候補が1件返る
- **AND** Rationale には `id`・`order`・`main.go:57`・`R1`・`owner` が含まれる

#### Scenario: 同一地点の複数ルールを1件にまとめる
- **WHEN** ルール `R2` と `R1` が、同じエンドポイント・同じシンク位置・同じパラメータの `bola` DataFlow を生成している
- **THEN** 候補は1件だけ返り、その Rationale には `R1`・`R2` がこの順で含まれる

#### Scenario: ID でないパスパラメータは候補にしない
- **WHEN** `GET /reports/{year}` に帰属し入力元がパス `year` の `bola` DataFlow があり、`year` はどのオブジェクト種別の ID パラメータでもない
- **THEN** その DataFlow から候補は生成されない

#### Scenario: 帰属しない DataFlow や入力元不明は候補にしない
- **WHEN** 所属エンドポイントが空の `bola` DataFlow と、入力元の種別が `unknown` の `bola` DataFlow がある
- **THEN** どちらからも候補は生成されない

### Requirement: 計画の前提条件と計画不能
システムは Plan で次のいずれかに該当する場合、計画リクエストを返さず、理由付きの計画不能を返さなければならない（SHALL）。

- 候補のエンドポイントのメソッドが GET・HEAD 以外である。理由にはメソッド名と、副作用を伴いうるため計画しない旨を含める。
- 候補のパラメータを ID パラメータとするオブジェクト種別が、正規化モデルに無い。
- 対象オブジェクト種別の既知 ID ヒントを1件以上持つ非匿名の認証コンテキストが2つ未満である。理由には種別名と、ヒントを持つコンテキスト名の一覧を含める。
- 被害者に使える ID（他の適格コンテキストのヒントに含まれない ID）を持つ適格コンテキストが1つも無い。
- ID パラメータ以外の必須パラメータ（パス・クエリ・ヘッダ）の値を決められない、または必須の Cookie パラメータがある。理由にはパラメータ名と位置を含める。

理由の文字列は、同じ入力に対して常に同じでなければならない（SHALL）。

#### Scenario: ID ヒントを持つ主体が足りない
- **WHEN** 種別 `order` の候補に対し、`order` の ID ヒントを持つ非匿名の認証コンテキストが `userA` だけの対象環境で Plan を実行する
- **THEN** 計画不能が返り、理由には `order` と `userA` が含まれる

#### Scenario: 認証コンテキストが未登録
- **WHEN** 利用可能な認証コンテキストが `anonymous` だけの対象環境で Plan を実行する
- **THEN** 計画不能が返り、理由には種別名 `order` が含まれる

#### Scenario: 書き込み系メソッド
- **WHEN** `DELETE /orders/{id}` の候補に対して Plan を実行する
- **THEN** 計画不能が返り、理由には `DELETE` が含まれ、計画リクエストは1件も返らない

#### Scenario: 必須クエリパラメータの値が無い
- **WHEN** エンドポイントに例示値の無い必須クエリパラメータ `version` がある候補に対して Plan を実行する
- **THEN** 計画不能が返り、理由には `version` と `query` が含まれる

#### Scenario: 共有 ID しか無い
- **WHEN** `userA` と `userB` の `order` ヒントがどちらも `["5001"]` だけである
- **THEN** 計画不能が返る

### Requirement: 計画リクエストの構成
システムは、計画可能な候補について、次の規則で計画リクエスト列を生成しなければならない（SHALL）。

- 適格コンテキスト: 対象種別の ID ヒントを持つ非匿名の認証コンテキストを名前の昇順に並べ、先頭5件までを使う。
- 被害者 ID: 各適格コンテキストのヒント配列を登録順に見て、他の適格コンテキストのヒントに含まれない最初の ID とする。被害者 ID を持たないコンテキストは、他主体としてだけ参加する。
- 要求の並び: 被害者を名前の昇順に処理する。各被害者 V について、次の順で並べる。
  1. V 自身によるベースライン（主体 V）
  2. V 以外の各適格コンテキスト A（名前の昇順）による要求（主体 A）
  3. 資格情報なしの要求（主体 `anonymous`）
- URL: 対象 base URL にエンドポイントのパステンプレートを連結し、次の値で置き換える。
  - ID パラメータ: 被害者 ID をパスセグメントとしてエスケープした値
  - その他のパスパラメータ: そのパラメータを ID パラメータとする種別について、被害者が持つヒントの先頭値。無ければ OpenAPI の例示値
  - 必須のクエリ・ヘッダパラメータは例示値で設定し、任意のパラメータは付けない。
- 同じ被害者に対する要求は、主体だけが異なり、メソッド・URL・ヘッダはすべて同一とする。
- 資格情報ヘッダ・Cookie ヘッダ・本文を含めてはならない（MUST NOT）。
- 各要求の説明（Note）には、役割（ベースライン・他主体・匿名）、主体名、被害者名、種別名、ID を記載し、資格情報を含めてはならない（MUST NOT）。

同一の候補と同一内容の対象環境からは、バイト単位で同一の計画を生成しなければならない（MUST）。

#### Scenario: 3主体での計画
- **WHEN** base URL `http://wk-target-go-echo-vulnerable:8080` で、`order` のヒントを `userA` が `["1001","1002"]`、`userB` が `["2001","2002"]`、`admin` が `["3001"]` 持つ対象環境で、`GET /orders/{id}` の候補を計画する
- **THEN** 計画は12件で、次の順に並ぶ
  1. 被害者 `admin`（`/orders/3001`）: `admin`、`userA`、`userB`、`anonymous`
  2. 被害者 `userA`（`/orders/1001`）: `userA`、`admin`、`userB`、`anonymous`
  3. 被害者 `userB`（`/orders/2001`）: `userB`、`admin`、`userA`、`anonymous`
- **AND** すべて GET で、本文・`Authorization` ヘッダ・`Cookie` ヘッダを持たない

#### Scenario: 共有 ID を被害者 ID に使わない
- **WHEN** `order` のヒントを `userA` が `["5001","1001"]`、`userB` が `["5001","2001"]` 持つ
- **THEN** 被害者 ID は `userA` が `1001`、`userB` が `2001` になる

#### Scenario: ID のエスケープ
- **WHEN** 被害者 ID が `a/b` である
- **THEN** 計画リクエストの URL のパスには `a%2Fb` が1つのセグメントとして入る

#### Scenario: 適格コンテキストの上限
- **WHEN** 対象種別のヒントを持つ非匿名の認証コンテキストが7つある
- **THEN** 名前の昇順で先頭5つだけが計画に現れる

#### Scenario: 反復しても同一の計画になる
- **WHEN** 同じ候補と、同じ内容を持つ別インスタンスの対象環境で、Plan を繰り返し実行する
- **THEN** すべての計画の正規形はバイト単位で一致する

### Requirement: 送信順序と打ち切り
システムは Verify で、Plan と同じ規則で計画を組み立て直し、その計画リクエストだけを計画の順序で1件ずつ送信しなければならない（SHALL）。各計画リクエストは1回までとし、再送してはならない（MUST NOT）。被害者のベースラインが有効でない場合は、その被害者に対する残りの要求を送信してはならない（MUST NOT）。実行がキャンセルされた場合は、以降の要求を送信せず、判定を `inconclusive` としなければならない（SHALL）。

#### Scenario: ベースライン失敗で打ち切る
- **WHEN** 被害者 `userB` のベースラインが 404 を返す
- **THEN** 被害者 `userB` に対する他主体と匿名の要求は送信されない
- **AND** 他の被害者に対する要求は送信される

#### Scenario: 計画外の送信をしない
- **WHEN** 契約テストキットで BOLA Check を検査する
- **THEN** 計画外の送信は0件で、各計画エントリの送信は1回以内である

#### Scenario: キャンセル
- **WHEN** 2件目の送信の後に実行がキャンセルされる
- **THEN** 3件目以降は送信されず、判定は `inconclusive` になる

### Requirement: 応答の同等性
システムは、非所有主体の応答がベースラインと「同等のオブジェクト」であるかを、次の規則で判定しなければならない（SHALL）。

- ベースラインが有効である条件:
  - GET: 2xx で本文が空でない。本文が JSON の場合は、null・空オブジェクト・空配列でない。
  - HEAD: 2xx である。
- どちらかの本文が記録上限で切り詰められている場合は、同等としない。
- 次のいずれかを満たす場合を同等とする。
  - 両方の本文が JSON として解釈でき、キー順と空白を除いて同一である。
  - JSON として解釈できない場合、本文のバイト列が同一である。
  - 両方が JSON オブジェクトで、次の2つを満たす。
    - 正規化モデルが推定した ID 項目の値が両者で等しく、要求した ID と一致する。
    - 正規化モデルが推定した所有者・テナント項目のうち、ベースラインにあるものの値がすべて等しい。
- HEAD では本文で同一性を確かめられないため、同等としない。

#### Scenario: バイト単位で同一
- **WHEN** ベースラインと他主体の応答がともに 200 で、本文がバイト単位で同一である
- **THEN** 同等と判定される

#### Scenario: キー順だけが異なる JSON
- **WHEN** 2つの応答本文が、キー順と空白だけ異なる JSON オブジェクトである
- **THEN** 同等と判定される

#### Scenario: 要求ごとに変わる項目だけが異なる
- **WHEN** 種別 `order` の ID 項目が `id`、所有者項目が `owner` と推定されている
- **AND** ID `2001` を要求した2つの応答が、`{"id":2001,"owner":"userB","fetched_at":...}` の形で `fetched_at` だけ異なる
- **THEN** 同等と判定される

#### Scenario: 別のオブジェクト
- **WHEN** 被害者 `userB` の ID `2001` への他主体の要求が、200 と `{"id":1001,"owner":"userA"}` を返す
- **THEN** 同等とは判定されない

#### Scenario: 切り詰められた本文
- **WHEN** 他主体の応答本文が記録上限で切り詰められている
- **THEN** 同等とは判定されない

#### Scenario: 空のベースライン
- **WHEN** GET のベースラインが 200 で、本文が `{}` である
- **THEN** ベースラインは有効でないと判定される

### Requirement: 差分オラクルによる判定
システムは送信結果から、次の規則で判定しなければならない（SHALL）。

非所有主体は、被害者以外の適格コンテキストと `anonymous` とする。各非所有主体の結果を次の3つに分類する。

- 露出: 2xx で、ベースラインと同等
- 拒否: 401・403・404
- 不明: それ以外のステータス（3xx を含む。リダイレクトは追従しない）、同等でない 2xx、送信エラー、未送信

被害者ごとの判定は、次の順に最初に当てはまるものとする。

1. ベースラインが有効でない → `inconclusive`
2. `anonymous` が露出し、エンドポイントの OpenAPI 上の認可要件の状態が `required` でない → `inconclusive`（公開リソースの可能性）
3. いずれかの非所有主体が露出 → `vulnerable`
4. すべての非所有主体が拒否 → `not_vulnerable`
5. それ以外 → `inconclusive`

候補の判定は、いずれかの被害者が `vulnerable` なら `vulnerable`、すべての被害者が `not_vulnerable` なら `not_vulnerable`、それ以外は `inconclusive` としなければならない（MUST）。

#### Scenario: 他主体が所有者のオブジェクトを取得できる
- **WHEN** 被害者 `userB` のベースラインが 200 で、`userA` による `/orders/2001` がベースラインと同一の本文で 200 を返す
- **THEN** 判定は `vulnerable` である

#### Scenario: 全主体が拒否される
- **WHEN** 全被害者のベースラインが 200 で、他主体の要求がすべて 404、匿名の要求がすべて 401 を返す
- **THEN** 判定は `not_vulnerable` である

#### Scenario: 一部の主体の結果が不明
- **WHEN** 被害者 `userB` について、`userA` の要求が 404、`admin` の要求が 500 を返し、露出は無い
- **THEN** 判定は `inconclusive` である

#### Scenario: 公開リソースの可能性
- **WHEN** 認可要件の状態が `none` のエンドポイントで、匿名の要求がベースラインと同等の本文で 200 を返す
- **THEN** 判定は `inconclusive` で、判定根拠に公開リソースの可能性が示される

#### Scenario: 認証必須なのに匿名で取得できる
- **WHEN** 認可要件の状態が `required` のエンドポイントで、匿名の要求がベースラインと同等の本文で 200 を返し、他主体の要求は 404 を返す
- **THEN** 判定は `vulnerable` である

#### Scenario: ベースラインが失敗する
- **WHEN** すべての被害者のベースラインが 401 を返す
- **THEN** 判定は `inconclusive` である

#### Scenario: リダイレクト応答
- **WHEN** 他主体の要求が 302 を返し、ほかに露出が無い
- **THEN** その主体の結果は不明に分類され、判定は `inconclusive` である

#### Scenario: 被害者ごとの結果が混在する
- **WHEN** 被害者 `userA` が `vulnerable`、被害者 `userB` が `inconclusive` に当たる結果である
- **THEN** 候補の判定は `vulnerable` である

### Requirement: 判定根拠の記録
システムは判定ごとに、次の内容を決定的な順序で判定根拠に記録しなければならない（SHALL）。

- 被害者・主体ごとの結果: 主体名、被害者名、種別名、ID、ステータスコードまたは送信エラーの種別、分類
- 適用した判定規則

判定根拠に、応答本文と資格情報を含めてはならない（MUST NOT）。`vulnerable` の判定根拠には、露出を示した主体と被害者の組を必ず含めなければならない（MUST）。

#### Scenario: 露出した組の記録
- **WHEN** `userA` が被害者 `userB` の `order` `2001` を 200 で取得でき、判定が `vulnerable` になる
- **THEN** 判定根拠には、主体 `userA`、被害者 `userB`、種別 `order`、ID `2001`、ステータス `200`、分類「露出」が含まれる

#### Scenario: 本文と資格情報を含めない
- **WHEN** 応答本文にトークンのような文字列を含む交信を判定する
- **THEN** 判定根拠に応答本文の内容は含まれず、どの認証コンテキストの資格情報の値も含まれない

### Requirement: 検証用ターゲットでの動的判定
システムは、検証用ターゲットのうち実行可能な3言語（`go-echo`・`node-express`・`python-fastapi`）の `GET /orders/{id}` の候補を、次の条件で計画・検証したとき、vulnerable 変種では `vulnerable` を、fixed 変種では `not_vulnerable` を返さなければならない（SHALL）。

- 認証コンテキストとして、正解マニフェストのユーザー `userA`・`userB`・`admin` を与える。
- 各ユーザーには、所有する注文 ID を種別 `order` の ID ヒントとして与える。

vulnerable の判定は、応答を受信した交信を証拠として含まなければならない（MUST）。

#### Scenario: vulnerable 変種
- **WHEN** 3言語の各 vulnerable 変種で検証する
- **THEN** 判定は `vulnerable` で、証拠には12件の交信が含まれる
- **AND** 判定根拠には、被害者と他主体の全6組が「露出」として記録される

#### Scenario: fixed 変種（admin を含む）
- **WHEN** 3言語の各 fixed 変種で検証する
- **THEN** 判定は `not_vulnerable` である
- **AND** `admin` による他ユーザーの注文の要求は、すべて「拒否」（404）に分類される
