# check-plugin-framework Specification

## Purpose
脆弱性クラスごとの Check プラグインが従う共通契約（候補提案・検証計画・動的検証）と、その登録・入出力検証・計画と送信の一致判定・証拠規則を定め、承認時に提示した dry-run と実際の送信内容の一致、および証拠に基づく判定を構造的に保証する。

## Requirements

### Requirement: Check プラグイン契約
システムは、すべての Check が脆弱性クラス（Class）、破壊性（Destructive）、候補提案（Propose）、検証計画（Plan）、検証（Verify）の5操作を提供することを要求しなければならない（SHALL）。Propose は正規化モデルのみを、Plan は候補と対象環境のみを入力とし、いずれにも送信手段（Sender）を与えてはならない（MUST NOT）。送信手段は Verify にのみ、フレームワークが用意したものを与える。Class と Destructive は同一の Check について常に同じ値を返さなければならない（MUST）。

#### Scenario: Propose と Plan では送信が発生しない
- **WHEN** 契約テストキットで Check の Propose と Plan を実行する
- **THEN** Propose と Plan には送信手段が渡されない
- **AND** 記録用フェイク Sender が記録する送信は0件である

#### Scenario: Destructive の値が変化する Check
- **WHEN** 呼び出しごとに Destructive が異なる値を返す Check を契約テストキットで検査する
- **THEN** 検査は不合格となり、Destructive の不一致が報告される

### Requirement: 対象環境と資格情報の非開示
システムは Plan と Verify に、対象 base URL、正規化モデル、利用可能な認証コンテキスト（名前、資格情報として付与されるヘッダ名、オブジェクト種別ごとの既知オブジェクトIDヒント）からなる対象環境を渡さなければならない（SHALL）。対象環境に資格情報の値（トークン、Cookie 値、API キー）を含めてはならない（MUST NOT）。資格情報を持たない認証コンテキスト `anonymous` は常に利用可能でなければならない（MUST）。

#### Scenario: 対象環境に資格情報の値が含まれない
- **WHEN** bearer 種別の認証コンテキスト `userA` が登録されたプロジェクトの対象環境が Check に渡される
- **THEN** Check は名前 `userA`、付与ヘッダ名 `Authorization`、既知オブジェクトIDヒントを参照できる
- **AND** 対象環境のどこにも `userA` のトークン値は含まれない

#### Scenario: 認証コンテキスト未登録時の anonymous
- **WHEN** 認証コンテキストが1件も登録されていないプロジェクトの対象環境が Check に渡される
- **THEN** 対象環境で利用可能な認証コンテキストは `anonymous` のみである

### Requirement: 脆弱性クラス識別子
システムは脆弱性クラスを、小文字英字で始まり小文字英数字とアンダースコアのみからなる文字列識別子で表さなければならない（SHALL）。MVP のクラスとして `bola`（オブジェクトレベル認可欠如）と `injection_sqli`（SQL インジェクション）を定義しなければならない（MUST）。

#### Scenario: MVP クラスの表現
- **WHEN** MVP のクラス識別子を JSON に出力する
- **THEN** それぞれ `"bola"` と `"injection_sqli"` として出力される

#### Scenario: 形式に反するクラス識別子
- **WHEN** クラス識別子が空文字列、`SQLi`、`bola-check` のいずれかである Check をレジストリに登録しようとする
- **THEN** 登録はクラス識別子不正のエラーで拒否される

### Requirement: Check レジストリ
システムは起動時に Check を登録するレジストリを構築し、同一クラスの Check が2つ以上登録された場合、または不正なクラス識別子を持つ Check が登録された場合は、該当クラスを示すエラーでサーバの起動を中止しなければならない（SHALL）。レジストリは登録済み Check をクラス識別子の昇順で一覧でき、クラス識別子で取得できなければならない（MUST）。起動完了後に Check を追加・削除してはならない（MUST NOT）。

#### Scenario: 同一クラスの重複登録で起動失敗
- **WHEN** クラス `bola` の Check が2つ登録された状態でサーバを起動する
- **THEN** サーバは起動せず、エラーには重複したクラス `bola` が示される

#### Scenario: 一覧はクラス識別子の昇順
- **WHEN** `injection_sqli`、`bola` の順に Check を登録してレジストリを構築する
- **THEN** 一覧は `bola`、`injection_sqli` の順で返り、各 Check の Destructive 値を参照できる

#### Scenario: 未登録クラスの取得
- **WHEN** 未登録のクラス `ssrf` をレジストリから取得する
- **THEN** 未登録であることを示す結果が返り、パニックやプロセス停止は発生しない

#### Scenario: Check が0件
- **WHEN** Check を1件も登録せずにサーバを起動する
- **THEN** サーバは起動し、レジストリの一覧は空である

### Requirement: 候補の必須項目検証
システムは Propose が返した各候補を下流へ渡す前に検証し、次のいずれかに該当する候補が1件でもあれば、その Check の Propose 結果を1件も下流へ渡さず、Check のクラスと違反理由を含むエラーを返さなければならない（SHALL）: クラスが提案元 Check のクラスと異なる、対象エンドポイント参照が正規化モデルに存在しない、SourceRef（ソース位置）が無い、SourceRef のファイルパスが空・絶対パス・`..` を含む、行番号が1未満、Rationale（疑わしい理由）が空白のみ、暫定重大度が `info` `low` `medium` `high` `critical` 以外。

#### Scenario: SourceRef の無い候補
- **WHEN** Check が SourceRef の無い候補を1件含む Propose 結果を返す
- **THEN** その Check の候補は1件も下流へ渡されない
- **AND** エラーには Check のクラスと SourceRef 必須違反が示される

#### Scenario: 不正なソースパス
- **WHEN** 候補の SourceRef のファイルが `/etc/passwd` または `../secret.go` である
- **THEN** 候補は不正として拒否される

#### Scenario: クラスの不一致
- **WHEN** クラス `bola` の Check がクラス `injection_sqli` の候補を返す
- **THEN** 候補は不正として拒否される

#### Scenario: 存在しないエンドポイント参照
- **WHEN** 候補が正規化モデルに存在しないエンドポイントIDを参照する
- **THEN** 候補は不正として拒否される

#### Scenario: Rationale が空白のみ
- **WHEN** 候補の Rationale が空白文字のみである
- **THEN** 候補は不正として拒否される

#### Scenario: 妥当な候補
- **WHEN** すべての必須項目を満たす候補が返される
- **THEN** 候補はIDが付与された状態で下流へ渡される

### Requirement: 候補IDと Propose 結果の決定性
システムは各候補のIDを、クラス、エンドポイントID、SourceRef のファイルと行、および Check が任意に与える識別子（discriminator）から決定的に導出しなければならない（SHALL）。同一IDの候補が同じ Propose 結果に複数含まれる場合は Check が返した順で最初の1件に統合し、結果はID昇順で返さなければならない（MUST）。Check は同一の正規化モデルに対して同一の候補集合を返さなければならない（MUST）。

#### Scenario: 同一入力で同一の候補ID
- **WHEN** 同じ正規化モデルに対して Propose を2回実行する
- **THEN** 2回の結果の候補IDと順序は一致する

#### Scenario: discriminator による区別
- **WHEN** Check が同一エンドポイント・同一ソース位置で discriminator が `q` と `name` の2候補を返す
- **THEN** 2候補は異なるIDを持つ

#### Scenario: 重複候補の統合
- **WHEN** Check がクラス・エンドポイント・ソース位置・discriminator がすべて同じ候補を2件返す
- **THEN** 結果には1件のみが含まれる

### Requirement: 計画リクエストの妥当性検証
システムは候補のクラスが Check のクラスと異なる場合は Plan を呼び出さずに拒否し、Plan が返した計画リクエスト列が次のいずれかに1件でも該当する場合は、計画全体を拒否して違反理由を含むエラーを返さなければならない（SHALL）。計画の一部だけを採用してはならない（MUST NOT）。
- 認証コンテキスト名が `anonymous` でも対象環境の認証コンテキストでもない
- メソッドが GET、HEAD、POST、PUT、PATCH、DELETE、OPTIONS 以外
- URL が絶対 http/https URL でない、対象 base URL とスキーム・ホスト・ポートが異なる、base URL のパス配下でない、ユーザ情報またはフラグメントを含む
- `Authorization`、`Proxy-Authorization`、`Cookie`、`Host`、`Content-Length`、`Transfer-Encoding`、`Connection` ヘッダ、または対象環境の認証コンテキストが資格情報として付与するヘッダ名を含む
- ヘッダ名が大文字小文字の違いだけで重複する、またはヘッダ値に CR・LF を含む
- URL・ヘッダ・本文のいずれかに予約列 `{{auth:` を含む
- 本文が上限（既定 64 KiB）を超える、またはリクエスト件数が上限（既定 200 件）を超える
- 人向け説明（Note）が空白のみ

#### Scenario: base URL と異なるオリジン
- **WHEN** base URL が `https://api.example.com` の対象環境で、Plan が `https://evil.example.net/orders/1` を含む計画を返す
- **THEN** 計画全体が拒否され、どの計画リクエストも採用されない

#### Scenario: 資格情報ヘッダの直接指定
- **WHEN** Plan が `Authorization: Bearer abc` ヘッダを含む計画リクエストを返す
- **THEN** 計画は拒否され、資格情報の付与は認証ハーネスの責務である旨が理由に示される

#### Scenario: 予約プレースホルダ列の混入
- **WHEN** Plan が本文に `{{auth:admin}}` を含む計画リクエストを返す
- **THEN** 計画は拒否される

#### Scenario: 未知の認証コンテキスト
- **WHEN** 対象環境に `userA` と `userB` しか無いのに、Plan が認証コンテキスト `admin` の計画リクエストを返す
- **THEN** 計画は拒否される

#### Scenario: ヘッダ値への改行混入
- **WHEN** Plan がヘッダ値に `\r\nX-Injected: 1` を含む計画リクエストを返す
- **THEN** 計画は拒否される

#### Scenario: 件数上限の超過
- **WHEN** 上限が既定値の状態で Plan が201件の計画リクエストを返す
- **THEN** 計画は件数上限超過として拒否される

### Requirement: 計画不能の明示
システムは Check が理由付きの「計画不能」を返せるようにし、計画不能をその他の失敗と区別できる形で呼び出し側へ返さなければならない（SHALL）。計画リクエストが0件の計画は、理由「計画リクエストが0件」の計画不能として扱わなければならない（MUST）。

#### Scenario: 理由付きの計画不能
- **WHEN** Check が「既知オブジェクトIDヒントを持つ非匿名の認証コンテキストが2つ未満」を理由に計画不能を返す
- **THEN** 呼び出し側は計画不能であることとその理由文字列を取得でき、内部エラーとは区別される

#### Scenario: 空の計画
- **WHEN** Plan がエラー無しで0件の計画を返す
- **THEN** 結果は理由「計画リクエストが0件」の計画不能として扱われる

### Requirement: 計画の決定性と正規形
システムは計画リクエスト列の正規形を定義し、同一の候補と同一内容の対象環境に対する Plan の結果の正規形はバイト単位で一致しなければならない（MUST）。正規形は計画内の順序を保持し、メソッドを大文字、URL のスキームとホストを小文字にして既定ポートを除去し、パスとクエリは元の表記のまま保持し、ヘッダ名を正規化して名前順に並べ、本文、認証コンテキスト名、Note を含まなければならない（SHALL）。この正規形は計画ハッシュの入力として用いる。

#### Scenario: 反復実行での一致
- **WHEN** 同じ候補と、同じ内容を持つ別インスタンスの対象環境で Plan を繰り返し実行する
- **THEN** すべての実行結果の正規形はバイト単位で一致する

#### Scenario: URL の表記揺れ
- **WHEN** 2つの計画が `https://API.Example.com:443/orders/1` と `https://api.example.com/orders/1` の違いしか持たない
- **THEN** 2つの計画の正規形は一致する

#### Scenario: 送信内容の差
- **WHEN** 2つの計画が本文または認証コンテキスト名だけ異なる
- **THEN** 2つの計画の正規形は異なる

#### Scenario: 順序の差
- **WHEN** 2つの計画が同じ計画リクエストを異なる順序で含む
- **THEN** 2つの計画の正規形は異なる

### Requirement: Verify の送信は計画済みリクエストに限定
システムは Verify の実行時に、Check からの各送信を与えられた計画（承認済み計画）の未使用エントリと照合し、一致した送信だけを下位の Sender へ渡さなければならない（SHALL）。一致とは、メソッド、正規化した URL、ヘッダ集合、本文、認証コンテキスト名がすべて同一であることとし、各エントリは1回だけ使用できる（同一内容の反復送信は計画に同数のエントリを含める）。一致しない送信は下位 Sender に渡さず計画外エラーで拒否し、拒否を呼び出し側が観測できるようにしなければならない（MUST）。計画の一部のみの送信（早期打ち切り）と任意の送信順序は許容する。フレームワークは計画リクエストから送信リクエストを組み立てる手段を Check に提供し、組み立てた送信リクエストから下位 Sender が認証コンテキスト名を取得できるようにしなければならない（MUST）。

#### Scenario: 計画外の送信
- **WHEN** Check が計画に含まれない `GET https://api.example.com/orders/2` を送信しようとする
- **THEN** 下位 Sender は呼ばれず、Check には計画外エラーが返る
- **AND** 呼び出し側は計画外送信の試行を観測できる

#### Scenario: 使用回数の超過
- **WHEN** 計画に1件しかない計画リクエストを Check が2回送信する
- **THEN** 1回目は下位 Sender に渡され、2回目は計画外として拒否される

#### Scenario: 組み立て後の改変
- **WHEN** Check が計画リクエストから組み立てた送信リクエストにヘッダを追加してから送信する
- **THEN** 送信は計画外として拒否される

#### Scenario: 認証コンテキストの取り違え
- **WHEN** 認証コンテキスト `userA` で計画されたリクエストを、Check が `userB` として送信する
- **THEN** 送信は計画外として拒否される

#### Scenario: 計画の部分送信
- **WHEN** 5件の計画のうち2件だけを Check が送信して判定を返す
- **THEN** 2件とも下位 Sender に渡され、Verify は正常に完了する

#### Scenario: 認証コンテキスト名の伝達
- **WHEN** Check が `userA` の計画リクエストから送信リクエストを組み立てて送信する
- **THEN** 下位 Sender は送信リクエストから認証コンテキスト名 `userA` を取得できる

### Requirement: 判定結果（Verdict）の表現
システムは判定結果を `vulnerable`、`not_vulnerable`、`inconclusive` の3値のみで表し、JSON ではこれらの文字列で入出力しなければならない（SHALL）。判定が未設定の場合は `inconclusive` として扱い、3値以外の文字列の読み込みはエラーにしなければならない（MUST）。

#### Scenario: JSON の往復
- **WHEN** 3値それぞれを JSON に出力して読み込み直す
- **THEN** 出力はそれぞれ `"vulnerable"`、`"not_vulnerable"`、`"inconclusive"` であり、読み込み結果は元の値と一致する

#### Scenario: 未知の値の読み込み
- **WHEN** JSON の判定値 `"maybe"` を読み込む
- **THEN** 読み込みはエラーになる

#### Scenario: 未設定の判定
- **WHEN** Check が判定値を設定しないまま結果を返す
- **THEN** 判定は `inconclusive` として扱われる

### Requirement: 証拠なしに vulnerable と判定しない
システムは Check が `vulnerable` を返した場合でも、実際に応答を受信した交信が1件以上記録され、かつ判定根拠（Reasoning）が空白のみでない場合に限り `vulnerable` を確定しなければならない（SHALL）。条件を満たさない場合は `inconclusive` に降格し、降格理由を判定根拠に記録しなければならない（MUST）。Verify 中に計画外の送信が1回でも試みられた場合は、Check の判定にかかわらず結果を `inconclusive` とし、契約違反を判定根拠に記録しなければならない（MUST）。

#### Scenario: 送信なしの vulnerable
- **WHEN** Check が1件も送信せずに `vulnerable` を返す
- **THEN** 結果は `inconclusive` となり、判定根拠に証拠不足による降格が記録される

#### Scenario: 全送信がエラー
- **WHEN** すべての送信が Sender のエラー（スコープ外など）で応答を得られないまま、Check が `vulnerable` を返す
- **THEN** 結果は `inconclusive` となる

#### Scenario: 判定根拠が空
- **WHEN** 応答を受信した交信があるが判定根拠が空のまま Check が `vulnerable` を返す
- **THEN** 結果は `inconclusive` となる

#### Scenario: 計画外送信を試みた Check
- **WHEN** Check が計画外の送信を1回試みた後に `not_vulnerable` を返す
- **THEN** 結果は `inconclusive` となり、判定根拠に契約違反が記録される

#### Scenario: 証拠付きの vulnerable
- **WHEN** 応答を受信した交信があり、Check が判定根拠付きで `vulnerable` を返す
- **THEN** 結果は `vulnerable` として確定する

### Requirement: 交信記録と Evidence の構成
システムは Verify 中に Check が行ったすべての送信試行を送信順に記録し、Evidence の交信一覧をこの記録のみで構成しなければならない（SHALL）。Check が独自に作成した交信は採用してはならない（MUST NOT）。各記録は、認証コンテキスト名、一致した計画エントリの位置（計画外なら無し）、Check が渡した時点のリクエスト（メソッド・URL・ヘッダ・本文）、応答（ステータス・ヘッダ・本文）またはエラー、送信開始時刻と所要時間を含まなければならない（MUST）。応答本文は上限（既定 1 MiB）まで記録して超過時は切り詰めた旨を示し、Check が読み取る応答本文は記録された本文と同一でなければならない（MUST）。フレームワークは交信内容をログに出力してはならない（MUST NOT）。

#### Scenario: 全送信試行の記録
- **WHEN** Check が3件送信し、そのうち1件が計画外として拒否される
- **THEN** 交信一覧は送信順に3件を含み、拒否された1件は計画エントリ位置が無くエラーが記録されている

#### Scenario: Check が作成した交信は無視
- **WHEN** Check が Evidence に独自の交信を設定して結果を返す
- **THEN** 結果の交信一覧はフレームワークが記録した交信のみで構成される

#### Scenario: 応答本文の切り詰め
- **WHEN** 上限が既定値の状態で 3 MiB の応答本文を受信する
- **THEN** 記録される本文と Check が読み取る本文はともに先頭 1 MiB であり、切り詰めた旨が記録される

#### Scenario: 下位で付与された資格情報は記録されない
- **WHEN** 下位の Sender が送信リクエストに資格情報ヘッダを付与してから送信する
- **THEN** 記録されたリクエストには、その資格情報ヘッダが含まれない

### Requirement: 実行時の障害隔離とキャンセル
システムは Propose・Plan・Verify の実行中に Check がパニックを起こした場合、プロセスを停止させずに、Check のクラスを含むエラーとして呼び出し側へ返さなければならない（SHALL）。Verify の実行コンテキストがキャンセルまたは期限切れになった後は、Check からの送信を下位 Sender に渡さずにキャンセルを示すエラーで拒否しなければならない（MUST）。

#### Scenario: Verify 中のパニック
- **WHEN** Verify の途中で Check がパニックを起こす
- **THEN** 呼び出し側には Check のクラスを含むエラーが返り、サーバは稼働を続ける
- **AND** パニック前に行われた交信の記録は取得できる

#### Scenario: キャンセル後の送信
- **WHEN** Verify の実行コンテキストがキャンセルされた後に Check が送信を試みる
- **THEN** 下位 Sender は呼ばれず、Check にはキャンセルを示すエラーが返る

### Requirement: Check 契約テストキット
システムは Check 実装者向けに、Check と検査入力（正規化モデル、対象環境、計画エントリごとの応答台本、期待判定）を与えると次の項目を自動検査する契約テストキットを提供しなければならない（SHALL）: クラス識別子の形式と Destructive の不変性、Propose 結果の決定性と候補の妥当性、Plan 結果の決定性（同内容の別インスタンス環境での反復実行を含む）と計画の妥当性、Verify が計画済みリクエストのみを各エントリ1回以内で送信すること、証拠規則の遵守、全送信がエラーになる場合に `vulnerable` を返さないこと、期待判定との一致。キットの記録用フェイク Sender は台本の応答のみを返し、ネットワーク接続を行ってはならない（MUST NOT）。

#### Scenario: 準拠した Check は合格
- **WHEN** 契約に準拠した参照用 Check を契約テストキットで検査する
- **THEN** すべての検査項目が合格する

#### Scenario: 計画外送信の検出
- **WHEN** 計画に無いリクエストを送信する Check を検査する
- **THEN** 検査は不合格となり、計画外送信が報告される

#### Scenario: 非決定的な計画の検出
- **WHEN** 現在時刻や乱数を計画リクエストに含める Check を検査する
- **THEN** 検査は不合格となり、正規形の不一致が報告される

#### Scenario: 証拠なし vulnerable の検出
- **WHEN** 送信せずに `vulnerable` を返す Check を検査する
- **THEN** 検査は不合格となり、証拠規則違反が報告される

#### Scenario: 期待判定との不一致
- **WHEN** 台本が脆弱性を示す応答を返すのに `not_vulnerable` を返す Check を、期待判定 `vulnerable` で検査する
- **THEN** 検査は不合格となり、期待判定と実際の判定が報告される

#### Scenario: 台本に無い応答要求
- **WHEN** 検査中に台本の定義が無い計画エントリへの送信が行われる
- **THEN** フェイク Sender は台本未定義を示すエラーを返し、外部への接続は発生しない
