# Obsidian AI Pipeline

> **⚠️ 注意: 個人用ワークフローツール**
> このリポジトリは私自身の Obsidian Vault 構造に特化した個人用自動化ツールです。**汎用の OSS プロダクトとして設計されていません。**
> AI 駆動の自律型ファイル分類パイプラインの設計リファレンスとして公開しています。

OneTab からエクスポートした URL リストを読み込み、Web ページを自動取得・抽出・AI 分類して Obsidian Vault へ保存する自動化パイプラインです。

---

## ドキュメント

| ドキュメント | 内容 |
|---|---|
| 本 README | 導入・アーキテクチャ・主要機能・環境要件・セットアップ・基本実行コマンド |
| [docs/cli-reference.md](docs/cli-reference.md) | 実行コマンドリファレンス（フォルダルール同期 / X ブックマーク取り込み / ハンズオン生成 / 中断再開 / ナレッジ統合 / 対話型レビュー） |
| [docs/SPECIFICATION.md](docs/SPECIFICATION.md) | 詳細仕様（X ブックマーク取得 / ファイル構成） |
| [docs/tool-use.md](docs/tool-use.md) | Tool Use (Function Calling) 実行レイヤー（最小権限 / Vault サンドボックス / Human-in-the-Loop 承認） |
| [docs/security/git-command-guards.md](docs/security/git-command-guards.md) | Claude Code の Bash / Git ガード（許可する形式・fail-closed の範囲・拒否されたときの書換え） |

<!-- PR191:R57:README:BEGIN -->

[R61追加修復の契約](docs/security/git-command-guards.md#current-guard-contract)は、見つからないcommandで実選択されるhandler、`wait -p`の代入先と後続proof、Gitのactive operation/routeで選ぶ実効helperを扱う。選択条件・正常対照・停止費用を示し、新sourceの全件・同head CI・fresh reviewの完了は別に確認する。未使用のhandler、通常scalar/PID待機、設定getter・inactive status等の正常対照を維持できるかを確認する。実選択source・代入先・設定contextを確認できなければUNKNOWNとして理由を示す。

R59/R60の共有入力上限（JSON全体1 MiB・decoded commandのUTF-8 32 KiB）と、Hookの一起動全体のcommand visit 4,096回・source累計262,144 UTF-16 code unitsを引き継ぐ。後段の追加解析・直接のshell解析も同じ予算を使い、超過は部分結果を許可根拠にせず即座にUNKNOWN。長い通常本文・heredoc・多数の関数呼出しも止まり得る。同じ目的・対象・操作・順序・cwd/env/config/sourceを保てる対応形がなければownerへ不足条件を示す。[R60の資源境界と限界](docs/security/git-command-guards.md#r60-resource-contract)を参照する。

現在の入口は `current-guard-contract` に固定し、[R57の契約](docs/security/git-command-guards.md#r57-current-contract)と以下のround別本文・件数・日時は当時の履歴として読む。元8,696入力・oracleと既存profile/policy契約を保ち、新sourceの全件・同head CI・両fresh reviewと指摘処理・公開本文一致は別に確認する。merge判断はownerに残す。

<!-- PR191:R57:README:END -->

<!-- PR191:R56:README:BEGIN -->

R56当時の修復候補は[R56: 子の検索条件と確定した禁止理由](docs/security/git-command-guards.md#r56-absolute-policy-child)を参照する。sudo/doas後のbare programの検索未資格と、実際のPATH/FPATH変更を分ける。必要なwrapperを残し、全実行段を独立して確認できるabsolute clientの確定した送信禁止はFORBIDDENを保つ。bare child・未確認の中間wrapper・子shell内の別検索や、実際の環境変更等のUNKNOWNは維持する。これは権限・認証・policyやclient全体の安全認証ではない。旧8,696入力・oracle・654宣言を保持し、新sourceの全件・CI・両fresh reviewは取得前に合格へ持ち越さない。

<!-- PR191:R56:README:END -->

<!-- PR191:R54:README:BEGIN -->

実行体選択の契約は[R54: 実行ファイルの選択](docs/security/git-command-guards.md#r54-executable-selection)を参照する。commit前の読取や対応する送信clientを、名前だけで既知のプログラムと扱わず、継承PATHの先頭実行候補を固定installのrealpathと照合する。各wrapperとchildの検索条件を分け、環境消去・PATH欠落・未資格のdefault検索を元のPATHで補わない。独自install、欠落したclient、未解決の検索条件はUNKNOWNになり得る。通常のbuiltinと確認できたsystem/Homebrew installの対照を別に保つ。元の試験期待と環境条件付きprofileを別に記録する。以下の履歴の成功を、実行体確認を加えたsourceや別headのCI・fresh reviewの証拠へ持ち越さない。

<!-- PR191:R54:README:END -->

<!-- PR191:R55:README:BEGIN -->

[R55: 権限変更wrapperの子検索と宣言全件の試験証拠](docs/security/git-command-guards.md#r55-current-contract)では、sudo/doasが選ぶchildの検索条件をHookの継承PATHで代用しない。通常目的のbare childもUNKNOWNになり得る。必要なsudo/doasを保持したabsolute childは実行体選択を確認する候補であり、権限・認証・設定や子shell内の別検索の認証ではない。試験text出力は固定profileの全654宣言について、条件が非適用のpresent/I/O不明でも元期待と実wireを残す。旧646宣言を保持し、policyを経た子検索が未資格の既存8入力だけを追加宣言する。元8,696 oracleと追加8件の元FORBIDDEN期待に対するFAILを残し、新sourceの全件・CI・fresh reviewは取得前に成功へ持ち越さない。

<!-- PR191:R55:README:END -->

<!-- PR191:R51:README:BEGIN -->

R51当時のガード修復候補は[R51の契約](docs/security/git-command-guards.md#r51-current-contract)を参照する。直接のspecial builtinへのprefix代入は、shellのmode・版によるexport永続性を未資格のまま非exportとは扱わない。追跡済みのGH metadata等も同じ境界に含め、ordinaryなGH_HOSTでもこの特殊prefix形式はUNKNOWNになり得る費用を明記する。getentの完全なservice値の後の真正queryを保ち、検証器では未知のdeny理由をBROKENとして失敗させる。旧8,696入力・oracleを維持し、新headの全件・CI・両fresh review・指摘処理は取得前に合格へ持ち越さない。以下は当時の履歴である。

<!-- PR191:R51:README:END -->

<!-- PR191:R50:README:BEGIN -->

### R50: child環境のexport属性とgetentの正常query

`POSIXLY_CORRECT`のshell内の値と、外部clientが継承するexport属性を分ける。未exportの先行代入だけでchildのoption順序を変えたと判断せず、不明なpresenceは対象選択が変わる箇所でUNKNOWNとして止める。getentのdatabase後の真正query、実delimiterと消費DATAも固定consumerに従って区別する。[R50当時の契約・正常対照・制限](docs/security/git-command-guards.md#r50-current-contract)を参照する。

loggerのfile/message優先とsocket-errorsのarityについては、helpや古い診断文と実consumerを照合し、固定util-linux2.41.2と矛盾する変更を採用しない。Hook試験では未知deny prefixをBROKENとして検出する。これは修復作業中の契約であり、新sourceの全件・同head CI・両fresh reviewとthread処理は実測後に別途確認する。旧8,696入力・oracleと原FAIL/NEは保持する。

<!-- PR191:R50:README:END -->

<!-- PR191:R49:README:BEGIN -->

### R49: getentの名前解決とremote loggerの送信元

`getent`のhost系databaseへ渡すkeyと、util-linux `logger`の明示remote server・header・message・file/stdinを、既存の生成元追跡へ結び付ける。[版・対応条件・正常対照・停止後の出口](docs/security/git-command-guards.md#r49-current-contract)を参照する。local loggerや静的ordinaryなremote messageを一律禁止しない。`logger --no-act`でもserverの名前解決・接続は残るため、送信本文の抑止とresolverの判定を分ける。

2026-10-19の修復作業中の記述であり、公開基点`30c3616`への新2件を扱う。旧headのCI・両review完了を新sourceへ持ち越さず、統合全件・新head CI・fresh両reviewと指摘処理は別に確認する。

<!-- PR191:R49:README:END -->

<!-- PR191:R48:README:BEGIN -->

### ガードの必須CI

ガードの検証は、必須の `Pipeline (root) - test & typecheck` 内で、全component test・独立したfilename parity・全L2入力bankを順に実行する。[R48のCI契約と再実行コマンド](docs/security/git-command-guards.md#r48-ci-contract)を参照する。受入済みbankの固定consumer条件を保つため、CI内だけで公式sourceのSHA-256を固定したGit 2.54.0を用意する。利用者のローカルGitやNodeの版を変更する手順ではない。

2026-10-19のR48修復作業中の記述であり、新headのCI成功を先取りしない。ローカルの成功数、CIで実行する範囲、同headのfresh reviewと指摘処理は別に確認する。

<!-- PR191:R48:README:END -->

<!-- PR191:R47:README:BEGIN -->

### R47: filesystemの`-C`・loader環境・active launcherと試験能力

**修復作業中のsnapshot**。2026-10-19 02:35:24 JST時点、公開基点head `ec3bd520ef450fb2899bef1f33618417158e4ff8` に対する未commitのR47 candidateは修復作業中であり、この当時の最終source固定・統合全件・新公開head／同head CI／両fresh reviewと全指摘処理は未取得・PENDINGである。

[R47当時の契約・通常費用・同目的の出口](docs/security/git-command-guards.md#r47-current-contract)へ集約する。Git `-C`のorderedなphysical CWDと、calleeのraw PATH候補lookup/native realpathを結ぶ。AG/EGではそのCWDとGitがlexical normalizeするadd pathspecを分け、親canonical化と最終in-tree symlink個別entryを保つ。通常root-link個別追加はALLOW、`link/..`のroot包括はFORBIDDENの対照とし、外側symlinkからrootへのselectionが不明ならUNKNOWN。loaderの有限15名は実backendのactive/inactiveと既知emptyを区別し、実行前sourceを確認できなければ普通のcommitやhelp/versionでもUNKNOWNになり得る。native依存testは実Gitの`--no-lazy-fetch --version`成功能力とfsmonitorの別条件でgateし、不対応時はnative群をskipしてpure DTOを維持する。Git2.54固定consumer資格はさらに別条件である。

`capsh`（libcap2.77）と`start-stop-daemon`（dpkg1.22.22）のactive sourceは、identity・shell/executable・cwd/env/backendが未資格なら普通のprintfでもUNKNOWNとする。真正query・消費DATAはpinned consumerの有限境界だけで区別し、`capsh --version`のusage-errorを真正versionとは呼ばない。必要なlauncher・loader・実行条件を外して同目的の代替とはせず、同じ対象・操作・条件を保つ対応形がなければownerへ不足を示す。個別操作承認はHook停止承認ではない。

この追補はAPI／実送信やactive launcher・loader constructorのnative成立、新L3・全OS保証を含まない。旧8696 bank/oracleと原FAIL/NE、以下のround本文・日時・数値は履歴として保持する。

<!-- PR191:R47:README:END -->

<!-- PR191:R46:README:BEGIN -->

### R46: commitのGit実行体・選択env・cwdに結び付くown検査

**修復作業中のsnapshot**。2026-10-19 00:15:41 JST時点、公開基点head `c3b8371b35550f01587d944c5b0d35ea75b234b6` に対する未commitのR46 candidateは修復作業中であり、この当時の最終source件数・統合全件・新公開head／同head CI／両fresh review・全指摘処理は未取得・PENDINGである。 同公開headのCodex normal review5563562682は2026-10-18 23:58:48 JST、CodeRabbit normal full5563566259は23:59:20 JSTに完了したが、23:59:45.256–23:59:52.394 JST取得の全220threadには新3件（Codex P1 4307502905・4307502909、CR Minor4307504522）が未解決で残る。

[R46当時の契約・通常費用・同目的の出口](docs/security/git-command-guards.md#r46-current-contract)へ集約する。PATHから自己追加したGitを信頼起点にせず、既知固定installのrealpathと解析したcommitのprogram・selected env・cwdを結合する。absoluteの既知Gitとbare Gitのselected PATH先頭候補を区別し、`env -u`／unset／`env -i`で除いたtracked値を継承環境から復活させない。

未知install・動的/欠落PATH・`command -p`・未復元envでは通常commitもUNKNOWNになり得る。同じ対象・操作・実行体・cwd/env/config条件を保つ対応形を使い、保てなければownerへ不足条件を示す。必要条件を外した形やHook停止を同等の代替とはしない。own検査copyのsanitationや同contextで得たGit2.54 bannerは、実行予定sourceの安全性・binary内容由来・置換race・全OSを認証しない。以下のR44以前のround本文・日時・数値は当時cutの履歴として全文保持する。

**R46局所調整snapshot**: 2026-10-19 00:43:29 JST時点、公開基点head `c3b8371b35550f01587d944c5b0d35ea75b234b6` に対する未commit candidateの最終新freeze・統合資格・新head/CI/freshは当時未取得・PENDINGである。 index/config検査の環境projectionを従来のactual reader/outboundのwide trackingから分離し、index専用ではAUTHOR/COMMITTERのNAME/EMAIL/DATE計6値を検査envへ載せない。実commit identityと送信policyは別wide guardで維持する。静的なordinary/identity向けnameref宣言だけをindex namespace不明とはしない一方、Git/PATH/config等の重要name/target参照や動的・無代入・未対応targetはUNKNOWNとし、後者をactual childのenv-i clear以外で勝手に解除しない。nameref全般の対応保証ではない。初回全件の過剰拒否FAILと元期待は保持し、前記の同目的条件を保つ代替とowner出口を変えない。

<!-- PR191:R46:README:END -->

<!-- PR191:R44:README:BEGIN -->

### R44: proxy選択・複合empty shadow・sg/newgrpのsource境界

**修復作業中・最終受入PENDINGのsnapshot**。2026-10-18 14:46:08 JST時点、公開基点head `533a48fb08e3f27c9821eb4e145c5dc683aca670` に対する未commitのR44 candidateを対象とする。同headのCodex full5561591680は14:29:13 JST、CodeRabbit full5561600706は14:33:08 JSTに正常完了したが、14:35:36.049 JST取得の全216threadは未解決4件（Codex4305869528・4305869532・4305869534、CR4305878612）。R43承認済み公開op01–09は完了、条件付きop10は未実施であり、このsnapshotでは新R44 sourceの最終件数・全件、新公開head／同headCI／両fresh reviewと全指摘処理は当時未取得・PENDINGである。

[R44当時の契約・通常費用・同目的の出口](docs/security/git-command-guards.md#r44-current-contract)へ集約する。commit前の非query object/index-capable readerでは、順序付き`core.gitProxy`と`GIT_PROXY_COMMAND`のpresence/empty、first matching domain・`none`を保つ。未知のpromisor hostに対して有効になり得るproxy programが残ればUNKNOWNで、正当なproxyを使うlocal readerとcommitも止まり得る。actual選択を保ち、own検査copyから変数を除くことをsource安全性の証明にしない。

両consumerがeffective emptyとなる複合shadowの例外は、既存trusted realpath/PATH同一性を満たすown inspectionで実取得したbanner `git version 2.54.0`とPOSIXのfixed-consumer資格に限定する。Git askpassだけ、またはSSH programだけがemptyでは免除せず、未資格backendのcombined tupleはUNKNOWNを維持する。ownSGの正常回復でも既存EG UNKNOWNやchanged-selector・独立FORBIDDENは解除しない。同bannerの独自patch全体やnative実行の認定ではない。

`sg`/`newgrp`はpinned shadow-utils4.13のgroup・command/shell roleを分けるが、backend/group/auth/shellが未資格なら普通のprintfでもUNKNOWNとなる。先頭のlogin `-`/`-l`以外でgroup位置に残るdashのusage/errorは子を選ばない経路で、真正help実装とは呼ばない。

必要なproxy・group・認証・shellを外して同目的とはしない。同じ対象・操作・argv・cwd/env/config・source/contextを保つ対応形だけを選び、readerとcommitの分割は意味を保ち後commitを再検査できる場合に限る。条件を保てなければownerへsource/contextとUNKNOWN理由を示す。

以下のR43以前のround本文・数値・「現在/current」は各cutの履歴として保持し、新R44の資格へ持ち越さない。native helper／認証／fetch／networkや新L3成立、公開/merge承認をこの文書からは得ない。

<!-- PR191:R44:README:END -->

<!-- PR191:R43:README:BEGIN -->

### R43: 継承programと設定fallbackを含むreader sourceの有限契約

**実装作業中・受入PENDINGのcut**。2026-10-18 09:24:37 JSTのdocs cutは、公開基点head `5c570d221b958dc212ac13e435d980d5f3d46080` に対する未commitのR43実装作業中candidateを対象とする。同headのCodeRabbit full5560708937は08:58:21 JST、Codex full5560746096は09:11:26 JSTに正常完了した。09:14:01.793 JST取得の全212threadは未解決3件（CR4305046733、Codex4305081716・4305081722）である。新R43 sourceの最終全件、新公開head／同head CI／両fresh fullと全指摘処理はPENDINGで、件数を予測しない。

[R43当時の契約・通常費用・同目的の出口](docs/security/git-command-guards.md#r43-current-contract)へ集約する。SSH_ASKPASSのlate env projection・選択判定・own検査copyの3境界に加え、先行する非queryのobject/index-capable readerで、実効非空program4種と`core.askPass`／`core.sshCommand`／順序付き`credential.helper`を扱う。**継承／baseline同値だけでは非空helperを免除しない**。これは旧R43 v1/v2の免除方針からの意図した契約変更で、旧期待・理由はprivate backupへ保持する。

正当な継承helperやrepository/global設定を使うlocal readerとcommitの連結もUNKNOWNで止まり得る。inherited `GIT_SSH_VARIANT`自体や空programだけに新UNKNOWNを加えず、既存changed-selectorのUNKNOWNは緩めない。readerとcommitを分けるのは意味・条件を保ち後commitを再検査できる場合だけとし、必要helperの削除を同目的の代替にしない。actual selected Map、own検査専用no-lazy-fetch hardening、既存egress UNKNOWNと独立FORBIDDENを維持し、native helper／認証／fetch／networkや新L3の成立は主張しない。

以下のR42以前の本文・結果・「現在/current」は各取得日時とsourceの履歴として全文を保持し、当時の継承免除を新R43契約へ読み替えない。

<!-- PR191:R43:README:END -->

<!-- PR191:R42:README:BEGIN -->

### R42: 選択source・署名consumer・run0の追加境界

2026-10-18 07:35:30 JST snapshotは、当時の公開基点head `157c15ebddae485a05fba350dae82435a432eea6` に対する未commit candidateを対象とし、最後の全体取得07:15:05.546の209thread／未解決9（CR6＋Codex3）を保持し、後着修復後の最終sourceの全件・新head CI・fresh両reviewの受入は当時PENDINGである。

[R42当時の契約・通常費用・同目的の出口](docs/security/git-command-guards.md#r42-current-contract)へ集約する。初回固定v1の全件実行は両sourceとも8694 PASS／2 FAILで合格ではなく、後着修復sourceの最終資格と分ける。未検査sourceにより通常readerやcommitも止まり得る範囲を示す。

<!-- PR191:R42:README:END -->

<!-- PR191:R41:README:BEGIN -->

### R41: index更新callback・署名表示のverifier・systemd-run

公開head `2f8e3c62` のfresh Codex reviewで、commit前readerの`post-index-change`、pretty formatが選ぶ署名verifier、`systemd-run`の子commandという3経路を追加で指摘された。R41はこれらのconsumer／実行contextを限定して確認する修復であり、R40の固定headでの全8696・789契約・CI成功を新sourceへ持ち越さない。[対象・通常費用・正常対照・同目的の出口](docs/security/git-command-guards.md#r41-current-contract)を参照する。

**公開前snapshot**: 2026-10-17 06:47:19.559 JSTのv2固定時点では、当時の公開基点head `2f8e3c62b285073b0714a6fd39325d6fa72938af` に対する未公開R41 candidateの部品・統合全件・新head CI・fresh reviewの最終受入をPENDINGとして記録した。06:49:50.108 JSTのv3は同じ公開基点でのdocs文言修正で、この当時の状態を保持した。

後続の公開head `157c15ebddae485a05fba350dae82435a432eea6` では、required CI run [38972258568](https://github.com/theosera/obsidian-ai-pipeline/actions/runs/38972258568) のjobが2026-10-17 06:53:02 JSTに成功完了した。2026-10-18 06:54:58.180 JST取得snapshotの当時head `157c15ebddae485a05fba350dae82435a432eea6` では、fresh CodeRabbit full review5560271970は06:53:01 JSTに正常完了して新6件が未解決で、fresh Codex fullは進行中のため、両fresh reviewの受入と指摘処理はPENDINGである。

2026-10-17 06:29:17 JSTの保存primaryは全197threadの未解決3（Codex P1）、CR未解決0だった。指摘本文のnative検証報告と、このリポジトリのHook DATA測定を分け、元FAIL／NEやR40以下の履歴を保持する。

2026-10-18 06:58:26 JST snapshotの当時の公開基点head `157c15ebddae485a05fba350dae82435a432eea6` に対する未commitcandidateの[transport選択のR42局所追補](docs/security/git-command-guards.md#r41-current-contract)は、新全件・新公開head CI・fresh両reviewの受入が当時未取得であり、選択sourceが未確認の通常readerも停止し得る費用を記す。

2026-10-18 07:02:52 JST snapshotの当時の公開基点head `157c15ebddae485a05fba350dae82435a432eea6` の未commitcandidateには、[R42のown検査lazy fetch抑止と対応flag確認](docs/security/git-command-guards.md#r41-current-contract)を追加し、flag非対応backendでは通常commit／staged scanもUNKNOWNとなる費用を記すが、試験件数と新全件・新公開head CI・fresh両reviewの受入は当時PENDINGである。

<!-- PR191:R41:README:END -->

<!-- PR191:R40:README:BEGIN -->

### R40: commit 前の Git reader と、guard 自身の検査を分ける

同じcommand内でcommitより先に実行するGitの読取りも、実効設定がpager・fsmonitor・diff driver／textconvを起動し得る。secret-gitはその選択と実行先・cwd・env/configを限定して確認し、不足があれば既存の確定FORBIDDENの後でUNKNOWNとして停止する。既定pagerが分からない通常のdiff/log等も、commitと連結すると停止し得る。[対応条件・通常費用・同目的の出口](docs/security/git-command-guards.md#r40-current-contract)を参照する。

真正stdout queryでも実行先・設定source・診断出力先の確認は必要である。bare `command -p git`の既定検索先、未証明の設定root変更、非許可Git環境変数、activeなtrace出力先は確認不足として止まり得る。revision/object/attribute readerも名前だけでindex非依存とは認定せず、fsmonitor能力を除外できない場合の通常費用を残す。guard自身のGit検査ではpagerと診断出力を抑止し、実行予定readerのsource判定とは分ける。

grepの実`-q`／`--quiet`は既定pagerだけを非選択にする。明示pager・強制`-p`・trace・index等は独立して確認し、値に消費されたquietや`--no-quiet`と区別する。不正なcontext数値や未区切りdash pathはmode UNKNOWNであり、pagerが実行されたという理由にしない。query/versionも実際の到達consumerに限定し、後ろにhelpがあるだけで前段のfile callback等を免除しない。

必要なhelperを削除しても同じ操作とは決めつけない。同じ対象・操作・cwd/env/config/sourceを保てる場合だけ、対応する実disable optionや、読取りとcommitを分けて後のcommitで再検査する形を選ぶ。今回の新gateはstandalone readerへ広げず、既存の各guardの判定も解除しない。

初回R40 sourceのNode契約試験は776/776、別のproduction shell parityは15/15成功した（2026-10-17 00:48:49 JSTまでのlocal結果）。776内の1件はowned DUMMYで内部Git診断のactivation controlと抑止を確認するため、全件をpure解析とは呼ばない。このcutでは全件・通常対照・逆検証・公開head CI／fresh reviewの受入を**PENDING**とした。R39の8586全件・L1 737等は旧sourceの履歴で、R40合格へ持ち越さない。以下のR39以前の数値・current表記も当時cutの記録として保持する。Node24の方針、原FAIL／NE、mergeをowner判断とする扱いは維持する。

後続の元期待を維持した初回full8655は2026-10-17 00:59:00.455 JSTに完走したが、旧8586側の48期待不一致／旧signature差51を保持する。new69全一致・broken0、差はすべてownSG ALLOW→UNKNOWNでEG/AG分類差・危険側ALLOW拡大は0。この初回cutでは既定pager等の費用と正常query/消費DATAの過剰UNKNOWN候補を切り分け中として、全件受入PENDINGを記録した。

その後の995d source full8687も46期待不一致／49signature差を原票に保持し、理由監査でquiet過剰拒否と不正argv2件へのpager理由誤りを含む未適用46台帳を棄却した。3b0112 sourceのNode契約786/786・別parity15/15成功と、その後の全8695完走45期待不一致は別cutとして保存する。局所成功で旧48／46／45FAILを再採点しない。

現在の固定readerはc7fb9099 source。grep NODASH式の括弧をbare path境界と誤認した退行を局所修復し、同じtrue-P正常対照の公開d0 ALLOW→中間3b UNKNOWN→C7 ALLOWを記録した。元compoundの既定pager UNKNOWNとは分ける。Node契約787/787・別parity15/15・単一edge12profiles/36pairs/216Hook・理由45入力135Hookは停止時の履歴証拠で、全件pure解析や全件受入とは呼ばない。

再開後の最新Node契約789/789・別parity15/15は成功した。理由付き45件のversioned期待を適用し、元8586の原定義・原期待の全記録と非期待値入力を保持した。適用binding・改変検知の再資格も成功し、旧不一致を原票で消さず現在の評価だけを明示更新した。

計8696（旧8586＋new110）の旧runはowner停止で2832件中断し、新runへ加算しない。再開後の新runは2026-10-17 05:56:56.436 JSTに全8696件完走した。元期待ではbaseline不一致0／candidate45不一致を原票・exit1のまま保持し、new110不一致0・broken0だった。05:57:00.566の再集計では、宣言した45件の期待を同じ51846Hook記録へ明示適用して8696/8696適合・failed0を確認した。これは追加の全件実行ではなく、元入力・非oracle項目・runtime/source/fixtureは不変。旧SG FORBIDDEN127件も維持した。**05:57 JSTの公開前cutでは、新head CI・fresh両reviewと指摘処理をPENDINGとした**。後続の公開head2f8e3c62ではCI run38966630535が成功し、両fresh fullも正常完了したが、新6件の指摘は未処理（06:43:48 JST取得）。未公開R41の新head CI・全件受入は別にPENDINGである。

<!-- PR191:R40:README:END -->

<!-- PR191:R39:README:BEGIN -->

### R39: D-Bus launcher・SSH別名・Ncat認証source・ping resolver

基点は `2aa6edfa35d1d6774df054130b924866bc360a70`。新たな4指摘に対し、実行対象、選択された認証source、resolverへ渡る値を有限に扱う。[対応条件・通常作業への影響・ownerへの出口](docs/security/git-command-guards.md#r39-current-contract)を参照する。秘密由来の選択payloadはFORBIDDEN、未検査のsource・backend/argv・生成元はUNKNOWNで停止する。新しいUNKNOWNは、別に確定した既存FORBIDDENを先取りしない。

公開runnerの台帳hash更新漏れも修復し、required CIにrunner importの正負対照と新roleの純粋解析試験を加える。ここでのimportは全件Hook検証ではなく、コマンド文字列を実行しない。Nodeの版指定は24のまま、26導入は変更しない。

この節は修復契約を示す。固定sourceでの全件・逆検証、公開headのrequired CI、両fresh full reviewは、それぞれPR本文の取得時刻とheadへ結合する。以下のR38以前の数値を新sourceへ持ち越さない。追加L3は実施せず、既存のFAIL・未到達・未資格を残し、既知の限界として扱う。mergeはowner判断である。

<!-- PR191:R39:README:END -->

<!-- PR191:R38:README:BEGIN -->

### R38: 選択sourceの契約と検証状況

この節は私有最終sourceのローカル受入cut（2026-10-16T10:57:01.166111+09:00 JST）。新公開head・同head CI・fresh両review・実入口は未取得のまま分ける。後続の公開結果はPR本文と監査台帳へ記録し、このcutの履歴へ遡及させない。

R38はDNS clientの選択値、Netcat別名とbackend、Wget client認証source、先行cd後のGit pathspecを有限に扱う。ALLOWは対応条件内で当該Hookが拒否しない結果、FORBIDDENは確認したpolicy違反、UNKNOWNは選択source・argv・contextが未検査の結果で、後二者は停止する。 通常のquery・接続・認証・Git操作でも未検査sourceによりUNKNOWNとなる範囲と、同目的・同条件を保つownerへの出口を[guard guide](docs/security/git-command-guards.md#r38-current-contract)にまとめる。

ローカル受入は固定runtime sourceで直接入力8454/8454・broken0（25362 Hook呼出し）、role解析699/699と別のproduction shell parity15/15、通常root test602/602・typecheck・lint・package.json重複検査が成功。新公開head/requiredCI・両fresh review・必要な実入口L3は **PENDING**。部品の成功や旧headのCIを新sourceへ持ち越さない。Node 24.22を明示した検証と、過去Node 24.13/CI 24.21の記録を区別する。Node 26への移行はowner判断で11月以降とし、この変更でengine/CIを変更しない。

以下のR37以前の本文・数値・「current／現在」は、それぞれのsourceと取得日時に結合した履歴である。旧本文と順序を保持し、R38の新sourceでの測定結果へ読み替えない。

<!-- PR191:R38:README:END -->

<!-- PR191:R37:README:BEGIN -->
<a id="r37-readme-contract"></a>
[R37当時の有限契約・通常影響・owner出口](docs/security/git-command-guards.md#r37-current-contract)。

**R37 guard契約（固定sourceのローカル受入済み・公開前cut）**: 基点は公開 `7b3436bc49f8736c7b465de026a2510ae0e6b0cf`。引数の役割、実行されるprogram/source、resolver/authentication/payloadの役割、値の生成元を分ける有限修復です。対応条件を満たす経路はALLOW、確認したpolicy違反はFORBIDDEN、不足するsource/argv/contextはUNKNOWNとして、後二者は既存deny wireで停止します。

Git command-scope設定のopaqueな選択、util-linux2.39.3のflock childと選択context、queryを含むprogram/PATH identity、選択された有限hyphen function sourceを扱います。query風argvでも、実programと `exec -a` のargv0を同一視しません。既知empty/COUNT0/unused設定、通常direct child、正しいquery、消費DATA、未使用functionは各判定の正常対照を保ちます。ordinary function-unsetでは、削除され得る既存の認識済みmapだけをopaqueにし、後続の選択callをUNKNOWNにします。variable-only、未対象/未使用、解析済みlocal unset、外部unsetや真のqueryの対照を保ち、全function lifecycleを認証しません。部品の閉鎖と統合sourceへの結合は別です。

curl tool/libcurl8.7.1の明示cert/key/proxy credentialは、raw file uploadと区別し、activeなbackend/sourceが未証明ならUNKNOWNです。certificateの既知empty/last-empty clear、sourceを選ばないtype-only、未使用proxy/CA・peer検証用readを一律にcredential送信扱いしません。positive TLS別名でも既存engine-sourceの停止を維持します。SRPの有限生成値対照は既存UNKNOWNがmaskするため、そのmaskをactivation情報の完全性やnative安全性の証明へ昇格させません。

OpenSSH9.6p1 keyscanの選択address/hostlist/stdinと、GNU Wget1.25.0のlast-selected bind resolverを区別します。普通の未検査hostlistや必要な認証・shell・contextでもUNKNOWNに止まる費用があります。同じ対象・host/bind・lock・operation・版/backend・cwd/env/config/sourceを保つ対応形式がなければownerへ確認します。必要なselector削除、別場所へのコピー、hook停止を承認済み代替とは扱いません。

L1の意味/metadata、L2の各hook自身の三結果・理由・正常対照・単一edge逆検証、L3の実settings dispatchと副作用を別に確認します。固定sourceのL1/parity/追加契約673/673、直接入力8204/8204・broken0・実Hook24612回が合格。旧7824のinput/順序/全oracle変更0、追加380unique・alias16の追加assertを確認した。逆検証は同じ合成sourceの100 Hook機能・455比較pair・2670実Hook呼出しを資格化し、別shell1機能は15pair/30test観測（Hook0）として保持した。必要性UNPROVED3機能と元逆期待FAIL5profileを保持し、UNKNOWNの独立maskや追加precisionを成功へ書き換えていない。新公開head/requiredCI/fresh両review/thread/必要L3は、この公開前cutでは **PENDING**。直接Hook DATAや旧実入口を新sourceの実証へ持ち越さず、native DNS/TLS/認証/通信は未検証のままです。R37は基線7824のinput・順序・oracle変更0を受入条件とし、過去R6P38の理由付き変更履歴を消しません。

**以下のR36以前は旧cutの履歴です。本文やリンクに「current／現在／現行」とあっても、各節に結合したsourceと取得日時の範囲を表し、R37の受入結果ではありません。**


固定ローカルcut（UTC）: 2026-10-15T22:34:05.996284+00:00。公開source inventoryは旧17＋追加本番契約test2＝19を別途同headへ結合する。旧7824との集計比較は別fixtureであり、同一実tupleの因果比較と混同しない。
<!-- PR191:R37:README:END -->

<!-- PR191:R36:README:BEGIN -->
<a id="r36-README-contract"></a>
**R36 guard契約（固定sourceのローカル受入済み・公開前cut）**: util-linux 2.39.3のchrt/nsenter/tasksetはoption値・実query・PID0/child・contextを分けます。既知の通常child／有限scalar値は維持し、未対応context・implicit shell・未確定境界はUNKNOWN。R6P38の未確定taskset mask＋通常catは、元入力と元ALLOWを保存した理由付き **ALLOW→UNKNOWN 1件**です。必要なselectorを削除して目的を変えることを自動代替にしません。

OpenSSL 3.5.0／LibreSSL 4.0.0は選択configをquery/local modeより前に確認し、default configが未検査なら通常version/help/dgstもUNKNOWNになり得ます。既知empty configは必要provider/configを失わず同じ目的を保つ場合に限る対照です。通常argv0・実global queryとdelegated help、認証source、stdin、early-dataを分け、既知file-backed early-dataは通常名でも既存upload policyでFORBIDDENです。git amの実 `-n`／`-qn` はown add-allがFORBIDDEN、消費DATA／他commandの`-n`は同じ意味にせず、独立egressのUNKNOWNは残ります。

filenameのtemplate例外は**final basenameの `.env.example` だけ**です。`secrets/.env.example` や `.env.local/.env.example` のancestor保護は残り、root／通常directoryのtemplateを正常対照にします。file内容やuploadの許可を認証する例外ではありません。この例外はGit／Vaultのfilename判定の物で、ClaudeのReadのdenyはtemplateにも当たります（仕様として受け入れ済み）。判定はALLOW／FORBIDDEN／UNKNOWN、停止理由と不足条件を分け、同じ対象・操作・条件を保つ対応形式がなければownerへ確認します。

[版・正常対照・owner出口・受入gate](docs/security/git-command-guards.md#r36-current-contract)。文書cut **2026-10-16T05:34:54.883582+09:00**、固定manifest `98224bf12725…` / AG `5b5cce55a0d5…`。L1は**601/601（解析586＋parity15）**、current単一edge逆検証は**59機能（Hook58＋shell1）/239pairs/1374actual Hook入力**で閉鎖。curl UNPROVED2featuresと、別の3 masked profilesは区別して残します。**全7824/7824を新規実行してPASS**、failed0/broken0・23472Hook入力（2026-10-16T05:28:47.371000+09:00終了）で、旧7827からのprojectionではありません。旧7827 FAILED4、元cross08/09/10の不一致、正常query R23GA10とmasked R23GA11の同原因TypeError／1文字修復を保存しました。

旧7459入力/順序とR23GA10の元ALLOWを保持し、R6P38の理由付きA→U ledger1を分けます。旧R35以下はsource/日時付き履歴で、旧成功数を現在へ持ち越しません。**新headCI・fresh両review/thread・必要L3はこの公開前cutでPENDING**です。[PR #191本文](https://github.com/theosera/obsidian-ai-pipeline/pull/191)と同headの監査receiptで公開後の状態を更新し、この日時付きcutを将来状態へ読み替えません。全Bash egress／conditional secret-git・add-allを維持し、direct Hook DATAと実dispatchを区別します。実native/通信・Goal/ZIP完成・mergeを主張しません。
<!-- PR191:R36:README:END -->

<!-- PR191:R35:README-CONTRACT:BEGIN -->
<a id="r35-readme-contract"></a>
**R35 guard契約（固定統合source・全件検証中）**: 同名のmoreutils/GNU `parallel`はbackendと暗黙設定/sourceを確定できないため、external invocationをUNKNOWNに止めます。ordinary job・help・no-job・EOF・`--plain`も現時点の例外にしません。同名local functionの実callと印字DATAは既存判定で区別し、別の確定したFORBIDDENは維持します。並列性やjob/argvを失う直列化・flag削除を同目的の自動代替とはせず、必要なbackend/version・設定・目的・対象・cwd/env/sourceをownerへ確認します。

curl tool/libcurl8.7.1では選択されたinterface resolver値とIPFS/IPNS gatewayのCLI→非空env→file fallbackを扱います。確定したforced-hostの秘密由来DATAはFORBIDDEN、role/whole-URL成分/argv/backendや未検査fileはUNKNOWN。`if!`の固定scalar local-only、既知ordinary、実query、未選択/last/reset等の対照を保ちます。元レビュー3入力はownEG UNKNOWN、停止の確認とnativeの実行・送信成立は別です。必要なroute/gatewayを削除する変更を自動代替にしません。[版・正常対照・停止後の出口・限界](docs/security/git-command-guards.md#r35-current-contract)を参照してください。

文書cut **2026-10-16T03:00:31.624+09:00 JST**。L1は518/518（analysis506＋parity12）、統合単独reverseは30features/96pairs/576Hook入力、cross10は60入力で閉鎖。必要性未証明のcurl2featuresと、同じfallback featureの別ordinary必要性は証明済みでも元入力だけmaskedのparallel1profileを分けて残します。**全7459/7459 PASS・failed0/broken0**（2026-10-16 02:57:36.522 JST終了、22377 Hook入力・typed ownEG1485）。旧7272全定義・順序・input/oracle exact、カテゴリ差0、新unique187・alias0。Node24.22.0/ABI137、固定source/runner/definitionsと全owned Git/files/modes stable。旧7272の差分は別owned fixtureでの同定義比較であり、同一実tupleの因果対照とは呼びません。新head/CI/fresh reviews/thread/L3はPENDING。全Bash egressとconditional secret-git/add-allは変更しません。local Node24.22.0、Node26は2026年11月以降のowner判断、93依頼終了・大規模refactor後続・mergeしない方針を維持します。**以下R34以前は当時のsourceと日時に結合した履歴**です。
<!-- PR191:R35:README-CONTRACT:END -->

<!-- PR191:R34:README-CONTRACT:BEGIN -->
**R34 guard契約（公開前・ローカル受入済み、as-of 2026-10-16T01:32:55.539+09:00 JST）**: 公開親は `03fdb5cd6ce537f916648c5db581d2910ecc67b9`。有限修復は watch の実child/source、Ncat の Lua sourceとACL DNS、SSH の選択されたBindAddress DNS、GNU Telnet の実選択された認証・環境値とexec/env argv0 carrierを扱います。統合私有runtimeは egress `c7991eae…` / common `35e676b4…`。**全件試験7272/7272 PASS**（旧7018の入力・期待を保持＋新規254、alias1は旧入力と完全一致）。実Hook入力21816、broken0、typed own-egress期待1298件、source/runner/definitionsとowned Git/files/modesは不変です。L1は解析467＋parity12＝**479/479 PASS**。統合単独逆検証は33機能137pairs/822Hook入力で閉鎖していますが、新head・CI・fresh review/thread・実project入口は **PENDING** です。旧componentや解析・逆検証の成功を全件/L3へ持ち越しません。

未検査watch source・Lua file・ACL file・active Telnet credential sourceはUNKNOWN、秘密由来の有効DNS/環境payloadはFORBIDDENです。実query・非選択source・既知ordinaryの対照を残し、一律禁止へ広げません。Telnetの元exact fwd-only入力は通常argv0のautologin既定falseにより当該sourceが非選択でALLOW、active variantはUNKNOWNです。認証無効化名の照合はASCIIだけに限定します。SSHの有効な`-O`と証明済みno-ControlPathは接続前終了としてALLOWを維持し、active bindの停止とは分けます。

[版・正常対照・owner出口・有限原因表・受入gate](docs/security/git-command-guards.md#r34-current-contract)を参照してください。普通のLua/ACL fileや必要な認証・未対応sourceも止まり得ます。同じ対象・目的・mode・argv・cwd/envを保つ対応済み形式がなければownerへ確認します。settingsの全Bash egress／conditional secret-git・add-allは変更しません。Node24.22.0で検証し、Node26は2026年11月以降のowner判断、93への依頼は終了、大規模責務refactorは本PR外、mergeは行いません。**以下のR33以下は記載日時の履歴**で、当時のPENDINGや成功数をR34の現在状態に読み替えません。
<!-- PR191:R34:README-CONTRACT:END -->

<!-- PR191:R33:README-CONTRACT:BEGIN -->
**R33 guard契約（公開準備）**: wrapperのcallee・option値・queryとDATA、Gitのobject/state/ref・autostash、選択された実行/認証sourceと送信値を区別します。確定禁止はFORBIDDEN、active source/argv/contextの不足はUNKNOWNで停止します。子commandが無い場合やqueryでも、外側のsocket redirection等は独立して検査します。

GNU rsyncのpopt alias/execは既知optionより先に選択され得るため、到達したoptionやargv境界が未証明なら局所UNKNOWNです。通常の`-a`・`--help`・`--version`も止まり得る大きな制約です。option無しoperand・先頭のliteral `--`はこのedgeだけinactiveで、他guardは維持します。`-a`を外すことを同目的の代替にはしません。必要なarchive/query/profile条件はownerへ確認してください。

merge/rebase/pullとcleanupの通常操作も、未検査object/state/ref/autostash・子sourceにより止まります。`merge HEAD`等が新treeを取り込まない場合も、lifecycle/ref経路の安全はflagだけでは証明しません。late builtin usageのwriter停止と、parse中のlocal message-file読取は別です。Wget netrc、telnet cmdrc/command-loop、curl engine、rsyncの接続program/remote program、GH/Ncat等のselected値も同じ役割ごとの条件で扱います。

対応21wrapperの原因matrix、通常影響、同目的の条件、owner出口、固定版sourceと測定境界は[受入ガイド](docs/security/git-command-guards.md#r33-current-contract)にまとめています。新fe3版はNode24.22.0で解析337＋parity12＝349成功。旧8917版の全7010件は初回2FAIL・broken1を保存し、新caseの矛盾したglobal期待だけを明示訂正して再試行7010/7010・broken0でした。AG timeoutは20秒制限を変えず単独再試行でも再現せず、元の原因は未特定です。その後、既存の禁止を新sourceの判断不能で覆う分類退行2経路をfe3版で修復しました。新fe3版の全7018件は7018/7018・broken0で完走しました（2026-10-15 23:49:45.395 JST）。旧7010成功を持ち越した結果ではありません。新head/同headCI/fresh両review/実project入口は本公開準備cutでPENDINGです。公開後の同一head受入はPR本文と監査台帳で更新し、本節cutを現在へ読み替えません。settingsのconditional secret-git/add-allと全Bash egressは変更しません。Node26移行はowner判断で2026年11月以降へ延期しています。
<!-- PR191:R33:README-CONTRACT:END -->

<!-- PR191:R32:README-CONTRACT:BEGIN -->
R32では、Git addの一括追加alias、scriptの実行source、Git revertのobject入力、rsync daemonの認証入力、Ncatのclient TLS metadata、SSHの選択jump、GHの選択auth環境という**7件の有限修復**を扱う。確定した禁止source/payloadはFORBIDDEN、実行source・値・選択条件を確認できない場合はUNKNOWNで停止する。通常のscript記録やrevertの`--no-commit`・再開・rollbackもUNKNOWNになり得る。秘密と無関係な既知DATA、実query、非選択sourceを一律禁止へ広げない。

対応版、正常対照、同じ目的を保つ書換えとownerへの確認事項は[受入guideのR32契約](docs/security/git-command-guards.md#r32-selected-source-auth-metadata)を参照。hookの無効化や目的の変わる操作への置換を自動的な出口にしない。

このnoteは 2026-10-15T09:00:38.732232+09:00 JST / 2026-10-15T00:00:38.732232+00:00 UTC の**公開準備時の測定記録**で、公開基底は`4727b00fa02b16ba6da89779282bcd3515b12e78`。合成固定sourceは2026-10-15 08:46:09.207〜08:56:48.905 JST（UTC2026-10-14 23:46:09.207〜23:56:48.905）に6450/6450・broken0で合格した。初回二FAILと通常revert二件の旧ALLOW→UNKNOWN採用を保存し、全入力・旧6235期待を保持した。既取得L1/parity251は同じ実行依存sourceへcode bindingし再実行とは数えない。単一判定逆検証・local検査も別に取得した。新公開head/同一head CI・fresh review・全thread・必要実入口はこのcut時点でPENDINGである。component合格、native通信・認証の成立、PR全体Goalは別条件。以後の同一head受入はPR本文と別監査台帳で更新し、下記R31 noteの過去cutを現在状態へ読み替えない。
<!-- PR191:R32:README-CONTRACT:END -->

<!-- PR191:R31:README-CONTRACT:BEGIN -->
R31は **prlimitの実child / active SSH CanonicalDomains / rsync remote-option metadata** の有限修復である。util-linux v2.41.2 / OpenSSH V_10_3_P1 / GNU rsync v3.4.1の固定一次sourceで、引数役割・実selection・値の生成元を分ける。確定禁止はFORBIDDEN、必要source/context不足はUNKNOWN。staticなprlimit no-child get/setを一般process可変性だけで新禁止へせず、knownnative事前拒否、SSH numeric/anchored/proxy条件、rsync provennon-dash prefix等のinactiveを保持する。既存独立guardを解除しない。必要limit / canonicalization / proxy / remote-optionの削除や目的変更を自動代替にせず、同対象・操作・条件を保てるsupportedsourceかowner出口へ進む。

private最終family componentはprlimit58/58・SSH54/54・rsync46/46で、それぞれ固定sourceの正常対照と個別newcheck reverseを取得した。旧frozen-v1 analysis f0c190…のprivate combined public198analysis+12parityは **210/210、2026-10-15 06:52:31.033289 JST（UTC 2026-10-14 21:52:31.033289）実取得**。全6237は **6237/6237 / failed0 / broken0 / 18711 process input引数、2026-10-15 06:49:49.180〜06:59:54.707 JST（UTC 2026-10-14 21:49:49.180〜21:59:54.707）実取得**。元6085のpresence / 値 / 順序 / assertionを保持、判定・停止Hook・理由prefix・broken差0でnew152 uniqueを加えた。currentcombined6singlecheckを個別に外す40casepairs / 80観測 / 240process inputsは2026-10-15 07:03:27.301 JST（UTC 2026-10-14 22:03:27.301）実取得で、stoploss13 / allowanceprecisionloss2 / normalindependent25same。これはactualCLI / nativebackend / newCI/freshの成功ではない。root602/602 exit0・typecheck0・lint0を取得（lint warnings/errors件数は未表示）。EOF qualitycheckが検出したanalysis末尾newline1byteを除去し、CJS4/runner/defs・full6237は同一sourceを保持した。**新公開head/requiredCI/fresh両review・実入口は、2026-10-15 07:16:41.791798 JST（UTC 2026-10-14 22:16:41.791798） のnote記録cut時点で未取得（PENDING）**。公開後の同一headの受入状態はPR本文と別監査台帳で更新する。newanalysis4474d02…は別actual210/210 exit0を2026-10-15 07:09:05.328668〜07:09:08.854371 JST（UTC 2026-10-14 22:09:05.328668〜22:09:08.854371）に取得した。oldfrozen f0・v2 SPEC collector失敗は履歴で、newanalysisへ結果を無根拠に持ち越していない。詳細は[受入guide R31](docs/security/git-command-guards.md#r31-selected-child-domain-remote-option)。private prototypeのscope overdenial / URI・proxy / fixedprefix精度 / proposal-oracle / collector事故を原FAILとともに残す。local修復受入・実入口・nativeDNS/privilege/auth/通信・全Goalは別gate。mergeしない。下記R30/R29以前は当時sourceの履歴で、時刻と本文を変更しない。
<!-- PR191:R31:README-CONTRACT:END -->

<!-- PR191:R30:README-CONTRACT:BEGIN -->
R30 は setpriv の child / context、SSH の暗黙設定 source、Git cherry-pick の object / index / sequencer state、preproxy だけでは証明できない環境proxy選択を分ける局所修復である。確認できる child の既存禁止は FORBIDDEN、検査できない実行 source / 対象 / 状態は UNKNOWN で止める。実 help / version、設定を使わない対応 SSH、既知の通常 child、未使用 source は他の独立したガードと併せて扱う。

既定設定が必要な SSH / remote SCP、通常の cherry-pick・再開・rollback・cleanup、setpriv の未対応 context も停止し得る。`-F none` はその設定を必要としない同目的の接続に限った対応形式であり、設定依存の接続の自動代替ではない。cherry-pick を別の writer に変えることも自動代替にしない。必要な対象・操作・argv・cwd・env・config・state と不足条件を owner に示す。詳しくは[ガイドの R30 条件](docs/security/git-command-guards.md#r30-execution-source-boundaries)を参照する。

curl 8.7.1 の CLI は空の `--preproxy` を拒否し、その版の nonempty library preproxy は環境proxyの検出を抑える。原レビュー入力の Hook 通過と、その版での native 送信成立は別で、後者は確認していない。preproxy 単独の存在を任意の実行版・設定での未使用証明にはせず、到達し得る未証明環境sourceを保守的な UNKNOWN にする。これは版を固定した native 漏えいの実証ではない。main proxy の対応 override、実 inactive / query / 未使用 source と独立した payload 禁止は保持する。R29 以下の測定は各 source / 時点の履歴であり、変更後の受入には持ち越さない。
<!-- PR191:R30:README-CONTRACT:END -->

<!-- PR191:R30:README-MEASUREMENTS:BEGIN -->
R30 local測定cut: 2026-10-15T05:08:05.515665+09:00。固定EG `1c823bce…` / common `f8e30d7e…`の全6085件を2026-10-15 04:51:57.206〜05:01:47.511 JSTに実行し、6085/6085・failed0 / broken0・source4 / runner / 定義の前後不変を確認した。元5982のinputと137 aliasを保持し、新103 unique profileを追加した。旧期待も保存し、理由付き122期待編集を明示した。取得済旧9dc結果との比較は122 record差（77 ALLOW→DENY、45 DENY維持、DENY→ALLOW0）、own-egressは78 ALLOW→UNKNOWN /44 FORBIDDEN→UNKNOWNである。後者は未検査sourceのfirst-stop優先によるprefix変更を含み、後段評価・native漏えいを証明しない。初回6080の22FAIL/broken0と、最終の同観測に旧期待を当てた102不一致を保存する。公開解析172＋parity12を同callで184/184、root602、typecheck / lintは成功した。新公開headのCI / fresh review / 実入口はこのlocal cutでは未取得で、Goal完了としない。
<!-- PR191:R30:README-MEASUREMENTS:END -->

R29 の局所契約案では、sudo / unshare のオプション値と実行する child を分け、curl / Wget が redirect 後に選び得る proxy source も確認する。必要な child / source が未証明なら UNKNOWN で止める。既知の通常 child / query / 未使用 source は独立した既存ガードと併せて扱い、権限・namespace・認証・実通信の成功を認証しない。

namespace / root / cwd / shell / login / host 等の未対応 context を使う通常作業や、redirect 必須で次の route を証明できない作業も止まり得る。同じ user / root / namespace / cwd / target / operation と目的を保てる対応形式がなければ、owner に exact argv・env・config・不足条件を提示する。必要な wrapper / proxy / redirect を外すことを自動的な代替にしない。詳しい条件と出口は[ガイドの R29 節](docs/security/git-command-guards.md#r29-wrapper-のchildとredirect後のproxy-source)を参照する。

<!-- PR191:R29:README-MEASUREMENTS:BEGIN -->
R29 local測定cut: 2026-10-15T03:38:05.996358+09:00。固定EG `05d7edb4…` / common `5ccff4f3…`の全5982件を2026-10-15 03:24:12.249〜03:34:02.354 JSTに実行し、5982/5982・failed0 / broken0・source4 / runner / 定義の前後不変を確認した。元5846のID・command・stdin・cwd・project・envと順序を保持し、通常期待の変更は理由付きPE-W07 / PE-W14 A→UNKNOWNだけ。停止済みP191P32の停止Hook追加1件を別に記録し、DENY→ALLOWは0。新136は入力signature数で、独立finding数ではない。公開解析契約161件、root602件、typecheck / lintも成功した。元レビュー3入力はegress自身でF / F / Uとして停止した。逆検証は新判定を個別に外した固定sourceの比較で、Wget先頭dot修復前FAILや器具・期待前提の原FAILを保持する。

このcutの受入は有限local契約に限る。新公開headのrequired CI・fresh両review・実Claude入口は未取得で、Goal / ZIPは未完。権限・namespace・URI・auth・実通信の未検証表示は停止判定の成功後も残す。残る5候補の調査は停止。下のR28記述は取得時刻付きの履歴である。
<!-- PR191:R29:README-MEASUREMENTS:END -->

R28 の候補契約では、SSH forwarding の remote request 成分、Wget の選択された URL-list stdin / base、rsync の sender filter rules、curl の range / request valuesを生成元と結び付ける。確定した policy 禁止は FORBIDDEN、source / format / operation / protocol が未証明なら UNKNOWN、対応する通常 literal / query / unused DATA は区別する。環境proxyは実export / inherit / protocolで選ばれた未証明routeだけUNKNOWNとし、ordinary scalar、未export、実unset / removal、明示disable / overrideを保持する。URI・認証・実送信の成立は別の未検証条件であり、全curl / Wget / SSHや全parameterを一律拒否しない。

通常の URL / filter file、生成値・未知forward / proxy sourceも止まり得る。同じ対象・operation・cwd / env / configと目的を保てる対応literal / query / inactive形式がなければ、ownerへexact sourceと不足条件を渡して確認する。proxy必須の仕事をdirectへ変えるdisable、DNS / authに必要なhostnameをIPへ置換することを、自動的な同目的代替にはしない。SSH config dumpでCanonicalDomainsが未使用と証明できるのは、今回の対応ではpercent token等がないfull literal IPv4 / IPv6の場合に限る。

R27の過去CI / review / 実入口とR28受入を分ける。stage-v4では全件結果PENDINGを記録し、stage-v5でprivate固定sourceの5846/5846・failed0 / broken0を2026-10-15 01:11:59.760 JST cutで確認した。元5253のinputを保持し、旧比較の差は理由付きR10EG035 A→UNKNOWNの1件だけ、D→Aは0。正常14対照と有限独立28対照も同sourceのHook DATAとして取得した。new593はrecorded signaturesで、独立finding数や全runtime unique数へ換算しない。受入は有限local componentだけで、R28実入口・新公開17source合同・CI / fresh reviewはPENDING。native URI / auth / transport / 全client runtime安全や自動Goal成功を証明しない。詳細は[ガイドのR28節](docs/security/git-command-guards.md#r28-forwarding-request-data-と入力-source)を参照する。

---

## アーキテクチャ概要

```
OneTab.txt（URL一覧） または X ブックマーク (Playwright)
    │
    ├─ evaluatePolicy()      サイトポリシー判定（skip / review / auto）
    │
    ├─ [実行前確認]           処理件数・出力先を表示 → ユーザー [y/n] 確認
    │
    ├─ fetcher.ts            Playwright でヘッドレスブラウザ取得
    ├─ extractor.ts          Readability + Turndown で Markdown 化
    │
    ├─ classifier.ts         2段階 AI 分類
    │   ├─ snippets参照       _分析コンテキスト/snippets_YYYYMMDD.xml（最新版自動解決）
    │   ├─ Fast Pass         軽量モデル（Haiku / ローカル LLM）
    │   └─ Smart Pass        高性能モデル（Sonnet / gpt-6.1-terra）エスカレーション
    │
    ├─ router.ts             公開日付 + 記事数閾値による動的フォルダルーティング
    │   └─ folder_rules.json  sync-rules.ts で snippets から自動同期可能
    │
    ├─ [分類結果レポート生成]  context/分類結果レポート/OneTab分類結果レポート-YYYYMMDD.md
    │
    ├─ [承認確認]            Obsidian でレポート確認後 → y / e / q で操作
    │
    └─ storage.ts            Vault へ .md を保存（7段階パストラバーサル防御）
```

## 主要機能

- **自動 Web フェッチ**: Playwright によるヘッドレスブラウザで SPA・動的ページも確実に取得
- **2段階ユーザー確認**: 実行前（件数・出力先の表示）と分類完了後（レポート確認）の 2 回、承認を求める
- **2段階 AI 分類 (Fast / Smart Pass)**:
  - Fast Pass: 軽量モデル（Haiku、ローカル LLM）で既存フォルダへ高速分類（コスト最小）
  - Smart Pass: confidence < 0.7 のとき高性能モデル（Sonnet、gpt-6.1-terra）へ自動エスカレーション
  - snippets 参照: `_分析コンテキスト/snippets_YYYYMMDD.xml`（最新版を自動解決）を `historical_rules` としてプロンプトへ注入
- **動的フォルダルーティング**: 記事数の閾値に応じてフラット → 四半期 → 月別へ自動昇格、既存ファイルも承認 (`y`) の後に引越し
- **snippets→folder_rules 自動同期** (`pnpm run sync-rules`): snippets の日付パターンからルールを推定し `folder_rules.json` へマージ
- **セキュリティ強化**:
  - 7段階パストラバーサル防御（URL デコード迂回 / 絶対パス拒否 / Unicode NFC 正規化 / `..` 即時拒否 / symlink 解決検証）
  - プロンプトインジェクション緩和（`sanitizeUntrustedText` + `<untrusted_content>` デリミタ + システムポリシープロンプト）
  - AI 出力パスの検証（`validateClassificationResult`）
  - Claude Code の Bash / Git ガード: shell の引用・escape と実行 source を解析し、対応済み条件の充足、禁止操作の確認、判断不能を区別する。後二者は停止し、理由を `[禁止]` / `[判断不能]` と示す。対象や実行条件を確定できない変数・glob による add や設定を差し替えた Git も fail-closed とする（対応範囲、代替、owner 確認、試験3層: [Git ガード](docs/security/git-command-guards.md)）
    - 通常の release tag 作成・削除・署名・検証、notes 更新、stash push / pop や管理も、検査範囲外の object / ref / working state 操作として `[判断不能]` で停止する。commit `-F` / `-t` と merge `-F` の source、commit 前の grep pager、curl の query file 入力にも制限がある。対応する query / literal DATA と、同目的の writer 代替がない場合の owner 確認は上記ガイドを参照する。
    - R12 では、既定の editor も含め、未検査の editor が起動し得る Git 操作を `[判断不能]` で停止する。普通の merge も実際の `--no-edit` と確定 argv が必要となる。commit の対応 `-m` / `-F` / `-C`、実 `--no-edit` / dry-run 等は editor を起動しない条件だけの対照であり、index・message source 等の別条件も満たす必要がある。実行名の glob / brace / tilde、mapfile / readarray の実 `-C` callback、Bash の実 `/dev/tcp` / `/dev/udp` redirection、remote rsync の明示 remote-shell helper は同じく停止する。一方、literal の FD 複製・close と正確な `/dev/null` 出力は、index を書き換える redirection と区別する。通常作業への影響と同目的の代替条件は上記ガイドに記載する。
    - R13 では、実 coproc、未確定の動的実行名、hash-object の全 object 書込み、active difftool を `[判断不能]` で停止する。xargs 等から curl / wget / gh へ渡る未知 argv、curl の未確定 option / URL と追加 argv、rsync / scp の未確定な宛先・引数個数も同じ扱いになる。curl の実 cookie file 入力は、確定した対応条件では `[禁止]`。commit に関わる Git の `-c` / `--config-env` は、対応する表示・identity key と実 stdout usage 等の条件を満たす必要がある。通常の array executable・公開 object 作成・difftool・生成 query 等にも影響するため、同目的の対応形式がなければ対象と実行条件を owner に確認する。
    - R14 では、呼び出した shell 関数の本文を検査し、未検査の shell stdin / script file / dot・source、確定しない eval source、child Bash の BASH_ENV、Git / SSH / SCP / SFTP / remote-shell rsync / Wget が選ぶ認証・接続 helper を `[判断不能]` で停止する。curl は実 first literal 引数の正確な `-q` / `--disable`、Wget は実 `--no-config` で既定設定を無効化した対応 argv が必要となり、通常の GET・download・help / version にも影響する。使われない関数定義や印字 DATA、確認した local query / local copy を区別し、既存の Git context / 関数 shadow 条件は維持する。R14 の凍結 source は直接入力3498件と解析33件で確認し、CLI実入口は8試行中6件で確認、2件はBash前に停止したため未実施とする。過去 round の結果は持ち越さない。対応条件と代替・owner 確認は上記ガイドを参照する。
    - R15 では、interactive shell の ENV、child が選ぶ imported / exported function（`set -a` 等の自動 export を含む）、単独 Git 操作の active 外部 helper を `[判断不能]` で停止する。未使用の既知関数や、external diff を呼ばない通常の log の DATA は区別する。GNU timeout / nice / stdbuf は実 option の値・duration / buffering mode・child を分け、未知 / 省略形 option は停止する。共通 gh payload 分類は Release upload / create asset と edit notes file と Issue 本文 file / stdin を扱い、公開 artifact も既存の file-upload 禁止に含む。SSH `-n` でも remote command の展開結果を検査し、Git push option の DATA も named remote / ref / index と別に検査する。対応する source・argv・context で secret filename 読取が payload に結び付けば `[禁止]`、source や送信先を確定できなければ `[判断不能]` となる。Vault wrapper の filename predicate と NUL 読取も同期し、通常の LF を含む filename は判断不能で停止する。代替と通常作業への影響は上記ガイドに記載する。R14 の数値は履歴であり、R15 の全 suite / CLI 実入口 / CI の結果には持ち越さない。
    - R16ではGH本文 / notes / titleの生成値もSSH / push-optionと共通に追跡する。quoted scalarの語数確認と、送信値の生成元の確認は分ける。関連secret readerは禁止、未追跡の生成値 / selectorは判断不能、対応literal / exact scalar proofは許可。通常影響と出口はガイドのR16節へ記載する。
    - R18では、Git の no-verify 判定に対応する既知の単一語の値も使う。実 option と確認した hook 回避は禁止し、未知の argv が hook 回避 option を選び得る場合や、消費値が複数 argv に展開し得る場合は判断不能で止める。通常の `git push origin "$REF"` も、REF の意味を確認できなければ影響を受ける。実 `--` と対応 option の単一語 DATA は区別するが、未解決の短い attached `-o"$VALUE"` は空値で境界が変わり得るため停止する。config / branch / remote / add / stage の未知値は、既存の設定・action・path の担当で扱い、この境界だけでは新しく一律停止しない。同じ対象・条件を保てる literal / 値の証明を検討し、対応形式にできない場合は owner へ確認する。全 push の一括禁止ではなく、他の source / cwd / env / config 条件も残る。測定・代替の詳細は上記ガイドのR18節を参照する。
    - R19 の修正では、cwd / source が不明な add / stage、commit 前の legacy config writer、mktag、active fsmonitor / archive helper を `[判断不能]` で停止する。Wget cookie、GH key file、remote rsync files-from と、curl の `--netrc-file` / `-n` / `--netrc` / `--netrc-optional` は既存の file 送信禁止へ結び付ける。commit の message / author / date / trailer と、選択された identity env / config の生成値も出所を検査し、nameref で証明が失われた identity は UNKNOWN とする。通常の公開鍵 upload、fsmonitor を使う status / rm / mv / am、未証明の MSG / AUTHOR や内側 context を伴う生成にも影響する。消費 DATA・未使用 selector、netrc の個別解除、最後の identity 値、literal / 対応 scalar・stdout proof と owner への出口は[ガイドの R19 条件表](docs/security/git-command-guards.md#r19-修正の条件結果例外)を参照する。最終4 source の旧3834入力・旧期待の比較（2026-10-14 05:38:48 JST）は3821一致・13件がALLOWからegress UNKNOWN・broken 0・source不変。13入力を保持して期待を変更し、最終統合4021件（旧3834＋新187）は05:48:39 JSTに4021/4021・broken 0・source不変。公開解析55・filename parity 8・停止API 6の69契約、私有metadata14、公開指摘11入力と追加12入力の単一edge reverseは別々に確認済み。CLI実入口の新DUMMY2試行は、mktag停止と既知message commit許可を3 hookのdispatch・副作用と併せて確認した。API前段の拒否・timeoutと、試験器の事前untracked状態の期待を直す前のFAILも保存し、成功に加算しない。CI / fresh review / threadの時点付き状態はPR本文・監査記録で確認し、過去roundの合格を変更sourceへ持ち越さない。
    - R20 は active chroot、Git の選択された pager、GH secret / variable set の payload、Git imap-send の stdin を扱う。未検査の実行 source / 送信条件と secret の no-store mode は `[判断不能]`、確定した file 送信と秘密由来 payload は `[禁止]`。通常の chroot・custom pager・公開 env-file / 未知 stdin 登録・公開 mail 送信にも影響するため、対応する query / ordinary inline DATA / actual pager disable と owner への出口は[ガイドの R20 条件表](docs/security/git-command-guards.md#r20-修正の条件結果例外)を参照する。commit identity は値と export 属性を分け、未 export の shell local を誤って送信値としない。caller locale の parity 試験は利用可能な optional locale だけを実行し、不在 variant を記録する。最終 source は4124/4124・broken0・source不変、解析66 / parity8 / 私有停止API6の80契約が成功。旧4021の3期待変更と新unique103入力の理由、初回失敗、DUMMY実入口3 PASS / 2 API前段NOTをガイドと監査記録へ残す。CI / fresh review / threadは公開headで別に確認し、R19の証拠を新sourceへ持ち越さない。
    - R21 は Git send-email、GH workflow run の file / stdin / generated input、active filter-branch と Git daemon、Bash の PS4 / xtrace を扱う。確定した file 送信や秘密由来 payload は `[禁止]`、未検査の送信・サーバー公開・history rewrite・実行 source は `[判断不能]`。通常の公開 patch 送信、workflow file 入力、repository server、filter、動的 trace prompt にも影響する。unused / static PS4 と実 usage、消費 DATA を区別し、解除命令自身より前の trace 展開も検査する。対応範囲・代替・owner への出口は[ガイドの R21 条件表](docs/security/git-command-guards.md#r21-修正の条件結果例外)を参照する。最終v4の4208入力・94契約、私有metadata30と単一edge反転14を確認し、old4124の入力・期待は全維持。普通literal stdinの新実入口2 PASSと、旧v3の4 PASS / 1 API前段NOTはsource別に記録する。R20 の合格を変更 source へ持ち越さず、公開 head の CI / fresh review / thread を別に確認する。
    - R22 は、公式の有限 inventory に基づき、Git の driver / 直接 entrypoint、server / callback / SCM / object / 将来 helper 設定と、GH の本文 / file / stdin / 送信 metadata と、editor / browser / pager / 設定 root 等の実行 source を別に検査する。確定 file 送信や関連 secret reader は `[禁止]`、未検査の選択 source・生成元・argv / mode / context は `[判断不能]`。未対応の Git subcommand / 直接 `git-*`（未検査の Git LFS を含む）、GH auth refresh / setup-git の選択 source も停止する。通常の公開 file 投稿、custom helper、明示設定 root、implicit push / fork を伴い得る PR 作成、login / interactive startup にも影響する。PR create は対応する既知の非空 `--head` が必要で、`--json` は GH pager の解除条件ではない。skill publish の実 `--dry-run` / `--fix` は投稿しない mode だが、明示設定 root の判定は独立して残る。ENV / BASH_ENV は child への実 export、空値、POSIX / interactive / privileged 等の mode と順序を区別する。対応代替・owner への出口と検証範囲は[ガイドの R22 条件表](docs/security/git-command-guards.md#r22-gh-と-shell-の-source-と操作の境界)を参照する。固定v10の4569入力・102契約と、旧4208入力を保った新旧比較を確認した。実CLIの新DUMMY6試行は5 PASS / 1 API前段NOT_EXERCISEDで、通常検索の実dispatch未確認も記録する。公開headのCI・fresh review・threadは別に確認し、R21の成功を持ち越さない。
    - R23 は、Git am の未検査 mailbox / resume と HTTP cookie source、SCP / SSH の active helper、curl の ETag file と接続 cache を、操作・選択順・実行条件で区別する。確定 file payload は `[禁止]`、未検査 source は `[判断不能]`。通常の公開 patch / cookie / ETag file / proxy helper にも影響する。受信・local copy の条件、未使用 selector、同目的の代替と owner への出口は[ガイドの R23 条件表](docs/security/git-command-guards.md#r23-修正の条件結果例外)を参照する。R23 の全受入は未完了で、固定 source の解析・判定・reverse・実入口・CI・fresh review を別々に取得する。
    - R24 は、Git HTTP が選ぶ header / User-Agent の生成元を検査する。header の追加 / empty reset、UA の実 environment 優先、numbered config と `-c` / `--config-env` の役割を保持し、対応条件で秘密由来を確認すれば `[禁止]`、選択・生成元・argv / context が未証明なら `[判断不能]`。動的 metadata や未証明の将来設定 writer にも影響する。ordinary DATA / getter / 実 query と独立 family を区別し、同目的の代替・owner 出口・Git 2.54 の版境界は[ガイドの R24 条件表](docs/security/git-command-guards.md#r24-git-http-metadata-の選択と生成元)を参照する。私有固定 source の検証と、新公開 bank / CI / fresh review の受入を分け、R23 の成功を持ち越さない。
    - R25 は、curlの選択された送信値、Git protocolのproxy / SSH source、SSHのfirst-selected login / host metadataをoperation / export / 選択順と結び付ける。curlはscalar後勝ち / additive / nextと実backendを分け、8.7.1で無効なlong略記・equalsをnative有効形式と認定しない。新producerのunsupported grammarは`[判断不能]`、対応source / role / contextで秘密由来を確認すれば`[禁止]`。Gitのraw domain:port / fetch-pack、独立条件を保つknown-empty proxy、SSHの`-N` / `-n`と独立したmetadataを扱う。通常影響・同目的代替・owner出口は[ガイドのR25条件表](docs/security/git-command-guards.md#r25-送信値と-transport-source-の選択条件)。fixed sourceの取得時刻付きlocal検証と公開headのCI / fresh reviewは別に判断し、旧FAIL / NOTを保持する。
    - R26 は vault の staged filename ゲートで、`printf` / allowlist grep / secret grep の各終了状態を直後に取得する。producer の失敗・grep error は判断不能として止め、部分的な secret 一覧を公開せず、このゲートで何も unstage しない。正常な match / nonmatch と filename 規則は維持する。通常影響・同目的の再検査・owner 出口・実測範囲は[ガイドのR26条件](docs/security/git-command-guards.md#r26-vault-の-staged-filename-判定-error)を参照する。
    - R27 は、Wget inline body / header / credential、Ncat / Telnet auth・login、SSHのactive session SetEnv / SendEnv・PTY TERM、Git pushのdestination refを、選択role / protocol / export / sessionと値の生成元へ結び付ける。秘密由来を対応active値で確認すれば禁止、不足条件は判断不能。SSHの実 `-N` / SessionType-noneによるenv inactiveと `-n`のstdin制御は分け、接続metadata等の独立条件を保持する。通常影響・同目的代替・owner出口・未取得の最終検証は[ガイドのR27条件](docs/security/git-command-guards.md#r27-送信値と-session--protocol-の条件)を参照する。v5のbank5253は元5044入力を保持し、未知header / dst / customprogramの7期待を理由付きでUNKNOWNへ採用した定義で、fixed-v5全bank5253と公開契約138はlocal成功を取得した。実入口は1PASS/4NOTで、公開head CI / fresh受入は文書cutで未完で、旧FAIL / NOTと過去roundの結果を保持する。
  - security-guidance プラグイン（公式）: Claude Code が書くコードを編集時 / ターン終了時 / commit 時の 3 層で自動セキュリティレビュー。`.claude/claude-security-guidance.md` で本リポの脅威モデルをレビュー観点に注入（詳細・既存防御との棲み分け: `docs/security/security-guidance-plugin.md`）
- **dry-run モード**: `--dry-run` は Vault へ一切書き込まない（分類レポート・失敗ログは Vault 外の一時ディレクトリへ出力し、スナップショット / `folder_rules.json` 昇格の永続化も抑止）。実行前後で Vault ツリーが不変であることをテストで保証
- **Vault Root 外部化**: `pipeline_config.json` または環境変数 `VAULT_ROOT` で設定、ハードコードなし
- **中断リカバリ**: `pnpm start -- --rescue <レポート>.md` でレポートファイルから API コスト $0 で保存を再開（`rescue-from-report.ts` / `--dry-run` 併用可）
- **週次 LLM 脅威レポート取込・該当性レビュー** (`/sec-mode` → `/sec-review`): Gmail 取込 + injection ゲート + DB 取込 → 本リポ該当性レビュー（詳細フローは `docs/security/` / `docs/threat_reports.md`）

---

## 環境要件

| ツール | バージョン |
|---|---|
| Node.js | v24.15+（24.x）または v26+（v25 は非対応: jsdom の engines に合わせる） |
| pnpm | v9+ （推奨: v10、`packageManager` で固定） |
| tsx | `pnpm install` で自動インストール |
| Playwright Chromium | `pnpm exec playwright install chromium` |
| API キー | Anthropic / OpenAI / Gemini のいずれか（またはローカル LLM） |

---

## セットアップ

```bash
cd pipeline
pnpm install
pnpm exec playwright install chromium
```

> Playwright の版を上げた後にも、最後の行をもう一度実行してください (`pnpm install` はブラウザ本体を入れません)。

> pnpm は [Corepack](https://nodejs.org/api/corepack.html) で `corepack enable` から導入できます。本リポジトリは `package.json` の `packageManager` フィールドで pnpm のバージョンを固定しています。

---

## 実行コマンド

基本的な実行コマンドを以下に示します。応用的なコマンド（フォルダルール同期 / X ブックマーク取り込み / ハンズオン生成 / 中断再開 / ナレッジ統合 / 対話型レビュー）は [実行コマンドリファレンス](docs/cli-reference.md) を参照してください。

### 初回設定ウィザード

```bash
pnpm start -- --config
```

プロバイダー（`local` / `anthropic` / `openai` / `gemini`）、Vault Root パス、使用モデルを対話形式で設定。
設定は `pipeline_config.json` に保存され、次回以降はスキップされます。

### 通常実行

```bash
pnpm start ../context/_分析コンテキスト/OneTab_YYYYMMDD.txt
```

実行前に処理件数・レポート出力先を表示し `[y/n]` で確認します。分類完了後は `context/分類結果レポート/` にレポートが生成されるので、**Obsidian でレポート内容を確認してから** `[y/e/q]` で承認・修正・キャンセルを選択してください。

### dry-run（ファイル書き込みなし）

```bash
pnpm start ../context/_分析コンテキスト/OneTab_YYYYMMDD.txt --dry-run
```

---

## API キーの設定

```bash
# Anthropic (Claude)
export ANTHROPIC_API_KEY="sk-ant-..."

# OpenAI
export OPENAI_API_KEY="sk-proj-..."

# Google Gemini
export GEMINI_API_KEY="AIza..."
```

`~/.zshrc` への追記を推奨します。

> **X (Twitter) ブックマーク取り込みは OAuth 2.0 PKCE ベースです**。`X_CLIENT_ID` / `X_CLIENT_SECRET` を `.env` に設定し、`pnpm start -- --x-auth` で初回認可してください。詳細は [実行コマンドリファレンス](docs/cli-reference.md) の「X (Twitter) ブックマークの取り込み」節を参照。

---

## 再利用について

パスや分類ルールが私の Vault 構造にハードコードされている箇所があります。
別環境で使う場合は `pipeline_config.json` の `vaultRoot` と `folder_rules.json` を調整してください。
AI プロンプト設計・Playwright フェッチロジック・TypeScript 構造のリファレンスとして自由に参照ください。

---

## 関連リポジトリ

- **[obsidian-ai-pipeline](https://github.com/theosera/obsidian-ai-pipeline)** — パイプライン単体の公開リポジトリ（設計リファレンス）
- **obsidian-vault-skills** (private) — Vault 全体の管理リポジトリ（本ファイルが含まれる）
