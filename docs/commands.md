# 💻 Obsidian Web Clipper パイプライン コマンド一覧

このドキュメントでは、本パイプラインで利用する実行コマンドや、操作時のインタラクティブ・コマンドについてまとめています。

## 1. ターミナル実行コマンド
ターミナル上で処理本体（`__skills/pipeline` ディレクトリ）に移動してから実行するコマンドです。

### 通常実行
OneTabからエクスポートしたURLリストを読み込み、記事のフェッチからAIによる分類までを自動で実行します。
実行前に「処理件数・出力先」を表示してユーザー確認を求めます（[y/n]）。

```bash
pnpm start <処理したいOneTab.txtのパス>

# （例）
pnpm start ../context/_分析コンテキスト/OneTab_20260414.txt
```

> **分類結果レポート**は `context/分類結果レポート/OneTab分類結果レポート-YYYYMMDD.md` に出力されます。
> Obsidian 上で内容を確認してから、ターミナルの `[y/e/q]` プロンプトで承認・修正・キャンセルを選択してください。

### フォルダルール同期（`--sync-rules` / `pnpm run sync-rules`）
`context/_分析コンテキスト/` 内の最新 `snippets_YYYYMMDD.xml` を解析し、四半期・月次パターンを自動検出して `folder_rules.json` へマージします。新しい snippets.xml を取り込んだ後に必ず実行してください。

```bash
# 推奨: 専用スクリプト
pnpm run sync-rules

# または pipeline 実行のついでに
pnpm start ../context/_分析コンテキスト/OneTab_20260414.txt --sync-rules
```

### 設定ウィザードの呼び出し（`--config`）
AIプロバイダー（Local, Anthropic, OpenAI, Gemini 等）や、Step1(軽量モデル)・Step2(高性能モデル)で使用するモデルの構成設定ウィザードを立ち上げます。
※二回目以降はこの設定が自動で保持されますが、使いたいAIを変えたい時に使用します。
```bash
pnpm start ../context/_分析コンテキスト/OneTab_20260414.txt --config
```

※ 保存済みの設定 (`pipeline_config.json`) は、コードの既定のモデルが替わっても書き換わりません。たとえば以前に OpenAI を選んで保存した場合は、保存したときのモデル (例: `gpt-4o-mini` / `gpt-4o`) のまま動きます。新しい既定にするには、それぞれ選び直してください。

| 設定 | 選び直しの口 |
|---|---|
| 分類の provider / モデル | `pnpm start -- --config` |
| X 要約の provider / モデル (`xSummary`) | `pnpm start -- --x-bookmarks --x-summary-reconfig` |
| 脅威レポートの該当性判定の provider / モデル (`threatRelevance`) | `pnpm start -- --analyze-threat-relevance --threat-relevance-reconfig` |

※ X 要約と該当性判定の口は、選び直しの後にそのまま同期・判定も走ります (API の呼び出しと Vault への記入を伴います)。分類の `--config` は、入力ファイルや `--x-bookmarks` を付けなければ、設定を保存して終わります。

### X 要約モデルの選択（`--x-summary-reconfig`）
X ブックマーク AI 要約 (`x-bookmarks/summarizer`) は分類フェーズ (`--config` で設定する AI Provider) **とは独立** した設定を持ちます。`pipeline_config.json::xSummary` に保存され、CLI 番号選択で切り替え可能:

| # | Preset | Provider | Model |
|---|---|---|---|
| 1 | cloud / Anthropic Haiku 5.5  (推奨・デフォルト) | `anthropic` | `claude-haiku-5-5` |
| 2 | cloud / OpenAI gpt-6-luna | `openai` | `gpt-6-luna` |
| 3 | local / LM Studio (LOCAL_AI_URL) | `local` | `local-model` |

初回 `--x-bookmarks` 実行時に自動でウィザードが起動 (空 Enter で 1 = 推奨デフォルトを即時確定)。保存済みの選択を変更したい場合:

```bash
# 別 provider / model に切替（次回以降の --x-bookmarks に永続反映）
pnpm start -- --x-bookmarks --x-summary-reconfig

# モデル変更 / プロンプト改善後に既存要約も全件再生成
pnpm start -- --x-bookmarks --x-resummarize-all

# 新規 0 件 + 全件再生成 (= 純粋に既存要約のリフレッシュだけ)
pnpm start -- --x-bookmarks --x-resummarize-all
```

選択後にカスタムモデル ID を入力すれば `model` だけ上書き可能 (provider はプリセットのまま)。例: preset 1 を選んだ後 `claude-opus-4-7` を入力すれば `anthropic` + `claude-opus-4-7` で動作します。

### プロセス中断時の一括復旧・取得スクリプト (Rescue Command)
`pnpm start` が中断したりタイムアウトで終わってしまった場合でも、既に生成された「分類結果レポート（マークダウン）」さえあれば、AI推論をスキップ（API課金ゼロ）して高速に記事取得と保存を再開できます。
```bash
pnpm start -- --rescue <分類結果レポートのパス>

# （例）: context/分類結果レポート/ 以下のレポートを指定
pnpm start -- --rescue "../context/分類結果レポート/OneTab分類結果レポート-20260414.md"
```

### 複数記事のナレッジ統合・軽量化（マージ機能）
指定したVaultフォルダ内に溜まった複数のマークダウン記事を、高性能AI（Sonnet等）が読み込み、コードや著者の苦労などの文脈を残したまま「1つのハンズオン・知見ガイド」に圧縮します。
```bash
pnpm exec tsx merge-articles.ts "対象フォルダの絶対/相対パス"

# （例）
pnpm exec tsx merge-articles.ts "../Engineer/AGENT_Development_Kit/2026-Q2"
```

---

## 2. 対話インタフェース中のコマンド (CLI メニュー)
`pnpm start` の実行フローには **2段階** のユーザー確認が入ります。

### 第1確認（実行前）
URL解析・重複チェック後、フェッチ開始前に確認を求めます。

```
📋 処理予定: XX 件 / スキップ: XX 件
📁 分類結果レポート出力先: .../context/分類結果レポート
パイプラインを実行しますか？ [y/n]:
```

`n` で安全にキャンセルできます（Vault・レポートへの書き込み一切なし）。

### 第2確認（分類完了後）
分析フェーズが完了し、`context/分類結果レポート/OneTab分類結果レポート-YYYYMMDD.md` が生成されると、以下のプロンプトが表示されユーザー指示待ちになります。

> **Obsidian でレポートを開いて内容を確認してから操作してください。**

\`Command [y/e/q]:\`

ここで使用できる操作キーは以下の通りです：

* `y` **(Approve: 承認と保存)**
  生成されたレポートの分類結果をすべて了承し、抽出したMarkdownファイル本文をObsidianのVault内へ正式に作成・保存します。
* `e` **(Edit: パスの個別修正)**
  AIの提案した分類先を部分的に上書き修正します。押下後、「直したい記事のID番号」と「新しいVault上のフォルダパス」を直接入力することで、ファイルの保存先ピンポイントで書き換えることができます。
* `q` **(Quit: キャンセルと終了)**
  安全にプロセスの中断・破棄を行います。ここで終了すればVaultの内部へは一切のファイルが作成されません（自動生成されたレポートのみが確認用として一時フォルダに残ります）。

---

## 3. 環境・インフラ関連コマンド

### APIキーの設定（環境変数）
設定ウィザードで各APIプロバイダーを指定した場合、ターミナルに対してシステム環境変数として対応するAPIキーをエクスポートしておく必要があります。
*(※毎回入力するのが手間な場合は `~/.zshrc` 等への追記を推奨します)*

```bash
# Anthropic (Claude) を選択した場合
export ANTHROPIC_API_KEY="sk-ant-..."

# OpenAI (ChatGPT) を選択した場合
export OPENAI_API_KEY="sk-proj-..."

# Google Gemini を選択した場合
export GEMINI_API_KEY="AIza..."
```

### ヘッドレスブラウザ層の修復
何らかの環境変化により `Executable doesn't exist` などのエラーが発生し、HTML取得用ブラウザ(Playwright)が起動できなくなった場合の修復コマンドです。（※本プロジェクトディレクトリ直下で実行）

Playwright の版を上げた後 (依存更新を取り込んで `pnpm install` した後) にも、1 回実行してください。`pnpm install` はブラウザ本体を入れないため、新しい版に合うブラウザが無いと、次の記事取得が同じエラーで失敗します。

```bash
pnpm exec playwright install chromium
```
