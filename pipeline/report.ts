import { getVaultFolders } from '../storage';
import { stripDateSuffix, type FolderPromotion } from '../router';
import { ProcessingResult } from '../types';
import { encodeLinkDestination, escapeInlineMarkdown, toSingleLine } from '../utils/note_text';

/**
 * 分類結果の Markdown レポート生成。
 *
 * main パイプラインの ProcessingResult[] を受け取り、Obsidian 上でそのまま
 * プレビュー/閲覧できる .md 文字列を返す。副作用なし (ファイル書き込みは呼び出し側の責務)。
 *
 * 含まれる要素:
 *   - 実行サマリー (件数・新規提案数・要レビュー件数)
 *   - API トークン使用量と概算コスト
 *   - フォルダ別グルーピング詳細 (新規フォルダにはトレンド/差分の理由ブロック)
 *
 * 副作用として result.classification.isNewFolder を書き換える点に注意:
 * 日付サブフォルダ付きパスでベースカテゴリが既存なら「新規」扱いを取り消す。
 * これにより ✨(新規提案) は真に新しいジャンルだけに絞られ、router が
 * 自動付与した /YYYY-Qn を誤って新規扱いすることを防ぐ。
 */

/**
 * Million-token 単位のモデル別料金テーブル (USD)。
 * 新モデル追加時はここだけ更新すれば generateReport() のコスト表示が正しく動く。
 */
const PRICING_MILLION_TOKENS: Record<string, { in: number; out: number }> = {
  'gpt-4o': { in: 5.0, out: 15.0 },
  'gpt-4o-mini': { in: 0.15, out: 0.6 },
  // OpenAI の公式の料金表 (Standard) の値。2026-11-17 に取得した。
  'gpt-6-luna': { in: 0.1, out: 0.5 },
  'gpt-6.1-terra': { in: 1.0, out: 5.0 },
  'gemini-2.5-flash': { in: 0.075, out: 0.3 },
  'gemini-2.5-pro': { in: 1.25, out: 5.0 },
  'claude-haiku-4-5-20251001': { in: 0.25, out: 1.25 },
  'claude-3-5-haiku-20241022': { in: 0.25, out: 1.25 },
  'claude-sonnet-4-6': { in: 3.0, out: 15.0 },
  'claude-3-7-sonnet-20250219': { in: 3.0, out: 15.0 },
  'claude-opus-4-6': { in: 15.0, out: 75.0 },
  'claude-sonnet-5-5': { in: 2.0, out: 10.0 },
  // Haiku 5.5 はプロンプトの長さで 2 つの料金 (100K トークン以下 / 超)。ここは短いプロンプト側の値。
  'claude-haiku-5-5': { in: 0.1, out: 0.5 },
};

/**
 * 日付サブフォルダ (`/YYYY-Qn` / `/YYYY-MM`) を剥がしたベースカテゴリが
 * 既に Vault に存在するなら「新規ジャンルではない」(= router が自動付与した
 * 日付サブフォルダにすぎない) と判定する。
 */
function isGenuinelyNewFolder(proposedPath: string, vaultFolders: string[]): boolean {
  const base = stripDateSuffix(proposedPath);
  // 日付 suffix がなかった (= proposedPath そのまま) ならベース判定に意味がない
  if (base === proposedPath) return true;
  return !vaultFolders.includes(base);
}

/**
 * レポートの見出しとファイル名に使うラベル。初回の発行と編集後の再生成で同じ値を使う
 * (rescue-from-report.ts の isXBookmarksReport は見出しで X レポートかを見分ける)。
 */
export function reportLabelFor(isXBookmarks?: boolean): 'X-Bookmarks' | 'OneTab' {
  return isXBookmarks ? 'X-Bookmarks' : 'OneTab';
}

export function generateReport(
  results: ProcessingResult[],
  usageData: Record<string, { input: number; output: number }> = {},
  reportLabel = 'OneTab',
  promotions: FolderPromotion[] = []
): string {
  const successResults = results.filter((r) => r.status === 'success');
  const vaultFolders = getVaultFolders();

  // classifier が isNewFolder=true でも、日付サブフォルダで親カテゴリが既存なら新規扱いしない
  for (const r of successResults) {
    if (r.classification?.isNewFolder && r.classification.proposedPath) {
      if (!isGenuinelyNewFolder(r.classification.proposedPath, vaultFolders)) {
        r.classification.isNewFolder = false;
      }
    }
  }

  const newFolders = successResults.filter((r) => r.classification?.isNewFolder);
  const reviewItems = successResults.filter((r) => r.policy === 'public_review');

  let report = `# ${reportLabel}分類結果レポート\n\n`;
  report += `## 📊 実行サマリー\n`;
  report += `- **総取得件数:** ${successResults.length}件\n`;
  report += `- **新規提案フォルダ数:** ${newFolders.length}件\n`;
  report += `- **要レビュー(note/wired等):** ${reviewItems.length}件\n\n`;

  // === 💸 Token Usage & Cost ===
  if (Object.keys(usageData).length > 0) {
    report += `## 💸 APIトークン使用量と概算コスト\n`;
    let totalCost = 0;
    for (const [model, stats] of Object.entries(usageData)) {
      const rates = PRICING_MILLION_TOKENS[model];
      const modelCost = rates
        ? (stats.input / 1_000_000) * rates.in + (stats.output / 1_000_000) * rates.out
        : 0;
      totalCost += modelCost;

      report += `- **${model}**: Input ${stats.input.toLocaleString()} tokens, Output ${stats.output.toLocaleString()} tokens `;
      report += rates ? `(約 $${modelCost.toFixed(4)})\n` : `(Local or Rate Unknown)\n`;
    }
    report += `\n**💰 Total Estimated Cost: $${totalCost.toFixed(4)}**\n\n`;
  }

  const moving = promotions.filter((p) => p.moves.length > 0);
  if (moving.length > 0) {
    report += `## 🔄 フォルダ整理の予定\n`;
    report += `承認 (y) の後に、既存ノートを日付フォルダへ移動します。q なら何も動きません。\n`;
    for (const { category, rule, moves } of moving) {
      report += `- **${escapeInlineMarkdown(category, 500)}** (${rule}): ${moves.length}件\n`;
    }
    report += `\n`;
  }

  report += `## 📁 分類結果詳細\n\n`;

  // Group by folder
  const groups: Record<string, ProcessingResult[]> = {};
  for (const res of successResults) {
    if (!res.classification) continue;
    const folder = res.classification.proposedPath;
    if (!groups[folder]) groups[folder] = [];
    groups[folder].push(res);
  }

  for (const [folder, items] of Object.entries(groups)) {
    const isNew = items[0].classification!.isNewFolder;
    // rescue-from-report.ts が見出しからフォルダを読み戻すため、escape はせず 1 行にそろえる
    const folderLine = toSingleLine(folder.replace(/[`<>]/g, '').replace(/%{2,}/g, ''), 500);
    report += `### ${folderLine} ${isNew ? '✨(新規提案)' : ''}\n`;

    // For new folders, add reasoning block at the top
    if (isNew) {
      if (items[0].classification!.trendReasoning)
        report += `> **対応トレンド**: ${escapeInlineMarkdown(items[0].classification!.trendReasoning, 1000)}\n`;
      if (items[0].classification!.diffReasoning)
        report += `> **既存との違い**: ${escapeInlineMarkdown(items[0].classification!.diffReasoning, 1000)}\n\n`;
    }

    for (const item of items) {
      const reviewBadge = item.policy === 'public_review' ? ' ⚠️[要完全性チェック]' : '';
      // Markdown link を壊さないようタイトルと URL をエスケープ
      const safeTitle = escapeInlineMarkdown(item.title || 'No Title');
      const safeUrl = encodeLinkDestination(item.url || '');
      report += `- [${item.id}] [${safeTitle}](${safeUrl})${reviewBadge}\n`;
      if (item.classification!.reasoning && !isNew) {
        report += `  - *理由: ${escapeInlineMarkdown(item.classification!.reasoning, 1000)}*\n`;
      }
    }
    report += `\n`;
  }

  return report;
}
