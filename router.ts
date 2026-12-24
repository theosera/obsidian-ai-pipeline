import fs from 'fs';
import path from 'path';
import { ProcessingResult } from './types';
import { availablePath, ensureSafePath, getVaultFolders, safeRename } from './storage';
import { getVaultRoot, isDryRun } from './config';

// デフォルトの閾値 (The user can edit this file later if they want to adjust, or we might add a config prompt)
const THRESHOLDS = {
  QUARTERLY: 10,
  MONTHLY: 20
};

type RulesMap = Record<string, string>;

function getRulesPath(): string {
  return path.join(getVaultRoot(), '__skills', 'pipeline', 'folder_rules.json');
}

export function loadFolderRules(): RulesMap {
  const rulesPath = getRulesPath();
  if (fs.existsSync(rulesPath)) {
    try {
      return JSON.parse(fs.readFileSync(rulesPath, 'utf8'));
    } catch {
      console.error('Failed to parse folder_rules.json, starting fresh.');
      return {};
    }
  }
  return {};
}

export function saveFolderRules(rules: RulesMap): void {
  fs.writeFileSync(getRulesPath(), JSON.stringify(rules, null, 2), 'utf8');
}

/**
 * proposedPath の末尾が日付サブフォルダ (`/YYYY-Qn` または `/YYYY-MM`) の場合、
 * その suffix を剥がしたベースパスを返す。日付 suffix がなければそのまま返す。
 *
 * 用途: 分類結果レポートで「新規フォルダ提案」を判定する際、
 * 既存カテゴリ配下に router が自動付与した日付サブフォルダを「新規」扱いしないため。
 */
export function stripDateSuffix(proposedPath: string): string {
  // /YYYY-Qn (Q1〜Q9 を許容、現実は Q1〜Q4 のみ)
  const quarterMatch = proposedPath.match(/^(.+)\/\d{4}-Q\d$/);
  if (quarterMatch) return quarterMatch[1];

  // /YYYY-MM (01〜12)
  const monthMatch = proposedPath.match(/^(.+)\/\d{4}-(0[1-9]|1[0-2])$/);
  if (monthMatch) return monthMatch[1];

  return proposedPath;
}

export function getRoutedPath(baseCategory: string, publishDateStr: string | undefined, rules: RulesMap): string {
  // パストラバーサル防止: baseCategoryを検証
  const safeBase = ensureSafePath(baseCategory);

  // EXCEPTION: how/howto folders are completely EXEMPT from quarterly/monthly rules
  if (/(?:\/|^)(how|howto)(?:\/|$)/i.test(safeBase)) {
    return safeBase;
  }

  const rule = rules[safeBase] || 'none';
  const dateObj = publishDateStr ? new Date(publishDateStr) : new Date();

  if (rule === 'monthly') {
    const year = dateObj.getFullYear();
    const month = String(dateObj.getMonth() + 1).padStart(2, '0');
    return `${safeBase}/${year}-${month}`;
  }

  if (rule === 'quarterly') {
    const year = dateObj.getFullYear();
    const quarter = Math.floor(dateObj.getMonth() / 3) + 1;
    return `${safeBase}/${year}-Q${quarter}`;
  }

  return safeBase;
}

/** 1 カテゴリ分の昇格と、それに伴う既存ノートの移動予定。 */
export interface FolderPromotion {
  /** Vault 相対のカテゴリ (日付サブフォルダを含まない) */
  category: string;
  rule: 'quarterly' | 'monthly';
  moves: { source: string; targetDir: string }[];
}

export interface PromotionPlan {
  /** 昇格を反映した routing 用のルール。永続化は `applyPromotions` が行う。 */
  rules: RulesMap;
  promotions: FolderPromotion[];
}

const DATE_FOLDER = /^\d{4}-(?:Q[1-4]|0[1-9]|1[0-2])$/;

/**
 * 閾値に達したカテゴリの昇格を計画する。**読み取りだけ**で、Vault も `currentRules` も変えない。
 * 実際の移動とルールの永続化は、人間が承認した後に `applyPromotions` が行う。
 *
 * 数えるのも動かすのも、カテゴリ直下と自分の日付サブフォルダの `.md` だけ。
 * 下位カテゴリは別の分類なので対象にしない。
 */
export function planPromotions(results: ProcessingResult[], currentRules: RulesMap): PromotionPlan {
  const rules: RulesMap = { ...currentRules };
  const promotions: FolderPromotion[] = [];

  // 今バッチでの各ベースカテゴリの処理予定数
  const batches = new Map<string, { count: number; writesNotes: boolean }>();
  for (const r of results) {
    if (r.status !== 'success' || !r.classification) continue;
    // 濁点などの表記ゆれ (NFD) は、getRoutedPath と同じ NFC にそろえて 1 つに数える
    const category = r.classification.proposedPath.normalize('NFC');
    if (category === '__EXCLUDED__') continue;
    const batch = batches.get(category) ?? { count: 0, writesNotes: false };
    batch.count++;
    // X ブックマークは 1 件 1 ノートを書かず、フォルダにあるのは一覧ページだけなので動かさない
    if (r.policy !== 'x_bookmark') batch.writesNotes = true;
    batches.set(category, batch);
  }

  let knownFolders: Set<string> | null = null;
  for (const [category, batch] of batches) {
    const currentRule = currentRules[category] || 'none';
    if (currentRule === 'monthly') continue;
    // EXCEPTION: how/howto folders do not get upgraded
    if (/(?:\/|^)(how|howto)(?:\/|$)/i.test(category)) continue;
    if (ensureSafePath(category) !== category) continue;

    const categoryDir = path.join(getVaultRoot(), category);
    let notes: string[] = [];
    if (fs.existsSync(categoryDir)) {
      // 分類先として一覧に出るフォルダだけを対象にする
      knownFolders ??= new Set(getVaultFolders(true).map((folder) => folder.normalize('NFC')));
      if (!knownFolders.has(category)) continue;
      notes = listCategoryNotes(categoryDir);
    }

    // 昇格ロジック (一度上がったら下がらない)
    const total = batch.count + notes.length;
    let rule: FolderPromotion['rule'];
    if (total >= THRESHOLDS.MONTHLY) rule = 'monthly';
    else if (total >= THRESHOLDS.QUARTERLY && currentRule !== 'quarterly') rule = 'quarterly';
    else continue;

    rules[category] = rule;
    promotions.push({ category, rule, moves: batch.writesNotes ? planMoves(category, rule, notes) : [] });
    console.log(`\n📈 [フォルダ規則の自動昇格] '${category}' の記事数が ${total} 件に達したため、ルールを [${currentRule}] -> [${rule}] に昇格します (承認後に反映)`);
  }

  return { rules, promotions };
}

function planMoves(category: string, rule: FolderPromotion['rule'], notes: string[]): FolderPromotion['moves'] {
  const moves: FolderPromotion['moves'] = [];
  for (const source of notes) {
    try {
      const targetDir = path.join(getVaultRoot(), getRoutedPath(category, noteDate(source), { [category]: rule }));
      if (path.dirname(source) !== targetDir) moves.push({ source, targetDir });
    } catch (err: unknown) {
      console.error(`[Router] Failed to read ${source}:`, err instanceof Error ? err.message : String(err));
    }
  }
  return moves;
}

/** フロントマターの date: / published:。無いか日付として読めなければファイルの作成日。 */
function noteDate(filePath: string): string {
  const match = fs.readFileSync(filePath, 'utf8').match(/^(?:date|published):\s*"?(\d{4}-\d{2}-\d{2})"?/m);
  if (match && !Number.isNaN(new Date(match[1]).getTime())) return match[1];
  return fs.statSync(filePath).birthtime.toISOString().split('T')[0];
}

/** 計画のうち、今の分類結果に残っているカテゴリの昇格。レビューで直した分類は外れる。 */
export function activePromotions(plan: PromotionPlan, results: ProcessingResult[]): FolderPromotion[] {
  const categories = new Set(
    results
      .filter((r) => r.status === 'success' && r.classification)
      .map((r) => stripDateSuffix(r.classification!.proposedPath))
  );
  return plan.promotions.filter((p) => categories.has(p.category));
}

/**
 * 承認された結果に対応する昇格だけを実行し、ルールを永続化する。
 * 移動先に同じ名前のノートがあれば連番を付け、既存のノートは置き換えない。
 */
export function applyPromotions(plan: PromotionPlan, approved: ProcessingResult[]): void {
  const promotions = activePromotions(plan, approved);
  if (promotions.length === 0) return;

  if (isDryRun()) {
    for (const { category, rule, moves } of promotions) {
      console.log(` [DRY-RUN] would promote ${category} to ${rule} (${moves.length} notes)`);
    }
    return;
  }

  const rules = loadFolderRules();
  for (const { category, rule, moves } of promotions) {
    console.log(`🔄 '${category}' の既存ノート ${moves.length} 件を ${rule} の日付フォルダへ移動します...`);
    for (const { source, targetDir } of moves) {
      try {
        fs.mkdirSync(targetDir, { recursive: true });
        // 日付フォルダが symlink だと別の場所へ動くため、元の場所に残す
        if (!fs.lstatSync(targetDir).isDirectory()) throw new Error(`移動先が通常のフォルダではありません: ${targetDir}`);
        safeRename(source, availablePath(targetDir, path.basename(source)));
      } catch (err: unknown) {
        console.error(`[Router] Failed to migrate file ${source}:`, err instanceof Error ? err.message : String(err));
      }
    }
    removeEmptyDateFolders(path.join(getVaultRoot(), category));
    rules[category] = rule;
  }
  saveFolderRules(rules);
}

/** カテゴリ直下の、空になった日付サブフォルダだけを削除する。 */
function removeEmptyDateFolders(categoryDir: string): void {
  for (const entry of readDirectory(categoryDir)) {
    if (!entry.isDirectory() || !DATE_FOLDER.test(entry.name)) continue;
    const dir = path.join(categoryDir, entry.name);
    try {
      if (fs.readdirSync(dir).length === 0) fs.rmdirSync(dir);
    } catch (err: unknown) {
      console.warn(`[Router] 空のフォルダを削除できません (続行): ${dir}`, err instanceof Error ? err.message : String(err));
    }
  }
}

/** カテゴリ直下と、その日付サブフォルダ直下にある `.md` の絶対パス。symlink は辿らない。 */
function listCategoryNotes(categoryDir: string): string[] {
  const notes: string[] = [];
  for (const entry of readDirectory(categoryDir)) {
    const full = path.join(categoryDir, entry.name);
    if (entry.isFile() && entry.name.endsWith('.md')) notes.push(full);
    if (!entry.isDirectory() || !DATE_FOLDER.test(entry.name)) continue;
    for (const child of readDirectory(full)) {
      if (child.isFile() && child.name.endsWith('.md')) notes.push(path.join(full, child.name));
    }
  }
  return notes;
}

function readDirectory(dir: string): fs.Dirent[] {
  try {
    return fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}
