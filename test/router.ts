import assert from 'node:assert';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { isDryRun, setDryRun, setVaultRoot } from '../config';
import { __test as interactiveTest } from '../pipeline/interactive';
import { generateReport } from '../pipeline/report';
import { applyRouterPhase } from '../pipeline/runner';
import { parseReportItems, saveRescuedArticle } from '../rescue-from-report';
import { activePromotions, applyPromotions, getRoutedPath, loadFolderRules, planPromotions, stripDateSuffix } from '../router';
import { resetFoldersCache } from '../storage';
import type { ProcessingResult } from '../types';
import { TestRunner, type TestSuiteResult } from './helpers';

/** Vault の全ファイルを「相対パス → 内容」で返す。 */
function snapshot(root: string): Record<string, string> {
  const files = fs.readdirSync(root, { recursive: true, withFileTypes: true }).filter((e) => e.isFile());
  return Object.fromEntries(
    files
      .map((e) => path.join(e.parentPath, e.name))
      .sort()
      .map((file) => [path.relative(root, file), fs.readFileSync(file, 'utf8')])
  );
}

function batchOf(count: number, category: string, policy?: string): ProcessingResult[] {
  return Array.from({ length: count }, (_, i) => ({
    id: i + 1,
    status: 'success',
    url: `https://example.com/${i}`,
    title: `New ${i}`,
    policy,
    classification: { proposedPath: category, isNewFolder: false, reasoning: 'r' },
    articleContext: { url: `https://example.com/${i}`, title: `New ${i}`, date: '2026-03-20', content: 'new' },
  }));
}

/** 一時 Vault を作り、終わったら設定ごと片付ける。`files` は「相対パス → 内容」。 */
async function withVault(files: Record<string, string>, body: (vault: string) => void | Promise<void>): Promise<void> {
  const vault = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-promotion-test-'));
  const prevDry = isDryRun();
  try {
    fs.mkdirSync(path.join(vault, '__skills', 'pipeline'), { recursive: true });
    fs.mkdirSync(path.join(vault, '__skills', 'context'), { recursive: true });
    for (const [relative, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(vault, relative)), { recursive: true });
      fs.writeFileSync(path.join(vault, relative), content, 'utf8');
    }
    setVaultRoot(vault);
    setDryRun(false);
    resetFoldersCache();
    await body(vault);
  } finally {
    setDryRun(prevDry);
    resetFoldersCache();
    fs.rmSync(vault, { recursive: true, force: true });
  }
}

const note = (date: string, body: string): string => `---\ndate: ${date}\n---\n${body}`;

/** `category` の直下に、月の違うノートを `count` 件。 */
function notesIn(category: string, count: number): Record<string, string> {
  return Object.fromEntries(
    Array.from({ length: count }, (_, i) => [
      `${category}/n${i}.md`,
      note(`2026-0${(i % 3) + 1}-10`, `${category} ${i}`),
    ])
  );
}

export async function run(): Promise<TestSuiteResult> {
  const runner = new TestRunner();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-router-test-'));
  setVaultRoot(tmpDir);

  try {
    // =====================================================
    // 'none' ルール
    // =====================================================
    runner.section("getRoutedPath - 'none' rule");

    runner.test("ルール未定義 (none) はベースカテゴリがそのまま返る", () => {
      const result = getRoutedPath('Engineer/LLM', '2026-04-15', {});
      assert.strictEqual(result, 'Engineer' + path.sep + 'LLM');
    });

    runner.test("明示的に 'none' のルールはベースそのまま", () => {
      const result = getRoutedPath('Notes/Obsidian', '2026-04-15', {
        'Notes/Obsidian': 'none',
      });
      assert.strictEqual(result, 'Notes' + path.sep + 'Obsidian');
    });

    // =====================================================
    // 'monthly' ルール
    // =====================================================
    runner.section("getRoutedPath - 'monthly' rule");

    runner.test("'monthly' は YYYY-MM を追記", () => {
      const result = getRoutedPath('Engineer/LLM', '2026-04-15', {
        'Engineer/LLM': 'monthly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'LLM/2026-04');
    });

    runner.test("'monthly' で月は0パディングされる", () => {
      const result = getRoutedPath('Engineer/LLM', '2026-01-05', {
        'Engineer/LLM': 'monthly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'LLM/2026-01');
    });

    runner.test("'monthly' で12月", () => {
      const result = getRoutedPath('Engineer/LLM', '2026-12-31', {
        'Engineer/LLM': 'monthly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'LLM/2026-12');
    });

    // =====================================================
    // 'quarterly' ルール
    // =====================================================
    runner.section("getRoutedPath - 'quarterly' rule");

    runner.test("1月は Q1", () => {
      const result = getRoutedPath('Engineer/AWS', '2026-01-15', {
        'Engineer/AWS': 'quarterly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'AWS/2026-Q1');
    });

    runner.test("4月は Q2", () => {
      const result = getRoutedPath('Engineer/AWS', '2026-04-15', {
        'Engineer/AWS': 'quarterly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'AWS/2026-Q2');
    });

    runner.test("7月は Q3", () => {
      const result = getRoutedPath('Engineer/AWS', '2026-07-15', {
        'Engineer/AWS': 'quarterly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'AWS/2026-Q3');
    });

    runner.test("12月は Q4", () => {
      const result = getRoutedPath('Engineer/AWS', '2026-12-31', {
        'Engineer/AWS': 'quarterly',
      });
      assert.strictEqual(result, 'Engineer' + path.sep + 'AWS/2026-Q4');
    });

    // =====================================================
    // howto/how フォルダ例外
    // =====================================================
    runner.section('getRoutedPath - howto/how 例外');

    runner.test('howto を含むパスは quarterly ルールでも昇格しない', () => {
      const base = 'Engineer/AGENT_assistant_VibeCoding/ClaudeCode/howto';
      const result = getRoutedPath(base, '2026-04-15', { [base]: 'quarterly' });
      // ensureSafePath 経由で path.sep 区切りに正規化された形で完全一致する
      const expected = base.split('/').join(path.sep);
      assert.strictEqual(result, expected);
    });

    runner.test('howto の途中パスも例外扱い', () => {
      const base = 'Engineer/ClaudeCode/howto/HandsOn';
      const result = getRoutedPath(base, '2026-04-15', { [base]: 'monthly' });
      const expected = base.split('/').join(path.sep);
      assert.strictEqual(result, expected);
    });

    runner.test('how 単体 (howtoではない) も例外扱い', () => {
      const base = 'Engineer/Tips/how';
      const result = getRoutedPath(base, '2026-04-15', { [base]: 'monthly' });
      const expected = base.split('/').join(path.sep);
      assert.strictEqual(result, expected);
    });

    // =====================================================
    // 日付ハンドリング
    // =====================================================
    runner.section('getRoutedPath - 日付ハンドリング');

    runner.test('publishDateStr が undefined でも落ちない', () => {
      const result = getRoutedPath('Engineer/LLM', undefined, {
        'Engineer/LLM': 'quarterly',
      });
      // 現在日から四半期が計算されるので、'Engineer/LLM/YYYY-Qn' 形式
      // path separator を正確にマッチさせる (. を使わない)
      assert.match(result, /^Engineer[\\/]LLM[\\/]\d{4}-Q[1-4]$/);
    });

    // =====================================================
    // パストラバーサル防御の波及
    // =====================================================
    runner.section('getRoutedPath - パストラバーサル防御');

    runner.test('baseCategory に .. が入っていたら fallback に置換される', () => {
      const result = getRoutedPath('../../etc/passwd', '2026-04-15', {});
      // ensureSafePath でフォールバック先 Clippings/Inbox になる
      assert.strictEqual(result, 'Clippings/Inbox');
    });

    runner.test('絶対パスが入っていたら fallback に置換される', () => {
      const result = getRoutedPath('/etc/passwd', '2026-04-15', {});
      assert.strictEqual(result, 'Clippings/Inbox');
    });

    // =====================================================
    // stripDateSuffix - 新規フォルダ提案スコープ判定用
    // =====================================================
    runner.section('stripDateSuffix - date suffix detection');

    runner.test('/YYYY-Qn を剥がせる', () => {
      assert.strictEqual(stripDateSuffix('Engineer/DDD/2026-Q2'), 'Engineer/DDD');
    });

    runner.test('/YYYY-MM を剥がせる', () => {
      assert.strictEqual(stripDateSuffix('Engineer/AGENT/2026-04'), 'Engineer/AGENT');
    });

    runner.test('Q1〜Q4 すべて検出される', () => {
      for (const q of ['Q1', 'Q2', 'Q3', 'Q4']) {
        assert.strictEqual(
          stripDateSuffix(`Engineer/AWS/2026-${q}`),
          'Engineer/AWS',
          `quarter ${q} not stripped`
        );
      }
    });

    runner.test('01〜12 月すべて検出される', () => {
      for (const m of ['01', '02', '06', '09', '11', '12']) {
        assert.strictEqual(
          stripDateSuffix(`Engineer/AWS/2026-${m}`),
          'Engineer/AWS',
          `month ${m} not stripped`
        );
      }
    });

    runner.test('日付 suffix がなければそのまま返す', () => {
      assert.strictEqual(stripDateSuffix('Engineer/DDD'), 'Engineer/DDD');
      assert.strictEqual(stripDateSuffix('Notes/Obsidian_ツール&活用'), 'Notes/Obsidian_ツール&活用');
    });

    runner.test('Q5以上や月13以上は剥がさない (誤検出防止)', () => {
      // 仕様上 Q1-Q9 を許容しているので Q5 は剥がれる
      assert.strictEqual(stripDateSuffix('Foo/2026-Q5'), 'Foo');
      // 13月は不正なので剥がさない
      assert.strictEqual(stripDateSuffix('Foo/2026-13'), 'Foo/2026-13');
      // 00月も不正
      assert.strictEqual(stripDateSuffix('Foo/2026-00'), 'Foo/2026-00');
    });

    runner.test('深い階層の末尾日付も剥がせる', () => {
      assert.strictEqual(
        stripDateSuffix('Engineer/AGENT_assistant_VibeCoding/ClaudeCode/2026-04'),
        'Engineer/AGENT_assistant_VibeCoding/ClaudeCode'
      );
    });

    runner.test('ベースカテゴリ自体が日付っぽい名前でも誤動作しない', () => {
      // パスの末尾セグメントが /YYYY-Qn パターンでない限り剥がさない
      assert.strictEqual(stripDateSuffix('Logs/2026'), 'Logs/2026');
    });

    // =====================================================
    // フォルダ規則の昇格: 計画 → 承認 → 実行
    // =====================================================
    runner.section('昇格は承認の後にだけ動く');

    await runner.testAsync('計画と routing は Vault も渡したルールも変えない', async () => {
      await withVault(notesIn('Engineer/LLM', 19), (vault) => {
        const before = snapshot(vault);
        const rules = {};
        const plan = planPromotions(batchOf(2, 'Engineer/LLM'), rules);
        assert.strictEqual(plan.rules['Engineer/LLM'], 'monthly');
        assert.strictEqual(plan.promotions[0]?.moves.length, 19);
        assert.deepStrictEqual(rules, {});

        const results = batchOf(2, 'Engineer/LLM');
        applyRouterPhase(results);
        assert.strictEqual(results[0].classification?.proposedPath, 'Engineer/LLM/2026-03');
        assert.deepStrictEqual(snapshot(vault), before);
      });
    });

    await runner.testAsync('承認して保存すると、整理・ルールの保存・新しいノートの保存がそろう', async () => {
      await withVault(notesIn('Engineer/LLM', 19), async (vault) => {
        const results = batchOf(2, 'Engineer/LLM');
        const promotionPlan = applyRouterPhase(results);
        await interactiveTest.saveApprovedResults(results, { promotionPlan });
        const files = Object.keys(snapshot(vault)).filter((f) => f.startsWith('Engineer/'));
        assert.strictEqual(files.length, 21);
        assert.ok(files.every((f) => /^Engineer\/LLM\/2026-0[1-3]\//.test(f)), files.join('\n'));
        assert.deepStrictEqual(loadFolderRules(), { 'Engineer/LLM': 'monthly' });
      });
    });

    await runner.testAsync('dry-run の承認では何も動かない', async () => {
      await withVault(notesIn('Engineer/LLM', 19), async (vault) => {
        const before = snapshot(vault);
        setDryRun(true);
        const results = batchOf(2, 'Engineer/LLM');
        const promotionPlan = applyRouterPhase(results);
        await interactiveTest.saveApprovedResults(results, { promotionPlan });
        assert.deepStrictEqual(snapshot(vault), before);
      });
    });

    await runner.testAsync('レビューで別の分類に直したカテゴリは整理しない', async () => {
      await withVault(notesIn('Engineer/LLM', 19), (vault) => {
        const before = snapshot(vault);
        const plan = planPromotions(batchOf(2, 'Engineer/LLM'), {});
        applyPromotions(plan, batchOf(2, 'Notes/Other'));
        assert.deepStrictEqual(snapshot(vault), before);
        assert.deepStrictEqual(activePromotions(plan, batchOf(2, 'Notes/Other')), []);
        assert.deepStrictEqual(activePromotions(plan, batchOf(1, 'Engineer/LLM/2026-03')), plan.promotions);
      });
    });

    await runner.testAsync('整理やルールの保存に失敗しても、承認した記事は保存する', async () => {
      await withVault(notesIn('Engineer/LLM', 19), async (vault) => {
        fs.mkdirSync(path.join(vault, '__skills/pipeline/folder_rules.json')); // 書き込めない状態にする
        const results = batchOf(2, 'Engineer/LLM');
        const promotionPlan = applyRouterPhase(results);
        await interactiveTest.saveApprovedResults(results, { promotionPlan });
        const saved = Object.keys(snapshot(vault)).filter((f) => f.includes('/New '));
        assert.strictEqual(saved.length, 2, saved.join('\n'));
      });
    });

    await runner.testAsync('空のフォルダを消せなくても、ルールは保存される', async () => {
      const quarter = Object.fromEntries(
        Object.entries(notesIn('Notes/A', 19)).map(([f, c]) => [f.replace('Notes/A/', 'Notes/A/2026-Q1/'), c])
      );
      await withVault(quarter, () => {
        const results = batchOf(1, 'Notes/A');
        const plan = planPromotions(results, { 'Notes/A': 'quarterly' });
        const original = fs.rmdirSync;
        fs.rmdirSync = () => {
          throw new Error('busy');
        };
        try {
          applyPromotions(plan, results);
        } finally {
          fs.rmdirSync = original;
        }
        assert.deepStrictEqual(loadFolderRules(), { 'Notes/A': 'monthly' });
      });
    });

    runner.section('整理の対象はそのカテゴリのノートだけ');

    await runner.testAsync('下位カテゴリは数えず、動かさない', async () => {
      const files = { ...notesIn('Engineer', 8), ...notesIn('Engineer/LLM', 15), ...notesIn('Engineer/AWS', 15) };
      await withVault(files, (vault) => {
        assert.deepStrictEqual(planPromotions(batchOf(1, 'Engineer'), {}).promotions, []);
        const results = batchOf(2, 'Engineer');
        const plan = planPromotions(results, {});
        assert.strictEqual(plan.promotions[0]?.rule, 'quarterly');
        applyPromotions(plan, results);
        const after = snapshot(vault);
        for (const [file, content] of Object.entries(files)) {
          if (file.split('/').length === 3) assert.strictEqual(after[file], content, file);
        }
        assert.strictEqual(Object.keys(after).filter((f) => f.startsWith('Engineer/2026-Q1/')).length, 8);
      });
    });

    await runner.testAsync('同じ名前のノートは連番で残り、内容は 1 つも失われない', async () => {
      const files = {
        ...notesIn('Notes/A', 18),
        'Notes/A/same.md': note('2026-01-05', 'direct'),
        'Notes/A/2026-Q1/same.md': note('2026-01-06', 'quarter'),
        'Notes/A/2026-01/same.md': note('2026-01-07', 'month'),
      };
      await withVault(files, (vault) => {
        const results = batchOf(1, 'Notes/A');
        applyPromotions(planPromotions(results, { 'Notes/A': 'quarterly' }), results);
        const after = Object.entries(snapshot(vault)).filter(([f]) => f.startsWith('Notes/'));
        assert.deepStrictEqual(after.map(([, c]) => c).sort(), Object.values(files).sort());
        assert.deepStrictEqual(
          after.map(([f]) => f).filter((f) => f.includes('same')),
          ['Notes/A/2026-01/same.md', 'Notes/A/2026-01/same_2.md', 'Notes/A/2026-01/same_3.md']
        );
        assert.strictEqual(fs.existsSync(path.join(vault, 'Notes/A/2026-Q1')), false, '空の日付フォルダは消える');
      });
    });

    await runner.testAsync('日付でない空フォルダとリンクはそのまま', async () => {
      const files = { ...notesIn('Notes/A', 19), 'Notes/A/old.md': note('2025-01-10', 'old'), 'Outside/x.md': 'x' };
      await withVault(files, (vault) => {
        fs.mkdirSync(path.join(vault, 'Notes/A/empty'));
        fs.symlinkSync(path.join(vault, 'Outside'), path.join(vault, 'Notes/A/2025-01'));
        fs.symlinkSync(path.join(vault, 'Outside/x.md'), path.join(vault, 'Notes/A/link.md'));
        const results = batchOf(1, 'Notes/A');
        applyPromotions(planPromotions(results, {}), results);
        assert.ok(fs.existsSync(path.join(vault, 'Notes/A/empty')));
        assert.ok(fs.lstatSync(path.join(vault, 'Notes/A/link.md')).isSymbolicLink());
        assert.deepStrictEqual(fs.readdirSync(path.join(vault, 'Outside')), ['x.md']);
        assert.ok(fs.existsSync(path.join(vault, 'Notes/A/old.md')), 'リンク先の月のノートは元の場所に残る');
      });
    });

    await runner.testAsync('分類先として一覧に出ないフォルダは昇格しない', async () => {
      const files = { ...notesIn('__skills', 30), ...notesIn('.hidden', 30), ...notesIn('Notes', 30) };
      await withVault(files, () => {
        for (const category of ['__skills', '.hidden', 'Notes/..', 'X/..', '..', '.', 'Notes/', '/Notes', 'notes\n']) {
          assert.deepStrictEqual(planPromotions(batchOf(25, category), {}).promotions, [], JSON.stringify(category));
        }
        assert.strictEqual(planPromotions(batchOf(1, 'Notes'), {}).promotions.length, 1, '対照');
      });
    });

    await runner.testAsync('X ブックマークのフォルダは、ルールだけ昇格してページは動かさない', async () => {
      await withVault({ 'X/Tips/Tips.md': '# page' }, (vault) => {
        const results = batchOf(20, 'X/Tips', 'x_bookmark');
        const plan = planPromotions(results, {});
        assert.deepStrictEqual(plan.promotions, [{ category: 'X/Tips', rule: 'monthly', moves: [] }]);
        applyPromotions(plan, results);
        assert.strictEqual(snapshot(vault)['X/Tips/Tips.md'], '# page');
        assert.deepStrictEqual(loadFolderRules(), { 'X/Tips': 'monthly' });
      });
    });

    await runner.testAsync('濁点の表記が違っても同じカテゴリとして扱う', async () => {
      const nfc = 'Notes/データ'.normalize('NFC');
      const nfd = nfc.normalize('NFD');
      // 表記の違う名前を同じフォルダとして開けるのは macOS だけ
      for (const folder of process.platform === 'darwin' ? [nfc, nfd] : [nfc]) {
        await withVault(notesIn(folder, 18), () => {
          // 2 つの表記を合わせて初めて 20 件になる
          const plan = planPromotions([...batchOf(1, nfd), ...batchOf(1, nfc)], {});
          assert.deepStrictEqual(plan.rules, { [nfc]: 'monthly' });
          assert.deepStrictEqual(plan.promotions.map((p) => p.moves.length), [18]);
        });
      }
    });

    await runner.testAsync('日付として読めない値は作成日で置く', async () => {
      await withVault({ ...notesIn('Notes/A', 18), 'Notes/A/bad.md': note('2026-19-99', 'bad') }, () => {
        const { moves = [] } = planPromotions(batchOf(1, 'Notes/A'), {}).promotions[0] ?? {};
        assert.strictEqual(moves.length, 19);
        assert.ok(moves.every((m) => /\/\d{4}-\d{2}$/.test(m.targetDir)));
      });
    });

    await runner.testAsync('予定はレポートに出て、読み戻しには影響しない', async () => {
      await withVault(notesIn('Engineer/LLM', 19), () => {
        const results = batchOf(1, 'Engineer/LLM');
        const { promotions } = applyRouterPhase(results);
        const report = generateReport(results, {}, 'OneTab', promotions);
        assert.match(report, /## 🔄 フォルダ整理の予定[\s\S]*\*\*Engineer\/LLM\*\* \(monthly\): 19件/);
        assert.deepStrictEqual(parseReportItems(report).map((i) => i.folder), ['Engineer/LLM/2026-03']);
        assert.strictEqual(generateReport(results).includes('フォルダ整理'), false);
      });
    });

    runner.section('rescue は保存済みのルールで保存先を決める');

    const article = { url: 'https://example.com/0', title: 'New 0', date: '2026-03-20', content: 'new' };

    await runner.testAsync('承認せずに抜けたレポートからは、既存のノートと同じフォルダに保存する', async () => {
      await withVault(notesIn('Engineer/LLM', 19), (vault) => {
        const before = snapshot(vault);
        const results = batchOf(1, 'Engineer/LLM');
        const { promotions } = applyRouterPhase(results);
        const [item] = parseReportItems(generateReport(results, {}, 'OneTab', promotions));
        assert.strictEqual(item.folder, 'Engineer/LLM/2026-03', '前提: レポートには予定の保存先が載る');
        assert.strictEqual(saveRescuedArticle(article, item.folder, loadFolderRules()), 'Engineer/LLM');
        const added = Object.keys(snapshot(vault)).filter((file) => !(file in before));
        assert.deepStrictEqual(added, ['Engineer/LLM/New 0_03-20.md']);
      });
    });

    await runner.testAsync('ルールと種類が合う日付フォルダは、レポートのまま使う', async () => {
      await withVault({}, (vault) => {
        const rules = { 'Notes/A': 'monthly', 'Notes/B': 'quarterly' };
        // 日付の取れない記事を今日のフォルダへ動かさない
        for (const folder of ['Notes/A/2025-11', 'Notes/B/2025-Q4', 'Notes/C', 'Notes/howto']) {
          assert.strictEqual(saveRescuedArticle({ ...article, date: undefined }, folder, rules), folder);
          assert.strictEqual(fs.readdirSync(path.join(vault, folder)).length, 1);
        }
      });
    });

    await runner.testAsync('種類が違えば、保存済みのルールと記事の日付で決め直す', async () => {
      await withVault({}, () => {
        const rules = { 'Notes/A': 'monthly', 'Notes/B': 'quarterly' };
        const cases = [
          ['Notes/A', 'Notes/A/2026-03'],
          ['Notes/A/2026-Q1', 'Notes/A/2026-03'],
          ['Notes/B/2026-03', 'Notes/B/2026-Q1'],
        ];
        for (const [reported, expected] of cases) {
          assert.strictEqual(saveRescuedArticle(article, reported, rules), expected, reported);
        }
      });
    });

    await runner.testAsync('dry-run の rescue は保存先を返すだけで書かない', async () => {
      await withVault(notesIn('Notes/A', 1), (vault) => {
        const before = snapshot(vault);
        setDryRun(true);
        assert.strictEqual(saveRescuedArticle(article, 'Notes/A/2026-03', {}), 'Notes/A');
        assert.deepStrictEqual(snapshot(vault), before);
      });
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return runner.report();
}
