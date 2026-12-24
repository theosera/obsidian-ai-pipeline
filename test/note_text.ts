import assert from 'node:assert';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { peekVaultRoot, setVaultRoot } from '../config';
import { extractAndConvert } from '../extractor';
import { generateReport } from '../pipeline/report';
import { parseReportItems } from '../rescue-from-report';
import { saveMarkdown } from '../storage';
import type { ProcessingResult } from '../types';
import { encodeLinkDestination, escapeInlineMarkdown, toDisplayOnlyMarkdown, toSingleLine } from '../utils/note_text';
import { TestRunner, type TestSuiteResult } from './helpers';

const PAGE_URL = 'https://example.com/article';
const FILLER = '<p>This paragraph is ordinary article text, long enough for the reader to keep it. '.repeat(6) + '</p>';

function page(body: string, head = '<title>Sample</title>'): string {
  return `<html><head>${head}</head><body><article><h1>Sample</h1>${FILLER}${body}${FILLER}</article></body></html>`;
}

/** 行の先頭 (字下げ・引用・リストの後ろも含む) にある、言語名つきのフェンスの言語名。 */
function fenceLanguages(markdown: string): string[] {
  return Array.from(
    markdown.matchAll(/^(?:[\s>*+-]|\d+[.)])*(?:`{3,}|~{3,})[^\S\n]*([^\s`]+)[^\n`]*$/gm),
    (m) => m[1]
  );
}

/** 先頭が式の接頭辞になっている行・コードがあるか。 */
function hasLeadingExpression(markdown: string): boolean {
  return /(?:^|`|>)[\s>]*\$?=\s*\w/m.test(markdown);
}

function result(overrides: Partial<ProcessingResult>): ProcessingResult {
  return {
    id: 1,
    status: 'success',
    url: PAGE_URL,
    title: 'Sample',
    classification: { proposedPath: 'Engineer/LLM', isNewFolder: false, reasoning: 'r' },
    ...overrides,
  };
}

export function run(): TestSuiteResult {
  const runner = new TestRunner();
  const prevVault = peekVaultRoot();
  const vault = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-note-text-'));
  setVaultRoot(vault);

  const saveFromHtml = (html: string): string =>
    fs.readFileSync(saveMarkdown(extractAndConvert(html, PAGE_URL), 'Engineer/Test'), 'utf8');

  try {
    runner.section('ページ → ノート本文');

    const bodies: Array<[name: string, html: string]> = [
      ['code 1', '<pre><code>x\n ```\n ```dataviewjs\ndv.paragraph("a")\n ```\n</code></pre>'],
      ['code 2', '<pre><code>x\n```\n~~~dataviewjs\ndv.paragraph("a")\n~~~\n</code></pre>'],
      ['pre 1', '<pre>x\n~~~dataviewjs\ndv.paragraph("a")\n~~~</pre>'],
      ['pre 2', '<pre>x\n> ~~~dataviewjs\n> dv.paragraph("a")\n> ~~~</pre>'],
      ['inline 1', '<p>~<span>~~dataviewjs</span><br>dv.paragraph("a")<br>~<span>~~</span></p>'],
      ['alt 1', '<p><img src="https://example.com/a.png" alt="x\n~~~dataviewjs\ndv.paragraph(1)\n~~~"></p>'],
      ['title 1', '<p><a href="https://example.com/a" title="x\n~~~dataviewjs\ndv.paragraph(1)\n~~~">link text</a></p>'],
    ];
    for (const [name, html] of bodies) {
      runner.test(`${name}: 表示だけの言語名になる`, () => {
        const note = saveFromHtml(page(html));
        assert.deepStrictEqual(fenceLanguages(note).filter((l) => l !== 'text'), []);
      });
    }

    runner.test('コードの中身は 1 つの囲みに収まる', () => {
      const code = 'x\n ```\n ````js\ny\n ````';
      const { content = '' } = extractAndConvert(page(`<pre><code>${code}</code></pre>`), PAGE_URL);
      assert.ok(content.includes(`\n\`\`\`\`\`\n${code}\n\`\`\`\`\`\n`), content);
    });

    runner.test('コードの先頭の式は文字のまま', () => {
      const note = saveFromHtml(page('<p><code>$= 1 + 1</code> and <code>= this.file.name</code></p><pre><code>$= 1 + 1</code></pre>'));
      assert.strictEqual(hasLeadingExpression(note), false, note);
      assert.ok(note.includes('1 + 1'), '中身の字は残る');
    });

    runner.test('行・囲み・タグの先頭の式も文字のまま', () => {
      assert.strictEqual(toDisplayOnlyMarkdown('~~~\n$= 1\n~~~'), '~~~\n\\$= 1\n~~~');
      assert.strictEqual(toDisplayOnlyMarkdown('> - $= 1'), '> - \\$= 1');
      assert.strictEqual(toDisplayOnlyMarkdown('    = 1'), '    \\= 1');
      assert.strictEqual(toDisplayOnlyMarkdown('a <code> $= 1</code>'), 'a <code> \\$= 1</code>');
    });

    runner.test('画像とリンクの属性は 1 行の文字になる', () => {
      const { content = '' } = extractAndConvert(
        page(
          '<p><img src="https://example.com/a.png" alt="x\n](y) <b>z</b> `c`" title="p\nq"></p>' +
            '<p><a href="https://example.com/a" title="r\n<i>s">link text</a></p>'
        ),
        PAGE_URL
      );
      assert.ok(content.includes('![x (y) b z /b c](https://example.com/a.png "p q")'), content);
      assert.ok(content.includes('[link text](https://example.com/a "r i s")'), content);
    });

    runner.test('文字としての < はタグにならない', () => {
      const { content = '' } = extractAndConvert(page('<p>see &lt;iframe src="https://example.com"&gt; and &lt;b&gt;</p>'), PAGE_URL);
      assert.strictEqual(/(?<!\\)<\/?[a-z]/i.test(content), false, content);
    });

    runner.test('テンプレートの印は本文にも頭の欄にも残らない', () => {
      const note = saveFromHtml(page('<pre><code>&lt;% 1 %&gt;</code></pre><p>&lt;%* 2 %&gt;</p>', '<title>a &lt;% 3 %&gt;</title>'));
      assert.strictEqual(note.includes('<%'), false, note);
    });

    runner.section('ふつうの本文は変わらない');

    runner.test('見出し・リスト・リンク・コード・画像', () => {
      const note = saveFromHtml(
        page(
          '<h2>Section</h2><ul><li>one</li><li>two</li></ul>' +
            '<p>Use <code>a == b</code> and <a href="https://example.com/x?a=1&amp;b=2">docs</a>.</p>' +
            '<p><img src="https://example.com/a.png" alt="a diagram"></p>' +
            '<pre><code>const a = 1;\nif (a &lt; 2) { run(a); }\n</code></pre>'
        )
      );
      assert.ok(note.includes('## Section'));
      assert.match(note, /^\*\s+one$/m);
      assert.ok(note.includes('`a == b`'));
      assert.ok(note.includes('[docs](https://example.com/x?a=1&b=2)'));
      assert.ok(note.includes('![a diagram](https://example.com/a.png)'));
      assert.ok(note.includes('```\nconst a = 1;\nif (a < 2) { run(a); }\n```'));
    });

    runner.test('言語名つきのコード・比べの記号・表は変わらない', () => {
      const plain = [
        '```ts', 'const a = b >= c ? 1 : 2;', '$("a[href$=\'.pdf\']");', '```', '', 'Title', '=====', '',
        'a => b, `x` = 1', '| a | b |', '| - | - |', '', '~~~python', 'x = 1', '~~~',
      ].join('\n');
      const expected = plain.replace('`x` = 1', '`x` \\= 1'); // 表示は同じ
      assert.strictEqual(toDisplayOnlyMarkdown(plain), expected);
    });

    runner.test('演算子と、行の途中の囲みの字は変わらない', () => {
      const plain = [
        'Use `=`, `+=`, `-=`, `*=`, `>=`, `=>`, `==` and `a = b`.', '', '```', '>= 1.2', '+= 1', '-= 1', '*= 2',
        "const parts = text.split('```mermaid');", 'const re = /~~~query/;', '```',
      ].join('\n');
      assert.strictEqual(toDisplayOnlyMarkdown(plain), plain);
      const html = '<p>Use <code>+=</code> or <code>&gt;=</code>.</p><pre><code>const parts = text.split("```mermaid");</code></pre>';
      const { content = '' } = extractAndConvert(page(html), PAGE_URL);
      assert.ok(content.includes('Use `+=` or `>=`.'), content);
      assert.strictEqual(toDisplayOnlyMarkdown(content), content);
    });

    runner.test('2 回通しても同じ', () => {
      const once = toDisplayOnlyMarkdown('~~~dataview\nTABLE a\n~~~\n\n`$= 1`\n<% 1 %>');
      assert.strictEqual(toDisplayOnlyMarkdown(once), once);
    });

    runner.test('言語名の書き方の違いも表示だけになる', () => {
      for (const info of ['DataviewJS', ' dataviewjs', '{dataviewjs}', 'data&#118;iewjs', 'js dataviewjs', 'js-engine', 'query']) {
        for (const lead of ['', '   ', '> ', '- ', '1. ', '- [ ] ', '[^1]: ', '> [!note]\n> ']) {
          for (const run of ['```', '~~~', '`````']) {
            const out = toDisplayOnlyMarkdown(`${lead}${run}${info}\nx\n${lead}${run}`);
            assert.ok(out.startsWith(`${lead}${run}text `), JSON.stringify(out));
          }
        }
      }
    });

    runner.test('改行の種類が違っても行ごとに見る', () => {
      for (const br of ['\r', '\r\n', '\u2028', '\u2029', '\u0085']) {
        assert.deepStrictEqual(fenceLanguages(toDisplayOnlyMarkdown(`x${br}~~~dataviewjs${br}y${br}~~~`)), ['text']);
      }
    });

    runner.test('長い入力でも時間が延びない', () => {
      const start = process.hrtime.bigint();
      for (const unit of [' ', '\n', '`', '~', '>', '1', '- ', '` ', '> ', '[', '[a]', '[a]: ', '[a]- ', '1. ']) toDisplayOnlyMarkdown(unit.repeat(200_000) + 'x');
      assert.ok(Number(process.hrtime.bigint() - start) / 1e6 < 5_000);
    });

    runner.section('1 行の欄');

    runner.test('改行と制御文字は 1 つの空白になる', () => {
      assert.strictEqual(toSingleLine(' a\r\n\u2028b\u0000\u202ec\u0085 '), 'a b c');
      assert.strictEqual(toSingleLine('あ'.repeat(400)).length, 300);
    });

    runner.test('記号は文字どおりに出る', () => {
      assert.strictEqual(escapeInlineMarkdown('a](b) `c` ~~d~~ $= %%'), 'a\\]\\(b\\) \\`c\\` \\~\\~d\\~\\~ \\$= \\%\\%');
    });

    runner.test('リンク先は 1 語のまま', () => {
      assert.strictEqual(encodeLinkDestination(' https://e.com/a b_(c)<d>\n'), 'https://e.com/a%20b_%28c%29%3Cd%3E');
      assert.strictEqual(encodeLinkDestination('https://e.com/日本?a=%20'), 'https://e.com/日本?a=%20');
    });

    runner.section('レポート');

    const lines = 'Nice\n~~~dataviewjs\ndv.paragraph(1)\n~~~\n### Other/Folder\n- [9] [t](https://evil.example/)';

    runner.test('ページの題は、取り込みの時に 1 行になる', () => {
      const attr = lines.replace(/\n/g, '&#10;');
      const { title = '' } = extractAndConvert(page('', `<title>t</title><meta property="og:title" content="${attr}">`), PAGE_URL);
      assert.ok(title.startsWith('Nice'), title);
      assert.strictEqual(title.includes('\n'), false);
    });

    runner.test('どの欄に改行が入っても、行の構成と読み戻しは変わらない', () => {
      const plain = result({});
      const base = generateReport([plain]).split('\n').length;
      const classification = { proposedPath: 'Engineer/LLM', isNewFolder: false, reasoning: lines };
      const report = generateReport([result({ title: lines, classification })]);
      assert.strictEqual(report.split('\n').length, base);
      assert.deepStrictEqual(fenceLanguages(report), []);
      assert.deepStrictEqual(parseReportItems(report).map((i) => [i.folder, i.url]), [['Engineer/LLM', PAGE_URL]]);
    });

    runner.test('新しいフォルダの理由の欄も 1 行ずつ', () => {
      const classification = {
        proposedPath: 'New/`$= 1`\nX%`%a%%', isNewFolder: true, reasoning: 'r', trendReasoning: lines, diffReasoning: lines,
      };
      const report = generateReport([result({ classification })]);
      assert.deepStrictEqual(fenceLanguages(report), []);
      assert.strictEqual(hasLeadingExpression(report), false, report);
      assert.strictEqual(report.includes('%%'), false, report);
      assert.deepStrictEqual(parseReportItems(report).map((i) => i.url), [PAGE_URL]);
    });

    runner.test('題の中のリンクの形で、読み戻す URL は変わらない', () => {
      const report = generateReport([result({ title: 'a](https://evil.example/) b' })]);
      assert.deepStrictEqual(parseReportItems(report).map((i) => i.url), [PAGE_URL]);
    });
  } finally {
    setVaultRoot(prevVault);
    fs.rmSync(vault, { recursive: true, force: true });
  }

  return runner.report();
}
