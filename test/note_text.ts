import assert from 'node:assert';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { peekVaultRoot, setVaultRoot } from '../config';
import { extractAndConvert } from '../extractor';
import { generateReport } from '../pipeline/report';
import { parseReportItems } from '../rescue-from-report';
import { ensureSafePath, saveMarkdown } from '../storage';
import type { ProcessingResult } from '../types';
import {
  encodeLinkDestination,
  escapeInlineMarkdown,
  isSettledNoteText,
  settleNoteText,
  toDisplayOnlyMarkdown,
  toSingleLine,
} from '../utils/note_text';
import { TestRunner, type TestSuiteResult } from './helpers';

const PAGE_URL = 'https://example.com/article';
const SOFT_BREAKS = ['\u2028', '\u2029', '\u0085', '\v', '\f'];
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
      assert.strictEqual(content.includes('<'), false, content);
    });

    runner.test('URL のすぐ後ろの字も、文字のまま', () => {
      for (const url of ['https://example.com/', 'http://example.com', 'www.example.com/a', 'HTTPS://EXAMPLE.COM/']) {
        const { content = '' } = extractAndConvert(page(`<p>${url}&lt;b&gt; ${url}<i>&lt;b&gt;</i> ${url}\`x\`</p>`), PAGE_URL);
        assert.ok(content.includes(`${url}&#60;b> ${url}_&#60;b>_ ${url}&#96;x&#96;`), content);
      }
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
      for (const br of ['\r', '\r\n']) {
        assert.deepStrictEqual(fenceLanguages(toDisplayOnlyMarkdown(`x${br}~~~dataviewjs${br}y${br}~~~`)), ['text']);
      }
      assert.strictEqual(toDisplayOnlyMarkdown('x\r\ny\rz'), 'x\ny\nz');
      for (const ch of SOFT_BREAKS) assert.strictEqual(toDisplayOnlyMarkdown(`x${ch}${ch}~~~a${ch}y`), 'x  ~~~a y');
    });

    runner.section('コードの囲みは途中で切れない');

    const TAG = '&lt;b&gt;';

    /** 取り込んだ本文のうち、前後の段落を除いた部分。保存の時の正規化で変わらないことも見る。 */
    const convert = (html: string): string => {
      const { content = '' } = extractAndConvert(page(html), PAGE_URL);
      assert.strictEqual(toDisplayOnlyMarkdown(content), content);
      const filler = 'This paragraph is ordinary article text, long enough for the reader to keep it.';
      return content.replaceAll(filler, '').replace(/^\n+/, '').trimEnd();
    };

    runner.test('行の中のコードは 1 行のまま', () => {
      for (const ch of [...SOFT_BREAKS, '&#13;', '\n']) {
        const out = convert(`<p>a <code>x${ch}${ch}${TAG}${ch}${ch}y</code> b</p>`);
        assert.match(out, /^a <code>x {1,2}&#60;b&#62; {1,2}y<\/code> b$/, JSON.stringify([ch, out]));
        assert.match(convert(`<p>a <code>x${ch}${ch}y</code> b</p>`), /^a `x {1,2}y` b$/);
      }
    });

    runner.test('リストと引用の中のコードブロックは、どの行も字下げ・印を持つ', () => {
      for (const ch of [...SOFT_BREAKS, '&#13;', '\n']) {
        const pre = `<pre><code>x${ch}b${ch}y</code></pre>`;
        assert.strictEqual(convert(`<ul><li>${pre}</li></ul>`), '*   ```\n    x\n    b\n    y\n    ```', JSON.stringify(ch));
        assert.strictEqual(convert(`<blockquote>${pre}</blockquote>`), '> ```\n> x\n> b\n> y\n> ```', JSON.stringify(ch));
      }
    });

    runner.test('リストの中のタグを含むコードブロックは、リストの形によらず文字で書く', () => {
      const pre = `<pre><code>${TAG}x\n\n  *y* &amp;lt; \`z\`\n</code></pre>`;
      const inert = '<pre><code>&#60;b&#62;x\n    &#32;\n      &#42;y&#42; &#38;lt; &#96;z&#96;</code></pre>';
      assert.strictEqual(convert(`<ul><li>${pre}</li></ul>`), `*   ${inert}`);
      assert.strictEqual(convert(`<ol><li>a${pre}b</li></ol>`), `1.  a\n    \n    ${inert}\n    \n    b`);
      for (const lead of ['', '<wbr> x', '<img src="https://example.com/a.png"> x', '&nbsp;x', '<b> x</b>', '<br>x', '<hr>']) {
        for (const [open, close] of [['<ul>', '</ul>'], ['<ol>', '</ol>'], ['<ol start="7">', '</ol>'], ['<blockquote><ul>', '</ul></blockquote>']]) {
          const out = convert(`<ul><li>${lead}${open}<li>${pre}</li>${close}</li></ul>`);
          assert.strictEqual(/<(?!\/?(?:pre|code)>)/.test(out), false, JSON.stringify([lead, open, out]));
          assert.ok(out.includes('&#60;b&#62;x'), out);
        }
      }
      assert.strictEqual(convert(`<blockquote>${pre}</blockquote>`), '> ```\n> <b>x\n> \n>   *y* &lt; `z`\n> ```');
    });

    runner.test('字だけの pre は、code の無い形でも 1 つの囲みになる', () => {
      const lines = 'a_b\n\n    # x &lt; $5 | `y`\n\tz';
      const block = '```\na_b\n\n    # x < $5 | `y`\n\tz\n```';
      const forms = [
        `<pre>${lines}</pre>`,
        `<pre>${lines}\n</pre>`,
        `<pre>${lines.replaceAll('\n', '<br>')}</pre>`,
        `<pre><code>${lines.replaceAll('\n', '<br>')}</code></pre>`,
        `<pre><!-- c -->${lines}</pre>`,
        `<div class="highlight"><pre><span></span>${lines.replace('x', '<span class="n">x</span>')}\n</pre></div>`,
        `<pre><span></span><code>${lines}</code></pre>`,
        // 行の頭ごとに、行番号の飛び先が入った形
        `<pre><span></span>${lines.replace(/^/gm, '<a name="l" href="#l"></a>')}</pre>`,
        `<pre><span></span><code>${lines.replace(/^/gm, '<a id="l" name="l" href="#l"><span></span></a>')}</code></pre>`,
        `<pre><code>${lines.replaceAll('\n', '\n</code><code>')}</code></pre>`,
      ];
      for (const form of forms) assert.strictEqual(convert(form), block, form);
      assert.strictEqual(convert('<pre>x<a href="#1"><br></a>    y<a href="#2"> </a>z</pre>'), '```\nx\n    y z\n```');
      assert.strictEqual(convert(`<ul><li>a<pre>x\n\n    y</pre></li></ul>`), '*   a\n    \n    ```\n    x\n    \n        y\n    ```');
    });

    runner.test('続いた pre と入れ子の pre も、囲みは 1 つずつ', () => {
      const block = (text: string): string => `\`\`\`\n${text}\n\`\`\``;
      assert.strictEqual(convert('<pre>x\n\n    &lt;</pre><pre><span>y</span></pre>'), `${block('x\n\n    <')}\n\n${block('y')}`);
      assert.strictEqual(convert('<pre>x<pre>y\n\n    &lt;</pre></pre>'), `x\n\n${block('y\n\n    <')}`);
    });

    runner.test('リンクや画像を含む pre は、リンクと画像を失わない', () => {
      const link = '<a href="https://example.com/a">t</a>';
      assert.strictEqual(convert(`<pre>see ${link}</pre>`), 'see [t](https://example.com/a)');
      assert.strictEqual(convert('<pre>x <img src="https://example.com/a.png" alt="i"></pre>'), 'x ![i](https://example.com/a.png)');
      const image = '<a href="https://example.com/a"><img src="https://example.com/a.png" alt="i"></a>';
      assert.strictEqual(convert(`<pre>x ${image}</pre>`), 'x [![i](https://example.com/a.png)](https://example.com/a)');
      assert.strictEqual(convert('<p>a</p><pre> \n </pre><p>b</p>').includes('```'), false);
    });

    runner.test('隣り合うコードはつながらない', () => {
      assert.strictEqual(convert('<p>a <code>x</code><code>`y</code> b</p>'), 'a `x` `` `y `` b');
      assert.strictEqual(convert('<p>a <span><code>x</code></span><code>`y</code> b</p>'), 'a `x` `` `y `` b');
      assert.strictEqual(convert('<p>a <code>x <code>y</code></code>, <code>z</code></p>'), 'a `x y`, `z`');
      assert.strictEqual(convert('<p><code>x</code><code>y</code></p>'), '`x` `y`');
    });

    runner.test('URL とコードはつながらない', () => {
      for (const url of ['https://example.com/', 'www.example.com', 'WWW.example.com', 'https://example.com/の', 'https://example.com/<b>a</b>', 'https://example.com/a\u3000b']) {
        const out = convert(`<p>a ${url}<code>x</code>b<code>y</code></p>`);
        assert.ok(out.endsWith(' `x`b`y`'), JSON.stringify(out));
      }
      const link = '<a href="https://example.com/a_(b)">t</a>';
      assert.strictEqual(convert(`<p>a ${link}の<code>x</code></p>`), 'a [t](https://example.com/a_\\(b\\))の`x`');
      assert.strictEqual(convert(`<p>${link}https://example.com/<code>x</code></p>`), '[t](https://example.com/a_\\(b\\))https://example.com/ `x`');
      // 間にリンクや画像が在っても、URL は続いている
      const image = '<img src="https://example.com/a.png" alt="i">';
      for (const url of ['https://example.com/', 'www.example.com/']) {
        for (const between of [link, link.replace('>t<', '>two words<'), `${link}の`, `の${link}`, image, `<em>${link}</em>`, `${link}${link}`, `<a href="https://example.com/">${image}</a>`]) {
          const out = convert(`<p>a ${url}${between}<code>x</code>b<code>y</code></p>`);
          assert.ok(out.endsWith(' `x`b`y`'), JSON.stringify(out));
        }
      }
      const codeLink = '<a href="https://example.com/"><code>c</code></a>';
      assert.strictEqual(convert(`<p>a https://example.com/${codeLink}<code>x</code></p>`), 'a https://example.com/[ `c`](https://example.com/) `x`');
      // リンクの始まりが前に切れている時は、URL の後ろでなくても空白を置く (`[` が URL の一部かもしれない)
      assert.strictEqual(convert(`<p>${codeLink}と${codeLink}の<code>x</code></p>`), '[`c`](https://example.com/)と[ `c`](https://example.com/)の `x`');
      assert.strictEqual(convert(`<p>${image}の<code>x</code><a href="https://example.com/">${image}</a>の<code>y</code></p>`), '![i](https://example.com/a.png)の`x`[![i](https://example.com/a.png)](https://example.com/)の `y`');
      assert.strictEqual(convert('<p><a href="https://example.com/">https://example.com/[a]</a>の<code>x</code></p>'), '[https://example.com/\\[a\\]](https://example.com/)の`x`');
      assert.strictEqual(convert('<p><a href="https://example.com/">https://example.com/</a>の<code>x</code></p>'), '[https://example.com/](https://example.com/)の`x`');
      assert.strictEqual(convert('<p>https://example.com/ の<code>x</code><br>b<code>y</code></p>'), 'https://example.com/ の`x`  \nb`y`');
      assert.strictEqual(convert('<p>https://example.com/</p><p>の<code>x</code></p>'), 'https://example.com/\n\nの`x`');
      assert.strictEqual(convert(`<p>https://example.com/<code>${TAG}</code>の<code>x</code></p>`), 'https://example.com/<code>&#60;b&#62;</code>の`x`');
      assert.strictEqual(convert('<p>](https://example.com/)<code>x</code></p>'), '\\](https://example.com/) `x`');
    });

    runner.test('行の中の要素に入ったコードブロックも、囲みは行の先頭から', () => {
      const pre = `<pre><code> x\n\nb</code></pre>`;
      for (const [open, close] of [['<span>', '</span>'], ['<em>', '</em>'], ['<strong>', '</strong>'], ['<code>', '</code>']]) {
        const out = convert(`<ul><li>a${open}${pre}${close}b</li></ul>`);
        assert.strictEqual(out, '*   a\n    \n    ```\n     x\n    \n    b\n    ```\n    \n    b', `${open} ${JSON.stringify(out)}`);
      }
      const quoted = convert(`<ul><li>a<span><blockquote>${pre}</blockquote></span>b</li></ul>`);
      assert.strictEqual(quoted, '*   a\n    \n    > ```\n    >  x\n    > \n    > b\n    > ```\n    \n    b');
    });

    runner.test('リストの中のコードブロックは、項目の先頭か新しい行から', () => {
      const pre = `<pre><code>b\n\ny</code></pre>`;
      const block = (indent: string): string => ['```', 'b', '', 'y', '```'].join(`\n${indent}`);
      for (const start of ['-1', '1.5', 'x', '1234567890']) {
        assert.strictEqual(convert(`<ol start="${start}"><li>${pre}</li></ol>`), `1.  ${block('    ')}`, start);
      }
      assert.strictEqual(convert(`<ol start="12"><li>${pre}</li></ol>`), `12.  ${block('     ')}`);
      const nested = `*   a\n    \n    5.  ${block('        ')}`;
      assert.strictEqual(convert(`<ul><li>a<ol start="5"><li>${pre}</li></ol></li></ul>`), nested);
      assert.strictEqual(convert(`<ul>a<li>${pre}</li></ul>`), `*   a\n*   ${block('    ')}`);
      assert.strictEqual(convert(`<blockquote>a<li>${pre}</li></blockquote>`), `> a\n> \n> ${block('> ')}`);
    });

    runner.test('項目の前に字の無い物があっても、項目は新しい行から', () => {
      const item = `<li><pre><code>b\n\ny</code></pre></li>`;
      const loose: Array<[html: string, markdown: string]> = [
        ['<img src="https://example.com/a.png">', '![](https://example.com/a.png)'],
        ['<a href="https://example.com/"><img src="https://example.com/a.png"></a>', '[![](https://example.com/a.png)](https://example.com/)'],
        ['<a href="https://example.com/"></a>', '[](https://example.com/)'],
        ['&nbsp;', ''],
      ];
      for (const [html, markdown] of loose) {
        for (const tag of ['ul', 'ol']) {
          const lines = convert(`<${tag}>${html}${item}</${tag}>`).split('\n');
          assert.match(lines.find((line) => line.includes('```')) ?? '', /^(?:\*|\d\.) {2,3}```$/, JSON.stringify([html, tag, lines]));
          assert.ok(lines.some((line) => line.includes(markdown)), JSON.stringify([html, tag, lines]));
        }
      }
    });

    runner.test('本文の字は、数式・コメント・打ち消し線の始まりにならない', () => {
      const out = convert('<p>$$ 5% %% %<span>%</span> $x ~~y~~ <code>$$ %%</code></p>');
      assert.strictEqual(out, '\\$\\$ 5% \\%\\% \\%\\% \\$x \\~\\~y\\~\\~ `$$ %%`');
      const image = convert('<p><img src="https://example.com/a.png" alt="a $$ %% b" title="5% $x"></p>');
      assert.strictEqual(image, '![a b](https://example.com/a.png "5% x")');
      const link = convert('<p><a href="https://example.com/%%a%20b%E3">c</a></p>');
      assert.strictEqual(link, '[c](https://example.com/%25%25a%20b%E3)');
    });

    runner.test('本文の字は表の記号にならない', () => {
      const out = convert(`<p>|<code>x|${TAG}</code>|<br>|---|---|<br>a :-: b</p>`);
      assert.strictEqual(/(?<!\\)\|/.test(out.replace(/`[^`]*`/g, '')), false, out);
      assert.strictEqual(convert('<p><span>:</span><span>--</span><span>:</span></p>'), ':\\-\\-:');
      assert.strictEqual(convert('<p><b>a</b>: b - c :-: d</p>'), '**a**: b - c :-: d');
    });

    runner.test('タグの形を含むコードは、囲みに頼らず文字で書く', () => {
      const cases: Array<[code: string, markdown: string]> = [
        [`${TAG}x*y*`, '<code>&#60;b&#62;x&#42;y&#42;</code>'],
        [`$= "${TAG}"`, '<code>&#92;&#36;&#61; "&#60;b&#62;"</code>'],
        [`= "${TAG}"`, '<code>&#92;&#61; "&#60;b&#62;"</code>'],
        [`x <code>${TAG}</code>`, '<code>x &#60;b&#62;</code>'],
        ['a &gt; b &amp;&amp; c', '`a > b && c`'],
      ];
      for (const [code, markdown] of cases) assert.strictEqual(convert(`<p>a <code>${code}</code> b</p>`), `a ${markdown} b`);
    });

    runner.test('リンク先は、どの字が入っても 1 語のまま', () => {
      const link = (href: string): string => convert(`<p><a href="${href}">t</a><code>$x</code></p>`);
      for (const ch of [...SOFT_BREAKS, ' ', '&nbsp;', '\u3000', '$', '|', '`', '&lt;', '\\', '&quot;', '^', '{', '\u200b', '\u202e']) {
        assert.match(link(`#a${ch}$b`), /^\[t\]\(#a[^\s$|`<\\"^{\u200b\u202e]*%24b\)`\$x`$/, JSON.stringify(ch));
      }
      assert.strictEqual(link('#a\ud800b'), '[t](#ab)`$x`');
      assert.strictEqual(link('https://example.com/日本/a_(b)?c=%20&amp;d=1#e'), '[t](https://example.com/%E6%97%A5%E6%9C%AC/a_\\(b\\)?c=%20&d=1#e)`$x`');
    });

    runner.test('IPv6 の番地の角括弧は、URL として読める形のまま', () => {
      const link = (href: string): string => convert(`<p><a href="${href}">t</a></p>`);
      for (const url of ['https://[2001:db8::1]/a', 'http://[::1]:8080/a?b=1', 'https://[::ffff:192.0.2.1]']) {
        assert.strictEqual(link(url), `[t](${new URL(url).href})`);
        assert.strictEqual(encodeLinkDestination(url), url);
      }
      // 番地でない角括弧は、今までどおり符号化する
      assert.strictEqual(encodeLinkDestination('https://[2001:db8::1]/[a]'), 'https://[2001:db8::1]/%5Ba%5D');
      for (const url of ['https://example.com/[::1]', 'https://[x]/a', 'https://[::1]a/', 'x[::1]']) {
        assert.strictEqual(/[[\]]/.test(encodeLinkDestination(url)), false, url);
      }
    });

    runner.test('バッククォートの多いコードでも変換できる', () => {
      const { content = '' } = extractAndConvert(page(`<pre><code>${'` '.repeat(200_000)}</code></pre>`), PAGE_URL);
      assert.ok(content.includes('\n```\n` '));
    });

    runner.test('長い入力でも時間が延びない', () => {
      const start = process.hrtime.bigint();
      for (const unit of [' ', '\n', '`', '~', '>', '1', '- ', '` ', '> ', '[', '[a]', '[a]: ', '[a]- ', '1. ']) toDisplayOnlyMarkdown(unit.repeat(200_000) + 'x');
      assert.ok(Number(process.hrtime.bigint() - start) / 1e6 < 5_000);
    });

    runner.section('出来上がった本文の確かめ');

    runner.test('決めた形の本文は通る', () => {
      const settled = [
        '', 'a', 'a\rb', 'a &#60;b\\> \\$x \\%\\% 5% &#96; \\\\', '`a > b` and `` `y `` b', '`https://example.com/`', '[a](https://example.com/)の`x`', 'https://example.com/ `x`',
        '`https://example.com/`の`x`', 'https://example.com/<code>x</code>の`y`', '`$$ %%` b', '```\n$$ %%\n<b>\n```', '```\n<b>\n```', 'a\n\n```\n<b>\n\nx\n```\n\nb',
        '> a\n> \n> ```\n> <b>\n> \n> x\n> ```', '> > ```\n> > <b>\n> > ```', '````\n<b>\n```\n````', '*   ```\n    x\n    ```\n*   b', '1.  a\n    \n    ```\n    x\n    ```\n2.  b',
        'a <code>&#60;b&#62; x</code> b', '<pre><code>&#60;b&#62;\n&#32;\nx</code></pre>', '*   <pre><code>x\n    &#32;\n    y</code></pre>\n*   b', '> <pre><code>x\n> y</code></pre>',
      ];
      for (const text of settled) assert.strictEqual(isSettledNoteText(text), true, JSON.stringify(text));
    });

    runner.test('決めた形から外れた本文は通らない', () => {
      const unsettled = [
        // 前の版の出力
        'a `x\n\n<b>y` b', '*   ```\n    x\n<b>\ny\n    ```', '![](https://example.com/a.png)*   ```\n    <b>x</b>\n    \n    y\n    ```',
        'a [t](# $)`$<b>x</b>`', '*    x\n    *   ```\n        <b>x</b>\n        \n        y\n        ```',
        // 囲み
        '```\nx', '```\nx\n````', '```\nx\n```\ny', '```js\nx\n```', '~~~\nx\n~~~', '````a```b````', 'a\n```\n<b>\n```', ' ```\n<b>\n ```', ' ```\n <b>\n ```', '> ```\n<b>\n> ```', '```\n<b>\n> ```', '*   ```\n    <b>\n    ```',
        // 囲みの外
        'a <b>', 'a <b> \\*', 'a $x `y`', '\\\\<b>', '`<b>`', '`\\<b>`', '`a', '`a``', 'a $x', '\\\\$x', '%%', '\\%%', '%\\%%', '<code>a', '<code>*a*</code>', '<code>&lt;</code>', '<code>a\nb</code>', 'a\0b',
        'a \\<b>', 'a \\` b', 'a \\`b`', 'a \\<code>b</code>', 'https://example.com/\\<b>', 'https://example.com/`x`', 'www.example.com`x`', '[a](https://example.com/)https://example.com/`x`', '`a`https://example.com/`x`', '\\](https://example.com/)`x`', 'https://example.com/[a](https://example.com/)`x`', 'https://example.com/![a](https://example.com/)の`x`',
        'https://example.com/[a b](https://example.com/)`x`', '\\[https://example.com/](https://example.com/)`x`',
        // 囲みを使わないコード
        '<pre><code>x\n\ny</code></pre>', '<pre><code>x', '<pre><code>x\n*y*</code></pre>', '<pre><code>x</code></pre> y', 'a <pre><code>x</code></pre>',
      ];
      for (const text of unsettled) assert.strictEqual(isSettledNoteText(text), false, JSON.stringify(text));
    });

    runner.test('ふつうのページは作り直さない', () => {
      const pre = `<pre><code>${TAG}</code></pre>`;
      const out = convert(`<p><code>${TAG}</code> <code>x</code></p><ul><li>${pre}</li></ul>${pre}`);
      assert.strictEqual(out, '<code>&#60;b&#62;</code> `x`\n\n*   <pre><code>&#60;b&#62;</code></pre>\n    \n\n```\n<b>\n```');
    });

    runner.test('囲みは、開きと同じ頭・同じ印の行だけで閉じる', () => {
      const next = '\n\n```\n<b>\n```';
      const first = [
        '```\nx\n    ```', '*   ```\nx\n```', '*   ```\n    x\n```', '```\nx\n> ```', '```\nx\n```\u00a0', '\u00a0```\nx\n```', '\u00a0```\n x\n ```',
        '[a]: ```\nx\n```', '[a]: ```\n     x\n     ```', '> ```\n\n> x\n> ```', '> ```\nx\n> ```', '~~~\nx\n~~~', '```\nx\n~~~',
        'a\n2. ```\n   x\n   ```', '- ```\n  x\n  ```', '1)  ```\n    x\n    ```',
      ];
      for (const text of first) assert.strictEqual(isSettledNoteText(text + next), false, JSON.stringify(text));
      assert.strictEqual(isSettledNoteText('~~~\nx\n```\n\n~~~\n<b>\n```'), false);
      const settled = ['```\nx\n``` \t', '*   ```\n    x\n\n    y\n    ```', '> *   ```\n>     x\n> \n>     ```', '*   > ```\n    > x\n    >\n    > ```', '12.  ```\n     x\n     ```'];
      for (const text of settled) assert.strictEqual(isSettledNoteText(text + next), true, JSON.stringify(text));
    });

    runner.test('リストの中の、本文にも効く印を含むコードブロックは文字で書く', () => {
      for (const mark of ['$$', '%%']) {
        assert.strictEqual(isSettledNoteText(`*   \`\`\`\n    ${mark}\n    \`\`\``), false, mark);
        const pre = `<pre><code>a ${mark}</code></pre>`;
        const inert = mark === '$$' ? '&#36;&#36;' : '&#37;&#37;';
        assert.strictEqual(convert(`<ul><li>${pre}</li></ul><p><code>x</code></p>${pre}`), `*   <pre><code>a ${inert}</code></pre>\n    \n\n\`x\`\n\n\`\`\`\na ${mark}\n\`\`\``);
      }
      assert.strictEqual(convert('<ul><li><pre><code>$x 5%</code></pre></li></ul>'), '*   ```\n    $x 5%\n    ```');
    });

    runner.test('外れたページは、どのコードも囲みを使わない書き方で作り直す', () => {
      const out = convert(`<p><code>a\`\`\`b</code></p><p><code>x</code></p><pre><code>${TAG}\n\ny</code></pre><blockquote><pre><code>z</code></pre></blockquote>`);
      assert.strictEqual(
        out,
        '<code>a&#96;&#96;&#96;b</code>\n\n<code>x</code>\n\n<pre><code>&#60;b&#62;\n&#32;\ny</code></pre>\n\n> <pre><code>z</code></pre>'
      );
    });

    runner.test('作り直しは 1 度だけで、それでも外れたら保存しない', () => {
      const calls: boolean[] = [];
      const by = (first: string, second: string) => (inertCode: boolean): string => {
        calls.push(inertCode);
        return inertCode ? second : first;
      };
      assert.strictEqual(settleNoteText(by('a', 'b')), 'a');
      assert.strictEqual(settleNoteText(by('a <b>', 'b')), 'b');
      assert.throws(() => settleNoteText(by('a <b>', 'b <b>')), /expected note format/);
      assert.deepStrictEqual(calls, [false, false, true, false, true]);
    });

    runner.test('長い入力でも確かめの時間が延びない', () => {
      const start = process.hrtime.bigint();
      for (const unit of ['`', '` ', '`` ` ', '\\', '`a`', '](', '[a](b)`a`', '[a](', '[\\]', '\\a`a`', 'www.', '<code>', '<code>x</code>', '<pre><code>\n', '```\n', '````\n```\n', '> ', '&#', '$', '\n']) isSettledNoteText(unit.repeat(100_000) + 'x');
      assert.ok(Number(process.hrtime.bigint() - start) / 1e6 < 5_000);
    });

    runner.section('1 行の欄');

    runner.test('改行と制御文字は 1 つの空白になる', () => {
      assert.strictEqual(toSingleLine(' a\r\n\u2028b\u0000\u202ec\u0085 '), 'a b c');
      assert.strictEqual(toSingleLine('あ'.repeat(400)).length, 300);
    });

    runner.test('記号は文字どおりに出る', () => {
      assert.strictEqual(escapeInlineMarkdown('a](b) `c` ~~d~~ $= %%'), 'a\\]\\(b\\) &#96;c&#96; \\~\\~d\\~\\~ \\$= \\%\\%');
      assert.strictEqual(escapeInlineMarkdown('https://example.com/<b> <% 1'), 'https://example.com/&#60;b\\> &#60;\\% 1');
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

    /** フォルダの見出しの行の、名の部分。 */
    const headingOf = (proposedPath: string): string => {
      const report = generateReport([result({ classification: { proposedPath, isNewFolder: false, reasoning: 'r' } })]);
      assert.deepStrictEqual(parseReportItems(report).map((i) => i.folder), [ensureSafePath(proposedPath)], report);
      return report.split('\n').find((l) => l.startsWith('### '))?.slice(4, -1) ?? '';
    };

    runner.test('フォルダの見出しは、ふつうの名をそのまま書く', () => {
      for (const name of ['Engineer/LLM/2026-Q4', '2026~/R&D (v1.2)/a_b', '【技術】メモ・覚え書き/C++, it\'s']) {
        assert.strictEqual(headingOf(name), name);
      }
    });

    runner.test('フォルダの見出しは、どの記号も失わずに読み戻せる', () => {
      const ascii = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i));
      for (const c of [...ascii, '\u3000', '\u00a0', '\u200b', '\u202e', '\u2028', '\u0085', '✨', '&#91;', '%%', '  ', '✨(新規提案)']) {
        for (const name of [`A/x${c}y`, `A/${c}`, `${c}/A`, `A/${c}/${c}${c}/B`]) {
          assert.match(headingOf(name), /^(?:[^\x00-\x1f!"#$%*:;<=>?@[\\\]^`{|}\x7f-\xa0\u2000-\u206f\u3000]|&#\d+;)+$/u, JSON.stringify(name));
        }
      }
    });

    runner.test('前の書き方の見出しと、範囲の外の番号も読める', () => {
      const folderIn = (heading: string): string[] =>
        parseReportItems(`### ${heading}\n- [1] [t](${PAGE_URL})`).map((i) => i.folder);
      assert.deepStrictEqual(folderIn('A/B [old] ✨(新規提案)'), ['A/B [old]']);
      assert.deepStrictEqual(folderIn('A/&#9999999;&#99999999999;'), ['A/&#9999999;&#99999999999;']);
    });

    runner.test('フォルダ整理の予定の行も、フォルダの名は文字どおり', () => {
      const line = (category: string): string => {
        const report = generateReport([result({})], {}, 'OneTab', [{ category, rule: 'quarterly', moves: [{ source: 'a.md', targetDir: 'b' }] }]);
        assert.deepStrictEqual(parseReportItems(report).map((i) => [i.folder, i.url]), [['Engineer/LLM', PAGE_URL]]);
        return report.split('\n').find((l) => l.startsWith('- **') && l.endsWith('1件') && l.includes('quarterly')) ?? '';
      };
      assert.strictEqual(line('Engineer/LLM'), '- **Engineer/LLM** (quarterly): 1件');
      assert.strictEqual(line('a `b` <c> %% d_e'), '- **a &#96;b&#96; &#60;c\\> \\%\\% d\\_e** (quarterly): 1件');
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
