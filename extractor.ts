import { Readability } from '@mozilla/readability';
import { JSDOM } from 'jsdom';
import TurndownService from 'turndown';
import { ArticleData } from './types';
import {
  endsInBareUrl,
  hasTextMarkup,
  normalizeLineBreaks,
  normalizeLinkCharacters,
  settleNoteText,
  toCharacterReference,
  toInertCode,
  toInertCodeBlock,
  toSingleLine,
} from './utils/note_text';

const turndownService = new TurndownService({
  headingStyle: 'atx',
  codeBlockStyle: 'fenced'
});

// 既定の escape が残す記号も文字どおりにする。表 (`|`)・数式 (`$`)・コメント (`%%`) は、
// 始まるとコードの囲みより先に読まれることがある。`%` は、続くか、隣の要素とつながりうる時だけ。
// `-` と `:` だけの行は、隣の要素とつながると表や見出しの線になる。
// `<` とバッククォートは文字参照で書く。逆斜線は、前に URL があるとその一部として読まれる。
const escapeText = turndownService.escape.bind(turndownService);
turndownService.escape = (text: string): string =>
  text.replace(/[^~<`|$]+|[~<`|$]/g, (part) => {
    if (part === '<' || part === '`') return toCharacterReference(part);
    if (/^[~|$]$/.test(part)) return `\\${part}`;
    return escapeText(part)
      .replace(/^%|%$|%(?=%)|(?<=%)%/g, '\\$&')
      .replace(/^[-:\\ \t]+$/gm, (line) => line.replace(/\\?-/g, '\\-'));
  });

/** コードの中のどの位置のバッククォートの並びよりも長い囲み。 */
function codeFence(code: string, minLength: number): string {
  let length = minLength;
  for (const [run] of code.matchAll(/`+/g)) length = Math.max(length, run.length + 1);
  return '`'.repeat(length);
}

// 行の中のコードの両端に置く印。HTML から読んだ文字には現れない。
const CODE_EDGE = '\0';

// 本文の木の根に付けると、どのコードも囲みを使わずに書く。
const INERT_CODE_ATTRIBUTE = 'data-inert-code';

function usesInertCode(node: HTMLElement): boolean {
  return node.closest(`[${INERT_CODE_ATTRIBUTE}]`) !== null;
}

turndownService.addRule('inlineCode', {
  filter: 'code',
  replacement: (content, node) => {
    if (node.parentElement?.closest('code')) return content;
    const code = content.replace(/\r\n?|\n/g, ' ');
    if (code === '') return '';
    if (code.includes('<') || usesInertCode(node)) return toInertCode(code);
    const fence = codeFence(code, 1);
    const spaced = code.startsWith(' ') && code.endsWith(' ') && code.trim() !== '';
    const pad = spaced || code.startsWith('`') || code.endsWith('`') ? ' ' : '';
    return `${CODE_EDGE}${fence}${pad}${code}${pad}${fence}${CODE_EDGE}`;
  },
});

turndownService.addRule('fencedCode', {
  filter: (node) => node.nodeName === 'PRE' && node.firstChild?.nodeName === 'CODE',
  replacement: (_content, node) => {
    const code = (node.firstChild?.textContent ?? '').replace(/\n$/, '');
    // リストの中では、字下げが 1 つずれるだけで囲みが効かなくなる。
    const inert = usesInertCode(node) || (hasTextMarkup(code) && node.parentElement?.closest('li'));
    if (inert) return `\n\n${toInertCodeBlock(code)}\n\n`;
    const fence = codeFence(code, 3);
    return `\n\n${fence}\n${code}\n${fence}\n\n`;
  },
});

/** Turndown が escape せずに写す属性 (alt / title / リンク先) を、1 行の表示用の値にそろえる。 */
function normalizeAttributes(root: HTMLElement): void {
  for (const el of root.querySelectorAll('[alt], [title]')) {
    for (const name of ['alt', 'title']) {
      const value = el.getAttribute(name);
      if (value !== null) el.setAttribute(name, toSingleLine(value.replace(/[<>`[\]\\$|~^{}]|%{2,}/g, ' ')));
    }
  }
  for (const el of root.querySelectorAll('[href], [src]')) {
    for (const name of ['href', 'src']) {
      const value = el.getAttribute(name);
      if (value !== null) {
        el.setAttribute(name, normalizeLinkCharacters(value));
      }
    }
  }
}

const BLOCK_ELEMENTS: ReadonlySet<string> = new Set([
  'ARTICLE', 'ASIDE', 'BLOCKQUOTE', 'BODY', 'CENTER', 'DD', 'DIV', 'DL', 'DT', 'FIGCAPTION', 'FIGURE', 'FORM',
  'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'HEADER', 'LI', 'MAIN', 'OL', 'P', 'PRE', 'SECTION', 'TABLE', 'TBODY',
  'TD', 'TFOOT', 'TH', 'THEAD', 'TR', 'UL',
]);

/** コードブロックを含むリストを、どの項目も新しい行から始まる形にそろえる。 */
function normalizeList(list: HTMLElement): void {
  for (const child of Array.from(list.childNodes)) {
    // 項目の外に直に置かれた物 (文字・画像・リンクなど) は、次の項目の印と同じ行になる。
    // そのままにするのは、何も書き出さない物と改行だけ。
    const isText = child.nodeName === '#text';
    if (isText ? !/[^ \t\r\n]/.test(child.nodeValue ?? '') : child.nodeName === '#comment' || child.nodeName === 'BR') continue;
    if (BLOCK_ELEMENTS.has(child.nodeName)) continue;
    const item = list.ownerDocument.createElement('li');
    child.before(item);
    item.append(child);
  }
  if (list.nodeName !== 'OL') return;
  if (!/^\d{1,8}$/.test(list.getAttribute('start') ?? '')) list.removeAttribute('start');
  // 1 以外から始まる番号は段落の直後に置けない。後ろに要素があれば、Turndown は前に空行を入れる。
  if (list.parentElement?.nodeName === 'LI') list.after(list.ownerDocument.createElement('span'));
}

/** 字に見た目を付けるだけの要素。コードの囲みの中では、中の字だけを残す。 */
const TEXT_ELEMENTS: ReadonlySet<string> = new Set([
  'ABBR', 'B', 'BR', 'CODE', 'DEL', 'EM', 'FONT', 'I', 'INS', 'KBD', 'MARK', 'S', 'SAMP', 'SMALL', 'SPAN', 'STRONG',
  'SUB', 'SUP', 'TT', 'U', 'VAR', 'WBR',
]);

function holdsOnlyText(el: Element): boolean {
  return Array.from(el.querySelectorAll('*')).every((child) => TEXT_ELEMENTS.has(child.nodeName));
}

/**
 * 字だけでできた `pre` を、どれも `code` が 1 つ入った形にそろえる。そろえないと、字下げした行が
 * コードとして表示され、逃がした字がそのまま見える。リンクや画像を含む `pre` は、失わないように変えない。
 * 行の頭に置かれた、字も画像も無いリンク (行番号の飛び先) は、見えないので外す。
 */
function wrapPreformattedText(pre: HTMLElement): void {
  for (const link of pre.querySelectorAll('a')) {
    if (link.textContent?.trim() === '' && holdsOnlyText(link)) link.replaceWith(...link.childNodes);
  }
  if (!holdsOnlyText(pre)) return;
  const code = pre.ownerDocument.createElement('code');
  while (pre.firstChild) code.append(pre.firstChild);
  pre.append(code);
}

/** 囲みを付ける前に、コードの囲みが途中で切れる形を本文の木から無くす。 */
function normalizeCodeStructure(root: HTMLElement): void {
  const lists = new Set<HTMLElement>();
  for (const pre of root.querySelectorAll('pre')) {
    wrapPreformattedText(pre);
    let el = pre.parentElement;
    while (el && el !== root) {
      const parent: HTMLElement | null = el.parentElement;
      const isList = el.nodeName === 'UL' || el.nodeName === 'OL';
      const strayItem = el.nodeName === 'LI' && parent?.nodeName !== 'UL' && parent?.nodeName !== 'OL';
      if (isList) lists.add(el);
      // 行の中の要素に入ったコードブロックは、囲みが行の先頭から始まらない。外側の要素だけを外す。
      if (!BLOCK_ELEMENTS.has(el.nodeName) || strayItem) {
        while (el.firstChild) el.before(el.firstChild);
        el.remove();
      }
      el = parent;
    }
  }
  for (const list of lists) normalizeList(list);
  const walker = root.ownerDocument.createTreeWalker(root, 4 /* NodeFilter.SHOW_TEXT */);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const text = node.nodeValue ?? '';
    const normalized = normalizeLineBreaks(text, node.parentElement?.closest('pre') ? '\n' : ' ');
    if (normalized !== text) node.nodeValue = normalized;
  }
}

function convertTree(content: HTMLElement, inertCode: boolean): string {
  if (inertCode) content.setAttribute(INERT_CODE_ATTRIBUTE, '');
  // 奇数番目がコード。すぐ前がコードか URL なら空白で分ける。つながると、囲みの長さが変わるか、
  // 囲みの始まりが URL の一部になって、途中で切れる。
  const parts = turndownService.turndown(content).split(CODE_EDGE);
  return parts
    .map((part, i) => {
      if (i % 2 === 0) return part;
      const before = parts[i - 1];
      const joined = before === '' ? i > 1 : endsInBareUrl(before);
      return joined ? ` ${part}` : part;
    })
    .join('');
}

function optionalLine(value: string | null | undefined, maxLength?: number): string | undefined {
  return value == null ? undefined : toSingleLine(value, maxLength);
}

export function extractAndConvert(html: string, url: string): ArticleData & { length?: number; byline?: string } {
  const dom = new JSDOM(html, { url });
  const document = dom.window.document;
  
  let publishedDate: string | null = null;
  const publishedMeta = document.querySelector('meta[property="article:published_time"], meta[name="pubdate"], meta[property="og:pubdate"], meta[property="article:published"]');
  if (publishedMeta) {
    publishedDate = publishedMeta.getAttribute('content');
  } else {
    const timeEl = document.querySelector('time[datetime]');
    if (timeEl) {
      publishedDate = timeEl.getAttribute('datetime');
    }
  }

  let formattedDate: string | undefined = undefined;
  if (publishedDate) {
    try {
      const d = new Date(publishedDate);
      if (!isNaN(d.getTime())) {
        formattedDate = d.toISOString().split('T')[0];
      }
    } catch {}
  }

  const elementsToRemove = document.querySelectorAll('script, style, noscript, svg, nav, footer, iframe');
  elementsToRemove.forEach(el => el.remove());

  // Readability は続く `br` を段落に替えるので、その前にコードの中の改行を字にする。
  for (const br of document.querySelectorAll('pre br')) br.replaceWith('\n');

  const reader = new Readability(document);
  const article = reader.parse();

  if (!article || article.content == null) {
    throw new Error('Readability failed to parse the article.');
  }

  const content = new JSDOM(article.content).window.document.body;
  normalizeAttributes(content);
  normalizeCodeStructure(content);
  const markdownContent = settleNoteText((inertCode) => convertTree(content, inertCode));

  // @mozilla/readability >= 0.6 types every field as `T | null | undefined`;
  // ArticleData uses optional fields, so fold null into undefined here.
  return {
    title: optionalLine(article.title),
    date: formattedDate,
    content: markdownContent,
    textContent: article.textContent ?? undefined,
    byline: optionalLine(article.byline),
    siteName: optionalLine(article.siteName),
    length: article.length ?? undefined,
    excerpt: optionalLine(article.excerpt, 1000),
    url: url
  };
}
