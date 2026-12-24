import { Readability } from '@mozilla/readability';
import { JSDOM } from 'jsdom';
import TurndownService from 'turndown';
import { ArticleData } from './types';
import { toSingleLine } from './utils/note_text';

const turndownService = new TurndownService({
  headingStyle: 'atx',
  codeBlockStyle: 'fenced'
});

// 既定の escape は `<` と行の途中の `~` を残すため、1 文字ずつ文字どおりにする。
const escapeText = turndownService.escape.bind(turndownService);
turndownService.escape = (text: string): string =>
  text.replace(/[^~<]+|[~<]/g, (part) => (part === '~' || part === '<' ? `\\${part}` : escapeText(part)));

// 囲みは、コードの中のどの位置のバッククォートの並びよりも長くする。
turndownService.addRule('fencedCode', {
  filter: (node) => node.nodeName === 'PRE' && node.firstChild?.nodeName === 'CODE',
  replacement: (_content, node) => {
    const code = (node.firstChild?.textContent ?? '').replace(/\n$/, '');
    const longest = Math.max(2, ...Array.from(code.matchAll(/`+/g), (m) => m[0].length));
    const fence = '`'.repeat(longest + 1);
    return `\n\n${fence}\n${code}\n${fence}\n\n`;
  },
});

/** Turndown が escape せずに写す属性 (alt / title / リンク先) を、1 行の表示用の値にそろえる。 */
function normalizeAttributes(root: HTMLElement): void {
  for (const el of root.querySelectorAll('[alt], [title]')) {
    for (const name of ['alt', 'title']) {
      const value = el.getAttribute(name);
      if (value !== null) el.setAttribute(name, toSingleLine(value.replace(/[<>`[\]\\]/g, ' ')));
    }
  }
  for (const el of root.querySelectorAll('[href], [src]')) {
    for (const name of ['href', 'src']) {
      const value = el.getAttribute(name);
      if (value !== null) {
        el.setAttribute(name, value.trim().replace(/[\s\x00-\x1f\x7f<>`\\]/g, (c) => encodeURIComponent(c)));
      }
    }
  }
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

  const reader = new Readability(document);
  const article = reader.parse();

  if (!article || article.content == null) {
    throw new Error('Readability failed to parse the article.');
  }

  const content = new JSDOM(article.content).window.document.body;
  normalizeAttributes(content);
  const markdownContent = turndownService.turndown(content);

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
