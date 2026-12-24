/**
 * 外部由来の文字列を Vault の Markdown に載せる前の正規化。
 *
 * 取得したページ・LLM の出力は表示用の文字としてだけ扱う。ノートを書く側は本文に
 * `toDisplayOnlyMarkdown`、1 行の欄 (題・理由など) に `toSingleLine` /
 * `escapeInlineMarkdown` を通す。
 */

/** 表示だけに使うコードブロックの言語名。ここに無い名前は `text` として扱う。 */
const DISPLAY_LANGUAGES: ReadonlySet<string> = new Set([
  'bash', 'c', 'c#', 'c++', 'console', 'cpp', 'cs', 'csharp', 'css', 'diff', 'docker',
  'dockerfile', 'go', 'graphql', 'html', 'ini', 'java', 'javascript', 'js', 'json', 'jsonc',
  'jsx', 'kotlin', 'lua', 'makefile', 'markdown', 'md', 'perl', 'php', 'plain', 'plaintext',
  'powershell', 'py', 'python', 'r', 'rb', 'ruby', 'rust', 'scss', 'sh', 'shell', 'sql',
  'swift', 'text', 'toml', 'ts', 'tsx', 'txt', 'typescript', 'xml', 'yaml', 'yml', 'zsh',
]);

/** Markdown では改行にならないが、行を分ける字として扱われうる字。 */
const SOFT_BREAKS = /[\u2028\u2029\u0085\v\f]/g;

/** 行頭の字下げ・引用・リスト・チェックボックス・脚注の印に続くフェンスと、その行の残り。 */
const FENCE_LINE =
  /^((?:[^\S\n]|>|[*+-][^\S\n]|\d{1,9}[.)][^\S\n]|\[[^\]\n]*\]:?)*)(`{3,}|~{3,})([^\n]*)$/gm;

/** 行頭の字下げ・引用・リストの印に続く式の接頭辞。`>=` は比較や版の指定なので外す。 */
const LEADING_EXPRESSION = /^((?:[^\S\n]|>|[*+-][^\S\n]|\d{1,9}[.)][^\S\n])*)(\$=|(?<!>)=(?![=>]))/gm;

function normalizeFenceInfo(match: string, lead: string, run: string, rest: string): string {
  const info = rest.trim();
  if (info === '') return match;
  // バッククォートのフェンスは情報文字列にバッククォートを持てない (= インラインコード)。
  if (run.startsWith('`') && info.includes('`')) return match;
  if (DISPLAY_LANGUAGES.has(info.toLowerCase())) return match;
  if (/^text\s/.test(info)) return match;
  return `${lead}${run}text ${info}`;
}

/** 改行の種類をそろえる。`softBreak` は、Markdown では改行にならない区切りの字の置き換え先。 */
export function normalizeLineBreaks(text: string, softBreak: ' ' | '\n'): string {
  return text.replace(/\r\n?/g, '\n').replace(SOFT_BREAKS, softBreak);
}

/**
 * ノート本文を、表示だけの Markdown にする。行の構成と読める字は保つ。
 * コードの囲みはもう決まっているので、ここで新しい改行を作らない。
 */
export function toDisplayOnlyMarkdown(markdown: string): string {
  return normalizeLineBreaks(markdown, ' ')
    .replace(FENCE_LINE, normalizeFenceInfo)
    .replace(LEADING_EXPRESSION, '$1\\$2')
    .replace(/(`[^\S\n]*)(\$=|=(?![=>]|[^\S\n]*`))/g, '$1\\$2')
    .replace(/(>\s*)(\$=)/g, '$1\\$2')
    .replace(/<%/g, '< %');
}

/** 改行・制御文字・見えない方向制御を 1 つの空白にまとめ、長さを `maxLength` 字までにする。 */
export function toSingleLine(value: string, maxLength = 300): string {
  const line = value
    .replace(/[\s\x00-\x1f\x7f-\x9f\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g, ' ')
    .trim();
  const chars = Array.from(line);
  return chars.length <= maxLength ? line : `${chars.slice(0, maxLength - 1).join('')}…`;
}

/** 1 行の欄を、記号も含めて文字どおりに表示される Markdown にする。 */
export function escapeInlineMarkdown(value: string, maxLength?: number): string {
  return toSingleLine(value, maxLength)
    .replace(/<%/g, '< %')
    .replace(/[\\`~[\]()<>$%*_]/g, '\\$&');
}

/** リンク先に残す字: URL に使える記号・英数字と、日本語などの文字。ほかは百分率符号化する。 */
const NOT_LINK_CHARACTER = /%(?![0-9a-f]{2})|[^\p{L}\p{M}\p{N}\-._~:/?#@!&'()*+,;=%]/giu;

/** リンク先を、途中で切れない 1 語にそろえる。 */
export function normalizeLinkCharacters(url: string): string {
  return url
    .trim()
    .replace(/\p{Cs}/gu, '')
    .replace(NOT_LINK_CHARACTER, (c) => encodeURIComponent(c));
}

/** リンク先として Markdown に置けるように、区切りになる括弧も符号化する。 */
export function encodeLinkDestination(url: string): string {
  return normalizeLinkCharacters(url).replace(/[()]/g, (c) => (c === '(' ? '%28' : '%29'));
}

/**
 * コードの字を、囲みに頼らない HTML にする。ふつうの字だけを残し、記号は文字参照で書くので、
 * 前後に何があっても中の字は印として読まれない。
 */
export function toInertCode(code: string): string {
  const text = code.replace(/^(\s*)(\$=|=(?![=>]))/, '$1\\$2');
  const inert = text.replace(/[^\p{L}\p{M}\p{N}\n .,;'"()?/+!-]/gu, (c) => `&#${c.codePointAt(0)};`);
  return `<code>${inert}</code>`;
}

/** 複数行のコードを、囲みに頼らない HTML にする。空の行で HTML の塊が終わらないように、空白を 1 つ置く。 */
export function toInertCodeBlock(code: string): string {
  return `<pre>${toInertCode(code)}</pre>`.replace(/^[ \t]*$/gm, '$&&#32;');
}
