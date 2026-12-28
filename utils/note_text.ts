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

/** 文字参照。前後に何があっても、Markdown の印や HTML のタグとして読まれない。 */
export function toCharacterReference(character: string): string {
  return `&#${character.codePointAt(0)};`;
}

/** 1 行の欄を、記号も含めて文字どおりに表示される Markdown にする。 */
export function escapeInlineMarkdown(value: string, maxLength?: number): string {
  return toSingleLine(value, maxLength)
    .replace(/[\\~[\]()>$%*_]/g, '\\$&')
    .replace(/[<`]/g, toCharacterReference);
}

/** 見出しのフォルダの名で、そのまま書く字 (文字・数字・ふつうの句読点と空白) のほか全部と、端の空白。 */
const NOT_FOLDER_CHARACTER = /[^\p{L}\p{M}\p{N}\p{P} +~]|[!"#%*:;?@[\\\]{}]|^ | $/gu;

/** フォルダの名を、見出しに文字どおり置く。字は消さないので、`fromFolderHeading` で元の名に戻る。 */
export function toFolderHeading(folder: string): string {
  return folder.replace(NOT_FOLDER_CHARACTER, toCharacterReference);
}

/** `toFolderHeading` の逆。文字参照の無い見出しは、そのまま返す。 */
export function fromFolderHeading(heading: string): string {
  return heading.replace(/&#(\d{1,7});/g, (reference, digits: string) =>
    Number(digits) <= 0x10ffff ? String.fromCodePoint(Number(digits)) : reference
  );
}

/** `[字](リンク先)` の全体。 */
const LINK = /(?<!\\)\[(?:\\.|[^\\[\]])*\]\((?:\\[()]|[^\\()])*\)/g;

/**
 * 字の終わりが、リンクの形にしていない URL の途中か。そういう URL は空白か `<` まで続くので、
 * 後ろに置いたリンクも、コードの囲みも、URL の一部として読まれる。
 * `](リンク先)` だけが残る時は、`[` が URL の一部かもしれないので、リンクと決めない。
 */
export function endsInBareUrl(text: string): boolean {
  const run = text.split(/[ \t\n<]/).pop() ?? '';
  return /:\/\/|www\./i.test(run.replace(LINK, ' '));
}

/** リンク先に残す字: URL に使える記号・英数字と、日本語などの文字。ほかは百分率符号化する。 */
const NOT_LINK_CHARACTER = /%(?![0-9a-f]{2})|[^\p{L}\p{M}\p{N}\-._~:/?#@!&'()*+,;=%]/giu;

/** URL の頭の、IPv6 の番地。この角括弧だけは、符号化すると URL として読めなくなる。 */
const IPV6_ORIGIN = /^https?:\/\/\[[\da-f:.]+\](?=[:/?#]|$)/i;

/** リンク先を、途中で切れない 1 語にそろえる。 */
export function normalizeLinkCharacters(url: string): string {
  const text = url.trim().replace(/\p{Cs}/gu, '');
  const origin = IPV6_ORIGIN.exec(text)?.[0] ?? '';
  return origin + text.slice(origin.length).replace(NOT_LINK_CHARACTER, (c) => encodeURIComponent(c));
}

/** リンク先として Markdown に置けるように、区切りになる括弧も符号化する。 */
export function encodeLinkDestination(url: string): string {
  return normalizeLinkCharacters(url).replace(/[()]/g, (c) => (c === '(' ? '%28' : '%29'));
}

/** `toInertCode` が文字参照で書く字。 */
const NOT_INERT_CHARACTER = /[^\p{L}\p{M}\p{N}\n .,;'"()?/+!-]/gu;

/**
 * コードの字を、囲みに頼らない HTML にする。ふつうの字だけを残し、記号は文字参照で書くので、
 * 前後に何があっても中の字は印として読まれない。
 */
export function toInertCode(code: string): string {
  const text = code.replace(/^(\s*)(\$=|=(?![=>]))/, '$1\\$2');
  const inert = text.replace(NOT_INERT_CHARACTER, toCharacterReference);
  return `<code>${inert}</code>`;
}

/** 複数行のコードを、囲みに頼らない HTML にする。空の行で HTML の塊が終わらないように、空白を 1 つ置く。 */
export function toInertCodeBlock(code: string): string {
  return `<pre>${toInertCode(code)}</pre>`.replace(/^[ \t]*$/gm, '$&&#32;');
}

const FENCE_START = new RegExp(FENCE_LINE.source);
const INERT_BLOCK_START = /^(?:[^\S\n]|>|[*+-][^\S\n]|\d{1,9}[.)][^\S\n])*<pre><code>(.*)$/;
const INERT_BLOCK_END = '</code></pre>';
const LINE_LEAD = /^[ \t>]*/;

function isInertText(text: string): boolean {
  return text.replace(/&#\d+;/g, '').search(NOT_INERT_CHARACTER) === -1;
}

function isBlankLine(line: string | undefined): boolean {
  return line === undefined || line.replace(LINE_LEAD, '') === '';
}

/** 本文にも効く印を含むコードか。囲みの位置がずれたときに困るので、リストの中では囲みを使わない。 */
export function hasTextMarkup(code: string): boolean {
  return /<|\$\$|%%/.test(code);
}

/**
 * `start` 行目から始まる囲みの終わりの行。書く側の決めた形でなければ -1。
 * 2 行目からの頭は、開きの行の頭のリストの印を、同じ幅の空白に替えた字になる。
 */
function findFenceEnd(lines: string[], start: number, lead: string, run: string, info: string): number {
  if (info !== '' || !run.startsWith('`') || !/^(?:[ \t>]|\*   |\d{1,9}\.  )*$/.test(lead)) return -1;
  const indent = lead.replace(/[^ \t>]/g, ' ');
  const blankIndent = indent.trimEnd();
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line.startsWith(isBlankLine(line) ? blankIndent : indent)) return -1;
    if (!line.includes(run)) continue;
    const next = lines[i + 1];
    if (!line.startsWith(indent + run) || !/^[ \t]*$/.test(line.slice(indent.length + run.length))) return -1;
    if (!(isBlankLine(next) || /^[ \t>]*(?:[*+-]|\d{1,9}[.)])[ \t]/.test(next))) return -1;
    if (!lines.slice(start + 1, i).some(hasTextMarkup)) return i;
    return /^(?:> )*$/.test(lead) && isBlankLine(lines[start - 1]) ? i : -1;
  }
  return -1;
}

/** 囲みの外の 1 行が、逃がした字・閉じたコード・`toInertCode` の出力だけでできているか。 */
function isSettledLine(line: string): boolean {
  const token = /\\.|`+|<code>([^<]*)<\/code>/g;
  const segments = ['']; // コードで区切った、囲みの外の字
  let last = 0;
  for (let m = token.exec(line); m; m = token.exec(line)) {
    segments[segments.length - 1] += line.slice(last, m.index);
    if (m[0].startsWith('`')) {
      if (endsInBareUrl(segments[segments.length - 1])) return false;
      const run = /`+/g;
      run.lastIndex = token.lastIndex;
      let end = run.exec(line);
      while (end && end[0].length !== m[0].length) end = run.exec(line);
      if (!end || line.slice(token.lastIndex, end.index).includes('<')) return false;
      token.lastIndex = run.lastIndex;
      segments.push('');
    } else if (m[1] === undefined) {
      segments[segments.length - 1] += m[0];
    } else {
      if (!isInertText(m[1])) return false;
      segments.push('');
    }
    last = token.lastIndex;
  }
  const outside = segments.join(' ') + line.slice(last);
  // `<` とバッククォートは、逆斜線を付けた形も認めない。前の URL が逆斜線まで読むと、印に戻る。
  return !/[<`]|%%/.test(outside) && !outside.replace(/\\./g, '').includes('$');
}

/**
 * 変換し終えた本文の、コード・タグ・数式・コメントの印が、書く側の決めた形だけか。変換の途中は
 * 見ず、保存される字だけを見る。この 4 つで読み切れない形は、すべて false にする。
 * リンクの形と、`[` や `*` などの記号の逃がしは見ない。そこは変換の側だけが決める。
 */
export function isSettledNoteText(markdown: string): boolean {
  const text = toDisplayOnlyMarkdown(markdown);
  if (/[\0\r\v\f\u0085\u2028\u2029]/.test(text)) return false;
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const fence = FENCE_START.exec(lines[i]);
    if (fence) {
      i = findFenceEnd(lines, i, fence[1], fence[2], fence[3]);
      if (i < 0) return false;
      continue;
    }
    const block = INERT_BLOCK_START.exec(lines[i]);
    if (!block) {
      if (!isSettledLine(lines[i])) return false;
      continue;
    }
    const body = [block[1]];
    while (!body[body.length - 1].endsWith(INERT_BLOCK_END)) {
      if (isBlankLine(lines[++i])) return false;
      body.push(lines[i].replace(LINE_LEAD, ''));
    }
    if (!isInertText(body.join('\n').slice(0, -INERT_BLOCK_END.length))) return false;
  }
  return true;
}

/**
 * 変換した本文を確かめて返す。決めた形から外れたら、どのコードも囲みを使わない書き方で
 * 1 度だけ作り直す。それでも外れるページは保存しない。
 */
export function settleNoteText(convert: (inertCode: boolean) => string): string {
  for (const inertCode of [false, true]) {
    const markdown = convert(inertCode);
    if (isSettledNoteText(markdown)) return markdown;
  }
  throw new Error('The converted page is not in the expected note format.');
}
