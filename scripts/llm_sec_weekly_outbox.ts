/**
 * 週次レポート専用リポの `outbox/` を、Vault 側の outbox へ写す (`copy`)。
 * 月曜 3 回目の終わりに、今週の分が届いて取り込まれたかを見る (`check`)。
 *
 * 専用リポの中身は untrusted。読むだけで、実行しない。ログには決まった理由と
 * 安全な字だけを出し、本文・宛先・例外の文は出さない。
 * 原稿のファイルは Vault に commit しない (次の run でまた同じ物を写す)。本文の写しは
 * 配送台帳に入り、台帳は publisher が送信の前に commit して push する。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';
import { decodeDocument, documentSha256 } from '../utils/document_integrity';
import { parseReport } from '../threat-reports/parser';
import { isPeriodEndTooFarInFuture } from '../threat-reports/period_policy';
import type { DeliveryStatus, IngestionStatus } from '../threat-reports/delivery_store';
import { extractPeriodEnd } from './llm_sec_weekly_fetcher';
import { PUBLISH_DB_REL, PUBLISH_OUTBOX_REL } from './llm_sec_weekly_publish';

const REPORT_NAME_RE = /^(\d{4}-\d{2}-\d{2})\.md\.txt$/;
const DAY_MS = 24 * 60 * 60 * 1000;
const WEEK_DAYS = 7;
/** これより古く、台帳に無い週は送らない (昔の週報をまとめて置いた時に、その数だけ送られるのを防ぐ)。 */
const MAX_UNSENT_AGE_DAYS = 28;
/** 実物は 30 KB 未満。大きい 1 本は、台帳の push や送信後の読み戻しを例外にし、ほかの週も止める。 */
export const MAX_REPORT_BYTES = 256 * 1024;
/**
 * 実物 (2026-12 の 4 本) は、322 行まで、最長の行が 304 字、空白の続きが 3 字。
 * 後の段 (parser・受信側・gate) で読むのに時間がかかりすぎる形を、本文を読む前にここで外す。
 */
export const MAX_LINES = 1000;
export const MAX_LINE_CHARS = 2000;
export const MAX_BLANK_RUN = 100;
const LONG_BLANK_RE = new RegExp(`\\s{${MAX_BLANK_RUN + 1}}`);
/** gate の検査 (Python の splitlines) と同じ行の区切り。LF だけで数えると、検査の側で行が増える。 */
const LINE_END_RE = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/;
const MAX_PROBLEM_LINES = 20;

export type CopyProblemReason =
  | 'source_outbox_unavailable'
  | 'unexpected_name'
  | 'not_a_regular_file'
  | 'too_large'
  | 'unusual_shape'
  | 'invalid_report'
  | 'future_date'
  | 'too_old_to_send'
  | 'differs_from_ledger'
  | 'differs_from_vault_outbox';

export interface CopyProblem { name: string; reason: CopyProblemReason }
export interface CopyResult { copied: string[]; unchanged: string[]; problems: CopyProblem[] }

export type WeekProblem = 'no_report_this_week' | 'latest_not_sent' | 'latest_not_ingested';

interface LedgerRow {
  report_id: string;
  content_sha256: string;
  file_path: string;
  status: DeliveryStatus;
  ingestion_status: IngestionStatus;
}

/** 日本時間の日付 (YYYY-MM-DD)。JST は UTC+9 固定。 */
export function jstDate(now: Date): string {
  return new Date(now.getTime() + 9 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

/** 専用リポのファイル名は外から来る。ログの命令として読まれる字を残さない。 */
function printableName(name: string): string {
  return name.replace(/[^A-Za-z0-9._-]/g, '?').slice(0, 80);
}

/** 配送台帳から、照らしに要る欄だけを読む (宛先と本文は読まない)。 */
function readLedger(vaultRoot: string): Map<string, LedgerRow> {
  const dbPath = path.join(vaultRoot, PUBLISH_DB_REL);
  if (!fs.existsSync(dbPath)) return new Map();
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    const rows = db.prepare('SELECT report_id, content_sha256, file_path, status, ingestion_status FROM delivery_reports').all() as LedgerRow[];
    return new Map(rows.map(row => [row.report_id, row]));
  } finally { db.close(); }
}

const ledgerKey = (date: string): string => `llm-security-weekly-${date}`;

const daysBetween = (from: string, to: string): number => (Date.parse(to) - Date.parse(from)) / DAY_MS;

/** publisher は、週・本文・道の組が台帳と 1 つでも食い違うと例外で止まる。 */
function differsFromLedger(ledger: ReadonlyMap<string, LedgerRow>, reportId: string, hash: string, target: string): boolean {
  const row = ledger.get(reportId);
  if (row) return row.content_sha256 !== hash || row.file_path !== target;
  return [...ledger.values()].some(other => other.content_sha256 === hash);
}

function isRealDirectory(dir: string): boolean {
  return fs.lstatSync(dir, { throwIfNoEntry: false })?.isDirectory() === true;
}

function prepareVaultOutbox(vaultRoot: string): string {
  const outbox = path.join(vaultRoot, PUBLISH_OUTBOX_REL);
  fs.mkdirSync(outbox, { recursive: true });
  if (fs.realpathSync(outbox) !== outbox) throw new Error('Vault outbox path cannot contain symlinks');
  return outbox;
}

/**
 * publisher が例外で止まる条件は、ここで先に外す (1 本の不備でほかの週を止めない)。
 * period_end が 2 行在ると、parser は最後の値、受信側は最初の値を採る。両方が名前と同じ物だけを通す。
 */
function reportProblem(bytes: Buffer, date: string, now: Date): CopyProblemReason | null {
  try {
    const text = decodeDocument(bytes);
    if (text.split(LINE_END_RE).length > MAX_LINES || text.split('\n').some(line => line.length > MAX_LINE_CHARS) ||
      LONG_BLANK_RE.test(text)) return 'unusual_shape';
    const sameDate = extractPeriodEnd(text) === date && parseReport(text).frontmatter.period_end === date;
    return sameDate && !isPeriodEndTooFarInFuture(date, now) ? null : 'invalid_report';
  } catch { return 'invalid_report'; }
}

export function copyReports(sourceRoot: string, vaultRoot: string, now: Date = new Date()): CopyResult {
  const result: CopyResult = { copied: [], unchanged: [], problems: [] };
  const source = path.join(sourceRoot, 'outbox');
  if (!isRealDirectory(source)) {
    result.problems.push({ name: 'outbox', reason: 'source_outbox_unavailable' });
    return result;
  }
  const root = fs.realpathSync(vaultRoot);
  const outbox = prepareVaultOutbox(root);
  const ledger = readLedger(root);
  const today = jstDate(now);

  for (const name of fs.readdirSync(source).sort()) {
    const problem = (reason: CopyProblemReason): void => { result.problems.push({ name, reason }); };
    const date = name.match(REPORT_NAME_RE)?.[1];
    if (!date) { problem('unexpected_name'); continue; }
    const file = path.join(source, name);
    const stat = fs.lstatSync(file);
    if (!stat.isFile()) { problem('not_a_regular_file'); continue; }
    if (stat.size > MAX_REPORT_BYTES) { problem('too_large'); continue; }
    // 先の日付は、台帳に固定されると本物の週とぶつかるので、形より先に外す。
    if (date > today) { problem('future_date'); continue; }
    const bytes = fs.readFileSync(file);
    const hash = documentSha256(bytes);
    const target = path.join(outbox, name);
    if (differsFromLedger(ledger, ledgerKey(date), hash, target)) { problem('differs_from_ledger'); continue; }
    if (!ledger.has(ledgerKey(date)) && daysBetween(date, today) > MAX_UNSENT_AGE_DAYS) { problem('too_old_to_send'); continue; }
    // 本文を読むのは、台帳と古さで外した後。読む数は、台帳の週と直近 28 日の分までになる。
    const invalid = reportProblem(bytes, date, now);
    if (invalid) { problem(invalid); continue; }
    if (fs.lstatSync(target, { throwIfNoEntry: false })) {
      if (documentSha256(fs.readFileSync(target)) !== hash) { problem('differs_from_vault_outbox'); continue; }
      result.unchanged.push(name);
      continue;
    }
    // 台帳で sent の週も写す。写さないと、同じ日の後の run で最新の週が前の週に戻る。
    // 二重には送られない (publisher が sent を飛ばす)。
    fs.writeFileSync(target, bytes, { flag: 'wx' });
    result.copied.push(name);
  }
  return result;
}

/** 写した後の outbox 全体で、最新の週が今週の物で、送信と取り込みまで済んだかを見る。 */
export function checkWeek(vaultRoot: string, now: Date = new Date()): WeekProblem | null {
  const root = fs.realpathSync(vaultRoot);
  const outbox = path.join(root, PUBLISH_OUTBOX_REL);
  const today = jstDate(now);
  const latest = (isRealDirectory(outbox) ? fs.readdirSync(outbox) : [])
    .flatMap(name => name.match(REPORT_NAME_RE)?.[1] ?? [])
    .filter(date => date <= today)
    .sort()
    .at(-1);
  if (!latest || daysBetween(latest, today) >= WEEK_DAYS) return 'no_report_this_week';
  const row = readLedger(root).get(ledgerKey(latest));
  if (row?.status !== 'sent') return 'latest_not_sent';
  if (row.ingestion_status !== 'ingested') return 'latest_not_ingested';
  return null;
}

const USAGE = 'Usage: llm_sec_weekly_outbox.ts copy --source=<absolute-path> --vault-root=<absolute-path> | check --vault-root=<absolute-path>';

function parseArgs(argv: readonly string[]): { command: 'copy'; source: string; vaultRoot: string } | { command: 'check'; vaultRoot: string } {
  const [command, ...rest] = argv;
  const values = new Map<string, string>();
  for (const arg of rest) {
    const match = arg.match(/^--(source|vault-root)=(.+)$/s);
    if (!match || values.has(match[1]) || !path.isAbsolute(match[2])) throw new Error(USAGE);
    values.set(match[1], match[2]);
  }
  const source = values.get('source');
  const vaultRoot = values.get('vault-root');
  if (command === 'copy' && source && vaultRoot) return { command, source, vaultRoot };
  if (command === 'check' && !source && vaultRoot) return { command, vaultRoot };
  throw new Error(USAGE);
}

/** 不備が 1 つでも在れば 1。写せる物は先に写してあるので、後の段は続けてよい。 */
export function main(argv: readonly string[] = process.argv.slice(2), now: Date = new Date()): number {
  const args = parseArgs(argv);
  if (args.command === 'check') {
    const problem = checkWeek(args.vaultRoot, now);
    if (problem) console.log(`::error::weekly report check: ${problem}`);
    else console.log('Weekly report check passed');
    return problem ? 1 : 0;
  }
  const { copied, unchanged, problems } = copyReports(args.source, args.vaultRoot, now);
  console.log(`Weekly reports copied: ${copied.length}, already present: ${unchanged.length}, not copied: ${problems.length}`);
  for (const { name, reason } of problems.slice(0, MAX_PROBLEM_LINES)) {
    console.log(`::error::weekly report not copied: ${printableName(name)} (${reason})`);
  }
  if (problems.length > MAX_PROBLEM_LINES) console.log(`::error::weekly reports not copied: ${problems.length - MAX_PROBLEM_LINES} more`);
  return problems.length > 0 ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(); } catch (error) {
    // 例外の文に外から来た字が混ざりうるので、種類だけを出す。
    console.error(`Weekly outbox step failed (${error instanceof Error ? error.name : 'unknown'})`);
    process.exitCode = 1;
  }
}
