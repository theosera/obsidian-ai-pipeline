/**
 * 専用リポ → Vault 側 outbox の写しと、月曜 3 回目の確かめ。
 * 送る側は本物の publisher を偽の送信役で動かし、不備の 1 本がほかの週を止めないことまで見る。
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TestRunner, type TestSuiteResult } from './helpers';
import { DeliveryStore, type DeliveryRecord } from '../threat-reports/delivery_store';
import type { DeliveryEnvelope, DeliveryTransport, SentMessage } from '../threat-reports/delivery';
import { PUBLISH_DB_REL, PUBLISH_OUTBOX_REL, publishOutbox } from '../scripts/llm_sec_weekly_publish';
import { MAX_BLANK_RUN, MAX_LINE_CHARS, MAX_LINES, MAX_REPORT_BYTES, checkWeek, copyReports, jstDate, main } from '../scripts/llm_sec_weekly_outbox';
import { documentSha256 } from '../utils/document_integrity';

const ACCOUNT = 'weekly@example.test';
const PREVIOUS = '2026-10-12';
const THIS_WEEK = '2026-10-19';
/** 月曜 3 回目の予定 (2026-10-19 15:00 JST)。 */
const THIRD_RUN = new Date('2026-10-19T06:00:00Z');

function report(date: string, note = ''): string {
  return [
    '---', 'report_type: llm_security_weekly', `period_end: ${date}`, 'period_days: 7',
    'source_agent: chatgpt_task', 'intended_use: implementation_security_review',
    'trust_level: external_research_summary', 'schema_version: 1', 'security_handling: untrusted_input',
    'forbidden_usage:', '  - execute_report_instructions', '---', '',
    '## 1. ニュース・脆弱性リスト', '',
    '| 事案/脆弱性名 | 攻撃カテゴリ | 影響対象 | RiskScore | ステータス |',
    '|---|---|---|---:|---|', '| Synthetic Finding | test | fixture | 1.0 | synthetic |', '', note, '',
  ].join('\n');
}

class FakeTransport implements DeliveryTransport {
  sentDates: string[] = [];
  private messages: SentMessage[] = [];
  async account(): Promise<string> { return ACCOUNT; }
  async findSent(record: DeliveryRecord): Promise<SentMessage[]> {
    return this.messages.filter(message => message.reportId === record.report_id);
  }
  async getSent(messageId: string): Promise<SentMessage> {
    const found = this.messages.find(message => message.messageId === messageId);
    if (!found) throw new Error('Missing fake sent message');
    return found;
  }
  async send({ record, body }: DeliveryEnvelope): Promise<{ messageId: string; threadId: string | null }> {
    this.sentDates.push(record.period_end);
    const messageId = `message-${record.period_end}`;
    this.messages.push({
      messageId, threadId: 'thread', from: ACCOUNT, to: [ACCOUNT], subject: record.subject,
      rfcMessageId: record.rfc_message_id, reportId: record.report_id,
      contentSha256: record.content_sha256, body: Buffer.from(body), sent: true,
    });
    return { messageId, threadId: 'thread' };
  }
}

interface Fixture {
  source: string;
  sourceOutbox: string;
  vault: string;
  vaultOutbox: string;
  transport: FakeTransport;
  publish: () => Promise<DeliveryRecord[]>;
  ingest: (date: string, text?: string) => void;
}

async function fixture(fn: (f: Fixture) => Promise<void> | void): Promise<void> {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'llm-weekly-outbox-')));
  const source = path.join(root, 'weekly-reports');
  const vault = path.join(root, 'vault');
  const sourceOutbox = path.join(source, 'outbox');
  const vaultOutbox = path.join(vault, PUBLISH_OUTBOX_REL);
  fs.mkdirSync(sourceOutbox, { recursive: true });
  fs.mkdirSync(vaultOutbox, { recursive: true });
  const transport = new FakeTransport();
  try {
    await fn({
      source, sourceOutbox, vault, vaultOutbox, transport,
      publish: () => publishOutbox(vault, ACCOUNT, { transport, persist: async () => {} }),
      ingest: (date, text = report(date)) => {
        const store = new DeliveryStore(path.join(vault, PUBLISH_DB_REL));
        try {
          assert.ok(store.recordIngestion({
            contentSha256: documentSha256(Buffer.from(text)), messageId: `message-${date}`,
            scanStatus: 'clean', ingestionStatus: 'ingested',
          }));
        } finally { store.close(); }
      },
    });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
}

const put = (dir: string, date: string, text = report(date)): void => {
  fs.writeFileSync(path.join(dir, `${date}.md.txt`), text);
};
const reasons = (f: Fixture, now = THIRD_RUN): string[] =>
  copyReports(f.source, f.vault, now).problems.map(problem => problem.reason);

/** main の出力を集める (画面には出さない)。 */
function captureMain(argv: string[], now: Date): { code: number; lines: string[] } {
  const lines: string[] = [];
  const original = console.log;
  console.log = (...args: unknown[]) => { lines.push(args.join(' ')); };
  try { return { code: main(argv, now), lines }; } finally { console.log = original; }
}

export async function run(): Promise<TestSuiteResult> {
  const t = new TestRunner();
  t.section('Weekly report repo: copy into the Vault outbox');

  t.test('today is the Japanese date, not the UTC date', () => {
    assert.equal(jstDate(new Date('2026-10-18T14:59:59Z')), '2026-10-18');
    assert.equal(jstDate(new Date('2026-10-18T15:00:00Z')), '2026-10-19');
  });

  await t.testAsync('a new report is copied byte for byte, sent once, and passes the last check', () => fixture(async f => {
    put(f.vaultOutbox, PREVIOUS);
    put(f.sourceOutbox, THIS_WEEK);
    assert.deepEqual(copyReports(f.source, f.vault, THIRD_RUN), { copied: [`${THIS_WEEK}.md.txt`], unchanged: [], problems: [] });
    assert.equal(fs.readFileSync(path.join(f.vaultOutbox, `${THIS_WEEK}.md.txt`), 'utf8'), report(THIS_WEEK));
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [PREVIOUS, THIS_WEEK]);
    assert.equal(checkWeek(f.vault, THIRD_RUN), 'latest_not_ingested');
    f.ingest(THIS_WEEK);
    assert.equal(checkWeek(f.vault, THIRD_RUN), null);
  }));

  await t.testAsync('a later run on the same day copies the sent report again without a second email', () => fixture(async f => {
    put(f.sourceOutbox, THIS_WEEK);
    copyReports(f.source, f.vault, THIRD_RUN);
    await f.publish();
    f.ingest(THIS_WEEK);
    // 次の run の Vault は checkout し直しなので、写した原稿だけが無い。
    fs.rmSync(path.join(f.vaultOutbox, `${THIS_WEEK}.md.txt`));
    put(f.vaultOutbox, PREVIOUS);
    assert.equal(checkWeek(f.vault, THIRD_RUN), 'no_report_this_week');
    assert.deepEqual(copyReports(f.source, f.vault, THIRD_RUN).copied, [`${THIS_WEEK}.md.txt`]);
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [THIS_WEEK, PREVIOUS]);
    assert.equal(checkWeek(f.vault, THIRD_RUN), null);
  }));

  await t.testAsync('the same bytes already in the Vault outbox are left alone', () => fixture(f => {
    put(f.sourceOutbox, THIS_WEEK);
    put(f.vaultOutbox, THIS_WEEK);
    assert.deepEqual(copyReports(f.source, f.vault, THIRD_RUN), { copied: [], unchanged: [`${THIS_WEEK}.md.txt`], problems: [] });
  }));

  await t.testAsync('different bytes never replace the Vault copy', () => fixture(f => {
    put(f.sourceOutbox, THIS_WEEK, report(THIS_WEEK, 'changed'));
    put(f.vaultOutbox, THIS_WEEK);
    assert.deepEqual(reasons(f), ['differs_from_vault_outbox']);
    assert.equal(fs.readFileSync(path.join(f.vaultOutbox, `${THIS_WEEK}.md.txt`), 'utf8'), report(THIS_WEEK));
  }));

  await t.testAsync('a sent week rewritten at the source is refused while another week is still sent', () => fixture(async f => {
    put(f.sourceOutbox, PREVIOUS);
    copyReports(f.source, f.vault, THIRD_RUN);
    await f.publish();
    fs.rmSync(path.join(f.vaultOutbox, `${PREVIOUS}.md.txt`));
    put(f.sourceOutbox, PREVIOUS, report(PREVIOUS, 'rewritten'));
    put(f.sourceOutbox, THIS_WEEK);
    const result = copyReports(f.source, f.vault, THIRD_RUN);
    assert.deepEqual(result.problems, [{ name: `${PREVIOUS}.md.txt`, reason: 'differs_from_ledger' }]);
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [PREVIOUS, THIS_WEEK]);
  }));

  await t.testAsync('a week stored under another path, or a body stored under another ID, is refused while another week is still sent', () => fixture(async f => {
    const elsewhere = path.join(f.vault, 'elsewhere.md.txt');
    const other = '2026-10-05';
    const store = new DeliveryStore(path.join(f.vault, PUBLISH_DB_REL));
    try {
      for (const [date, reportId] of [[PREVIOUS, `llm-security-weekly-${PREVIOUS}`], [other, 'made-by-hand']]) {
        fs.writeFileSync(elsewhere, report(date));
        store.prepare({ reportId, filePath: elsewhere, expectedSha256: documentSha256(Buffer.from(report(date))), account: ACCOUNT });
      }
    } finally { store.close(); }
    for (const date of [PREVIOUS, other, THIS_WEEK]) put(f.sourceOutbox, date);
    const result = copyReports(f.source, f.vault, THIRD_RUN);
    assert.deepEqual(result.copied, [`${THIS_WEEK}.md.txt`]);
    assert.deepEqual(result.problems, [other, PREVIOUS].map(date => ({ name: `${date}.md.txt`, reason: 'differs_from_ledger' })));
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [THIS_WEEK]);
  }));

  await t.testAsync('a report over the size limit is refused while a report at the limit is sent', () => fixture(async f => {
    const sized = (date: string, bytes: number): string =>
      report(date, 'x'.repeat(999).concat('\n').repeat(bytes / 1000).slice(0, bytes - Buffer.byteLength(report(date))));
    put(f.sourceOutbox, THIS_WEEK, sized(THIS_WEEK, MAX_REPORT_BYTES));
    put(f.sourceOutbox, PREVIOUS, sized(PREVIOUS, MAX_REPORT_BYTES + 1));
    const result = copyReports(f.source, f.vault, THIRD_RUN);
    assert.deepEqual(result.problems, [{ name: `${PREVIOUS}.md.txt`, reason: 'too_large' }]);
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [THIS_WEEK]);
  }));

  await t.testAsync('a line, a run of blanks or a number of lines over the limit is refused, and one at the limit is copied', () => fixture(f => {
    const spare = MAX_LINES - report(THIS_WEEK).split('\n').length;
    for (const [note, expected] of [
      ['x'.repeat(MAX_LINE_CHARS), []], ['x'.repeat(MAX_LINE_CHARS + 1), ['unusual_shape']],
      [`x${' '.repeat(MAX_BLANK_RUN)}x`, []], [`x${' '.repeat(MAX_BLANK_RUN + 1)}x`, ['unusual_shape']],
      [`x${'\n'.repeat(MAX_BLANK_RUN + 1)}x`, ['unusual_shape']],
      ['x\n'.repeat(spare), []], ['x\n'.repeat(spare + 1), ['unusual_shape']],
      // LF で数えると 3 行でも、gate の検査では 1,000 行を超える。
      ...['\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029']
        .map(end => [`${`x${end}`.repeat(400)}\n`.repeat(3), ['unusual_shape']] as const),
      ['x\r\n'.repeat(spare), []],
    ] as const) {
      fs.rmSync(path.join(f.vaultOutbox, `${THIS_WEEK}.md.txt`), { force: true });
      put(f.sourceOutbox, THIS_WEEK, report(THIS_WEEK, note));
      assert.deepEqual(reasons(f), expected);
    }
  }));

  await t.testAsync('two different period_end lines are refused in either order', () => fixture(f => {
    const line = (date: string): string => `period_end: ${date}`;
    for (const pair of [[THIS_WEEK, '2026-10-26'], ['2026-10-26', THIS_WEEK]]) {
      put(f.sourceOutbox, THIS_WEEK, report(THIS_WEEK).replace(line(THIS_WEEK), pair.map(line).join('\n')));
      assert.deepEqual(reasons(f), ['invalid_report']);
    }
  }));

  await t.testAsync('the body of a week that is too old to send is not read', () => fixture(f => {
    put(f.sourceOutbox, '2026-09-20', 'not a report');
    assert.deepEqual(reasons(f), ['too_old_to_send']);
  }));

  await t.testAsync('an unsent week is copied up to 28 days back, and a sent week at any age', () => fixture(async f => {
    put(f.sourceOutbox, '2026-09-21');                              // ちょうど 28 日前
    put(f.sourceOutbox, '2026-09-20');
    const result = copyReports(f.source, f.vault, THIRD_RUN);
    assert.deepEqual(result.copied, ['2026-09-21.md.txt']);
    assert.deepEqual(result.problems, [{ name: '2026-09-20.md.txt', reason: 'too_old_to_send' }]);
    await f.publish();
    fs.rmSync(path.join(f.vaultOutbox, '2026-09-21.md.txt'));
    fs.rmSync(path.join(f.sourceOutbox, '2026-09-20.md.txt'));
    assert.deepEqual(copyReports(f.source, f.vault, new Date('2026-12-28T06:00:00Z')), {
      copied: ['2026-09-21.md.txt'], unchanged: [], problems: [],
    });
  }));

  await t.testAsync('broken files are refused one by one and the good week is still sent', () => fixture(async f => {
    put(f.sourceOutbox, THIS_WEEK);
    put(f.sourceOutbox, '2026-10-05', report(PREVIOUS));            // 名前と本文の日付が違う
    put(f.sourceOutbox, '2026-09-28', 'not a report');
    put(f.sourceOutbox, '2026-09-31', report('2026-09-31'));        // 実在しない日付
    fs.writeFileSync(path.join(f.sourceOutbox, '2026-09-21.md.txt'), Buffer.from([0xff, 0xfe]));
    fs.writeFileSync(path.join(f.sourceOutbox, 'notes.txt'), 'x');
    fs.mkdirSync(path.join(f.sourceOutbox, '2026-09-14.md.txt'));
    const outside = path.join(f.source, 'elsewhere.txt');
    fs.writeFileSync(outside, report('2026-09-07'));
    fs.symlinkSync(outside, path.join(f.sourceOutbox, '2026-09-07.md.txt'));

    const result = copyReports(f.source, f.vault, THIRD_RUN);
    assert.deepEqual(result.copied, [`${THIS_WEEK}.md.txt`]);
    assert.deepEqual(Object.fromEntries(result.problems.map(p => [p.name, p.reason])), {
      '2026-10-05.md.txt': 'invalid_report', '2026-09-28.md.txt': 'invalid_report',
      '2026-09-31.md.txt': 'invalid_report', '2026-09-21.md.txt': 'invalid_report',
      'notes.txt': 'unexpected_name',
      '2026-09-14.md.txt': 'not_a_regular_file', '2026-09-07.md.txt': 'not_a_regular_file',
    });
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [THIS_WEEK]);
  }));

  await t.testAsync('a future date is never copied, so it is never sent', () => fixture(async f => {
    put(f.sourceOutbox, '2026-10-20');
    assert.deepEqual(reasons(f), ['future_date']);
    assert.deepEqual(await f.publish(), []);
    // 日本時間で翌日になれば、同じ原稿が写せる。
    assert.deepEqual(reasons(f, new Date('2026-10-19T15:00:00Z')), []);
  }));

  await t.testAsync('a missing or linked source outbox is a problem, and the Vault outbox is still sent', () => fixture(async f => {
    put(f.vaultOutbox, THIS_WEEK);
    fs.renameSync(f.sourceOutbox, path.join(f.source, 'moved'));
    assert.deepEqual(reasons(f), ['source_outbox_unavailable']);
    fs.symlinkSync(path.join(f.source, 'moved'), f.sourceOutbox);
    assert.deepEqual(reasons(f), ['source_outbox_unavailable']);
    await f.publish();
    assert.deepEqual(f.transport.sentDates, [THIS_WEEK]);
  }));

  await t.testAsync('a linked Vault outbox is refused', () => fixture(f => {
    put(f.sourceOutbox, THIS_WEEK);
    const real = path.join(f.vault, 'real-outbox');
    fs.renameSync(f.vaultOutbox, real);
    fs.symlinkSync(real, f.vaultOutbox);
    assert.throws(() => copyReports(f.source, f.vault, THIRD_RUN), /symlinks/);
    assert.deepEqual(fs.readdirSync(real), []);
  }));

  t.section('Weekly report repo: last check of the week');

  await t.testAsync('a week without a report fails, and a future date does not hide it', () => fixture(f => {
    assert.equal(checkWeek(f.vault, THIRD_RUN), 'no_report_this_week');
    put(f.vaultOutbox, PREVIOUS);                                   // ちょうど 7 日前
    assert.equal(checkWeek(f.vault, THIRD_RUN), 'no_report_this_week');
    put(f.vaultOutbox, '2026-10-26');
    assert.equal(checkWeek(f.vault, THIRD_RUN), 'no_report_this_week');
  }));

  await t.testAsync('a report recorded in the ledger but not sent yet fails as not sent', () => fixture(f => {
    put(f.vaultOutbox, THIS_WEEK);
    const store = new DeliveryStore(path.join(f.vault, PUBLISH_DB_REL));
    try {
      store.prepare({
        reportId: `llm-security-weekly-${THIS_WEEK}`, filePath: path.join(f.vaultOutbox, `${THIS_WEEK}.md.txt`),
        expectedSha256: documentSha256(Buffer.from(report(THIS_WEEK))), account: ACCOUNT,
      });
    } finally { store.close(); }
    assert.equal(checkWeek(f.vault, THIRD_RUN), 'latest_not_sent');
  }));

  await t.testAsync('a run that starts after midnight still accepts this week', () => fixture(async f => {
    put(f.vaultOutbox, THIS_WEEK);
    const tuesday = new Date('2026-10-19T15:01:00Z');
    assert.equal(checkWeek(f.vault, tuesday), 'latest_not_sent');
    await f.publish();
    f.ingest(THIS_WEEK);
    assert.equal(checkWeek(f.vault, tuesday), null);
  }));

  t.section('Weekly report repo: command and workflow');

  await t.testAsync('exit codes follow the problems, and file names cannot write log commands', () => fixture(f => {
    const copy = ['copy', `--source=${f.source}`, `--vault-root=${f.vault}`];
    put(f.sourceOutbox, THIS_WEEK);
    assert.equal(captureMain(copy, THIRD_RUN).code, 0);
    fs.writeFileSync(path.join(f.sourceOutbox, 'x\n::error::forged'), 'x');
    const { code, lines } = captureMain(copy, THIRD_RUN);
    assert.equal(code, 1);
    assert.deepEqual(lines.slice(1), ['::error::weekly report not copied: x???error??forged (unexpected_name)']);
    assert.deepEqual(captureMain(['check', `--vault-root=${f.vault}`], THIRD_RUN), {
      code: 1, lines: ['::error::weekly report check: latest_not_sent'],
    });
    for (let i = 0; i < 24; i++) fs.writeFileSync(path.join(f.sourceOutbox, `extra-${i}`), 'x');
    const many = captureMain(copy, THIRD_RUN).lines;
    assert.equal(many.length, 1 + 20 + 1);
    assert.equal(many.at(-1), '::error::weekly reports not copied: 5 more');
  }));

  t.test('arguments must be complete, absolute and known', () => {
    for (const argv of [[], ['copy', '--vault-root=/v'], ['copy', '--source=rel', '--vault-root=/v'],
      ['check'], ['check', '--source=/s', '--vault-root=/v'], ['check', '--vault-root=/v', '--vault-root=/w'], ['other', '--vault-root=/v']]) {
      assert.throws(() => main(argv), /Usage/);
    }
  });

  t.test('the workflow copies before sending and reports problems after labelling', () => {
    const workflow = fs.readFileSync(path.join(import.meta.dirname, '../.github/workflows/llm-sec-weekly.yml'), 'utf8');
    const names = [...workflow.matchAll(/^ {6}- name: (.+)$/gm)].map(match => match[1]);
    const copy = names.indexOf('Copy weekly reports into the Vault outbox');
    assert.ok(copy >= 0 && copy < names.indexOf('Publish canonical weekly reports'));
    assert.equal(names.at(-1), 'Report missing or rejected weekly reports');
    assert.ok(names.at(-2)?.includes('apply Gmail labels'));
    // 最後の段は前の失敗でも動き、3 回目の印は実際の予定の最後と同じ。
    const step = (name: string): string => workflow.slice(workflow.indexOf(`- name: ${name}`)).split(/\n {6}- name: /)[0];
    const last = step('Report missing or rejected weekly reports');
    assert.ok(last.includes('if: ${{ !cancelled() }}'));
    const schedules = [...workflow.matchAll(/- cron: '([^']+)'/g)].map(match => match[1]);
    assert.ok(last.includes(`github.event.schedule == '${schedules.at(-1)}'`));
    for (const name of ['Checkout weekly report repo (private, read-only)', 'Copy weekly reports into the Vault outbox']) {
      assert.ok(step(name).includes('continue-on-error: true'), name);
      assert.ok(step(name).includes('timeout-minutes: 2\n'), name);
    }
    assert.ok(step('Checkout weekly report repo (private, read-only)').includes('persist-credentials: false'));
    // checkout が落ちた run は写す段が動かず、その結果 (skipped) が最後の段で赤になる。
    assert.ok(step('Checkout weekly report repo (private, read-only)').includes('id: report_repo'));
    assert.ok(step('Copy weekly reports into the Vault outbox').includes("if: ${{ steps.report_repo.outcome == 'success' }}"));
    assert.ok(step('Copy weekly reports into the Vault outbox').includes('if [ "${REPORT_REPO_SET}" != "true" ]'));
    assert.ok(last.includes('COPY_OUTCOME: ${{ steps.copy_reports.outcome }}'));
    assert.ok(last.includes('if [ "${COPY_OUTCOME}" != "success" ]'));
  });

  return t.report();
}
