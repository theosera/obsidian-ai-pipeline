/**
 * 統合テストランナー。
 * test/ 配下の各スイート (security, classifier, router, storage) を集約実行し、
 * 結果をレポートして失敗があれば exit 1 で終了する。
 *
 * 各スイートは `export function run(): { passed, failed }` を提供する。
 */
import { run as runConfig } from './test/config';
import { run as runCliContract } from './test/cli_contract';
import { run as runDryRun } from './test/dry_run';
import { run as runSecurity } from './test/security';
import { run as runClassifier } from './test/classifier';
import { run as runPolicy } from './test/policy';
import { run as runRouter } from './test/router';
import { run as runStorage } from './test/storage';
import { run as runNoteText } from './test/note_text';
import { run as runXBookmarks } from './test/x_bookmarks';
import { run as runThreatReports } from './test/threat_reports';
import { run as runThreatRelevance } from './test/threat_reports_relevance';
import { run as runThreatEvidence } from './test/threat_reports_evidence';
import { run as runThreatRepoTarget } from './test/threat_reports_repo_target';
import { run as runLlmSecWeeklyFetcher } from './test/llm_sec_weekly_fetcher';
import { run as runLlmSecWeeklyDelivery } from './test/llm_sec_weekly_delivery';
import { run as runLlmSecWeeklyDeliveryEdges } from './test/llm_sec_weekly_delivery_edges';
import { run as runLlmSecWeeklyDeliveryAuth } from './test/llm_sec_weekly_delivery_auth';
import { run as runLlmSecWeeklyPublish } from './test/llm_sec_weekly_publish';
import { run as runLlmSecWeeklyOutbox } from './test/llm_sec_weekly_outbox';
import { run as runToolUse } from './test/tool_use';
import { run as runAnthropicText } from './test/anthropic_text';
import { run as runOpenAIParams } from './test/openai_params';
import { run as runOpenAIRequestBody } from './test/openai_request_body';

interface Suite {
  name: string;
  // suites may be sync or async; we await uniformly so both work
  run: () => { passed: number; failed: number } | Promise<{ passed: number; failed: number }>;
}

const suites: Suite[] = [
  { name: 'Config', run: runConfig },
  { name: 'CliContract', run: runCliContract },
  { name: 'DryRun', run: runDryRun },
  { name: 'Security', run: runSecurity },
  { name: 'Classifier', run: runClassifier },
  { name: 'Policy', run: runPolicy },
  { name: 'Router', run: runRouter },
  { name: 'Storage', run: runStorage },
  { name: 'NoteText', run: runNoteText },
  { name: 'XBookmarks', run: runXBookmarks },
  { name: 'ThreatReports', run: runThreatReports },
  { name: 'ThreatRelevance', run: runThreatRelevance },
  { name: 'ThreatEvidence', run: runThreatEvidence },
  { name: 'ThreatRepoTarget', run: runThreatRepoTarget },
  { name: 'LlmSecWeeklyFetcher', run: runLlmSecWeeklyFetcher },
  { name: 'LlmSecWeeklyDelivery', run: runLlmSecWeeklyDelivery },
  { name: 'LlmSecWeeklyDeliveryEdges', run: runLlmSecWeeklyDeliveryEdges },
  { name: 'LlmSecWeeklyDeliveryAuth', run: runLlmSecWeeklyDeliveryAuth },
  { name: 'LlmSecWeeklyPublish', run: runLlmSecWeeklyPublish },
  { name: 'LlmSecWeeklyOutbox', run: runLlmSecWeeklyOutbox },
  { name: 'ToolUse', run: runToolUse },
  { name: 'AnthropicText', run: runAnthropicText },
  { name: 'OpenAIParams', run: runOpenAIParams },
  { name: 'OpenAIRequestBody', run: runOpenAIRequestBody },
];

let totalPassed = 0;
let totalFailed = 0;
const suiteResults: { name: string; passed: number; failed: number }[] = [];

async function main() {
  // PIPELINE_DB_DIR は一時 vault より優先される。実 DB の置き場を指したまま回すと、
  // 行を消すテストが実データに当たるため、全スイートの前に外す。
  delete process.env.PIPELINE_DB_DIR;
  for (const suite of suites) {
    console.log(`\n======== ${suite.name} ========`);
    let result: { passed: number; failed: number };
    try {
      result = await suite.run();
    } catch (err: any) {
      // suite 自身が throw した場合でも集計サマリーが出力されるようにガードする
      console.error(`  ❌ ${suite.name} suite crashed`);
      console.error(`     ${err?.message ?? String(err)}`);
      result = { passed: 0, failed: 1 };
    }
    totalPassed += result.passed;
    totalFailed += result.failed;
    suiteResults.push({ name: suite.name, ...result });
  }
  printSummary();
}

function printSummary(): void {
  console.log('\n========================================');
  console.log('📊 テスト結果サマリー');
  console.log('========================================');
  for (const r of suiteResults) {
    const status = r.failed === 0 ? '✅' : '❌';
    console.log(`  ${status} ${r.name.padEnd(12)}  ${r.passed} passed, ${r.failed} failed`);
  }
  console.log('----------------------------------------');
  console.log(`  合計: ${totalPassed} passed, ${totalFailed} failed`);
  console.log('========================================\n');

  if (totalFailed > 0) {
    console.error('❌ テストに失敗があります！');
    process.exit(1);
  }

  console.log('🎉 全テスト合格！');
}

main().catch((err) => {
  console.error('❌ test_runner main() threw:', err);
  process.exit(1);
});
