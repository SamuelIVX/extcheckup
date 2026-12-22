/**
 * Dev-only self-scan gate (Spec 08 R18).
 *
 * Scans the built ExtCheckup extension itself via the pure `runScan` core,
 * writes `self-scan-report.md` and `self-scan-report.json`, verifies adequate
 * scan coverage (`filesRead > 0`), and enforces the score/finding budget.
 */

import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DEFAULT_CONFIG } from '../src/config';
import { renderReportJson, renderReportMarkdown } from '../src/report';
import { runScan } from '../src/scan';
import type { FindingCode } from '../src/types';
import { TOOL_VERSION } from '../src/version';

const MAX_SELF_SCAN_SCORE = 30;
const FORBIDDEN_CODES: readonly FindingCode[] = [
  'KNOWN_MALICIOUS',
  'INVISIBLE_UNICODE',
  'CHILD_PROCESS',
  'EVAL',
  'CRYPTO_DECRYPT',
];

async function main(): Promise<void> {
  const repoRoot = resolve(process.cwd());
  const stageRoot = mkdtempSync(join(tmpdir(), 'extcheckup-self-scan-'));
  const extDir = join(stageRoot, `samuelivx.extcheckup-${TOOL_VERSION}`);

  try {
    mkdirSync(join(extDir, 'dist'), { recursive: true });
    cpSync(join(repoRoot, 'package.json'), join(extDir, 'package.json'));
    cpSync(join(repoRoot, 'dist'), join(extDir, 'dist'), { recursive: true });

    const report = await runScan({
      config: DEFAULT_CONFIG,
      homeDir: '',
      env: {},
      extraRoots: [{ path: stageRoot, fork: 'custom' }],
      toolVersion: TOOL_VERSION,
    });

    const md = renderReportMarkdown(report);
    const json = renderReportJson(report);
    writeFileSync(join(repoRoot, 'self-scan-report.md'), md, 'utf8');
    writeFileSync(join(repoRoot, 'self-scan-report.json'), json, 'utf8');
    process.stdout.write(md);

    if (report.discovered === 0 || report.activity.filesRead === 0) {
      throw new Error(
        `Self-scan coverage failure: discovered=${report.discovered}, filesRead=${report.activity.filesRead}.`,
      );
    }
    if (report.activity.networkRequests.length > 0) {
      throw new Error(
        `Self-scan invariant violation: expected zero network requests, saw ${report.activity.networkRequests.length}.`,
      );
    }

    const self = report.extensions.find(
      (ext) =>
        ext.extension.id.publisher === 'samuelivx' && ext.extension.id.name === 'extcheckup',
    );
    if (!self) {
      throw new Error('Self-scan did not find samuelivx.extcheckup in report.extensions.');
    }
    if (self.score > MAX_SELF_SCAN_SCORE) {
      throw new Error(
        `Self-scan score ${self.score} exceeds budget of ${MAX_SELF_SCAN_SCORE}.`,
      );
    }
    for (const finding of self.findings) {
      if (FORBIDDEN_CODES.includes(finding.code)) {
        throw new Error(
          `Self-scan found forbidden finding code "${finding.code}" (score ${self.score}).`,
        );
      }
    }
  } finally {
    rmSync(stageRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`ERROR: ${message}\n`);
  process.exitCode = 1;
});
