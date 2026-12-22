/**
 * Dev-only self-scan gate (Spec 08 R18).
 *
 * Scans the built ExtCheckup extension itself via the pure `runScan` core,
 * writes `self-scan-report.md` and `self-scan-report.json`, verifies adequate
 * scan coverage (`filesRead > 0`), and enforces the score/finding budget.
 */

import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DEFAULT_CONFIG } from '../src/config';
import { renderReportJson, renderReportMarkdown } from '../src/report';
import { runScan } from '../src/scan';
import type { FindingCode } from '../src/types';
import { TOOL_VERSION } from '../src/version';

const MAX_SELF_SCAN_SCORE = 30;
const REQUIRED_ENTRY_FILES = ['dist/extension.js', 'dist/scanWorker.js'] as const;
const FORBIDDEN_CODES: readonly FindingCode[] = [
  'KNOWN_MALICIOUS',
  'INVISIBLE_UNICODE',
  'CHILD_PROCESS',
  'EVAL',
  'CRYPTO_DECRYPT',
];

function parseVsixArg(argv: readonly string[]): string | null {
  const idx = argv.indexOf('--vsix');
  if (idx === -1) return null;
  const val = argv[idx + 1];
  if (!val) {
    throw new Error('Missing path argument after --vsix.');
  }
  return resolve(val);
}

async function main(): Promise<void> {
  const repoRoot = resolve(process.cwd());
  const vsixPath = parseVsixArg(process.argv.slice(2));
  const stageRoot = mkdtempSync(join(tmpdir(), 'extcheckup-self-scan-'));
  const extDir = join(stageRoot, `samuelivx.extcheckup-${TOOL_VERSION}`);

  try {
    if (vsixPath) {
      const unzipDir = mkdtempSync(join(tmpdir(), 'extcheckup-vsix-unzip-'));
      try {
        execFileSync('unzip', ['-q', vsixPath, '-d', unzipDir]);
        const packedExt = join(unzipDir, 'extension');
        mkdirSync(join(extDir, 'dist'), { recursive: true });
        cpSync(join(packedExt, 'package.json'), join(extDir, 'package.json'));
        cpSync(join(packedExt, 'dist'), join(extDir, 'dist'), { recursive: true });
      } finally {
        rmSync(unzipDir, { recursive: true, force: true });
      }
    } else {
      mkdirSync(join(extDir, 'dist'), { recursive: true });
      cpSync(join(repoRoot, 'package.json'), join(extDir, 'package.json'));
      cpSync(join(repoRoot, 'dist'), join(extDir, 'dist'), { recursive: true });
    }

    for (const rel of REQUIRED_ENTRY_FILES) {
      if (!existsSync(join(extDir, rel))) {
        throw new Error(`Self-scan missing required entry bundle "${rel}".`);
      }
    }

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

    if (
      report.discovered === 0 ||
      report.activity.filesRead < REQUIRED_ENTRY_FILES.length ||
      report.activity.filesSkipped > 0
    ) {
      throw new Error(
        `Self-scan coverage failure: discovered=${report.discovered}, filesRead=${report.activity.filesRead}, filesSkipped=${report.activity.filesSkipped}.`,
      );
    }
    const errorDiags = report.diagnostics.filter((d) => d.level === 'error');
    if (errorDiags.length > 0) {
      throw new Error(
        `Self-scan encountered ${errorDiags.length} error diagnostic(s): ${errorDiags.map((d) => d.message).join('; ')}`,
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
