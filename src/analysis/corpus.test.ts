/**
 * Golden corpus regression test (EC-014, EC-053).
 *
 * Scans the synthetic consent-safe extensions under `fixtures/corpus/` with
 * default offline settings and verifies exact finding codes, coverage status,
 * reserved-IP filtering (EC-016), and non-JS artifact diagnostics (EC-005).
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEFAULT_CONFIG } from '../config';
import { runScan } from '../scan';

interface ExpectedEntry {
  readonly codes: readonly string[];
  readonly coverage: string;
  readonly expectUnsupportedArtifactDiagnostic?: boolean;
}

const REPO_ROOT = resolve(__dirname, '..', '..');

describe('Golden corpus oracle', () => {
  it('matchesExpectedFindingsAndCoverageOffline', async () => {
    const corpusRoot = resolve(REPO_ROOT, 'fixtures', 'corpus');
    const expected = JSON.parse(
      readFileSync(resolve(REPO_ROOT, 'fixtures', 'expected', 'manifest.json'), 'utf8'),
    ) as Record<string, ExpectedEntry>;

    const report = await runScan({
      config: DEFAULT_CONFIG,
      homeDir: '',
      env: {},
      extraRoots: [{ path: corpusRoot, fork: 'custom' }],
      toolVersion: 'corpus-test',
    });

    expect(report.activity.networkRequests).toEqual([]);
    expect(report.discovered).toBe(Object.keys(expected).length);
    expect(report.coverage?.status).toBe('complete');

    for (const [idVersion, exp] of Object.entries(expected)) {
      const entry = report.extensions.find(
        (e) =>
          `${e.extension.id.publisher}.${e.extension.id.name}@${e.extension.id.version}` ===
          idVersion,
      );
      expect(entry, `Missing corpus entry ${idVersion}`).toBeDefined();
      const codes = [...new Set(entry?.findings.map((f) => f.code) ?? [])].sort();
      expect(codes, `Codes mismatch for ${idVersion}`).toEqual([...exp.codes].sort());
      expect(entry?.coverage?.status, `Coverage mismatch for ${idVersion}`).toBe(exp.coverage);
      if (exp.expectUnsupportedArtifactDiagnostic) {
        expect(
          report.diagnostics.some(
            (d) =>
              d.path?.includes(entry?.extension.installDir ?? '__none__') &&
              d.message.includes('unsupported non-JS artifact'),
          ),
        ).toBe(true);
      }
    }
  });
});
