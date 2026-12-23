/**
 * Contract tests for Spec 08: core `vscode`-free boundary, empty-catch ban,
 * static self-audit, publish manifest & workflow invariants, threat-model
 * traceability, read-only guarantee, worker-path oracle, and verify-release.
 */

import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { compareManifests, hashDirectoryTree } from '../scripts/verify-release';
import { DEFAULT_CONFIG } from './config';
import { runScan } from './scan';
import { runScanInWorker } from './scanRunner';
import { extensionKey } from './types';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const SRC_ROOT = resolve(REPO_ROOT, 'src');

const tempDirs: string[] = [];
function makeTempDir(prefix = 'extcheckup-harden-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function collectSourceFiles(dir: string, includeTests = false): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!includeTests && entry.name === 'test') continue;
      out.push(...collectSourceFiles(full, includeTests));
    } else if (entry.name.endsWith('.ts')) {
      if (!includeTests && entry.name.endsWith('.test.ts')) continue;
      out.push(full);
    }
  }
  return out;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (!dir) continue;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Spec 08 — architecture & self-audit boundaries', () => {
  it('coreModulesDoNotImportVscode', () => {
    const coreDirs = ['inventory', 'analysis', 'threat', 'scoring', 'report'];
    const files: string[] = [resolve(SRC_ROOT, 'scan.ts'), resolve(SRC_ROOT, 'scanWorker.ts')];
    for (const dir of coreDirs) {
      files.push(...collectSourceFiles(resolve(SRC_ROOT, dir)));
    }
    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      expect(content, `${file} must not import vscode`).not.toMatch(
        /from\s+['"]vscode['"]|require\(\s*['"]vscode['"]\s*\)/,
      );
    }
  });

  it('noEmptyCatchBlocksInSrc', () => {
    const files = collectSourceFiles(SRC_ROOT);
    const emptyCatchRe = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/;
    for (const file of files) {
      const content = readFileSync(file, 'utf8');
      expect(emptyCatchRe.test(content), `Empty catch block in ${file}`).toBe(false);
    }
  });

  it('selfAuditForbiddenTokens', () => {
    const files = collectSourceFiles(SRC_ROOT);
    const importOrExecForbidden: readonly RegExp[] = [
      /(?:require\s*\(\s*['"](?:node:)?child_process['"]|from\s+['"](?:node:)?child_process['"])/,
      /(?<!['"`])\brequire\s*\(\s*[a-zA-Z_$][^)]*\)/,
    ];
    const codeOnlyForbidden: readonly RegExp[] = [/\beval\s*\(/, /\bnew\s+Function\s*\(/];
    const httpRe = /http:\/\/(?!127\.0\.0\.1|localhost)/i;

    // Sanity-check that the import/require audit regexes catch forbidden patterns.
    expect(importOrExecForbidden[0]?.test("import cp from 'node:child_process';")).toBe(true);
    expect(importOrExecForbidden[0]?.test("const cp = require('child_process');")).toBe(true);
    expect(importOrExecForbidden[1]?.test('require(ext.mainEntry)')).toBe(true);

    for (const file of files) {
      const noComments = readFileSync(file, 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:])\/\/.*$/gm, '$1');
      expect(httpRe.test(noComments), `Forbidden token ${httpRe} found in ${file}`).toBe(false);
      for (const re of importOrExecForbidden) {
        expect(re.test(noComments), `Forbidden token ${re} found in ${file}`).toBe(false);
      }

      // Strip quoted strings and regex literals so rule definitions/reason text do not false-positive.
      const codeOnly = noComments
        .replace(/'(?:\\.|[^'\\])*'/g, "''")
        .replace(/"(?:\\.|[^"\\])*"/g, '""')
        .replace(/\/(?:\\.|[^/\\\n])+\/[gimsuy]*/g, '/_/');
      for (const re of codeOnlyForbidden) {
        expect(re.test(codeOnly), `Forbidden token ${re} found in ${file}`).toBe(false);
      }
    }
  });
});

describe('Spec 08 — manifest, workflows, docs, and verify-release', () => {
  it('packageManifestHasPublishFields', () => {
    const pkg = JSON.parse(readFileSync(resolve(REPO_ROOT, 'package.json'), 'utf8')) as {
      publisher: string;
      license: string;
      repository?: unknown;
      bugs?: unknown;
      homepage?: unknown;
      icon?: string;
      categories?: string[];
      keywords?: string[];
      dependencies?: Record<string, string>;
    };
    expect(pkg.publisher).toBe('samuelivx');
    expect(pkg.license).toBe('MIT');
    expect(pkg.repository).toBeDefined();
    expect(pkg.bugs).toBeDefined();
    expect(pkg.homepage).toBeDefined();
    expect(pkg.icon).toBe('icon.png');
    expect(pkg.categories).toEqual(['Linters', 'Other']);
    expect(pkg.keywords?.length).toBeGreaterThan(0);
    expect(Object.keys(pkg.dependencies ?? {})).toEqual(['acorn']);
  });

  it('publishWorkflowRequiresTagEnvironmentAndAttestedPackagePath', () => {
    const workflow = readFileSync(resolve(REPO_ROOT, '.github/workflows/publish.yml'), 'utf8');
    expect(workflow).toContain("tags:\n      - 'v*'");
    expect(workflow).toContain('environment: release');
    expect(workflow).toContain('id-token: write');
    expect(workflow).toContain('attestations: write');
    expect(workflow).toContain('actions/attest-build-provenance@');
    expect(workflow).toContain('vsce publish --oidc --packagePath');
    expect(workflow).toContain('Refuse non-tag ref');
    expect(workflow).toContain('npm run typecheck');
    expect(workflow).toContain('npm run lint');
    expect(workflow).toContain('npm test');
    expect(workflow).toContain('npm run verify-release');
    expect(workflow).toMatch(/gh release create[\s\S]*?\s--draft(?:\s|$)/);
    expect(workflow).toMatch(/gh release edit[\s\S]*?--draft=false/);
    expect(workflow).not.toMatch(/extcheckup-\$\{\{\s*github\.ref_name\s*\}\}\.vsix/);
  });

  it('allWorkflowActionsAreShaPinned', () => {
    const workflowDir = resolve(REPO_ROOT, '.github', 'workflows');
    const files = readdirSync(workflowDir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const content = readFileSync(resolve(workflowDir, file), 'utf8');
      for (const match of content.matchAll(/uses:\s*([^\s#]+)/g)) {
        const ref = match[1];
        if (!ref || ref.startsWith('./')) continue;
        expect(
          /@[0-9a-f]{40}$/.test(ref),
          `Workflow ${file} uses unpinned action reference "${ref}"`,
        ).toBe(true);
      }
    }
  });

  it('threatModelMapsEveryThreatToATest', () => {
    const doc = readFileSync(resolve(REPO_ROOT, 'docs/THREAT-MODEL.md'), 'utf8');
    expect(doc).toContain('Verification');
    expect(doc).toContain('Trust in ExtCheckup itself');
    for (let i = 1; i <= 12; i++) {
      const id = `TM-${String(i).padStart(2, '0')}`;
      const row = doc.split('\n').find((line) => line.startsWith(`| ${id} |`));
      expect(row, `Missing ${id} row`).toBeDefined();
      const cells = (row ?? '').split('|').map((c) => c.trim());
      // Verification is the last non-empty column.
      const verification = cells[cells.length - 2] ?? '';
      expect(verification.length, `Missing verification tests for ${id}`).toBeGreaterThan(0);
    }
  });

  it('verifyReleaseDetectsModifiedMissingAndExtraFiles', () => {
    const dirA = makeTempDir('verify-a-');
    const dirB = makeTempDir('verify-b-');
    writeFileSync(join(dirA, 'package.json'), '{"name":"x"}', 'utf8');
    writeFileSync(join(dirB, 'package.json'), '{"name":"x"}', 'utf8');

    expect(compareManifests(hashDirectoryTree(dirA), hashDirectoryTree(dirB))).toBeNull();

    writeFileSync(join(dirB, 'package.json'), '{"name":"tampered"}', 'utf8');
    expect(compareManifests(hashDirectoryTree(dirA), hashDirectoryTree(dirB))).toEqual({
      kind: 'modified',
      path: 'package.json',
    });

    writeFileSync(join(dirB, 'package.json'), '{"name":"x"}', 'utf8');
    writeFileSync(join(dirB, 'extra.js'), 'evil()', 'utf8');
    expect(compareManifests(hashDirectoryTree(dirA), hashDirectoryTree(dirB))).toEqual({
      kind: 'extra',
      path: 'extra.js',
    });

    expect(compareManifests(hashDirectoryTree(dirB), hashDirectoryTree(dirA))).toEqual({
      kind: 'missing',
      path: 'extra.js',
    });
  });
});

describe('Spec 08 — runtime guarantees & worker isolation', () => {
  it('defaultConfigMakesNoNetworkCallsAndIsReadOnly', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const home = makeTempDir();
    const root = makeTempDir();
    const extDir = join(root, 'pub.ro-1.0.0');
    mkdirSync(extDir, { recursive: true });
    writeFileSync(
      join(extDir, 'package.json'),
      JSON.stringify({
        publisher: 'pub',
        name: 'ro',
        version: '1.0.0',
        engines: { vscode: '^1.85.0' },
        repository: { url: 'https://github.com/example/ro' },
      }),
      'utf8',
    );
    writeFileSync(join(extDir, 'index.js'), 'export const x = 1;', 'utf8');

    const before = hashDirectoryTree(root);
    try {
      const report = await runScan({
        config: DEFAULT_CONFIG,
        homeDir: home,
        env: {},
        extraRoots: [{ path: root, fork: 'custom' }],
        toolVersion: 'test',
      });
      const after = hashDirectoryTree(root);
      expect(after).toEqual(before);
      expect(report.activity.networkRequests).toEqual([]);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('workerPathOracleUsesFixtureTablesWithoutNetwork', async () => {
    const home = makeTempDir();
    const root = makeTempDir();
    const extDir = join(root, 'acme.evil-1.0.0');
    mkdirSync(extDir, { recursive: true });
    writeFileSync(
      join(extDir, 'package.json'),
      JSON.stringify({
        publisher: 'acme',
        name: 'evil',
        version: '1.0.0',
        engines: { vscode: '^1.85.0' },
        repository: { url: 'https://github.com/acme/evil' },
      }),
      'utf8',
    );
    writeFileSync(join(extDir, 'index.js'), 'export const y = 2;', 'utf8');

    const id = { publisher: 'acme', name: 'evil', version: '1.0.0' };
    const progress: [number, number][] = [];
    const report = await runScanInWorker({
      workerPath: resolve(REPO_ROOT, 'dist', 'scanWorker.js'),
      options: {
        config: { ...DEFAULT_CONFIG, threatIntelEnabled: true },
        homeDir: home,
        env: {},
        extraRoots: [{ path: root, fork: 'custom' }],
        threatIntel: {
          cacheDir: makeTempDir(),
          cacheKeyBase64: Buffer.alloc(32, 1).toString('base64'),
          fixture: {
            verdicts: { [extensionKey(id)]: 'malicious' },
            metadata: {},
          },
        },
        nowIso: '2026-12-22T00:00:00.000Z',
        toolVersion: 'test',
      },
      onProgress: (done, total) => progress.push([done, total]),
    });

    expect(report.discovered).toBe(1);
    expect(report.activity.networkRequests).toEqual([]);
    expect(report.extensions[0]?.score).toBe(100);
    expect(report.extensions[0]?.severity).toBe('critical');
    expect(report.extensions[0]?.findings.some((f) => f.code === 'KNOWN_MALICIOUS')).toBe(true);
    expect(progress).toEqual([[1, 1]]);
  });

  it('builtBundlesHaveNoUnbundledNpmRequires', () => {
    const allowedNonBuiltin = new Set(['vscode']);
    const builtins = new Set([
      'crypto',
      'fs',
      'fs/promises',
      'os',
      'path',
      'worker_threads',
      'node:crypto',
      'node:fs',
      'node:fs/promises',
      'node:os',
      'node:path',
      'node:worker_threads',
    ]);
    for (const bundle of ['extension.js', 'scanWorker.js']) {
      const content = readFileSync(resolve(REPO_ROOT, 'dist', bundle), 'utf8');
      const matches = content.matchAll(/\brequire\("([^"]+)"\)/g);
      for (const m of matches) {
        const spec = m[1];
        if (!spec) continue;
        const ok = builtins.has(spec) || (bundle === 'extension.js' && allowedNonBuiltin.has(spec));
        expect(ok, `Unexpected external require("${spec}") in dist/${bundle}`).toBe(true);
      }
    }
  });

  it('inlineAndWorkerPathsMatchOnGoldenCorpus', async () => {
    const corpusRoot = resolve(REPO_ROOT, 'fixtures', 'corpus');
    const fixedNow = '2026-12-22T00:00:00.000Z';
    const inlineReport = await runScan({
      config: DEFAULT_CONFIG,
      homeDir: '',
      env: {},
      extraRoots: [{ path: corpusRoot, fork: 'custom' }],
      now: () => new Date(fixedNow),
      toolVersion: 'parity-test',
    });
    const workerReport = await runScanInWorker({
      workerPath: resolve(REPO_ROOT, 'dist', 'scanWorker.js'),
      options: {
        config: DEFAULT_CONFIG,
        homeDir: '',
        env: {},
        extraRoots: [{ path: corpusRoot, fork: 'custom' }],
        nowIso: fixedNow,
        toolVersion: 'parity-test',
      },
    });
    expect(workerReport).toEqual(inlineReport);
  });

  it('manifestConfigDefaultsMatchRuntimeDefaults', () => {
    const pkg = JSON.parse(readFileSync(resolve(REPO_ROOT, 'package.json'), 'utf8')) as {
      contributes: {
        configuration: { properties: Record<string, { default?: unknown }> };
      };
    };
    const props = pkg.contributes.configuration.properties;
    const expected: Record<string, unknown> = {
      'extCheckup.roots': DEFAULT_CONFIG.roots,
      'extCheckup.threatIntel.enabled': DEFAULT_CONFIG.threatIntelEnabled,
      'extCheckup.threatIntel.blocklistUrl': DEFAULT_CONFIG.blocklistUrl,
      'extCheckup.threatIntel.metadataEnabled': DEFAULT_CONFIG.metadataEnabled,
      'extCheckup.scan.maxFileBytes': DEFAULT_CONFIG.maxFileBytes,
      'extCheckup.scan.maxFilesPerExtension': DEFAULT_CONFIG.maxFilesPerExtension,
      'extCheckup.scan.maxTotalBytesPerExtension': DEFAULT_CONFIG.maxTotalBytesPerExtension,
      'extCheckup.scan.timeoutMs': DEFAULT_CONFIG.timeoutMs,
      'extCheckup.scan.concurrency': DEFAULT_CONFIG.concurrency,
      'extCheckup.severityThreshold': DEFAULT_CONFIG.severityThreshold,
      'extCheckup.export.directory': DEFAULT_CONFIG.exportDirectory,
    };
    expect(Object.keys(props).sort()).toEqual(Object.keys(expected).sort());
    for (const [key, value] of Object.entries(expected)) {
      expect(props[key]?.default, `Default mismatch for ${key}`).toEqual(value);
    }
  });
});
