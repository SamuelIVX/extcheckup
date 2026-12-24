/**
 * Contract tests for Spec 06: deterministic scoring rubric, escalation floors,
 * reason attribution, `finalizeScan`, `runScan`, enrichment deadline handling,
 * sorting, threshold filtering, and `scanHandler` secret hygiene.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type * as vscode from 'vscode';
import { scanHandler } from '../commands';
import { DEFAULT_CONFIG } from '../config';
import { finalizeScan, runScan } from '../scan';
import type { EnrichOptions } from '../threat';
import { extensionKey, type Finding, type FindingCode, type InstalledExtension } from '../types';
import { scoreExtension, severityFromScore } from './index';

const tempDirs: string[] = [];
function makeTempDir(prefix = 'extcheckup-score-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeExt(
  publisher: string,
  name: string,
  version = '1.0.0',
  rootPath = '/roots/vscode',
): InstalledExtension {
  const id = { publisher: publisher.toLowerCase(), name: name.toLowerCase(), version };
  const installDir = `${rootPath}/${id.publisher}.${id.name}-${version}`;
  return {
    id,
    displayName: name,
    description: '',
    installDir,
    installationKey: JSON.stringify([extensionKey(id), installDir]),
    manifestPath: `${installDir}/package.json`,
    mainEntry: null,
    manifest: {
      publisher: id.publisher,
      name: id.name,
      version,
      engines: { vscode: '^1.85.0' },
      repository: { url: 'https://github.com/example/ext' },
    },
    fork: 'custom',
    rootPath,
  };
}

function finding(code: FindingCode): Finding {
  return {
    code,
    severity: 'medium',
    title: code,
    detail: code,
    source: 'code',
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (!dir) continue;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Spec 06 — scoreExtension', () => {
  it('scoreThresholdBoundaries', () => {
    expect(severityFromScore(0)).toBe('info');
    expect(severityFromScore(9)).toBe('info');
    expect(severityFromScore(10)).toBe('low');
    expect(severityFromScore(29)).toBe('low');
    expect(severityFromScore(30)).toBe('medium');
    expect(severityFromScore(54)).toBe('medium');
    expect(severityFromScore(55)).toBe('high');
    expect(severityFromScore(79)).toBe('high');
    expect(severityFromScore(80)).toBe('critical');
    expect(severityFromScore(100)).toBe('critical');
  });

  it('knownMaliciousForcesCritical100', () => {
    const ext = makeExt('acme', 'bad');
    const only = scoreExtension(ext, [finding('KNOWN_MALICIOUS')]);
    expect(only.score).toBe(100);
    expect(only.severity).toBe('critical');

    const withMore = scoreExtension(ext, [finding('KNOWN_MALICIOUS'), finding('EVAL')]);
    expect(withMore.score).toBe(100);
    expect(withMore.severity).toBe('critical');
  });

  it('sumClampsAt100AndKeepsAllReasons', () => {
    const ext = makeExt('acme', 'heavy');
    const risk = scoreExtension(ext, [
      finding('READS_SENSITIVE_PATH'), // 30
      finding('CHILD_PROCESS'), // 25
      finding('WASM_INSTANTIATE'), // 20
      finding('CRYPTO_DECRYPT'), // 20
      finding('EVAL'), // 18
    ]);
    expect(risk.score).toBe(100);
    expect(risk.severity).toBe('critical');
    expect(risk.reasons.length).toBeGreaterThanOrEqual(5);
    const totalContrib = risk.reasons.reduce((sum, r) => sum + r.contribution, 0);
    expect(totalContrib).toBe(113);
    expect(Math.min(100, totalContrib)).toBe(risk.score);
  });

  it('comboEscalatesAndAddsDeltaReason', () => {
    const ext = makeExt('acme', 'exfil');
    // READS_SENSITIVE_PATH (30) + NETWORK_REQUEST (8) + MISSING_REPOSITORY (4) = 42 -> escalated to 55 (+13).
    const risk = scoreExtension(ext, [
      finding('READS_SENSITIVE_PATH'),
      finding('NETWORK_REQUEST'),
      finding('MISSING_REPOSITORY'),
    ]);
    expect(risk.score).toBe(55);
    expect(risk.severity).toBe('high');
    expect(risk.assessment).toBe('suspicious');
    const sum = risk.reasons.reduce((acc, r) => acc + r.contribution, 0);
    expect(sum).toBe(55);
    expect(risk.reasons.some((r) => r.contribution === 13 && r.text.includes('Escalated'))).toBe(
      true,
    );

    // Already above floor -> escalation reason contributes 0.
    const above = scoreExtension(ext, [
      finding('READS_SENSITIVE_PATH'), // 30
      finding('NETWORK_REQUEST'), // 8
      finding('CHILD_PROCESS'), // 25
      finding('MISSING_REPOSITORY'), // 4 => raw 67 >= 55
    ]);
    expect(above.score).toBe(67);
    expect(above.reasons.some((r) => r.contribution === 0 && r.text.includes('Escalated'))).toBe(
      true,
    );
  });

  it('invisibleUnicodeEscalatesToHigh', () => {
    const ext = makeExt('acme', 'zw');
    const risk = scoreExtension(ext, [finding('INVISIBLE_UNICODE')]);
    expect(risk.score).toBe(55);
    expect(risk.severity).toBe('high');
    expect(risk.reasons.reduce((s, r) => s + r.contribution, 0)).toBe(55);
    expect(risk.reasons.some((r) => r.contribution === 15)).toBe(true);
  });

  it('glassWormSyntheticComboHitsCritical90', () => {
    const ext = makeExt('acme', 'gw');
    const risk = scoreExtension(ext, [
      finding('INVISIBLE_UNICODE'), // 40
      finding('EVAL'), // 18
      finding('BASE64_BLOB'), // 12
      finding('CRYPTO_DECRYPT'), // 20 => 90 -> critical
    ]);
    expect(risk.score).toBe(90);
    expect(risk.severity).toBe('critical');
  });

  it('emptyFindingsIsInfoZeroAndUnknownCodeWeighsZero', () => {
    const ext = makeExt('acme', 'clean');
    expect(scoreExtension(ext, [])).toEqual({
      extension: ext,
      score: 0,
      severity: 'info',
      assessment: 'low-risk',
      capabilityLevel: 'low',
      findings: [],
      reasons: [],
    });

    const unknown = scoreExtension(ext, [finding('FUTURE_UNKNOWN_CODE' as FindingCode)]);
    expect(unknown.score).toBe(0);
    expect(unknown.severity).toBe('info');
    expect(unknown.reasons).toHaveLength(1);
    expect(unknown.reasons[0]?.contribution).toBe(0);
  });

  it('duplicateCodeCountedOnce', () => {
    const ext = makeExt('acme', 'dup');
    const risk = scoreExtension(ext, [finding('EVAL'), finding('EVAL')]);
    expect(risk.score).toBe(18);
    expect(risk.reasons).toHaveLength(1);
  });
});

describe('Spec 06 — finalizeScan & runScan', () => {
  it('emptyRootYieldsValidReport', async () => {
    const emptyHome = makeTempDir();
    const report = await runScan({
      config: DEFAULT_CONFIG,
      homeDir: emptyHome,
      env: {},
      toolVersion: 'test',
      now: () => new Date('2026-12-22T00:00:00.000Z'),
    });

    expect(report.discovered).toBe(0);
    expect(report.extensions).toEqual([]);
    expect(report.summary).toEqual({ total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 });
    expect(report.activity.networkRequests).toEqual([]);
    expect(report.activity.filesWritten).toEqual([]);
    expect(report.generatedAt).toBe('2026-12-22T00:00:00.000Z');
  });

  it('tiedExtensionsSortByExtensionKeyThenInstallationKey', () => {
    const extA = makeExt('a', 'ext', '1.0.0', '/roots/r1');
    const extADash = makeExt('a-', 'ext', '1.0.0', '/roots/r1');
    const extADup = makeExt('a', 'ext', '1.0.0', '/roots/r2');

    const report = finalizeScan({
      config: DEFAULT_CONFIG,
      toolVersion: 'test',
      generatedAt: '2026-12-22T00:00:00.000Z',
      roots: [],
      extensions: [extADash, extADup, extA],
      manifestFindings: new Map(),
      graphFindings: new Map(),
      codeResults: new Map(),
      intelFindings: new Map(),
      enrich: { requests: [], diagnostics: [] },
      threatIntelRequested: false,
      metadataRequested: false,
      diagnostics: [],
    });

    expect(report.extensions.map((r) => [r.extension.id.publisher, r.extension.rootPath])).toEqual([
      ['a', '/roots/r1'],
      ['a', '/roots/r2'],
      ['a-', '/roots/r1'],
    ]);
  });

  it('runScanFiltersBySeverityThresholdAndTracksActivity', async () => {
    const home = makeTempDir();
    const root = makeTempDir();
    const badDir = join(root, 'pub.bad-1.0.0');
    const cleanDir = join(root, 'pub.clean-1.0.0');
    mkdirSync(badDir, { recursive: true });
    mkdirSync(cleanDir, { recursive: true });
    writeFileSync(
      join(badDir, 'package.json'),
      JSON.stringify({
        publisher: 'pub',
        name: 'bad',
        version: '1.0.0',
        engines: { vscode: '^1.85.0' },
        repository: { url: 'https://example.com/bad' },
      }),
      'utf8',
    );
    writeFileSync(join(badDir, 'index.js'), 'const u = "\u{E0001}"; eval("x");', 'utf8');
    writeFileSync(
      join(cleanDir, 'package.json'),
      JSON.stringify({
        publisher: 'pub',
        name: 'clean',
        version: '1.0.0',
        engines: { vscode: '^1.85.0' },
        repository: { url: 'https://example.com/clean' },
      }),
      'utf8',
    );
    writeFileSync(join(cleanDir, 'index.js'), 'export const ok = true;', 'utf8');

    const progress: [number, number][] = [];
    const report = await runScan({
      config: { ...DEFAULT_CONFIG, severityThreshold: 'high' },
      homeDir: home,
      env: {},
      extraRoots: [{ path: root, fork: 'custom' }],
      toolVersion: 'test',
      now: () => new Date(Number.NaN), // Invalid date must not throw.
      onProgress: (done, total) => progress.push([done, total]),
    });

    expect(report.discovered).toBe(2);
    expect(report.extensions).toHaveLength(1);
    expect(report.extensions[0]?.extension.id.name).toBe('bad');
    expect(report.summary.total).toBe(1);
    expect(report.summary.high).toBe(1);
    expect(report.activity.filesRead).toBe(2);
    expect(report.activity.networkRequests).toEqual([]);
    expect(report.generatedAt).toBe('1970-01-01T00:00:00.000Z');
    expect(progress).toEqual([
      [1, 2],
      [2, 2],
    ]);
  });

  it('activityListsCacheCommittedByCaller', () => {
    const ext = makeExt('pub', 'one');
    const report = finalizeScan({
      config: DEFAULT_CONFIG,
      toolVersion: 'test',
      generatedAt: '2026-12-22T00:00:00.000Z',
      roots: [],
      extensions: [ext],
      manifestFindings: new Map(),
      graphFindings: new Map(),
      codeResults: new Map(),
      intelFindings: new Map(),
      enrich: { requests: [], diagnostics: [] },
      cachePath: '/cache/threat-cache.json',
      threatIntelRequested: true,
      metadataRequested: false,
      diagnostics: [],
    });
    expect(report.activity.filesWritten).toEqual(['/cache/threat-cache.json']);
  });

  it('disabledIntelNeverCreatesCacheKeyInScanHandler', async () => {
    const runnerMod = await import('../scanRunner');
    const runScanSpy = vi.spyOn(runnerMod, 'runScanInWorker').mockResolvedValueOnce({
      generatedAt: '2026-12-22T00:00:00.000Z',
      toolVersion: 'test',
      roots: [],
      discovered: 0,
      extensions: [],
      summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      activity: {
        filesRead: 0,
        filesSkipped: 0,
        filesSkippedLowerBound: false,
        bytesRead: 0,
        networkRequests: [],
        filesWritten: [],
        threatIntelRequested: false,
        metadataRequested: false,
      },
      diagnostics: [],
    });

    const secretGet = vi.fn(async () => undefined);
    const secretStore = vi.fn(async () => undefined);
    const stateUpdate = vi.fn(async () => undefined);

    const ctx = {
      subscriptions: [],
      globalStorageUri: { fsPath: makeTempDir() },
      workspaceState: {
        get: () => undefined,
        update: stateUpdate,
        keys: () => [],
      },
      secrets: {
        get: secretGet,
        store: secretStore,
        delete: vi.fn(async () => undefined),
      },
    } as unknown as vscode.ExtensionContext;

    try {
      await scanHandler(ctx);
      expect(secretGet).not.toHaveBeenCalled();
      expect(secretStore).not.toHaveBeenCalled();
      expect(runScanSpy).toHaveBeenCalledTimes(1);
      expect(runScanSpy.mock.calls[0]?.[0]?.options.threatIntel).toBeUndefined();
      expect(stateUpdate).toHaveBeenCalledTimes(1);
    } finally {
      runScanSpy.mockRestore();
    }
  });

  it('throwingThreatIntelYieldsUnknownAndStillScores', async () => {
    const threatMod = await import('../threat');
    const spy = vi
      .spyOn(threatMod, 'enrichExtensions')
      .mockImplementationOnce(async (_exts, _adapters, _meta, _opts: EnrichOptions) => {
        throw new Error('unexpected boom');
      });

    const home = makeTempDir();
    const root = makeTempDir();
    const dir = join(root, 'pub.one-1.0.0');
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({
        publisher: 'pub',
        name: 'one',
        version: '1.0.0',
        engines: { vscode: '^1.85.0' },
        repository: { url: 'https://example.com/one' },
      }),
      'utf8',
    );

    try {
      const report = await runScan({
        config: { ...DEFAULT_CONFIG, threatIntelEnabled: true },
        homeDir: home,
        env: {},
        extraRoots: [{ path: root, fork: 'custom' }],
        threatIntel: {
          adapters: [],
          metadataAdapter: null,
          cacheDir: makeTempDir(),
          cacheKey: Buffer.alloc(32, 1),
        },
        toolVersion: 'test',
      });
      expect(report.diagnostics.some((d) => d.level === 'error')).toBe(true);
      expect(report.extensions[0]?.findings.some((f) => f.code === 'THREAT_INTEL_UNKNOWN')).toBe(
        true,
      );
    } finally {
      spy.mockRestore();
    }
  });

  it('secretAccessFailureDegradesToLocalScanWithDiagnostic', async () => {
    const vscodeMod = await import('vscode');
    const getConfigSpy = vi.mocked(vscodeMod.workspace.getConfiguration).mockReturnValue({
      get: (key: string) => {
        if (key === 'threatIntel.enabled') return true;
        if (key === 'scan.timeoutMs') return -5;
        return undefined;
      },
    } as unknown as vscode.WorkspaceConfiguration);

    const runnerMod = await import('../scanRunner');
    const runScanSpy = vi.spyOn(runnerMod, 'runScanInWorker').mockResolvedValueOnce({
      generatedAt: '2026-12-22T00:00:00.000Z',
      toolVersion: 'test',
      roots: [],
      discovered: 0,
      extensions: [],
      summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      activity: {
        filesRead: 0,
        filesSkipped: 0,
        filesSkippedLowerBound: false,
        bytesRead: 0,
        networkRequests: [],
        filesWritten: [],
        threatIntelRequested: false,
        metadataRequested: false,
      },
      diagnostics: [],
    });

    const saved: { report?: unknown } = {};
    const ctx = {
      subscriptions: [],
      globalStorageUri: { fsPath: makeTempDir() },
      workspaceState: {
        get: () => undefined,
        update: async (_key: string, value: unknown) => {
          saved.report = value;
        },
        keys: () => [],
      },
      secrets: {
        get: vi.fn(async () => {
          throw new Error('keychain locked');
        }),
        store: vi.fn(async () => undefined),
        delete: vi.fn(async () => undefined),
      },
    } as unknown as vscode.ExtensionContext;

    try {
      await scanHandler(ctx);
      expect(runScanSpy).toHaveBeenCalledTimes(1);
      expect(runScanSpy.mock.calls[0]?.[0]?.options.threatIntel).toBeUndefined();
      const diagnostics = (saved.report as { diagnostics: { message: string }[] }).diagnostics;
      expect(diagnostics.some((d) => d.message.includes('extCheckup.scan.timeoutMs'))).toBe(true);
      expect(diagnostics.some((d) => d.message.includes('keychain locked'))).toBe(true);
    } finally {
      runScanSpy.mockRestore();
      getConfigSpy.mockReturnValue({
        get: () => undefined,
      } as unknown as vscode.WorkspaceConfiguration);
    }
  });

  it('coverageModelSurfacesUnscannedAndPartialExtensionsDespiteThreshold', async () => {
    const { renderReportHtml, renderReportMarkdown } = await import('../report');
    const unscanned = makeExt('pub', 'unscanned', '1.0.0');
    const partial = makeExt('pub', 'partial', '1.0.0');

    const report = finalizeScan({
      config: { ...DEFAULT_CONFIG, severityThreshold: 'critical' },
      toolVersion: 'test',
      generatedAt: '2026-12-22T00:00:00.000Z',
      roots: [],
      extensions: [unscanned, partial],
      manifestFindings: new Map(),
      graphFindings: new Map(),
      codeResults: new Map([
        [
          partial.installationKey,
          {
            findings: [],
            diagnostics: [],
            stats: {
              filesRead: 1,
              filesSkipped: 0,
              filesSkippedLowerBound: false,
              bytesRead: 10,
              truncated: true,
              timedOut: true,
            },
          },
        ],
      ]),
      intelFindings: new Map([
        [
          extensionKey(partial.id),
          [
            {
              code: 'THREAT_INTEL_UNKNOWN',
              severity: 'info',
              title: 'Unknown',
              detail: 'Unavailable',
              source: 'threat-intel',
            },
          ],
        ],
      ]),
      enrich: { requests: [], diagnostics: [] },
      threatIntelRequested: true,
      metadataRequested: false,
      diagnostics: [],
    });

    expect(report.coverage).toEqual({
      status: 'partial',
      complete: 0,
      partial: 1,
      failed: 0,
      notStarted: 1,
      timedOut: 1,
    });
    expect(report.extensions).toHaveLength(2);
    expect(
      report.extensions.find((e) => e.extension.id.name === 'unscanned')?.coverage?.status,
    ).toBe('not-started');
    expect(report.extensions.find((e) => e.extension.id.name === 'partial')?.coverage?.status).toBe(
      'partial',
    );

    const md = renderReportMarkdown(report);
    expect(md).toContain('**Audit status: PARTIAL**');
    expect(md).toContain('[NOT-STARTED]');
    expect(md).toContain('[INTEL UNKNOWN]');

    const html = renderReportHtml(report, { nonce: 'abc', cspSource: 'vscode-webview://test' });
    expect(html).toContain('Audit status: PARTIAL');
    expect(html).toContain('<span class="badge sev-medium">not-started</span>');
    expect(html).toContain('intel: unknown');
  });

  it('coverageMarksUnreadableRootAndIoFailureAsIncomplete', () => {
    const ext = makeExt('pub', 'iofail', '1.0.0');
    const report = finalizeScan({
      config: DEFAULT_CONFIG,
      toolVersion: 'test',
      generatedAt: '2026-12-22T00:00:00.000Z',
      roots: [],
      extensions: [ext],
      manifestFindings: new Map(),
      graphFindings: new Map(),
      codeResults: new Map([
        [
          ext.installationKey,
          {
            findings: [],
            diagnostics: [
              { level: 'warn', message: 'Skipping unreadable file during scan: EACCES' },
            ],
            stats: {
              filesRead: 0,
              filesSkipped: 0,
              filesSkippedLowerBound: false,
              bytesRead: 0,
              truncated: false,
              timedOut: false,
            },
          },
        ],
      ]),
      intelFindings: new Map(),
      enrich: { requests: [], diagnostics: [] },
      threatIntelRequested: false,
      metadataRequested: false,
      diagnostics: [{ level: 'warn', message: 'Could not read extensions root: EACCES' }],
    });
    expect(report.coverage?.status).toBe('partial');
    expect(report.extensions[0]?.coverage?.status).toBe('partial');

    const emptyFailedRoot = finalizeScan({
      config: DEFAULT_CONFIG,
      toolVersion: 'test',
      generatedAt: '2026-12-22T00:00:00.000Z',
      roots: [],
      extensions: [],
      manifestFindings: new Map(),
      graphFindings: new Map(),
      codeResults: new Map(),
      intelFindings: new Map(),
      enrich: { requests: [], diagnostics: [] },
      threatIntelRequested: false,
      metadataRequested: false,
      diagnostics: [{ level: 'warn', message: 'Could not read extensions root: EACCES' }],
    });
    expect(emptyFailedRoot.coverage?.status).toBe('partial');
  });
});
