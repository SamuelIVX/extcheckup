/**
 * Contract tests for Spec 07: HTML/Markdown/JSON report rendering, CSP & nonce,
 * reversible Markdown escaping, `https:`-only link validation, single-panel
 * reuse, empty vs filtered-empty states, and atomic export.
 */

import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as vscode from 'vscode';
import {
  exportReportHandler,
  LAST_REPORT_KEY,
  showReportHandler,
  writeReportAtomic,
} from '../commands';
import { extensionKey, type InstalledExtension, type ScanReport } from '../types';
import { handleWebviewMessage, resetReportPanelForTests } from '../webview/panel';
import {
  escapeHtml,
  escapeMarkdown,
  REPORT_DISCLAIMER,
  renderReportCounts,
  renderReportHtml,
  renderReportJson,
  renderReportMarkdown,
  safeJsonForScript,
} from './index';

const tempDirs: string[] = [];
function makeTempDir(prefix = 'extcheckup-report-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeReport(overrides: Partial<ScanReport> = {}): ScanReport {
  const id = { publisher: 'acme', name: 'demo', version: '1.0.0' };
  const ext: InstalledExtension = {
    id,
    displayName: 'Demo Extension',
    description: 'Safe-looking demo',
    installDir: '/roots/vscode/acme.demo-1.0.0',
    installationKey: JSON.stringify([extensionKey(id), '/roots/vscode/acme.demo-1.0.0']),
    manifestPath: '/roots/vscode/acme.demo-1.0.0/package.json',
    mainEntry: null,
    manifest: { publisher: id.publisher, name: id.name, version: id.version },
    fork: 'vscode',
    rootPath: '/roots/vscode',
  };

  return {
    generatedAt: '2026-12-22T00:00:00.000Z',
    toolVersion: '0.1.0',
    roots: [
      { path: '/roots/vscode', fork: 'vscode', exists: true, extensionCount: 1 },
      { path: '/roots/cursor', fork: 'cursor', exists: false, extensionCount: 0 },
    ],
    discovered: 1,
    extensions: [
      {
        extension: ext,
        score: 55,
        severity: 'high',
        findings: [
          {
            code: 'THREAT_INTEL_UNKNOWN',
            severity: 'info',
            title: 'Threat intelligence verdict unavailable',
            detail: 'Feed timed out.',
            source: 'threat-intel',
          },
        ],
        reasons: [{ code: 'EVAL', text: 'Uses eval()', contribution: 55 }],
      },
    ],
    summary: { total: 1, critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    activity: {
      filesRead: 3,
      filesSkipped: 1,
      filesSkippedLowerBound: false,
      bytesRead: 1024,
      networkRequests: [],
      filesWritten: [],
      threatIntelRequested: false,
      metadataRequested: false,
    },
    diagnostics: [],
    ...overrides,
  };
}

function makeContext(storedReport?: unknown): vscode.ExtensionContext {
  const state = new Map<string, unknown>();
  if (storedReport !== undefined) {
    state.set(LAST_REPORT_KEY, storedReport);
  }
  return {
    subscriptions: [],
    workspaceState: {
      get: (key: string) => state.get(key),
      update: async (key: string, value: unknown) => {
        state.set(key, value);
      },
      keys: () => [...state.keys()],
    },
  } as unknown as vscode.ExtensionContext;
}

afterEach(() => {
  resetReportPanelForTests();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (!dir) continue;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Spec 07 — escaping & HTML report', () => {
  it('escapesScriptAndImgPayloadsInHtml', () => {
    const base = makeReport();
    const first = base.extensions[0];
    if (!first) throw new Error('Expected extension');
    const report = makeReport({
      extensions: [
        {
          ...first,
          extension: {
            ...first.extension,
            displayName: '</script><script>alert(1)</script>',
            description: '<img src=x onerror=alert(1)>',
          },
        },
      ],
    });
    const html = renderReportHtml(report, { nonce: 'abc123', cspSource: 'vscode-webview://x' });
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('<img src=x onerror=alert(1)>');
    expect(html).toContain(escapeHtml('</script><script>alert(1)</script>'));
    expect(html).toContain(escapeHtml('<img src=x onerror=alert(1)>'));
    expect(safeJsonForScript('</script>&')).toBe('"\\u003c/script\\u003e\\u0026"');
  });

  it('cspMetaHasDefaultSrcNoneStyleNonceAndNoInlineHandlers', () => {
    const html = renderReportHtml(makeReport(), {
      nonce: 'n0nceValue',
      cspSource: 'vscode-webview://test',
    });
    expect(html).toContain("default-src 'none'");
    expect(html).toContain("style-src vscode-webview://test 'nonce-n0nceValue'");
    expect(html).toContain("script-src 'nonce-n0nceValue'");
    expect(html).toContain('img-src vscode-webview://test data:');
    expect(html).toContain('<style nonce="n0nceValue">');
    expect(html).toContain('<script nonce="n0nceValue">');
    expect(html).not.toMatch(/\sonclick=/i);
    expect(html).not.toMatch(/src="https?:/i);
    expect(html).not.toMatch(/href="https?:/i);
    expect(html).toContain(REPORT_DISCLAIMER);
  });

  it('severityRenderedAsTextAndUnknownNotSafe', () => {
    const html = renderReportHtml(makeReport(), { nonce: 'n', cspSource: 'vscode-webview://t' });
    expect(html).toContain('>high<');
    expect(html).toContain('Unknown — feed unavailable');
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain('aria-expanded="false"');
    expect(html).not.toContain('<strong>THREAT_INTEL_UNKNOWN</strong>: clean');
    expect(html).not.toContain('<strong>THREAT_INTEL_UNKNOWN</strong>: safe');
  });

  it('emptyReportDistinguishesDiscoveredZeroVsFilteredEmpty', () => {
    const zero = renderReportHtml(
      makeReport({
        discovered: 0,
        extensions: [],
        summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      }),
      { nonce: 'n', cspSource: 'vscode-webview://t' },
    );
    expect(zero).toContain('No extensions were found in the scanned roots.');

    const filtered = renderReportHtml(
      makeReport({
        discovered: 3,
        extensions: [],
        summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      }),
      { nonce: 'n', cspSource: 'vscode-webview://t' },
    );
    expect(filtered).toContain('No extensions met the severity threshold');
    expect(filtered).toContain('3 extension(s) were discovered.');
    expect(filtered).not.toContain('No extensions were found in the scanned roots.');
  });

  it('activitySectionShowsZeroNetworkLowerBoundAndMissingRoots', () => {
    const report = makeReport({
      activity: {
        filesRead: 5,
        filesSkipped: 10,
        filesSkippedLowerBound: true,
        bytesRead: 2048,
        networkRequests: [],
        filesWritten: [],
        threatIntelRequested: false,
        metadataRequested: false,
      },
    });
    const html = renderReportHtml(report, { nonce: 'n', cspSource: 'vscode-webview://t' });
    const md = renderReportMarkdown(report);
    expect(html).toContain('No network requests were made during this scan.');
    expect(html).toContain('≥ 10');
    expect(html).toContain('not found');
    expect(md).toContain('No network requests were made during this scan.');
    expect(md).toContain('≥ 10 skipped');
    expect(md).toContain('not found');
  });

  it('activitySectionListsFeedRequestsWhenEnabled', () => {
    const report = makeReport({
      activity: {
        filesRead: 1,
        filesSkipped: 0,
        filesSkippedLowerBound: false,
        bytesRead: 10,
        networkRequests: [
          {
            url: 'https://main.vscode-cdn.net/extensions/marketplace.json',
            purpose: 'blocklist',
            ok: true,
            status: 200,
          },
        ],
        filesWritten: ['/cache/threat-cache.json'],
        threatIntelRequested: true,
        metadataRequested: false,
      },
    });
    const html = renderReportHtml(report, { nonce: 'n', cspSource: 'vscode-webview://t' });
    const md = renderReportMarkdown(report);
    expect(html).toContain('marketplace.json');
    expect(md).toContain('blocklist');
    expect(md).toContain('200');
  });
});

describe('Spec 07 — Markdown & JSON export escaping', () => {
  it('markdownExportEscapesImageLinkAndControlCharsReversibly', () => {
    expect(escapeMarkdown('![x](https://host/pixel)')).toBe('\\!\\[x\\]\\(https://host/pixel\\)');
    expect(escapeMarkdown('/tmp/a&amp;b')).toBe('/tmp/a&amp;amp;b');
    expect(escapeMarkdown('/tmp/a&b')).toBe('/tmp/a&amp;b');
    expect(escapeMarkdown('/tmp/a&amp;b')).not.toBe(escapeMarkdown('/tmp/a&b'));

    const nl = escapeMarkdown('/tmp/ext\nstore');
    const sp = escapeMarkdown('/tmp/ext store');
    expect(nl).toBe('/tmp/ext\\nstore');
    expect(nl).not.toBe(sp);
    expect(nl).not.toContain('\n');

    const cr = escapeMarkdown('a\rb\tc\u2028d');
    expect(cr).toBe('a\\rb\\tc\\u2028d');

    const report = makeReport({
      roots: [
        { path: '/tmp/a\n| forged | row |', fork: 'custom', exists: true, extensionCount: 0 },
      ],
    });
    const md = renderReportMarkdown(report);
    expect(md).toContain(REPORT_DISCLAIMER);
    expect(md).toContain('/tmp/a\\n\\| forged \\| row \\|');
  });

  it('jsonExportDeepEqualsReport', () => {
    const report = makeReport({
      diagnostics: [{ level: 'warn', message: 'sample warning', path: '/tmp/x' }],
    });
    expect(JSON.parse(renderReportJson(report))).toEqual(report);
  });
});

describe('Spec 07 — panel lifecycle & commands', () => {
  it('rejectsNonHttpsReferenceUrl', async () => {
    const openSpy = vi.mocked(vscode.env.openExternal);
    openSpy.mockClear();
    expect(
      await handleWebviewMessage(
        { type: 'openExternal', url: 'javascript:alert(1)' },
        async () => {},
      ),
    ).toBe(false);
    expect(
      await handleWebviewMessage(
        { type: 'openExternal', url: 'http://example.com' },
        async () => {},
      ),
    ).toBe(false);
    expect(
      await handleWebviewMessage({ type: 'openExternal', url: 'data:text/html,x' }, async () => {}),
    ).toBe(false);
    expect(openSpy).not.toHaveBeenCalled();

    expect(
      await handleWebviewMessage(
        { type: 'openExternal', url: '  https://example.com/advisory  ' },
        async () => {},
      ),
    ).toBe(true);
    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(vscode.Uri.parse).toHaveBeenCalledWith('https://example.com/advisory');
  });

  it('showReportWithoutStoredReportAndInvalidReport', async () => {
    const createSpy = vi.mocked(vscode.window.createWebviewPanel);
    createSpy.mockClear();

    await showReportHandler(makeContext(undefined));
    expect(createSpy).not.toHaveBeenCalled();
    expect(vscode.window.showInformationMessage).toHaveBeenCalled();

    await showReportHandler(makeContext({ broken: true }));
    expect(createSpy).not.toHaveBeenCalled();
    expect(vscode.window.showWarningMessage).toHaveBeenCalled();

    // Missing nested activity fields must also be rejected cleanly.
    await showReportHandler(
      makeContext({
        generatedAt: '2026-12-22T00:00:00.000Z',
        toolVersion: '0.1.0',
        discovered: 0,
        roots: [],
        extensions: [],
        summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        activity: {},
        diagnostics: [],
      }),
    );
    // Malformed nested extension fields must also be rejected cleanly.
    await showReportHandler(
      makeContext({
        ...makeReport(),
        extensions: [
          { extension: { id: {} }, score: 0, severity: 'info', findings: [], reasons: [] },
        ],
      }),
    );
    expect(createSpy).not.toHaveBeenCalled();
  });

  it('showReportReusesSinglePanel', async () => {
    const createSpy = vi.mocked(vscode.window.createWebviewPanel);
    createSpy.mockClear();

    const ctx = makeContext(makeReport());
    await showReportHandler(ctx);
    await showReportHandler(ctx);
    expect(createSpy).toHaveBeenCalledTimes(1);
  });

  it('limits counts to reported extensions and omits raw strings', () => {
    const source = makeReport();
    const risk = source.extensions[0];
    if (!risk) throw new Error('Expected a reported extension');
    const report = makeReport({
      discovered: 2,
      extensions: [{ ...risk, coverage: { status: 'partial', reason: '/secret/path' } }],
      coverage: {
        status: 'partial',
        complete: 1,
        partial: 1,
        failed: 0,
        notStarted: 0,
        timedOut: 0,
      },
      inventoryFailures: [],
    });
    expect(JSON.parse(renderReportCounts(report))).toEqual({
      reportedExtensions: 1,
      reportedSeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0, unknown: 0 },
      reportedCoverage: { complete: 0, partial: 1, failed: 0, 'not-started': 0, unknown: 0 },
      inventoryFailures: 0,
      unindexedCandidates: null,
    });
    const malformed = JSON.parse(JSON.stringify(source));
    malformed.extensions[0].severity = '__proto__';
    const counts = JSON.parse(renderReportCounts(malformed));
    expect(counts.reportedSeverity.unknown).toBe(1);
    expect(counts.reportedCoverage.unknown).toBe(1);
  });

  it('exportWritesMarkdownAndJsonAndLeavesNoPartialFile', async () => {
    const dir = makeTempDir();
    const report = makeReport();
    const ctx = makeContext(report);
    vi.mocked(vscode.workspace.getConfiguration).mockReturnValue({
      get: (key: string) => (key === 'export.directory' ? dir : undefined),
    } as unknown as vscode.WorkspaceConfiguration);

    vi.mocked(vscode.window.showQuickPick).mockResolvedValueOnce('JSON' as never);
    await exportReportHandler(ctx);
    const jsonFile = readdirSync(dir).find((f) => f.endsWith('.json'));
    expect(jsonFile).toBeDefined();
    expect(JSON.parse(readFileSync(join(dir, jsonFile ?? ''), 'utf8'))).toEqual(report);

    vi.mocked(vscode.window.showQuickPick).mockResolvedValueOnce('Markdown' as never);
    await exportReportHandler(ctx);
    const mdFile = readdirSync(dir).find((f) => f.endsWith('.md'));
    expect(mdFile).toBeDefined();
    expect(readFileSync(join(dir, mdFile ?? ''), 'utf8')).toContain(REPORT_DISCLAIMER);

    vi.mocked(vscode.window.showQuickPick).mockResolvedValueOnce('Counts only (JSON)' as never);
    await exportReportHandler(ctx);
    const countsFile = readdirSync(dir).find((f) => f.startsWith('extcheckup-counts-'));
    expect(readFileSync(join(dir, countsFile ?? ''), 'utf8')).toBe(renderReportCounts(report));

    // Passing a regular file path as targetDir must throw without creating a .tmp file.
    const notADir = join(dir, 'blocker');
    writeFileSync(notADir, 'x', 'utf8');
    expect(() => writeReportAtomic(notADir, 'out.json', '{}')).toThrow();
    expect(readdirSync(dir).filter((f) => f.endsWith('.tmp'))).toEqual([]);
  });
});
