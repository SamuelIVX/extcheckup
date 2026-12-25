/**
 * Unit tests for report diffing, assessment filter chips, and diff rendering.
 */

import { describe, expect, it } from 'vitest';
import { type ExtensionRisk, extensionKey, type FindingCode, type ScanReport } from '../types';
import { diffReports } from './diff';
import { matchesCardFilter, renderReportHtml } from './html';
import { renderReportMarkdown } from './markdown';

function makeRisk(
  publisher: string,
  name: string,
  version: string,
  score: number,
  severity: ExtensionRisk['severity'],
  codes: readonly FindingCode[],
  assessment: ExtensionRisk['assessment'] = 'low-risk',
): ExtensionRisk {
  const id = { publisher, name, version };
  return {
    extension: {
      id,
      displayName: `${publisher}.${name}`,
      description: '',
      installDir: `/roots/vscode/${publisher}.${name}-${version}`,
      installationKey: JSON.stringify([
        extensionKey(id),
        `/roots/vscode/${publisher}.${name}-${version}`,
      ]),
      manifestPath: `/roots/vscode/${publisher}.${name}-${version}/package.json`,
      mainEntry: null,
      manifest: { publisher, name, version },
      fork: 'vscode',
      rootPath: '/roots/vscode',
    },
    score,
    severity,
    assessment,
    capabilityLevel: 'low',
    findings: codes.map((code) => ({
      code,
      severity: 'medium',
      title: code,
      detail: `detail ${code}`,
      source: 'code',
    })),
    reasons: [],
  };
}

function makeReport(generatedAt: string, extensions: readonly ExtensionRisk[]): ScanReport {
  return {
    schemaVersion: 1,
    generatedAt,
    toolVersion: '0.3.0',
    roots: [],
    discovered: extensions.length,
    extensions,
    summary: {
      total: extensions.length,
      critical: extensions.filter((e) => e.severity === 'critical').length,
      high: extensions.filter((e) => e.severity === 'high').length,
      medium: extensions.filter((e) => e.severity === 'medium').length,
      low: extensions.filter((e) => e.severity === 'low').length,
      info: extensions.filter((e) => e.severity === 'info').length,
    },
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
  };
}

describe('diffReports & assessment filter UI', () => {
  it('detectsAddedRemovedAndUpdatedExtensionsWithNewCodes', () => {
    const prev = makeReport('2026-12-23T00:00:00.000Z', [
      makeRisk('pub', 'unchanged', '1.0.0', 0, 'info', []),
      makeRisk('pub', 'updated', '1.0.0', 10, 'low', ['FS_WRITE'], 'moderate-privilege'),
      makeRisk('pub', 'removed', '2.0.0', 0, 'info', []),
    ]);
    const curr = makeReport('2026-12-24T00:00:00.000Z', [
      makeRisk('pub', 'unchanged', '1.0.0', 0, 'info', []),
      makeRisk(
        'pub',
        'updated',
        '1.0.1',
        65,
        'high',
        ['FS_WRITE', 'CHILD_PROCESS', 'NETWORK_REQUEST'],
        'suspicious',
      ),
      makeRisk('pub', 'added', '0.1.0', 54, 'medium', ['CHILD_PROCESS'], 'high-privilege'),
    ]);

    const diff = diffReports(prev, curr);
    expect(diff.added.map((e) => e.id)).toEqual(['pub.added']);
    expect(diff.removed).toEqual(['pub.removed@2.0.0 (vscode)']);
    expect(diff.changed).toHaveLength(1);
    expect(diff.changed[0]?.previousVersion).toBe('1.0.0');
    expect(diff.changed[0]?.version).toBe('1.0.1');
    expect(diff.changed[0]?.newFindingCodes).toEqual(['CHILD_PROCESS', 'NETWORK_REQUEST']);

    const withDiff: ScanReport = { ...curr, diff };
    const html = renderReportHtml(withDiff, { nonce: 'n1', cspSource: "'self'" });
    expect(html).toContain('Changes since last scan (3)');
    expect(html).toContain('data-filter-assessment="flagged"');
    expect(html).toContain('suspicious / malicious (1)');
    expect(html).toContain('high privilege (1)');
    expect(html).toContain('moderate-privilege → suspicious');
    expect(html).toContain('data-assessment="suspicious"');

    const md = renderReportMarkdown(withDiff);
    expect(md).toContain('## Changes since last scan');
    expect(md).toContain('[updated]');
    expect(md).toContain('moderate\\-privilege → suspicious');
    expect(md).toContain('CHILD\\_PROCESS');
    expect(md).toContain('[newly reported]');
    expect(md).toContain('[no longer reported]');
  });

  it('matchesCardFilterHandlesAssessmentChipsAndSearch', () => {
    expect(matchesCardFilter('critical', 'malicious', 'foo', '', 'flagged', '')).toBe(true);
    expect(matchesCardFilter('high', 'suspicious', 'foo', '', 'flagged', '')).toBe(true);
    expect(matchesCardFilter('medium', 'high-privilege', 'foo', '', 'flagged', '')).toBe(false);
    expect(
      matchesCardFilter('medium', 'high-privilege', 'foo bar', '', 'high-privilege', 'bar'),
    ).toBe(true);
    expect(matchesCardFilter('low', 'low-risk', 'foo', 'low', '', '')).toBe(true);
    expect(matchesCardFilter('low', 'low-risk', 'foo', 'all', '', 'nope')).toBe(false);
  });

  it('preservesSeparateCustomRootsAndTracksRemovedFindingCodes', () => {
    const baseA = makeRisk('pub', 'dup', '1.0.0', 0, 'info', []);
    const baseB: ExtensionRisk = {
      ...makeRisk('pub', 'dup', '1.0.0', 0, 'info', ['THREAT_INTEL_UNKNOWN']),
      extension: {
        ...baseA.extension,
        fork: 'custom',
        rootPath: '/roots/custom-2',
        installDir: '/roots/custom-2/pub.dup-1.0.0',
        installationKey: JSON.stringify([
          extensionKey(baseA.extension.id),
          '/roots/custom-2/pub.dup-1.0.0',
        ]),
      },
    };
    const rootA: ExtensionRisk = {
      ...baseA,
      extension: {
        ...baseA.extension,
        fork: 'custom',
        rootPath: '/roots/custom-1',
        installDir: '/roots/custom-1/pub.dup-1.0.0',
        installationKey: JSON.stringify([
          extensionKey(baseA.extension.id),
          '/roots/custom-1/pub.dup-1.0.0',
        ]),
      },
    };
    const rootBCleared: ExtensionRisk = { ...baseB, findings: [] };

    const prev = makeReport('2026-12-23T00:00:00.000Z', [rootA, baseB]);
    const curr = makeReport('2026-12-24T00:00:00.000Z', [rootA, rootBCleared]);
    const diff = diffReports(prev, curr);

    expect(diff.changed).toHaveLength(1);
    expect(diff.changed[0]?.removedFindingCodes).toEqual(['THREAT_INTEL_UNKNOWN']);
  });

  it('skipsAssessmentDeltaWhenPreviousReportLacksAssessment', () => {
    const legacyRisk: ExtensionRisk = {
      ...makeRisk('pub', 'legacy', '1.0.0', 0, 'info', []),
      assessment: undefined,
    };
    const freshRisk = makeRisk('pub', 'legacy', '1.0.0', 0, 'info', [], 'low-risk');
    const diff = diffReports(
      makeReport('2026-12-23T00:00:00.000Z', [legacyRisk]),
      makeReport('2026-12-24T00:00:00.000Z', [freshRisk]),
    );
    expect(diff.changed).toEqual([]);
  });

  it('reportsNoChangesWhenIdentical', () => {
    const base = makeReport('2026-12-24T00:00:00.000Z', [
      makeRisk('pub', 'same', '1.0.0', 0, 'info', []),
    ]);
    const diff = diffReports(base, base);
    expect(diff.added).toEqual([]);
    expect(diff.removed).toEqual([]);
    expect(diff.changed).toEqual([]);
  });
});
