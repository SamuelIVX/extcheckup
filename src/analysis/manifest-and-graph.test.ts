/**
 * Contract tests for Spec 03: pure manifest rules, root-scoped dependency
 * graph construction, bounded delivery-path enumeration, and Johnson's
 * bounded simple-cycle enumeration.
 */

import { describe, expect, it } from 'vitest';
import {
  type EditorFork,
  type ExtensionManifest,
  extensionKey,
  type InstalledExtension,
} from '../types';
import { analyzeGraph, buildDependencyGraph, MAX_CYCLES } from './graph';
import { analyzeManifest } from './manifest';

function makeExt(
  publisher: string,
  name: string,
  version: string,
  overrides: {
    readonly manifest?: Partial<ExtensionManifest>;
    readonly rootPath?: string;
    readonly fork?: EditorFork;
    readonly mainEntry?: string | null;
  } = {},
): InstalledExtension {
  const rootPath = overrides.rootPath ?? '/roots/vscode';
  const id = { publisher: publisher.toLowerCase(), name: name.toLowerCase(), version };
  const installDir = `${rootPath}/${id.publisher}.${id.name}-${version}`;
  const manifest: ExtensionManifest = {
    publisher: id.publisher,
    name: id.name,
    version,
    engines: { vscode: '^1.85.0' },
    repository: { url: 'https://github.com/example/ext' },
    ...overrides.manifest,
  };
  return {
    id,
    displayName: manifest.displayName ?? id.name,
    description: manifest.description ?? '',
    installDir,
    installationKey: JSON.stringify([extensionKey(id), installDir]),
    manifestPath: `${installDir}/package.json`,
    mainEntry: overrides.mainEntry === undefined ? null : overrides.mainEntry,
    manifest,
    fork: overrides.fork ?? 'vscode',
    rootPath,
  };
}

function codesAndSeverities(ext: InstalledExtension): [string, string][] {
  return analyzeManifest(ext).map((f) => [f.code, f.severity]);
}

describe('Spec 03 — analyzeManifest', () => {
  it('manifestFlagsBroadActivation', () => {
    const ext = makeExt('pub', 'broad', '1.0.0', {
      manifest: { activationEvents: ['*', 'onStartupFinished'] },
    });
    expect(codesAndSeverities(ext)).toEqual([['ACTIVATION_BROAD', 'medium']]);
  });

  it('manifestFlagsStartupActivationWhenNotBroad', () => {
    const ext = makeExt('pub', 'startup', '1.0.0', {
      manifest: { activationEvents: ['onStartupFinished'] },
    });
    expect(codesAndSeverities(ext)).toEqual([['ACTIVATION_STARTUP', 'low']]);

    const clean = makeExt('pub', 'clean', '1.0.0');
    expect(codesAndSeverities(clean)).toEqual([]);
  });

  it('manifestFlagsPackAndDependencies', () => {
    const ext = makeExt('pub', 'pack', '1.0.0', {
      manifest: {
        extensionPack: ['other.a'],
        extensionDependencies: ['other.b'],
      },
    });
    expect(codesAndSeverities(ext)).toEqual([
      ['HAS_EXTENSION_DEPENDENCIES', 'medium'],
      ['HAS_EXTENSION_PACK', 'medium'],
    ]);
  });

  it('manifestFlagsMissingRepository', () => {
    const noRepo = makeExt('pub', 'norepo', '1.0.0', { manifest: { repository: undefined } });
    expect(codesAndSeverities(noRepo)).toEqual([['MISSING_REPOSITORY', 'low']]);

    const emptyObj = makeExt('pub', 'emptyobj', '1.0.0', { manifest: { repository: {} } });
    expect(codesAndSeverities(emptyObj)).toEqual([['MISSING_REPOSITORY', 'low']]);

    const strRepo = makeExt('pub', 'strrepo', '1.0.0', {
      manifest: { repository: 'https://github.com/example/ext' },
    });
    expect(codesAndSeverities(strRepo)).toEqual([]);
  });

  it('suspiciousVersionMatchesZeroZeroN', () => {
    const v0010 = makeExt('pub', 'v1', '0.0.10');
    expect(codesAndSeverities(v0010)).toEqual([['SUSPICIOUS_VERSION', 'medium']]);

    const v010 = makeExt('pub', 'v2', '0.1.0');
    expect(codesAndSeverities(v010)).toEqual([]);

    const pre = makeExt('pub', 'v3', '0.0.1-beta');
    expect(codesAndSeverities(pre)).toEqual([]);
  });

  it('manifestInvalidWhenEnginesOrMainMissing', () => {
    const noEngine = makeExt('pub', 'noeng', '1.0.0', { manifest: { engines: undefined } });
    expect(codesAndSeverities(noEngine)).toEqual([['MANIFEST_INVALID', 'medium']]);

    const badMain = makeExt('pub', 'badmain', '1.0.0', {
      manifest: { main: './dist/missing.js' },
      mainEntry: null,
    });
    expect(codesAndSeverities(badMain)).toEqual([['MANIFEST_INVALID', 'medium']]);

    const emptyMain = makeExt('pub', 'emptymain', '1.0.0', {
      manifest: { main: '   ' },
      mainEntry: null,
    });
    expect(codesAndSeverities(emptyMain)).toEqual([['MANIFEST_INVALID', 'medium']]);

    const goodMain = makeExt('pub', 'goodmain', '1.0.0', {
      manifest: { main: './dist/index.js' },
      mainEntry: '/roots/vscode/pub.goodmain-1.0.0/dist/index.js',
    });
    expect(codesAndSeverities(goodMain)).toEqual([]);
  });

  it('findingsSortedDeterministically', () => {
    const ext = makeExt('pub', 'all', '0.0.1', {
      manifest: {
        activationEvents: ['*'],
        extensionPack: ['a.b'],
        extensionDependencies: ['c.d'],
        repository: undefined,
        engines: undefined,
      },
    });
    const run1 = analyzeManifest(ext);
    const run2 = analyzeManifest(ext);
    expect(run1).toEqual(run2);
    expect(run1.map((f) => [f.code, f.severity])).toEqual([
      ['ACTIVATION_BROAD', 'medium'],
      ['HAS_EXTENSION_DEPENDENCIES', 'medium'],
      ['HAS_EXTENSION_PACK', 'medium'],
      ['MANIFEST_INVALID', 'medium'],
      ['SUSPICIOUS_VERSION', 'medium'],
      ['MISSING_REPOSITORY', 'low'],
    ]);
  });
});

describe('Spec 03 — buildDependencyGraph & analyzeGraph', () => {
  it('emptyInputYieldsEmptyGraph', () => {
    const built = buildDependencyGraph([]);
    expect(built.graph.nodes.size).toBe(0);
    expect(built.graph.edges).toEqual([]);
    expect(built.diagnostics).toEqual([]);

    const analyzed = analyzeGraph(built.graph);
    expect(analyzed.findingsByExtension.size).toBe(0);
    expect(analyzed.diagnostics).toEqual([]);
  });

  it('graphResolvesDependencyToHighestVersion', () => {
    const a = makeExt('pub', 'a', '1.0.0', { manifest: { extensionDependencies: ['pub.b'] } });
    const b1 = makeExt('pub', 'b', '1.0.0');
    const b2 = makeExt('pub', 'b', '2.0.0');

    const { graph } = buildDependencyGraph([a, b1, b2]);
    expect(graph.edges).toHaveLength(1);
    expect(graph.edges[0]).toEqual({
      from: a.installationKey,
      to: b2.installationKey,
      kind: 'dependency',
      resolved: true,
    });
  });

  it('graphMarksUnresolvedDependencyAndIgnoresUnresolvedPack', () => {
    const a = makeExt('pub', 'a', '1.0.0', {
      manifest: {
        extensionDependencies: ['pub.missing'],
        extensionPack: ['pub.optional'],
      },
    });

    const { graph } = buildDependencyGraph([a]);
    expect(graph.edges).toHaveLength(2);
    expect(graph.edges.every((e) => !e.resolved)).toBe(true);

    const { findingsByExtension } = analyzeGraph(graph);
    const aFindings = findingsByExtension.get(a.installationKey) ?? [];
    expect(aFindings.map((f) => [f.code, f.severity, f.evidence])).toEqual([
      ['MISSING_DEPENDENCY', 'medium', 'pub.missing'],
    ]);
  });

  it('dependencyResolvesOnlyWithinSourceForkAndCustomRoots', () => {
    const aVscode = makeExt('pub', 'a', '1.0.0', {
      rootPath: '/roots/vscode',
      fork: 'vscode',
      manifest: { extensionDependencies: ['pub.b'] },
    });
    const bCursor = makeExt('pub', 'b', '1.0.0', {
      rootPath: '/roots/cursor',
      fork: 'cursor',
    });
    const aCustom = makeExt('pub', 'a', '1.0.0', {
      rootPath: '/roots/custom-1',
      fork: 'custom',
      manifest: { extensionDependencies: ['pub.c'] },
    });
    const cCustom2 = makeExt('pub', 'c', '1.0.0', {
      rootPath: '/roots/custom-2',
      fork: 'custom',
    });

    const { graph } = buildDependencyGraph([aVscode, bCursor, aCustom, cCustom2]);
    expect(graph.edges.every((e) => !e.resolved)).toBe(true);

    const { findingsByExtension } = analyzeGraph(graph);
    expect(findingsByExtension.get(aVscode.installationKey)?.[0]?.code).toBe('MISSING_DEPENDENCY');
    expect(findingsByExtension.get(aCustom.installationKey)?.[0]?.code).toBe('MISSING_DEPENDENCY');
  });

  it('transitiveDependencyNamesFullPath', () => {
    const a = makeExt('pub', 'a', '1.0.0', { manifest: { extensionPack: ['pub.b'] } });
    const b = makeExt('pub', 'b', '1.0.0', { manifest: { extensionDependencies: ['pub.c'] } });
    const c = makeExt('pub', 'c', '1.0.0');

    const { graph } = buildDependencyGraph([a, b, c]);
    const { findingsByExtension } = analyzeGraph(graph);

    const bFindings = findingsByExtension.get(b.installationKey) ?? [];
    const cFindings = findingsByExtension.get(c.installationKey) ?? [];
    expect(bFindings.map((f) => f.code)).toEqual(['TRANSITIVE_DEPENDENCY']);
    expect(cFindings.map((f) => f.code)).toEqual(['TRANSITIVE_DEPENDENCY']);
    expect(cFindings[0]?.detail).toContain(
      `${a.installationKey} → ${b.installationKey} → ${c.installationKey}`,
    );
  });

  it('moreThanTenDirectSourcesCappedAndDisclosed', () => {
    const target = makeExt('pub', 'target', '1.0.0');
    const sources = Array.from({ length: 12 }, (_, i) =>
      makeExt('pub', `s${String(i).padStart(2, '0')}`, '1.0.0', {
        manifest: { extensionDependencies: ['pub.target'] },
      }),
    );

    const { graph } = buildDependencyGraph([target, ...sources]);
    const { findingsByExtension } = analyzeGraph(graph);
    const detail = findingsByExtension.get(target.installationKey)?.[0]?.detail ?? '';

    expect(detail).toContain('showing first 10 of at least 12 direct paths');
    for (let i = 0; i < 10; i++) {
      expect(detail).toContain(`s${String(i).padStart(2, '0')}`);
    }
    expect(detail).not.toContain('s10');
    expect(detail).not.toContain('s11');
  });

  it('tenDirectSourcesPlusIndirectPathDisclosesTruncation', () => {
    const target = makeExt('pub', 'target', '1.0.0');
    const sources = Array.from({ length: 10 }, (_, i) =>
      makeExt('pub', `s${String(i).padStart(2, '0')}`, '1.0.0', {
        manifest: { extensionDependencies: ['pub.target'] },
      }),
    );
    const upstream = makeExt('pub', 'upstream', '1.0.0', {
      manifest: { extensionDependencies: ['pub.s00'] },
    });

    const { graph } = buildDependencyGraph([target, upstream, ...sources]);
    const { findingsByExtension } = analyzeGraph(graph);
    const detail = findingsByExtension.get(target.installationKey)?.[0]?.detail ?? '';
    expect(detail).toContain('showing first 10 of at least 11 paths');
  });

  it('evidenceValuesAreClampedTo120Chars', () => {
    const longVersion = `0.0.${'1'.repeat(200)}`;
    const versionFindings = analyzeManifest(makeExt('pub', 'longver', longVersion));
    const versionEvidence = versionFindings.find((f) => f.code === 'SUSPICIOUS_VERSION')?.evidence;
    expect(versionEvidence?.length).toBe(120);

    const longDep = `pub.${'x'.repeat(200)}`;
    const depExt = makeExt('pub', 'longdep', '1.0.0', {
      manifest: { extensionDependencies: [longDep] },
    });
    const { graph } = buildDependencyGraph([depExt]);
    const depEvidence = analyzeGraph(graph)
      .findingsByExtension.get(depExt.installationKey)
      ?.find((f) => f.code === 'MISSING_DEPENDENCY')?.evidence;
    expect(depEvidence?.length).toBe(120);
  });

  it('directDeliveryEdgeSurvivesPrefixCap', () => {
    // Build a dense DAG of 18 nodes where earlier sorted branches explode
    // past the 10,000-prefix cap, while a direct edge z_direct -> z_target sits last.
    const layers = 16;
    const nodes: InstalledExtension[] = [];
    for (let i = 0; i < layers; i++) {
      const deps: string[] = [];
      for (let j = i + 1; j < layers; j++) {
        deps.push(`pub.n${String(j).padStart(2, '0')}`);
      }
      nodes.push(
        makeExt('pub', `n${String(i).padStart(2, '0')}`, '1.0.0', {
          manifest: { extensionDependencies: deps },
        }),
      );
    }
    const directSource = makeExt('pub', 'z-direct', '1.0.0', {
      manifest: { extensionDependencies: ['pub.z-target'] },
    });
    const target = makeExt('pub', 'z-target', '1.0.0');
    // Also connect the last DAG node to target so DFS explores the dense DAG.
    const bridge = makeExt('pub', 'n99', '1.0.0', {
      manifest: { extensionDependencies: ['pub.z-target'] },
    });
    nodes.push(bridge, directSource, target);

    const { graph } = buildDependencyGraph(nodes);
    const { findingsByExtension, diagnostics } = analyzeGraph(graph);
    const finding = findingsByExtension.get(target.installationKey)?.[0];
    expect(finding?.code).toBe('TRANSITIVE_DEPENDENCY');
    expect(finding?.detail).toContain(directSource.installationKey);
    expect(finding?.detail).toContain('enumeration stopped at the cap, at least');
    expect(diagnostics.some((d) => d.level === 'info')).toBe(true);
  });

  it('transitiveDependencyPathsBoundedAndDeterministic', () => {
    const layers = 15;
    const nodes: InstalledExtension[] = [];
    for (let i = 0; i < layers; i++) {
      const deps: string[] = [];
      for (let j = i + 1; j < layers; j++) {
        deps.push(`pub.d${String(j).padStart(2, '0')}`);
      }
      nodes.push(
        makeExt('pub', `d${String(i).padStart(2, '0')}`, '1.0.0', {
          manifest: { extensionDependencies: deps },
        }),
      );
    }
    const target = nodes[layers - 1];
    if (!target) throw new Error('Expected target node');

    const { graph } = buildDependencyGraph(nodes);
    const run1 = analyzeGraph(graph);
    const run2 = analyzeGraph(graph);

    const detail1 = run1.findingsByExtension.get(target.installationKey)?.[0]?.detail ?? '';
    const detail2 = run2.findingsByExtension.get(target.installationKey)?.[0]?.detail ?? '';
    expect(detail1).toBe(detail2);
    expect(detail1).toContain('at least');
  });

  it('malformedDependencyIdYieldsDiagnostic', () => {
    const a = makeExt('pub', 'a', '1.0.0', {
      manifest: {
        extensionDependencies: ['', 'nodot', 'trailing.', '.leading'],
      },
    });
    const { graph, diagnostics } = buildDependencyGraph([a]);
    expect(graph.edges).toEqual([]);
    expect(diagnostics.filter((d) => d.level === 'info')).toHaveLength(4);
  });

  it('cycleDetectedOncePerMemberAndTerminates', () => {
    // Self-loop
    const self = makeExt('pub', 'self', '1.0.0', {
      manifest: { extensionDependencies: ['pub.self'] },
    });
    const selfRes = analyzeGraph(buildDependencyGraph([self]).graph);
    const selfCycles = (selfRes.findingsByExtension.get(self.installationKey) ?? []).filter(
      (f) => f.code === 'DEPENDENCY_CYCLE',
    );
    expect(selfCycles).toHaveLength(1);
    expect(selfCycles[0]?.severity).toBe('low');

    // Shared-path cycles: A->B->D->A and A->C->D->A
    const a = makeExt('pub', 'a', '1.0.0', {
      manifest: { extensionDependencies: ['pub.b', 'pub.c'] },
    });
    const b = makeExt('pub', 'b', '1.0.0', { manifest: { extensionDependencies: ['pub.d'] } });
    const c = makeExt('pub', 'c', '1.0.0', { manifest: { extensionDependencies: ['pub.d'] } });
    const d = makeExt('pub', 'd', '1.0.0', { manifest: { extensionDependencies: ['pub.a'] } });

    const res = analyzeGraph(buildDependencyGraph([a, b, c, d]).graph);
    const aCycles = (res.findingsByExtension.get(a.installationKey) ?? []).filter(
      (f) => f.code === 'DEPENDENCY_CYCLE',
    );
    const bCycles = (res.findingsByExtension.get(b.installationKey) ?? []).filter(
      (f) => f.code === 'DEPENDENCY_CYCLE',
    );
    const cCycles = (res.findingsByExtension.get(c.installationKey) ?? []).filter(
      (f) => f.code === 'DEPENDENCY_CYCLE',
    );
    const dCycles = (res.findingsByExtension.get(d.installationKey) ?? []).filter(
      (f) => f.code === 'DEPENDENCY_CYCLE',
    );

    expect(aCycles).toHaveLength(2);
    expect(dCycles).toHaveLength(2);
    expect(bCycles).toHaveLength(1);
    expect(cCycles).toHaveLength(1);
    expect(aCycles[0]?.detail).toContain('pub.b');
    expect(aCycles[1]?.detail).toContain('pub.c');
  });

  it('cycleCapYieldsInfoDiagnosticAndIsDeterministic', () => {
    // Complete directed graph K_7 has far more than 200 simple cycles.
    const names = ['k0', 'k1', 'k2', 'k3', 'k4', 'k5', 'k6'];
    const nodes = names.map((name) =>
      makeExt('pub', name, '1.0.0', {
        manifest: {
          extensionDependencies: names.filter((n) => n !== name).map((n) => `pub.${n}`),
        },
      }),
    );

    const run1 = analyzeGraph(buildDependencyGraph(nodes).graph);
    const run2 = analyzeGraph(buildDependencyGraph([...nodes].reverse()).graph);

    expect(
      run1.diagnostics.some(
        (d) => d.level === 'info' && d.message.includes(`${MAX_CYCLES}-cycle cap`),
      ),
    ).toBe(true);
    const distinctCycles = new Set<string>();
    for (const findings of run1.findingsByExtension.values()) {
      for (const finding of findings) {
        if (finding.code === 'DEPENDENCY_CYCLE') {
          distinctCycles.add(finding.detail);
        }
      }
    }
    expect(distinctCycles.size).toBe(MAX_CYCLES);
    expect(run1.findingsByExtension).toEqual(run2.findingsByExtension);
  });
});
