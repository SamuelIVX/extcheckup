/**
 * Dependency graph construction (root-scoped) and bounded graph analysis:
 * unresolved dependency detection, capped transitive delivery-path enumeration,
 * and Johnson's bounded simple-cycle enumeration.
 */

import { compareVersions } from '../inventory/package-info';
import type {
  DependencyEdge,
  DependencyGraph,
  Finding,
  InstalledExtension,
  ScanDiagnostic,
} from '../types';
import { sanitizeEvidence, sortFindings } from './rules-manifest';

export const MAX_DELIVERY_PATHS = 10;
export const MAX_PREFIXES_PER_TARGET = 10_000;
export const MAX_CYCLES = 200;
export const MAX_CYCLE_STEPS = 200_000;

export interface GraphBuildResult {
  readonly graph: DependencyGraph;
  readonly diagnostics: readonly ScanDiagnostic[];
}

export interface GraphAnalysisResult {
  readonly findingsByExtension: ReadonlyMap<string, readonly Finding[]>;
  readonly diagnostics: readonly ScanDiagnostic[];
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function isValidDependencyId(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  const dotIdx = trimmed.indexOf('.');
  return dotIdx > 0 && dotIdx < trimmed.length - 1;
}

function pushFinding(map: Map<string, Finding[]>, installationKey: string, finding: Finding): void {
  const list = map.get(installationKey);
  if (list) {
    list.push(finding);
  } else {
    map.set(installationKey, [finding]);
  }
}

/**
 * Build a root-scoped directed dependency graph over installed extensions.
 *
 * Edges from `extensionDependencies` and `extensionPack` resolve only against
 * installations sharing the source extension's `rootPath`, selecting the
 * highest semver-aware version (tie-broken by lexicographically smallest
 * `installationKey`).
 */
export function buildDependencyGraph(extensions: readonly InstalledExtension[]): GraphBuildResult {
  const nodes = new Map<string, InstalledExtension>();
  const diagnostics: ScanDiagnostic[] = [];

  // Index logicalId -> rootPath -> candidate installations.
  const index = new Map<string, Map<string, InstalledExtension[]>>();
  for (const ext of extensions) {
    nodes.set(ext.installationKey, ext);
    const logicalId = `${ext.id.publisher}.${ext.id.name}`;
    let byRoot = index.get(logicalId);
    if (!byRoot) {
      byRoot = new Map();
      index.set(logicalId, byRoot);
    }
    const candidates = byRoot.get(ext.rootPath);
    if (candidates) {
      candidates.push(ext);
    } else {
      byRoot.set(ext.rootPath, [ext]);
    }
  }

  // Sort candidate lists once: highest version first, then smallest installationKey.
  for (const byRoot of index.values()) {
    for (const candidates of byRoot.values()) {
      candidates.sort((a, b) => {
        const verCmp = compareVersions(b.id.version, a.id.version);
        if (verCmp !== 0) return verCmp;
        return compareStrings(a.installationKey, b.installationKey);
      });
    }
  }

  const edges: DependencyEdge[] = [];
  const sortedNodes = [...nodes.values()].sort((a, b) =>
    compareStrings(a.installationKey, b.installationKey),
  );

  for (const ext of sortedNodes) {
    const groups: readonly (readonly [readonly string[] | undefined, 'dependency' | 'pack'])[] = [
      [ext.manifest.extensionDependencies, 'dependency'],
      [ext.manifest.extensionPack, 'pack'],
    ];

    for (const [entries, kind] of groups) {
      if (!Array.isArray(entries)) {
        continue;
      }
      for (const rawEntry of entries) {
        if (!isValidDependencyId(rawEntry)) {
          diagnostics.push({
            level: 'info',
            message: `Ignoring malformed ${kind} id "${String(rawEntry)}" in ${ext.id.publisher}.${ext.id.name}@${ext.id.version}.`,
            path: ext.manifestPath,
          });
          continue;
        }
        const normalizedId = rawEntry.trim().toLowerCase();
        const target = index.get(normalizedId)?.get(ext.rootPath)?.[0];
        if (target) {
          edges.push({
            from: ext.installationKey,
            to: target.installationKey,
            kind,
            resolved: true,
          });
        } else {
          edges.push({
            from: ext.installationKey,
            to: normalizedId,
            kind,
            resolved: false,
          });
        }
      }
    }
  }

  return {
    graph: { nodes, edges },
    diagnostics,
  };
}

interface DeliveryPathResult {
  readonly paths: readonly string[];
  readonly detail: string;
  readonly hitCap: boolean;
  readonly hasTransitive: boolean;
}

function buildNodeLabels(
  nodes: ReadonlyMap<string, InstalledExtension>,
): ReadonlyMap<string, string> {
  const counts = new Map<string, number>();
  for (const ext of nodes.values()) {
    const base = `${ext.id.publisher}.${ext.id.name}@${ext.id.version}`;
    counts.set(base, (counts.get(base) ?? 0) + 1);
  }
  const labels = new Map<string, string>();
  for (const [key, ext] of nodes.entries()) {
    const base = `${ext.id.publisher}.${ext.id.name}@${ext.id.version}`;
    labels.set(key, (counts.get(base) ?? 0) > 1 ? `${base} (${ext.installDir})` : base);
  }
  return labels;
}

function formatPath(pathKeys: readonly string[], labels: ReadonlyMap<string, string>): string {
  return pathKeys.map((key) => labels.get(key) ?? key).join(' → ');
}

function enumerateDeliveryPaths(
  targetKey: string,
  directSources: readonly string[],
  sortedNodes: readonly string[],
  outgoing: ReadonlyMap<string, readonly string[]>,
  labels: ReadonlyMap<string, string>,
): DeliveryPathResult {
  const uniqueDirect = [...new Set(directSources)].sort(compareStrings);
  if (uniqueDirect.length > MAX_DELIVERY_PATHS) {
    const retained = uniqueDirect
      .slice(0, MAX_DELIVERY_PATHS)
      .map((src) => formatPath([src, targetKey], labels));
    return {
      paths: retained,
      detail: `Referenced directly via ${retained.join('; ')} (showing first ${MAX_DELIVERY_PATHS} of at least ${uniqueDirect.length} direct references).`,
      hitCap: false,
      hasTransitive: false,
    };
  }

  const seenPaths = new Set<string>();
  const retainedPaths: string[] = [];
  let retainedCount = 0;
  for (const src of uniqueDirect) {
    const formatted = formatPath([src, targetKey], labels);
    retainedCount++;
    if (!seenPaths.has(formatted)) {
      seenPaths.add(formatted);
      retainedPaths.push(formatted);
    }
  }

  let prefixesVisited = 0;
  let truncatedMore = false;
  let hitCap = false;
  let hasTransitive = false;

  const currentPath: string[] = [];
  const inPath = new Set<string>();

  for (const start of sortedNodes) {
    if (hitCap || truncatedMore) break;
    if (start === targetKey) continue;

    // Explicit stack avoids call-stack overflow on deep dependency chains.
    currentPath.push(start);
    inPath.add(start);
    const frames: { node: string; nextIdx: number }[] = [{ node: start, nextIdx: 0 }];

    while (frames.length > 0 && !hitCap && !truncatedMore) {
      const top = frames[frames.length - 1];
      if (!top) break;
      const neighbors = outgoing.get(top.node);
      if (!neighbors || top.nextIdx >= neighbors.length) {
        frames.pop();
        inPath.delete(top.node);
        currentPath.pop();
        continue;
      }

      const next = neighbors[top.nextIdx];
      top.nextIdx++;
      if (next === undefined || inPath.has(next)) continue;

      if (prefixesVisited >= MAX_PREFIXES_PER_TARGET) {
        hitCap = true;
        break;
      }
      prefixesVisited++;

      if (next === targetKey) {
        if (currentPath.length >= 2) {
          hasTransitive = true;
        }
        const formatted = formatPath([...currentPath, next], labels);
        if (!seenPaths.has(formatted)) {
          if (retainedPaths.length < MAX_DELIVERY_PATHS) {
            seenPaths.add(formatted);
            retainedPaths.push(formatted);
            retainedCount++;
          } else {
            truncatedMore = true;
            break;
          }
        }
        continue;
      }

      currentPath.push(next);
      inPath.add(next);
      frames.push({ node: next, nextIdx: 0 });
    }

    currentPath.length = 0;
    inPath.clear();
  }

  retainedPaths.sort(compareStrings);
  const prefix = hasTransitive ? 'Reachable via dependency/pack chain:' : 'Referenced directly via';
  let detail = `${prefix} ${retainedPaths.join('; ')}.`;
  if (hitCap) {
    detail = `${prefix} ${retainedPaths.join('; ')} (enumeration stopped at the cap, at least ${retainedCount} paths).`;
  } else if (truncatedMore) {
    detail = `${prefix} ${retainedPaths.join('; ')} (showing first ${MAX_DELIVERY_PATHS} of at least ${retainedCount + 1} paths).`;
  }

  return { paths: retainedPaths, detail, hitCap, hasTransitive };
}

function canonicalizeCycle(cycle: readonly string[]): string[] {
  if (cycle.length <= 1) return [...cycle];
  let minIdx = 0;
  for (let i = 1; i < cycle.length; i++) {
    const cur = cycle[i] ?? '';
    const best = cycle[minIdx] ?? '';
    if (cur < best) {
      minIdx = i;
    }
  }
  return [...cycle.slice(minIdx), ...cycle.slice(0, minIdx)];
}

interface CycleEnumResult {
  readonly cycles: readonly (readonly string[])[];
  readonly truncated: boolean;
  readonly hitStepCap: boolean;
}

/**
 * Bounded iterative Johnson's algorithm for enumerating simple directed cycles
 * in deterministic sorted node/neighbor order, capped at `maxCycles` and
 * `MAX_CYCLE_STEPS`.
 */
function findSimpleCycles(
  sortedNodes: readonly string[],
  outgoing: ReadonlyMap<string, readonly string[]>,
  maxCycles: number,
): CycleEnumResult {
  const cycles: string[][] = [];
  const seenCanonical = new Set<string>();
  const rank = new Map<string, number>();
  for (let i = 0; i < sortedNodes.length; i++) {
    const node = sortedNodes[i];
    if (node !== undefined) {
      rank.set(node, i);
    }
  }

  let truncated = false;
  let hitStepCap = false;
  let steps = 0;

  for (let startIdx = 0; startIdx < sortedNodes.length && !truncated; startIdx++) {
    const startNode = sortedNodes[startIdx];
    if (startNode === undefined) continue;

    // Self-loop (length 1 cycle).
    const startNeighbors = outgoing.get(startNode) ?? [];
    if (startNeighbors.includes(startNode)) {
      const key = JSON.stringify([startNode]);
      if (!seenCanonical.has(key)) {
        if (cycles.length >= maxCycles) {
          truncated = true;
          break;
        }
        seenCanonical.add(key);
        cycles.push([startNode]);
      }
    }

    const isAllowed = (w: string): boolean => (rank.get(w) ?? -1) >= startIdx;
    const blocked = new Set<string>();
    const blockMap = new Map<string, Set<string>>();
    const stack: string[] = [];

    const unblock = (root: string): void => {
      const work = [root];
      while (work.length > 0) {
        const node = work.pop();
        if (node === undefined) continue;
        blocked.delete(node);
        const deps = blockMap.get(node);
        if (!deps) continue;
        blockMap.delete(node);
        for (const w of deps) {
          if (blocked.has(w)) {
            work.push(w);
          }
        }
      }
    };

    const frames: { v: string; nextIdx: number; foundCycle: boolean }[] = [
      { v: startNode, nextIdx: 0, foundCycle: false },
    ];
    stack.push(startNode);
    blocked.add(startNode);

    while (frames.length > 0) {
      const top = frames[frames.length - 1];
      if (!top) break;
      const neighbors = outgoing.get(top.v) ?? [];

      if (truncated || top.nextIdx >= neighbors.length) {
        frames.pop();
        if (!truncated) {
          if (top.foundCycle) {
            unblock(top.v);
          } else {
            for (const w of neighbors) {
              if (!isAllowed(w)) continue;
              let set = blockMap.get(w);
              if (!set) {
                set = new Set();
                blockMap.set(w, set);
              }
              set.add(top.v);
            }
          }
        }
        stack.pop();
        const parent = frames[frames.length - 1];
        if (parent && top.foundCycle) {
          parent.foundCycle = true;
        }
        continue;
      }

      if (steps >= MAX_CYCLE_STEPS) {
        truncated = true;
        hitStepCap = true;
        continue;
      }
      steps++;

      const w = neighbors[top.nextIdx];
      top.nextIdx++;
      if (w === undefined || !isAllowed(w) || (top.v === w && top.v === startNode)) {
        continue;
      }

      if (w === startNode) {
        const canonical = canonicalizeCycle(stack);
        const key = JSON.stringify(canonical);
        if (!seenCanonical.has(key)) {
          if (cycles.length >= maxCycles) {
            truncated = true;
            continue;
          }
          seenCanonical.add(key);
          cycles.push(canonical);
        }
        top.foundCycle = true;
      } else if (!blocked.has(w)) {
        stack.push(w);
        blocked.add(w);
        frames.push({ v: w, nextIdx: 0, foundCycle: false });
      }
    }
  }

  return { cycles, truncated, hitStepCap };
}

/**
 * Analyze a dependency graph for missing dependencies, transitive delivery
 * paths, and dependency cycles.
 *
 * @param graph - Graph produced by `buildDependencyGraph`.
 * @returns Deterministically sorted findings grouped by `installationKey` and diagnostics.
 */
export function analyzeGraph(graph: DependencyGraph): GraphAnalysisResult {
  const diagnostics: ScanDiagnostic[] = [];
  const findingsRaw = new Map<string, Finding[]>();
  const labels = buildNodeLabels(graph.nodes);
  const sortedNodes = [...graph.nodes.keys()].sort(compareStrings);

  const outgoingSets = new Map<string, Set<string>>();
  const incomingSources = new Map<string, string[]>();

  for (const edge of graph.edges) {
    if (!edge.resolved) {
      if (edge.kind === 'dependency') {
        pushFinding(findingsRaw, edge.from, {
          code: 'MISSING_DEPENDENCY',
          severity: 'medium',
          title: 'Unresolved extension dependency',
          detail: `Declared dependency "${edge.to}" is not installed in the same extension root.`,
          source: 'graph',
          file: 'package.json',
          evidence: sanitizeEvidence(edge.to),
        });
      }
      continue;
    }

    let out = outgoingSets.get(edge.from);
    if (!out) {
      out = new Set();
      outgoingSets.set(edge.from, out);
    }
    out.add(edge.to);

    const inc = incomingSources.get(edge.to);
    if (inc) {
      inc.push(edge.from);
    } else {
      incomingSources.set(edge.to, [edge.from]);
    }
  }

  const outgoing = new Map<string, string[]>();
  for (const node of sortedNodes) {
    const neighbors = [...(outgoingSets.get(node) ?? [])].sort(compareStrings);
    outgoing.set(node, neighbors);
  }

  const sortedTargets = [...incomingSources.keys()].sort(compareStrings);
  for (const targetKey of sortedTargets) {
    const sources = incomingSources.get(targetKey) ?? [];
    const result = enumerateDeliveryPaths(targetKey, sources, sortedNodes, outgoing, labels);
    if (result.hitCap) {
      diagnostics.push({
        level: 'info',
        message: `Transitive delivery-path enumeration hit the ${MAX_PREFIXES_PER_TARGET}-prefix cap for "${targetKey}".`,
      });
    }
    const selfOnly = sources.every((src) => src === targetKey);
    pushFinding(findingsRaw, targetKey, {
      code: 'TRANSITIVE_DEPENDENCY',
      severity: 'medium',
      title: result.hasTransitive
        ? 'Referenced via transitive dependency or pack chain'
        : selfOnly
          ? 'Self-referencing dependency or pack'
          : 'Referenced by another extension (direct dependency or pack)',
      detail: result.detail,
      source: 'graph',
    });
  }

  const { cycles, truncated, hitStepCap } = findSimpleCycles(sortedNodes, outgoing, MAX_CYCLES);
  if (truncated) {
    diagnostics.push({
      level: 'info',
      message: hitStepCap
        ? `Cycle enumeration stopped at the ${MAX_CYCLE_STEPS}-step work cap.`
        : `Cycle enumeration stopped at the ${MAX_CYCLES}-cycle cap.`,
    });
  }

  for (const cycle of cycles) {
    const first = cycle[0] ?? '';
    const pathText = formatPath([...cycle, first], labels);
    for (const member of cycle) {
      pushFinding(findingsRaw, member, {
        code: 'DEPENDENCY_CYCLE',
        severity: 'low',
        title: 'Extension dependency cycle',
        detail: `Extension participates in dependency cycle: ${pathText}.`,
        source: 'graph',
      });
    }
  }

  const findingsByExtension = new Map<string, readonly Finding[]>();
  for (const [key, list] of [...findingsRaw.entries()].sort((a, b) => compareStrings(a[0], b[0]))) {
    findingsByExtension.set(key, sortFindings(list));
  }

  return { findingsByExtension, diagnostics };
}
