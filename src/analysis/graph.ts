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
}

function formatPath(pathKeys: readonly string[]): string {
  return pathKeys.join(' → ');
}

function enumerateDeliveryPaths(
  targetKey: string,
  directSources: readonly string[],
  sortedNodes: readonly string[],
  outgoing: ReadonlyMap<string, readonly string[]>,
): DeliveryPathResult {
  const uniqueDirect = [...new Set(directSources)].sort(compareStrings);
  if (uniqueDirect.length > MAX_DELIVERY_PATHS) {
    const retained = uniqueDirect
      .slice(0, MAX_DELIVERY_PATHS)
      .map((src) => formatPath([src, targetKey]));
    return {
      paths: retained,
      detail: `Delivered transitively via ${retained.join('; ')} (showing first ${MAX_DELIVERY_PATHS} of at least ${uniqueDirect.length} direct paths).`,
      hitCap: false,
    };
  }

  const seenPaths = new Set<string>();
  const retainedPaths: string[] = [];
  for (const src of uniqueDirect) {
    const formatted = formatPath([src, targetKey]);
    if (!seenPaths.has(formatted)) {
      seenPaths.add(formatted);
      retainedPaths.push(formatted);
    }
  }

  let prefixesVisited = 0;
  let truncatedMore = false;
  let hitCap = false;

  const currentPath: string[] = [];
  const inPath = new Set<string>();

  function dfs(node: string): void {
    if (hitCap || truncatedMore) return;
    const neighbors = outgoing.get(node);
    if (!neighbors) return;

    for (const next of neighbors) {
      if (hitCap || truncatedMore) return;
      if (inPath.has(next)) continue;

      if (prefixesVisited >= MAX_PREFIXES_PER_TARGET) {
        hitCap = true;
        return;
      }
      prefixesVisited++;

      if (next === targetKey) {
        const formatted = formatPath([...currentPath, next]);
        if (!seenPaths.has(formatted)) {
          if (retainedPaths.length < MAX_DELIVERY_PATHS) {
            seenPaths.add(formatted);
            retainedPaths.push(formatted);
          } else {
            truncatedMore = true;
            return;
          }
        }
        continue;
      }

      currentPath.push(next);
      inPath.add(next);
      dfs(next);
      inPath.delete(next);
      currentPath.pop();
    }
  }

  for (const start of sortedNodes) {
    if (hitCap || truncatedMore) break;
    if (start === targetKey) continue;
    currentPath.push(start);
    inPath.add(start);
    dfs(start);
    inPath.delete(start);
    currentPath.pop();
  }

  retainedPaths.sort(compareStrings);
  let detail = `Delivered transitively via ${retainedPaths.join('; ')}.`;
  if (hitCap) {
    detail = `Delivered transitively via ${retainedPaths.join('; ')} (enumeration stopped at the cap, at least ${retainedPaths.length} paths).`;
  } else if (truncatedMore) {
    detail = `Delivered transitively via ${retainedPaths.join('; ')} (showing first ${MAX_DELIVERY_PATHS} of at least ${retainedPaths.length + 1} paths).`;
  }

  return { paths: retainedPaths, detail, hitCap };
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
}

/**
 * Bounded Johnson's algorithm for enumerating simple directed cycles in
 * deterministic sorted node/neighbor order, capped at `maxCycles`.
 */
function findSimpleCycles(
  sortedNodes: readonly string[],
  outgoing: ReadonlyMap<string, readonly string[]>,
  maxCycles: number,
): CycleEnumResult {
  const cycles: string[][] = [];
  const seenCanonical = new Set<string>();
  let truncated = false;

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

    const allowed = new Set(sortedNodes.slice(startIdx));
    const blocked = new Set<string>();
    const blockMap = new Map<string, Set<string>>();
    const stack: string[] = [];

    const unblock = (node: string): void => {
      blocked.delete(node);
      const deps = blockMap.get(node);
      if (!deps) return;
      blockMap.delete(node);
      for (const w of deps) {
        if (blocked.has(w)) {
          unblock(w);
        }
      }
    };

    const circuit = (v: string): boolean => {
      if (truncated) return false;
      let foundCycle = false;
      stack.push(v);
      blocked.add(v);

      const neighbors = outgoing.get(v) ?? [];
      for (const w of neighbors) {
        if (truncated) break;
        if (!allowed.has(w) || (v === w && v === startNode)) continue;
        if (w === startNode) {
          const canonical = canonicalizeCycle(stack);
          const key = JSON.stringify(canonical);
          if (!seenCanonical.has(key)) {
            if (cycles.length >= maxCycles) {
              truncated = true;
              break;
            }
            seenCanonical.add(key);
            cycles.push(canonical);
          }
          foundCycle = true;
        } else if (!blocked.has(w)) {
          if (circuit(w)) {
            foundCycle = true;
          }
        }
      }

      if (foundCycle) {
        unblock(v);
      } else {
        for (const w of neighbors) {
          if (!allowed.has(w)) continue;
          let set = blockMap.get(w);
          if (!set) {
            set = new Set();
            blockMap.set(w, set);
          }
          set.add(v);
        }
      }

      stack.pop();
      return foundCycle;
    };

    circuit(startNode);
  }

  return { cycles, truncated };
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
    const result = enumerateDeliveryPaths(targetKey, sources, sortedNodes, outgoing);
    if (result.hitCap) {
      diagnostics.push({
        level: 'info',
        message: `Transitive delivery-path enumeration hit the ${MAX_PREFIXES_PER_TARGET}-prefix cap for "${targetKey}".`,
      });
    }
    pushFinding(findingsRaw, targetKey, {
      code: 'TRANSITIVE_DEPENDENCY',
      severity: 'medium',
      title: 'Installed via transitive dependency or pack',
      detail: result.detail,
      source: 'graph',
    });
  }

  const { cycles, truncated } = findSimpleCycles(sortedNodes, outgoing, MAX_CYCLES);
  if (truncated) {
    diagnostics.push({
      level: 'info',
      message: `Cycle enumeration stopped at the ${MAX_CYCLES}-cycle cap.`,
    });
  }

  for (const cycle of cycles) {
    const first = cycle[0] ?? '';
    const pathText = formatPath([...cycle, first]);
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
