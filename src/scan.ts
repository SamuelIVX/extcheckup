/**
 * End-to-end scan orchestrator (`runScan`) and pure report assembler
 * (`finalizeScan`) composing phases 02–06.
 */

import { analyzeGraph, buildDependencyGraph } from './analysis/graph';
import { analyzeManifest } from './analysis/manifest';
import { type ScanResult, scanExtension } from './analysis/scanner';
import type { ExtCheckupConfig } from './config';
import { discoverExtensions } from './inventory';
import type { RootSpec } from './inventory/roots';
import { SEVERITY_RANK, scoreExtension } from './scoring';
import {
  commitCache,
  type EnrichPartial,
  type EnrichResult,
  enrichExtensions,
  type MarketplaceMetadataAdapter,
  type ThreatIntelAdapter,
} from './threat';
import { runWithConcurrency } from './threat/http';
import {
  type ExtensionRisk,
  extensionKey,
  type Finding,
  type InstalledExtension,
  type InventoryFailure,
  type ScanCoverage,
  type ScanCoverageSummary,
  type ScanDiagnostic,
  type ScannedRoot,
  type ScanReport,
  type Severity,
  type UnindexedCandidate,
} from './types';

export interface RunScanOptions {
  readonly config: ExtCheckupConfig;
  readonly homeDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly extraRoots?: readonly RootSpec[];
  readonly threatIntel?: {
    readonly adapters: readonly ThreatIntelAdapter[];
    readonly metadataAdapter: MarketplaceMetadataAdapter | null;
    readonly cacheDir: string;
    readonly cacheKey: Buffer;
  };
  readonly now?: () => Date;
  readonly toolVersion: string;
  readonly signal?: AbortSignal;
  readonly onProgress?: (done: number, total: number) => void;
}

export interface ScanPhaseOutput {
  readonly config: ExtCheckupConfig;
  readonly toolVersion: string;
  readonly generatedAt: string;
  readonly roots: readonly ScannedRoot[];
  readonly extensions: readonly InstalledExtension[];
  readonly manifestFindings: ReadonlyMap<string, readonly Finding[]>;
  readonly graphFindings: ReadonlyMap<string, readonly Finding[]>;
  readonly codeResults: ReadonlyMap<string, ScanResult>;
  readonly coverageByExtension?: ReadonlyMap<string, ScanCoverage>;
  readonly intelFindings: ReadonlyMap<string, readonly Finding[]>;
  readonly enrich: Pick<EnrichResult, 'requests' | 'diagnostics'>;
  readonly cachePath?: string;
  readonly threatIntelRequested: boolean;
  readonly metadataRequested: boolean;
  readonly diagnostics: readonly ScanDiagnostic[];
  readonly inventoryFailures?: readonly InventoryFailure[];
  readonly unindexedCandidates?: readonly UnindexedCandidate[];
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function formatGeneratedAt(nowFn: () => Date): string {
  try {
    const date = nowFn();
    const time = date.getTime();
    if (!Number.isFinite(time)) {
      return new Date(0).toISOString();
    }
    return date.toISOString();
  } catch {
    return new Date(0).toISOString();
  }
}

function unknownIntelFinding(ext: InstalledExtension): Finding {
  return {
    code: 'THREAT_INTEL_UNKNOWN',
    severity: 'info',
    title: 'Threat intelligence verdict unavailable',
    detail: `Could not verify ${ext.id.publisher}.${ext.id.name}@${ext.id.version} against threat-intelligence feeds.`,
    source: 'threat-intel',
  };
}

/**
 * Classify per-extension scan coverage from a completed `ScanResult`,
 * distinguishing clean scans from timeouts, resource caps, and I/O failures.
 */
export function classifyCodeCoverage(result: ScanResult): ScanCoverage {
  if (
    result.diagnostics.some((d) =>
      d.message.startsWith('Could not resolve extension directory for scanning:'),
    )
  ) {
    return { status: 'failed', reason: 'Could not resolve extension directory.' };
  }
  if (result.stats.timedOut) {
    return { status: 'partial', reason: 'Static scan timed out.' };
  }
  if (result.stats.truncated) {
    return { status: 'partial', reason: 'Static scan hit a resource cap.' };
  }
  if (result.stats.filesSkipped > 0) {
    return {
      status: 'partial',
      reason: 'One or more candidate files were skipped or excluded during scan.',
    };
  }
  if (
    result.diagnostics.some(
      (d) =>
        d.message.startsWith('Skipping unreadable file') ||
        d.message.startsWith('Could not open file during scan:') ||
        d.message.startsWith('Could not read file during scan:') ||
        d.message.startsWith('Could not read directory during scan:'),
    )
  ) {
    return {
      status: 'partial',
      reason: 'One or more candidate files or directories could not be read.',
    };
  }
  return { status: 'complete' };
}

/**
 * Pure report assembly: merges findings per installation, scores, filters by
 * `severityThreshold`, sorts deterministically (`severity` desc → `extensionKey`
 * asc → `installationKey` asc), summarizes, and collects diagnostics.
 */
export function finalizeScan(output: ScanPhaseOutput): ScanReport {
  const diagnostics: ScanDiagnostic[] = [...output.diagnostics];
  let filesRead = 0;
  let filesSkipped = 0;
  let filesSkippedLowerBound = false;
  let bytesRead = 0;

  const scored: ExtensionRisk[] = [];
  let completeCount = 0;
  let partialCount = 0;
  let failedCount = 0;
  let notStartedCount = 0;
  let timedOutCount = 0;

  for (const ext of output.extensions) {
    const instKey = ext.installationKey;
    const extKey = extensionKey(ext.id);

    const merged: Finding[] = [];
    const mf = output.manifestFindings.get(instKey);
    if (mf) merged.push(...mf);
    const gf = output.graphFindings.get(instKey);
    if (gf) merged.push(...gf);

    const codeResult = output.codeResults.get(instKey);
    if (codeResult) {
      merged.push(...codeResult.findings);
      diagnostics.push(...codeResult.diagnostics);
      filesRead += codeResult.stats.filesRead;
      filesSkipped += codeResult.stats.filesSkipped;
      bytesRead += codeResult.stats.bytesRead;
      if (codeResult.stats.filesSkippedLowerBound) {
        filesSkippedLowerBound = true;
      }
      if (codeResult.stats.timedOut) {
        timedOutCount++;
      }
    }

    const intel = output.intelFindings.get(extKey);
    if (intel) merged.push(...intel);

    let coverage: ScanCoverage;
    const explicit = output.coverageByExtension?.get(instKey);
    if (explicit) {
      coverage = explicit;
    } else if (!codeResult) {
      coverage = { status: 'not-started', reason: 'Static scan did not run.' };
    } else {
      coverage = classifyCodeCoverage(codeResult);
    }

    if (coverage.status === 'complete') completeCount++;
    else if (coverage.status === 'partial') partialCount++;
    else if (coverage.status === 'failed') failedCount++;
    else notStartedCount++;

    scored.push({ ...scoreExtension(ext, merged), coverage });
  }

  diagnostics.push(...output.enrich.diagnostics);

  const minRank = SEVERITY_RANK[output.config.severityThreshold];
  // Never hide incomplete/failed/unscanned extensions behind severityThreshold.
  const filtered = scored.filter(
    (risk) =>
      SEVERITY_RANK[risk.severity] >= minRank ||
      (risk.coverage !== undefined && risk.coverage.status !== 'complete'),
  );

  const inventoryFailures = output.inventoryFailures ?? [];
  const unindexedCandidates = output.unindexedCandidates ?? [];
  const hasDiscoveryOrErrorDiag =
    inventoryFailures.length > 0 ||
    diagnostics.some(
      (d) =>
        d.level === 'error' ||
        d.message.startsWith('Could not read extensions root:') ||
        d.message.startsWith('Could not access extensions root:') ||
        d.message.startsWith('Could not reconcile extensions root:') ||
        d.message.startsWith('Could not read profiles directory:') ||
        d.message.startsWith('Could not resolve profile directory:') ||
        d.message.startsWith('Skipping extensions state file:') ||
        d.message.startsWith('Malformed extensions state file JSON:') ||
        d.message.startsWith('Extensions state file top-level value is not an array.') ||
        d.message.includes('in extensions state file.') ||
        d.message.startsWith('Threat-intel enrichment hit') ||
        d.message.startsWith('Enrich worker timed out'),
    );
  const overallStatus: ScanCoverageSummary['status'] =
    failedCount > 0 && completeCount === 0 && partialCount === 0
      ? 'failed'
      : partialCount > 0 ||
          failedCount > 0 ||
          notStartedCount > 0 ||
          timedOutCount > 0 ||
          hasDiscoveryOrErrorDiag
        ? 'partial'
        : 'complete';

  const coverageSummary: ScanCoverageSummary = {
    status: overallStatus,
    complete: completeCount,
    partial: partialCount,
    failed: failedCount,
    notStarted: notStartedCount,
    timedOut: timedOutCount,
  };

  filtered.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const keyCmp = compareStrings(extensionKey(a.extension.id), extensionKey(b.extension.id));
    if (keyCmp !== 0) return keyCmp;
    return compareStrings(a.extension.installationKey, b.extension.installationKey);
  });

  const summary: { total: number } & Record<Severity, number> = {
    total: filtered.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const risk of filtered) {
    summary[risk.severity]++;
  }

  return {
    schemaVersion: 1,
    generatedAt: output.generatedAt,
    toolVersion: output.toolVersion,
    roots: output.roots,
    discovered: output.extensions.length,
    extensions: filtered,
    summary,
    activity: {
      filesRead,
      filesSkipped,
      filesSkippedLowerBound,
      bytesRead,
      networkRequests: output.enrich.requests,
      filesWritten: output.cachePath ? [output.cachePath] : [],
      threatIntelRequested: output.threatIntelRequested,
      metadataRequested: output.metadataRequested,
    },
    diagnostics,
    coverage: coverageSummary,
    ...(inventoryFailures.length > 0 ? { inventoryFailures } : {}),
    ...(unindexedCandidates.length > 0 ? { unindexedCandidates } : {}),
  };
}

function createEnrichDeadline(
  timeoutMs: number,
  parent?: AbortSignal,
): {
  readonly controller: AbortController;
  readonly cleanup: () => void;
} {
  const controller = new AbortController();
  const MAX_TIMER_DELAY_MS = 2_147_483_647;
  const deadlineMs = Math.min(MAX_TIMER_DELAY_MS, Math.max(1, 2 * timeoutMs + 2_000));
  const timer = setTimeout(() => {
    controller.abort(new DOMException('Enrichment deadline exceeded', 'TimeoutError'));
  }, deadlineMs);

  const onParentAbort = (): void => {
    controller.abort(parent?.reason);
  };
  if (parent) {
    if (parent.aborted) {
      controller.abort(parent.reason);
    } else {
      parent.addEventListener('abort', onParentAbort, { once: true });
    }
  }

  return {
    controller,
    cleanup(): void {
      clearTimeout(timer);
      if (parent) {
        parent.removeEventListener('abort', onParentAbort);
      }
    },
  };
}

/**
 * Execute the full scan pipeline: discover → manifest → graph → static code
 * scan → threat intel/metadata → `finalizeScan`.
 */
export async function runScan(options: RunScanOptions): Promise<ScanReport> {
  const nowFn = options.now ?? (() => new Date());
  const generatedAt = formatGeneratedAt(nowFn);
  const { config } = options;
  const diagnostics: ScanDiagnostic[] = [];

  const extraRoots: readonly RootSpec[] = [
    ...config.roots.map((p) => ({ path: p, fork: 'custom' as const })),
    ...(options.extraRoots ?? []),
  ];

  const discovered = await discoverExtensions({
    homeDir: options.homeDir,
    env: options.env,
    extraRoots,
  });
  diagnostics.push(...discovered.diagnostics);

  const manifestFindings = new Map<string, readonly Finding[]>();
  for (const ext of discovered.extensions) {
    manifestFindings.set(ext.installationKey, analyzeManifest(ext));
  }

  const builtGraph = buildDependencyGraph(discovered.extensions);
  diagnostics.push(...builtGraph.diagnostics);
  const graphAnalysis = analyzeGraph(builtGraph.graph);
  diagnostics.push(...graphAnalysis.diagnostics);

  const codeResults = new Map<string, ScanResult>();
  const coverageByExtension = new Map<string, ScanCoverage>();
  let done = 0;
  const total = discovered.extensions.length;

  await runWithConcurrency(discovered.extensions, config.concurrency, async (ext) => {
    if (options.signal?.aborted) {
      return;
    }
    try {
      const result = await scanExtension(ext, {
        maxFileBytes: config.maxFileBytes,
        maxFilesPerExtension: config.maxFilesPerExtension,
        maxTotalBytesPerExtension: config.maxTotalBytesPerExtension,
        timeoutMs: config.timeoutMs,
        concurrency: config.concurrency,
        onPartial: (snapshot) => {
          codeResults.set(ext.installationKey, {
            findings: snapshot.findings,
            diagnostics: snapshot.diagnostics,
            stats: snapshot.stats,
          });
        },
      });
      codeResults.set(ext.installationKey, result);
    } catch (err) {
      if (options.signal?.aborted) {
        const abortErr = new Error('ExtCheckup: scan cancelled.');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      const message = err instanceof Error ? err.message : String(err);
      const partial = codeResults.get(ext.installationKey);
      if (partial) {
        codeResults.set(ext.installationKey, {
          ...partial,
          stats: { ...partial.stats, truncated: true },
        });
        coverageByExtension.set(ext.installationKey, {
          status: 'partial',
          reason: `Static scan failed: ${message}`,
        });
      } else {
        coverageByExtension.set(ext.installationKey, {
          status: 'failed',
          reason: `Static scan failed: ${message}`,
        });
      }
      diagnostics.push({
        level: 'error',
        message: `Static scan failed for ${ext.id.publisher}.${ext.id.name}@${ext.id.version}: ${message}`,
        path: ext.installDir,
      });
    } finally {
      done++;
      options.onProgress?.(done, total);
    }
  });

  if (options.signal?.aborted) {
    const abortErr = new Error('ExtCheckup: scan cancelled.');
    abortErr.name = 'AbortError';
    throw abortErr;
  }

  const threatIntelRequested = config.threatIntelEnabled && options.threatIntel !== undefined;
  const metadataRequested = threatIntelRequested && config.metadataEnabled;
  const intelFindings = new Map<string, readonly Finding[]>();
  let enrichSummary: Pick<EnrichResult, 'requests' | 'diagnostics'> = {
    requests: [],
    diagnostics: [],
  };
  let cachePath: string | undefined;

  if (threatIntelRequested && options.threatIntel && discovered.extensions.length > 0) {
    const ti = options.threatIntel;
    const deadline = createEnrichDeadline(config.timeoutMs, options.signal);
    let lastPartial: EnrichPartial | null = null;

    try {
      const enriched = await enrichExtensions(
        discovered.extensions,
        ti.adapters,
        config.metadataEnabled ? ti.metadataAdapter : null,
        {
          threatIntelEnabled: true,
          metadataEnabled: config.metadataEnabled,
          timeoutMs: config.timeoutMs,
          signal: deadline.controller.signal,
          cacheDir: ti.cacheDir,
          blocklistUrl: config.blocklistUrl,
          cacheKey: ti.cacheKey,
          now: nowFn,
          onPartial: (partial) => {
            lastPartial = partial;
          },
          onCacheWrite: (payload) => {
            const written = commitCache(payload, ti.cacheDir, ti.cacheKey);
            if (written) {
              cachePath = written;
            } else {
              diagnostics.push({
                level: 'warn',
                message: `Failed to commit threat-intel cache under "${ti.cacheDir}".`,
              });
            }
          },
        },
      );

      for (const [key, findings] of enriched.findingsByExtension.entries()) {
        intelFindings.set(key, findings);
      }
      enrichSummary = {
        requests: enriched.requests,
        diagnostics: enriched.diagnostics,
      };

      if (deadline.controller.signal.aborted && !options.signal?.aborted) {
        diagnostics.push({
          level: 'warn',
          message: `Threat-intel enrichment hit the ${2 * config.timeoutMs + 2_000} ms deadline; kept settled verdicts and marked unsettled extensions unknown.`,
        });
        const snap = lastPartial as EnrichPartial | null;
        const settled = new Set(snap ? snap.settledExtensionKeys : []);
        for (const ext of discovered.extensions) {
          const extKey = extensionKey(ext.id);
          if (!settled.has(extKey) && !intelFindings.has(extKey)) {
            intelFindings.set(extKey, [unknownIntelFinding(ext)]);
          }
        }
      }
    } catch (err) {
      if (options.signal?.aborted) {
        const abortErr = new Error('ExtCheckup: scan cancelled.');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      const message = err instanceof Error ? err.message : String(err);
      if (deadline.controller.signal.aborted && lastPartial !== null) {
        const snap: EnrichPartial = lastPartial;
        diagnostics.push({
          level: 'warn',
          message: `Threat-intel enrichment hit the ${2 * config.timeoutMs + 2_000} ms deadline; kept settled verdicts and marked unsettled extensions unknown.`,
        });
        for (const [key, findings] of snap.findingsByExtension.entries()) {
          intelFindings.set(key, findings);
        }
        const settled = new Set(snap.settledExtensionKeys);
        for (const ext of discovered.extensions) {
          const extKey = extensionKey(ext.id);
          if (!settled.has(extKey) && !intelFindings.has(extKey)) {
            intelFindings.set(extKey, [unknownIntelFinding(ext)]);
          }
        }
        enrichSummary = {
          requests: snap.requests,
          diagnostics: snap.diagnostics,
        };
      } else {
        diagnostics.push({
          level: 'error',
          message: `Threat-intel phase failed unexpectedly: ${message}`,
        });
        for (const ext of discovered.extensions) {
          const extKey = extensionKey(ext.id);
          if (!intelFindings.has(extKey)) {
            intelFindings.set(extKey, [unknownIntelFinding(ext)]);
          }
        }
      }
    } finally {
      deadline.cleanup();
    }

    if (options.signal?.aborted) {
      const abortErr = new Error('ExtCheckup: scan cancelled.');
      abortErr.name = 'AbortError';
      throw abortErr;
    }
  }

  return finalizeScan({
    config,
    toolVersion: options.toolVersion,
    generatedAt,
    roots: discovered.roots,
    extensions: discovered.extensions,
    manifestFindings,
    graphFindings: graphAnalysis.findingsByExtension,
    codeResults,
    coverageByExtension,
    intelFindings,
    enrich: enrichSummary,
    cachePath,
    threatIntelRequested,
    metadataRequested,
    diagnostics,
    inventoryFailures: discovered.failures,
    unindexedCandidates: discovered.unindexed,
  });
}
