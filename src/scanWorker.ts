/**
 * Worker-threads entry point for isolated ExtCheckup scan tasks.
 *
 * Imports pure Node core modules only (zero `vscode` imports). Never writes
 * the cache directly — posts `{ type: 'cacheWrite', payload }` so the parent
 * runner commits atomically and owns `activity.filesWritten`.
 */

import { parentPort, workerData } from 'node:worker_threads';
import { analyzeGraph, buildDependencyGraph } from './analysis/graph';
import { analyzeManifest } from './analysis/manifest';
import {
  type FileParseCache,
  type ScanOptions,
  type ScanResult,
  type ScanStats,
  scanExtension,
} from './analysis/scanner';
import type { ExtCheckupConfig } from './config';
import { discoverExtensions } from './inventory';
import type { RootSpec } from './inventory/roots';
import {
  type EnrichPartial,
  type EnrichResult,
  enrichExtensions,
  type MarketplaceMetadataAdapter,
  type ThreatIntelAdapter,
} from './threat';
import type { CachePayload } from './threat/cache';
import { createIsMaliciousAdapter } from './threat/ismalicious';
import {
  extensionKey,
  type Finding,
  type InstalledExtension,
  type InventoryFailure,
  type MarketplaceMetadata,
  type NetworkRequest,
  type ScanDiagnostic,
  type ScannedRoot,
  type ThreatMatch,
  type UnindexedCandidate,
} from './types';

export interface SerializedThreatIntelFixture {
  readonly verdicts: Readonly<Record<string, ThreatMatch['verdict']>>;
  readonly metadata: Readonly<Record<string, MarketplaceMetadata>>;
}

export interface SerializedScanOptions {
  readonly config: ExtCheckupConfig;
  readonly homeDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly extraRoots?: readonly RootSpec[];
  readonly threatIntel?: {
    readonly cacheDir: string;
    readonly cacheKeyBase64: string;
    readonly isMalicious?: {
      readonly apiKey: string;
      readonly apiSecret: string;
    };
    readonly fixture?: SerializedThreatIntelFixture;
  };
  readonly nowIso: string;
  readonly toolVersion: string;
}

export interface PreparedScan {
  readonly roots: readonly ScannedRoot[];
  readonly extensions: readonly InstalledExtension[];
  readonly manifestEntries: readonly (readonly [string, readonly Finding[]])[];
  readonly graphEntries: readonly (readonly [string, readonly Finding[]])[];
  readonly threatIntelRequested: boolean;
  readonly metadataRequested: boolean;
  readonly diagnostics: readonly ScanDiagnostic[];
  readonly inventoryFailures?: readonly InventoryFailure[];
  readonly unindexedCandidates?: readonly UnindexedCandidate[];
}

export interface SerializedEnrichPartial {
  readonly findingsEntries: readonly (readonly [string, readonly Finding[]])[];
  readonly settledExtensionKeys: readonly string[];
  readonly requests: readonly NetworkRequest[];
  readonly diagnostics: readonly ScanDiagnostic[];
}

export interface SerializedEnrichResult {
  readonly findingsEntries: readonly (readonly [string, readonly Finding[]])[];
  readonly requests: readonly NetworkRequest[];
  readonly diagnostics: readonly ScanDiagnostic[];
}

export type WorkerTask =
  | { readonly type: 'prepare'; readonly options: SerializedScanOptions }
  | {
      readonly type: 'enrich';
      readonly extensions: readonly InstalledExtension[];
      readonly options: SerializedScanOptions;
    }
  | {
      readonly type: 'scanPool';
    }
  | {
      readonly type: 'scan';
      readonly taskId?: number;
      readonly installationKey: string;
      readonly extension: InstalledExtension;
      readonly options: Omit<ScanOptions, 'onPartial' | 'fileParseCache'>;
    };

export type PoolCommand =
  | {
      readonly type: 'scan';
      readonly taskId: number;
      readonly installationKey: string;
      readonly extension: InstalledExtension;
      readonly options: Omit<ScanOptions, 'onPartial' | 'fileParseCache'>;
    }
  | { readonly type: 'shutdown' };

export type WorkerResponse =
  | { readonly type: 'prepared'; readonly prepared: PreparedScan }
  | { readonly type: 'enriched'; readonly enrich: SerializedEnrichResult }
  | { readonly type: 'enrichPartial'; readonly partial: SerializedEnrichPartial }
  | { readonly type: 'cacheWrite'; readonly payload: CachePayload }
  | {
      readonly type: 'partial';
      readonly taskId?: number;
      readonly installationKey: string;
      readonly findings: readonly Finding[];
      readonly diagnostics: readonly ScanDiagnostic[];
      readonly stats: ScanStats;
    }
  | {
      readonly type: 'scanned';
      readonly taskId?: number;
      readonly installationKey: string;
      readonly result: ScanResult;
    }
  | {
      readonly type: 'error';
      readonly taskId?: number;
      readonly installationKey?: string;
      readonly message: string;
    };

function post(msg: WorkerResponse): void {
  parentPort?.postMessage(msg);
}

function serializePartial(partial: EnrichPartial): SerializedEnrichPartial {
  return {
    findingsEntries: [...partial.findingsByExtension.entries()],
    settledExtensionKeys: partial.settledExtensionKeys,
    requests: partial.requests,
    diagnostics: partial.diagnostics,
  };
}

function serializeEnrichResult(result: EnrichResult): SerializedEnrichResult {
  return {
    findingsEntries: [...result.findingsByExtension.entries()],
    requests: result.requests,
    diagnostics: result.diagnostics,
  };
}

function buildFixtureAdapters(
  fixture: SerializedThreatIntelFixture,
  nowIso: string,
): {
  readonly adapters: readonly ThreatIntelAdapter[];
  readonly metadataAdapter: MarketplaceMetadataAdapter;
} {
  const feedAdapter: ThreatIntelAdapter = {
    name: 'fixture',
    async check(ids): Promise<ThreatMatch[]> {
      return ids.map((id) => ({
        extension: id,
        verdict: fixture.verdicts[extensionKey(id)] ?? 'unknown',
        source: 'fixture',
        fetchedAt: nowIso,
      }));
    },
  };
  const metaAdapter: MarketplaceMetadataAdapter = {
    name: 'fixture-meta',
    async fetchMetadata(ids): Promise<MarketplaceMetadata[]> {
      const out: MarketplaceMetadata[] = [];
      for (const id of ids) {
        const entry = fixture.metadata[extensionKey(id)];
        if (entry) out.push(entry);
      }
      return out;
    },
  };
  return { adapters: [feedAdapter], metadataAdapter: metaAdapter };
}

async function runTask(task: WorkerTask): Promise<void> {
  if (task.type === 'prepare') {
    const { options } = task;
    const extraRoots: readonly RootSpec[] = [
      ...options.config.roots.map((path) => ({ path, fork: 'custom' as const })),
      ...(options.extraRoots ?? []),
    ];
    const discovered = await discoverExtensions({
      homeDir: options.homeDir,
      env: options.env,
      extraRoots,
    });
    const manifestEntries: [string, readonly Finding[]][] = [];
    for (const ext of discovered.extensions) {
      manifestEntries.push([ext.installationKey, analyzeManifest(ext)]);
    }
    const builtGraph = buildDependencyGraph(discovered.extensions);
    const graphAnalysis = analyzeGraph(builtGraph.graph);
    const threatIntelRequested =
      options.config.threatIntelEnabled && options.threatIntel !== undefined;
    const metadataRequested = threatIntelRequested && options.config.metadataEnabled;

    post({
      type: 'prepared',
      prepared: {
        roots: discovered.roots,
        extensions: discovered.extensions,
        manifestEntries,
        graphEntries: [...graphAnalysis.findingsByExtension.entries()],
        threatIntelRequested,
        metadataRequested,
        diagnostics: [
          ...discovered.diagnostics,
          ...builtGraph.diagnostics,
          ...graphAnalysis.diagnostics,
        ],
        inventoryFailures: discovered.failures,
        unindexedCandidates: discovered.unindexed,
      },
    });
    return;
  }

  if (task.type === 'enrich') {
    const { options, extensions } = task;
    const ti = options.threatIntel;
    if (!options.config.threatIntelEnabled || !ti) {
      post({
        type: 'enriched',
        enrich: { findingsEntries: [], requests: [], diagnostics: [] },
      });
      return;
    }

    const cacheKey = Buffer.from(ti.cacheKeyBase64, 'base64');
    const fixtureAdapters = ti.fixture ? buildFixtureAdapters(ti.fixture, options.nowIso) : null;
    const prodAdapters: ThreatIntelAdapter[] = [];
    if (!fixtureAdapters && ti.isMalicious) {
      prodAdapters.push(
        createIsMaliciousAdapter({
          apiKey: ti.isMalicious.apiKey,
          apiSecret: ti.isMalicious.apiSecret,
          timeoutMs: options.config.timeoutMs,
        }),
      );
    }
    const result = await enrichExtensions(
      extensions,
      fixtureAdapters ? fixtureAdapters.adapters : prodAdapters,
      fixtureAdapters ? fixtureAdapters.metadataAdapter : null,
      {
        threatIntelEnabled: true,
        metadataEnabled: options.config.metadataEnabled,
        timeoutMs: options.config.timeoutMs,
        cacheDir: ti.cacheDir,
        blocklistUrl: options.config.blocklistUrl,
        cacheKey,
        now: () => new Date(options.nowIso),
        ...(fixtureAdapters ? { skipDefaultBlocklist: true } : {}),
        onPartial: (partial) => {
          post({ type: 'enrichPartial', partial: serializePartial(partial) });
        },
        onCacheWrite: (payload) => {
          post({ type: 'cacheWrite', payload });
        },
      },
    );

    post({ type: 'enriched', enrich: serializeEnrichResult(result) });
    return;
  }

  if (task.type === 'scanPool') {
    const port = parentPort;
    if (!port) return;
    // Content-addressed parse cache shared strictly within this scan worker's lifetime.
    const poolParseCache: FileParseCache = new Map();
    port.on('message', (cmd: PoolCommand) => {
      if (cmd.type === 'shutdown') {
        poolParseCache.clear();
        port.close();
        return;
      }
      if (cmd.type === 'scan') {
        scanExtension(cmd.extension, {
          ...cmd.options,
          fileParseCache: poolParseCache,
          onPartial: (snapshot) => {
            post({
              type: 'partial',
              taskId: cmd.taskId,
              installationKey: cmd.installationKey,
              findings: snapshot.findings,
              diagnostics: snapshot.diagnostics,
              stats: snapshot.stats,
            });
          },
        })
          .then((result) => {
            post({
              type: 'scanned',
              taskId: cmd.taskId,
              installationKey: cmd.installationKey,
              result,
            });
          })
          .catch((err) => {
            const message = err instanceof Error ? err.message : String(err);
            post({
              type: 'error',
              taskId: cmd.taskId,
              installationKey: cmd.installationKey,
              message,
            });
          });
      }
    });
    return;
  }

  const result = await scanExtension(task.extension, {
    ...task.options,
    onPartial: (snapshot) => {
      post({
        type: 'partial',
        ...(task.taskId !== undefined ? { taskId: task.taskId } : {}),
        installationKey: task.installationKey,
        findings: snapshot.findings,
        diagnostics: snapshot.diagnostics,
        stats: snapshot.stats,
      });
    },
  });
  post({
    type: 'scanned',
    ...(task.taskId !== undefined ? { taskId: task.taskId } : {}),
    installationKey: task.installationKey,
    result,
  });
}

if (parentPort && workerData) {
  runTask(workerData as WorkerTask).catch((err) => {
    const task = workerData as WorkerTask;
    const message = err instanceof Error ? err.message : String(err);
    post({
      type: 'error',
      ...(task.type === 'scan'
        ? {
            ...(task.taskId !== undefined ? { taskId: task.taskId } : {}),
            installationKey: task.installationKey,
          }
        : {}),
      message,
    });
  });
}
