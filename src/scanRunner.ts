/**
 * Isolated `worker_threads` scan runner (Spec 08 R2, R3, Failure 1–2).
 *
 * Orchestrates prepare, concurrent enrich (parent-owned cache commits), and a
 * bounded pool of per-extension scan workers with hard timeouts, partial
 * snapshot retention, cancellation, and pure `finalizeScan()` assembly.
 */

import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import type * as vscode from 'vscode';
import type { ScanResult } from './analysis/scanner';
import { classifyCodeCoverage, finalizeScan } from './scan';
import type {
  PoolCommand,
  PreparedScan,
  SerializedEnrichPartial,
  SerializedEnrichResult,
  SerializedScanOptions,
  WorkerResponse,
  WorkerTask,
} from './scanWorker';
import { commitCache } from './threat/cache';
import {
  extensionKey,
  type Finding,
  type InstalledExtension,
  type NetworkRequest,
  type ScanCoverage,
  type ScanDiagnostic,
  type ScanReport,
} from './types';

export interface RunScanInWorkerOptions {
  readonly options: SerializedScanOptions;
  readonly token?: vscode.CancellationToken;
  readonly onProgress?: (done: number, total: number) => void;
  readonly workerPath?: string;
}

const MAX_TIMER_DELAY_MS = 2_147_483_647;
const GRACE_MS = 2_000;

function clampedDelay(ms: number): number {
  return Math.min(MAX_TIMER_DELAY_MS, Math.max(1, ms));
}

function makeAbortError(): Error {
  const err = new Error('ExtCheckup: scan cancelled.');
  err.name = 'AbortError';
  return err;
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

function emptyScanResult(timedOut: boolean): ScanResult {
  return {
    findings: [],
    diagnostics: [],
    stats: {
      filesRead: 0,
      filesSkipped: 0,
      filesSkippedLowerBound: false,
      bytesRead: 0,
      truncated: timedOut,
      timedOut,
    },
  };
}

/**
 * Execute a full scan across isolated worker threads and assemble the final
 * `ScanReport` via pure `finalizeScan()`.
 */
export async function runScanInWorker(opts: RunScanInWorkerOptions): Promise<ScanReport> {
  const { options, token, onProgress } = opts;
  const workerFile = opts.workerPath ?? join(__dirname, 'scanWorker.js');
  const activeWorkers = new Set<Worker>();

  const terminateAll = async (): Promise<void> => {
    const workers = [...activeWorkers];
    activeWorkers.clear();
    await Promise.all(workers.map((w) => w.terminate().catch(() => 0)));
  };

  if (token?.isCancellationRequested) {
    throw makeAbortError();
  }

  let cancelled = false;
  const cancelDisposable = token?.onCancellationRequested(() => {
    cancelled = true;
    void terminateAll();
  });

  try {
    // 1. Prepare worker (discovery + manifest + graph) under hard deadline.
    const prepared = await new Promise<PreparedScan>((resolve, reject) => {
      let settled = false;
      const worker = new Worker(workerFile, {
        workerData: { type: 'prepare', options } satisfies WorkerTask,
      });
      activeWorkers.add(worker);

      const timer = setTimeout(
        () => {
          if (settled) return;
          settled = true;
          activeWorkers.delete(worker);
          void worker.terminate().catch(() => 0);
          reject(
            new Error(`Prepare worker timed out after ${options.config.timeoutMs + GRACE_MS} ms.`),
          );
        },
        clampedDelay(options.config.timeoutMs + GRACE_MS),
      );

      const finish = (fn: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        activeWorkers.delete(worker);
        fn();
      };

      worker.on('message', (msg: WorkerResponse) => {
        if (msg.type === 'prepared') {
          finish(() => resolve(msg.prepared));
        } else if (msg.type === 'error') {
          finish(() => reject(new Error(msg.message)));
        }
      });
      worker.on('error', (err) => {
        finish(() => reject(cancelled ? makeAbortError() : err));
      });
      worker.on('exit', (code) => {
        if (!settled) {
          finish(() =>
            reject(
              cancelled
                ? makeAbortError()
                : new Error(`Prepare worker exited unexpectedly with code ${code}.`),
            ),
          );
        }
      });
    });

    if (cancelled) {
      throw makeAbortError();
    }

    const diagnostics: ScanDiagnostic[] = [...prepared.diagnostics];
    const codeResults = new Map<string, ScanResult>();
    const coverageByExtension = new Map<string, ScanCoverage>();
    const intelFindings = new Map<string, readonly Finding[]>();
    let enrichRequests: readonly NetworkRequest[] = [];
    let enrichDiagnostics: readonly ScanDiagnostic[] = [];
    let cachePath: string | undefined;

    // 2. Concurrent enrich worker (when threat intel is requested).
    const enrichPromise: Promise<void> =
      prepared.threatIntelRequested &&
      options.threatIntel !== undefined &&
      prepared.extensions.length > 0
        ? new Promise<void>((resolve) => {
            const ti = options.threatIntel;
            if (!ti) {
              resolve();
              return;
            }
            const cacheKey = Buffer.from(ti.cacheKeyBase64, 'base64');
            let settled = false;
            let lastPartial: SerializedEnrichPartial | null = null;

            const worker = new Worker(workerFile, {
              workerData: {
                type: 'enrich',
                extensions: prepared.extensions,
                options,
              } satisfies WorkerTask,
            });
            activeWorkers.add(worker);

            const applyFallback = (level: 'warn' | 'error', message: string): void => {
              diagnostics.push({ level, message });
              const settledSet = new Set(lastPartial?.settledExtensionKeys ?? []);
              if (lastPartial) {
                for (const [k, v] of lastPartial.findingsEntries) {
                  intelFindings.set(k, v);
                }
                enrichRequests = lastPartial.requests;
                enrichDiagnostics = lastPartial.diagnostics;
              }
              for (const ext of prepared.extensions) {
                const key = extensionKey(ext.id);
                if (!settledSet.has(key) && !intelFindings.has(key)) {
                  intelFindings.set(key, [unknownIntelFinding(ext)]);
                }
              }
            };

            const timer = setTimeout(
              () => {
                if (settled) return;
                settled = true;
                activeWorkers.delete(worker);
                void worker.terminate().catch(() => 0);
                applyFallback(
                  'warn',
                  `Enrich worker timed out after ${2 * options.config.timeoutMs + GRACE_MS} ms; kept settled verdicts and marked unsettled extensions unknown.`,
                );
                resolve();
              },
              clampedDelay(2 * options.config.timeoutMs + GRACE_MS),
            );

            const finish = (cb: () => void): void => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              activeWorkers.delete(worker);
              cb();
              resolve();
            };

            worker.on('message', (msg: WorkerResponse) => {
              if (msg.type === 'enrichPartial') {
                lastPartial = msg.partial;
              } else if (msg.type === 'cacheWrite') {
                if (settled) return;
                // Parent runner owns cache commit so activity.filesWritten survives worker kill.
                const written = commitCache(msg.payload, ti.cacheDir, cacheKey);
                if (written) {
                  cachePath = written;
                } else {
                  diagnostics.push({
                    level: 'warn',
                    message: `Failed to commit threat-intel cache under "${ti.cacheDir}".`,
                  });
                }
              } else if (msg.type === 'enriched') {
                const enriched: SerializedEnrichResult = msg.enrich;
                finish(() => {
                  for (const [k, v] of enriched.findingsEntries) {
                    intelFindings.set(k, v);
                  }
                  enrichRequests = enriched.requests;
                  enrichDiagnostics = enriched.diagnostics;
                });
              } else if (msg.type === 'error') {
                finish(() => applyFallback('error', `Enrich worker failed: ${msg.message}`));
              }
            });
            worker.on('error', (err) => {
              const message = err instanceof Error ? err.message : String(err);
              finish(() => applyFallback('error', `Enrich worker crashed: ${message}`));
            });
            worker.on('exit', (code) => {
              if (!settled) {
                finish(() =>
                  applyFallback('error', `Enrich worker exited unexpectedly with code ${code}.`),
                );
              }
            });
          })
        : Promise.resolve();

    // 3. Persistent bounded pool of reusable scan workers (respawns on timeout/crash).
    const total = prepared.extensions.length;
    let nextIdx = 0;
    let nextTaskId = 1;
    let done = 0;
    const poolSize = Math.min(Math.max(1, options.config.concurrency), Math.max(1, total));
    const scanTaskOptions = {
      maxFileBytes: options.config.maxFileBytes,
      maxFilesPerExtension: options.config.maxFilesPerExtension,
      maxTotalBytesPerExtension: options.config.maxTotalBytesPerExtension,
      timeoutMs: options.config.timeoutMs,
      concurrency: options.config.concurrency,
    };

    const spawnScanWorker = (): Worker => {
      const w = new Worker(workerFile, {
        workerData: { type: 'scanPool' } satisfies WorkerTask,
      });
      activeWorkers.add(w);
      return w;
    };

    const runOnSlot = async (): Promise<void> => {
      let worker: Worker | null = null;
      try {
        while (!cancelled && !stopped && nextIdx < total) {
          const idx = nextIdx++;
          const ext = prepared.extensions[idx];
          if (!ext) break;
          if (!worker) {
            worker = spawnScanWorker();
          }
          const currentWorker = worker;
          const taskId = nextTaskId++;

          const shouldReplace = await new Promise<boolean>((resolve) => {
            let settled = false;
            let lastPartial: ScanResult | null = null;

            const onMessage = (msg: WorkerResponse): void => {
              if (msg.type !== 'partial' && msg.type !== 'scanned' && msg.type !== 'error') return;
              if (msg.taskId !== taskId) return;
              if (msg.type === 'partial') {
                lastPartial = {
                  findings: msg.findings,
                  diagnostics: msg.diagnostics,
                  stats: msg.stats,
                };
              } else if (msg.type === 'scanned') {
                finish(false, () => {
                  codeResults.set(ext.installationKey, msg.result);
                  coverageByExtension.set(ext.installationKey, classifyCodeCoverage(msg.result));
                });
              } else if (msg.type === 'error') {
                finish(false, () => {
                  // Crash/error preserves last partial snapshot with stats.timedOut unchanged, marked truncated.
                  if (lastPartial) {
                    codeResults.set(ext.installationKey, {
                      ...lastPartial,
                      stats: { ...lastPartial.stats, truncated: true },
                    });
                    coverageByExtension.set(ext.installationKey, {
                      status: 'partial',
                      reason: `Scan worker failed: ${msg.message}`,
                    });
                  } else {
                    coverageByExtension.set(ext.installationKey, {
                      status: 'failed',
                      reason: `Scan worker failed: ${msg.message}`,
                    });
                  }
                  diagnostics.push({
                    level: 'error',
                    message: `Scan worker failed for ${ext.id.publisher}.${ext.id.name}@${ext.id.version}: ${msg.message}`,
                    path: ext.installDir,
                  });
                });
              }
            };

            const onError = (err: unknown): void => {
              const message = err instanceof Error ? err.message : String(err);
              finish(true, () => {
                if (lastPartial) {
                  codeResults.set(ext.installationKey, {
                    ...lastPartial,
                    stats: { ...lastPartial.stats, truncated: true },
                  });
                  coverageByExtension.set(ext.installationKey, {
                    status: 'partial',
                    reason: `Scan worker crashed: ${message}`,
                  });
                } else {
                  coverageByExtension.set(ext.installationKey, {
                    status: 'failed',
                    reason: `Scan worker crashed: ${message}`,
                  });
                }
                diagnostics.push({
                  level: 'error',
                  message: `Scan worker crashed for ${ext.id.publisher}.${ext.id.name}@${ext.id.version}: ${message}`,
                  path: ext.installDir,
                });
              });
            };

            const onExit = (code: number): void => {
              if (!settled) {
                finish(true, () => {
                  if (lastPartial) {
                    codeResults.set(ext.installationKey, {
                      ...lastPartial,
                      stats: { ...lastPartial.stats, truncated: true },
                    });
                    coverageByExtension.set(ext.installationKey, {
                      status: 'partial',
                      reason: `Scan worker exited unexpectedly (${code}).`,
                    });
                  } else {
                    coverageByExtension.set(ext.installationKey, {
                      status: 'failed',
                      reason: `Scan worker exited unexpectedly (${code}).`,
                    });
                  }
                  diagnostics.push({
                    level: 'error',
                    message: `Scan worker exited unexpectedly (${code}) for ${ext.id.publisher}.${ext.id.name}@${ext.id.version}.`,
                    path: ext.installDir,
                  });
                });
              }
            };

            const detachListeners = (): void => {
              currentWorker.off('message', onMessage);
              currentWorker.off('error', onError);
              currentWorker.off('exit', onExit);
            };

            const timer = setTimeout(
              () => {
                if (settled) return;
                settled = true;
                detachListeners();
                const partial = lastPartial ?? emptyScanResult(true);
                codeResults.set(ext.installationKey, {
                  findings: partial.findings,
                  diagnostics: partial.diagnostics,
                  stats: { ...partial.stats, truncated: true, timedOut: true },
                });
                coverageByExtension.set(ext.installationKey, {
                  status: 'partial',
                  reason: `Hard timeout after ${options.config.timeoutMs + GRACE_MS} ms.`,
                });
                diagnostics.push({
                  level: 'warn',
                  message: `Extension scan hard-timed out after ${options.config.timeoutMs + GRACE_MS} ms for ${ext.id.publisher}.${ext.id.name}@${ext.id.version}.`,
                  path: ext.installDir,
                });
                // Keep slot and activeWorkers ownership until termination finishes.
                void currentWorker
                  .terminate()
                  .catch(() => 0)
                  .finally(() => {
                    activeWorkers.delete(currentWorker);
                    done++;
                    onProgress?.(done, total);
                    resolve(true);
                  });
              },
              clampedDelay(options.config.timeoutMs + GRACE_MS),
            );

            const finish = (replaceWorker: boolean, cb: () => void): void => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              detachListeners();
              if (replaceWorker) {
                activeWorkers.delete(currentWorker);
              }
              cb();
              done++;
              onProgress?.(done, total);
              resolve(replaceWorker);
            };

            currentWorker.on('message', onMessage);
            currentWorker.on('error', onError);
            currentWorker.on('exit', onExit);
            currentWorker.postMessage({
              type: 'scan',
              taskId,
              installationKey: ext.installationKey,
              extension: ext,
              options: scanTaskOptions,
            } satisfies PoolCommand);
          });

          if (shouldReplace) {
            worker = null;
          }
        }
      } finally {
        if (worker) {
          activeWorkers.delete(worker);
          try {
            worker.postMessage({ type: 'shutdown' } satisfies PoolCommand);
          } catch {
            // Worker may already be exiting.
          }
          await worker.terminate().catch(() => 0);
        }
      }
    };

    let stopped = false;
    const workers = Array.from({ length: total === 0 ? 0 : poolSize }, () => runOnSlot());

    try {
      await Promise.all([...workers, enrichPromise]);
    } catch (err) {
      stopped = true;
      throw err;
    }

    if (cancelled) {
      throw makeAbortError();
    }

    return finalizeScan({
      config: options.config,
      toolVersion: options.toolVersion,
      generatedAt: options.nowIso,
      roots: prepared.roots,
      extensions: prepared.extensions,
      manifestFindings: new Map(prepared.manifestEntries),
      graphFindings: new Map(prepared.graphEntries),
      codeResults,
      coverageByExtension,
      intelFindings,
      enrich: { requests: enrichRequests, diagnostics: enrichDiagnostics },
      cachePath,
      threatIntelRequested: prepared.threatIntelRequested,
      metadataRequested: prepared.metadataRequested,
      diagnostics,
      inventoryFailures: prepared.inventoryFailures,
      unindexedCandidates: prepared.unindexedCandidates,
    });
  } finally {
    cancelDisposable?.dispose();
    await terminateAll();
  }
}
