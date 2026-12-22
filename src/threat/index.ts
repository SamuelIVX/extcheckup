/**
 * Threat-intelligence and marketplace metadata enrichment orchestrator.
 *
 * Enforces opt-in identity-only egress, HTTPS-only endpoints, fail-closed
 * verdict merging (`malicious > suspicious > unknown > clean`), HMAC-validated
 * cache reads, caller-owned cache commits (`onCacheWrite`), and partial
 * progress streaming (`onPartial`).
 */

import { sortFindings } from '../analysis/rules-manifest';
import {
  type ExtensionId,
  extensionKey,
  type Finding,
  type InstalledExtension,
  type MarketplaceMetadata,
  type NetworkRequest,
  type ScanDiagnostic,
  type ThreatMatch,
} from '../types';
import { dotJoinedId, fetchBlocklist, isAmbiguousBlocklistId } from './blocklist';
import {
  BLOCKLIST_TTL_MS,
  type CachedMetadataEntry,
  type CachePayload,
  commitCache,
  isCacheFresh,
  METADATA_TTL_MS,
  readCache,
} from './cache';
import { isValidHttpsUrl, runWithConcurrency } from './http';
import { createMarketplaceMetadataAdapter, evaluateMetadataFindings } from './metadata';

export { type CachePayload, commitCache };

export interface AdapterTelemetry {
  readonly requests: NetworkRequest[];
  readonly diagnostics: ScanDiagnostic[];
  readonly onAttempt?: () => void;
}

export interface ThreatIntelAdapter {
  readonly name: string;
  /** Checks identity only. Must never receive source. */
  check(
    extensions: readonly ExtensionId[],
    signal: AbortSignal,
    telemetry?: AdapterTelemetry,
  ): Promise<ThreatMatch[]>;
}

export interface MarketplaceMetadataAdapter {
  readonly name: string;
  fetchMetadata(
    extensions: readonly ExtensionId[],
    signal: AbortSignal,
    telemetry?: AdapterTelemetry,
  ): Promise<MarketplaceMetadata[]>;
}

export interface EnrichOptions {
  readonly threatIntelEnabled: boolean;
  readonly metadataEnabled: boolean;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly onPartial?: (partial: EnrichPartial) => void;
  readonly onCacheWrite?: (payload: CachePayload) => void;
  readonly cacheDir: string;
  readonly blocklistUrl: string;
  readonly cacheKey: Buffer;
  readonly now?: () => Date;
  readonly fetchImpl?: typeof fetch;
  /** Skip the default public blocklist fetch (used only by offline fixture tests). */
  readonly skipDefaultBlocklist?: boolean;
}

export interface EnrichPartial {
  readonly findingsByExtension: ReadonlyMap<string, readonly Finding[]>;
  readonly settledExtensionKeys: readonly string[];
  readonly requests: readonly NetworkRequest[];
  readonly diagnostics: readonly ScanDiagnostic[];
}

export interface EnrichResult {
  readonly matches: readonly ThreatMatch[];
  readonly metadata: readonly MarketplaceMetadata[];
  readonly findingsByExtension: ReadonlyMap<string, readonly Finding[]>;
  readonly requests: readonly NetworkRequest[];
  readonly diagnostics: readonly ScanDiagnostic[];
}

type Verdict = ThreatMatch['verdict'];

/**
 * Merge verdicts from multiple feeds using fail-closed precedence:
 * `malicious > suspicious > unknown > clean`.
 */
export function mergeVerdicts(verdicts: readonly Verdict[]): Verdict {
  if (verdicts.includes('malicious')) return 'malicious';
  if (verdicts.includes('suspicious')) return 'suspicious';
  if (verdicts.length === 0 || verdicts.includes('unknown')) return 'unknown';
  return 'clean';
}

function addFinding(map: Map<string, Finding[]>, key: string, finding: Finding): void {
  const existing = map.get(key);
  if (existing) {
    existing.push(finding);
  } else {
    map.set(key, [finding]);
  }
}

function cloneFindingsMap(raw: Map<string, Finding[]>): ReadonlyMap<string, readonly Finding[]> {
  const out = new Map<string, readonly Finding[]>();
  for (const [key, list] of [...raw.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
  )) {
    out.set(key, sortFindings(list));
  }
  return out;
}

function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function createAbortSignal(
  timeoutMs: number,
  parent?: AbortSignal,
): {
  readonly signal: AbortSignal;
  readonly cleanup: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(
    () => {
      controller.abort(new DOMException('Feed timeout', 'TimeoutError'));
    },
    Math.max(1, timeoutMs),
  );

  const onAbort = (): void => {
    controller.abort(parent?.reason);
  };
  if (parent) {
    if (parent.aborted) {
      controller.abort(parent.reason);
    } else {
      parent.addEventListener('abort', onAbort, { once: true });
    }
  }
  return {
    signal: controller.signal,
    cleanup(): void {
      clearTimeout(timer);
      if (parent) {
        parent.removeEventListener('abort', onAbort);
      }
    },
  };
}

/**
 * Enrich discovered extensions with threat-intel verdicts and optional
 * marketplace metadata. Never writes cache files directly; calls
 * `options.onCacheWrite(payload)` at most once when fresh data is fetched.
 */
export async function enrichExtensions(
  extensions: readonly InstalledExtension[],
  adapters: readonly ThreatIntelAdapter[],
  metadataAdapter: MarketplaceMetadataAdapter | null,
  options: EnrichOptions,
): Promise<EnrichResult> {
  // Master switch gates ALL outbound network (including metadata).
  if (!options.threatIntelEnabled) {
    return {
      matches: [],
      metadata: [],
      findingsByExtension: new Map(),
      requests: [],
      diagnostics: [],
    };
  }

  const now = (options.now ?? (() => new Date()))();
  const diagnostics: ScanDiagnostic[] = [];
  const requests: NetworkRequest[] = [];
  const findingsRaw = new Map<string, Finding[]>();
  const settledKeys = new Set<string>();

  // Deduplicate by identity (extensionKey) in deterministic sorted order.
  const uniqueByKey = new Map<string, ExtensionId>();
  for (const ext of extensions) {
    const key = extensionKey(ext.id);
    if (!uniqueByKey.has(key)) {
      uniqueByKey.set(key, ext.id);
    }
  }
  const uniqueEntries = [...uniqueByKey.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0,
  );
  const uniqueIds = uniqueEntries.map(([, id]) => id);

  const emitPartial = (): void => {
    if (!options.onPartial) return;
    options.onPartial({
      findingsByExtension: cloneFindingsMap(findingsRaw),
      settledExtensionKeys: [...settledKeys].sort(),
      requests: [...requests],
      diagnostics: [...diagnostics],
    });
  };

  const cached = readCache(options.cacheDir, options.cacheKey, diagnostics);
  const cachedBlocklist = cached?.payload.blocklist ?? null;
  const cachedMetadata: Record<string, CachedMetadataEntry> = {
    ...(cached?.payload.metadata ?? {}),
  };

  let fetchedFreshData = false;
  // Use an epoch sentinel when no cache exists so a failed blocklist fetch is
  // never persisted as a fresh empty blocklist after a successful metadata fetch.
  let nextBlocklist = cachedBlocklist ?? {
    fetchedAt: new Date(0).toISOString(),
    url: '',
    ids: [],
  };

  const matchesByExt = new Map<string, ThreatMatch[]>();
  const pushMatch = (key: string, match: ThreatMatch): void => {
    const list = matchesByExt.get(key);
    if (list) {
      list.push(match);
    } else {
      matchesByExt.set(key, [match]);
    }
  };

  // 1. Default blocklist ALWAYS runs alongside any optional adapters (max 2 in flight).
  const blocklistMatchesUrl =
    cachedBlocklist !== null && cachedBlocklist.url === options.blocklistUrl;
  const blocklistFresh =
    blocklistMatchesUrl && isCacheFresh(cachedBlocklist.fetchedAt, BLOCKLIST_TTL_MS, now);

  const runBlocklistTask = async (): Promise<void> => {
    let blocklistIds: ReadonlySet<string> | null = null;
    let blocklistStaleIds: ReadonlySet<string> | null = null;
    let blocklistOk = false;

    if (blocklistFresh && cachedBlocklist) {
      blocklistIds = new Set(cachedBlocklist.ids.map((id) => id.toLowerCase()));
      blocklistOk = true;
    } else {
      const fetched = await fetchBlocklist({
        url: options.blocklistUrl,
        timeoutMs: options.timeoutMs,
        signal: options.signal,
        now,
        requests,
        diagnostics,
        onAttempt: emitPartial,
        fetchImpl: options.fetchImpl,
      });
      emitPartial();

      if (fetched.ok) {
        blocklistIds = new Set(fetched.ids);
        blocklistOk = true;
        nextBlocklist = {
          fetchedAt: fetched.fetchedAt,
          url: options.blocklistUrl,
          ids: fetched.ids,
        };
        fetchedFreshData = true;
      } else if (blocklistMatchesUrl && cachedBlocklist) {
        blocklistStaleIds = new Set(cachedBlocklist.ids.map((id) => id.toLowerCase()));
      }
    }

    for (const [key, id] of uniqueEntries) {
      if (isAmbiguousBlocklistId(id)) {
        pushMatch(key, {
          extension: id,
          verdict: 'unknown',
          source: 'blocklist',
          fetchedAt: now.toISOString(),
        });
        continue;
      }
      const joined = dotJoinedId(id);
      if (blocklistOk && blocklistIds) {
        const listed = blocklistIds.has(joined);
        const match: ThreatMatch = {
          extension: id,
          verdict: listed ? 'malicious' : 'clean',
          source: 'blocklist',
          ...(listed && isValidHttpsUrl(options.blocklistUrl)
            ? { reference: options.blocklistUrl }
            : {}),
          fetchedAt: nextBlocklist.fetchedAt,
        };
        pushMatch(key, match);
        if (listed && !settledKeys.has(key)) {
          addFinding(findingsRaw, key, {
            code: 'KNOWN_MALICIOUS',
            severity: 'critical',
            title: 'Listed on malicious-extension threat feed',
            detail: `Extension ${id.publisher}.${id.name}@${id.version} matched malicious verdict from blocklist.`,
            source: 'threat-intel',
            ...(match.reference ? { reference: match.reference } : {}),
          });
          settledKeys.add(key);
        }
      } else if (blocklistStaleIds?.has(joined)) {
        diagnostics.push({
          level: 'warn',
          message: `Blocklist refresh failed; retaining stale malicious verdict for "${joined}".`,
        });
        pushMatch(key, {
          extension: id,
          verdict: 'malicious',
          source: 'blocklist',
          ...(isValidHttpsUrl(options.blocklistUrl) ? { reference: options.blocklistUrl } : {}),
          fetchedAt: cachedBlocklist?.fetchedAt ?? now.toISOString(),
        });
        if (!settledKeys.has(key)) {
          addFinding(findingsRaw, key, {
            code: 'KNOWN_MALICIOUS',
            severity: 'critical',
            title: 'Listed on malicious-extension threat feed',
            detail: `Extension ${id.publisher}.${id.name}@${id.version} matched stale malicious verdict from blocklist.`,
            source: 'threat-intel',
            ...(isValidHttpsUrl(options.blocklistUrl) ? { reference: options.blocklistUrl } : {}),
          });
          settledKeys.add(key);
        }
      } else {
        pushMatch(key, {
          extension: id,
          verdict: 'unknown',
          source: 'blocklist',
          fetchedAt: now.toISOString(),
        });
      }
    }
    emitPartial();
  };

  const telemetry: AdapterTelemetry = { requests, diagnostics, onAttempt: emitPartial };
  const feedTasks: readonly (() => Promise<void>)[] = [
    ...(options.skipDefaultBlocklist ? [] : [runBlocklistTask]),
    ...adapters.map((adapter) => async (): Promise<void> => {
      if (options.signal?.aborted) {
        for (const [key, id] of uniqueEntries) {
          pushMatch(key, {
            extension: id,
            verdict: 'unknown',
            source: adapter.name,
            fetchedAt: now.toISOString(),
          });
        }
        return;
      }
      const combined = createAbortSignal(options.timeoutMs, options.signal);
      try {
        const results = await raceWithAbort(
          adapter.check(uniqueIds, combined.signal, telemetry),
          combined.signal,
        );
        const byKey = new Map<string, ThreatMatch>();
        for (const match of results) {
          byKey.set(extensionKey(match.extension), match);
        }
        for (const [key, id] of uniqueEntries) {
          const hit = byKey.get(key);
          if (hit) {
            const safeRef =
              hit.reference && isValidHttpsUrl(hit.reference) ? hit.reference : undefined;
            const normalizedMatch: ThreatMatch = {
              ...hit,
              ...(safeRef ? { reference: safeRef } : { reference: undefined }),
            };
            pushMatch(key, normalizedMatch);
            // A malicious verdict cannot be overridden by any other feed; settle immediately
            // so partial snapshots retain it even if another adapter hangs or crashes.
            if (normalizedMatch.verdict === 'malicious' && !settledKeys.has(key)) {
              addFinding(findingsRaw, key, {
                code: 'KNOWN_MALICIOUS',
                severity: 'critical',
                title: 'Listed on malicious-extension threat feed',
                detail: `Extension ${id.publisher}.${id.name}@${id.version} matched malicious verdict from ${normalizedMatch.source}.`,
                source: 'threat-intel',
                ...(normalizedMatch.reference ? { reference: normalizedMatch.reference } : {}),
              });
              settledKeys.add(key);
            }
          } else {
            pushMatch(key, {
              extension: id,
              verdict: 'unknown',
              source: adapter.name,
              fetchedAt: now.toISOString(),
            });
          }
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        diagnostics.push({
          level: 'warn',
          message: `Threat-intel adapter "${adapter.name}" failed: ${reason}.`,
        });
        for (const [key, id] of uniqueEntries) {
          pushMatch(key, {
            extension: id,
            verdict: 'unknown',
            source: adapter.name,
            fetchedAt: now.toISOString(),
          });
        }
      } finally {
        combined.cleanup();
        emitPartial();
      }
    }),
  ];

  await runWithConcurrency(feedTasks, 2, async (task) => task());

  // Merge verdicts per extension and emit findings.
  const allMatches: ThreatMatch[] = [];
  for (const [key, id] of uniqueEntries) {
    const extMatches = matchesByExt.get(key) ?? [];
    allMatches.push(...extMatches);

    if (settledKeys.has(key)) {
      emitPartial();
      continue;
    }

    const merged = mergeVerdicts(extMatches.map((m) => m.verdict));
    if (merged === 'malicious') {
      const mal = extMatches.find((m) => m.verdict === 'malicious');
      addFinding(findingsRaw, key, {
        code: 'KNOWN_MALICIOUS',
        severity: 'critical',
        title: 'Listed on malicious-extension threat feed',
        detail: `Extension ${id.publisher}.${id.name}@${id.version} matched malicious verdict from ${mal?.source ?? 'threat-intel'}.`,
        source: 'threat-intel',
        ...(mal?.reference ? { reference: mal.reference } : {}),
      });
    } else if (merged === 'unknown') {
      addFinding(findingsRaw, key, {
        code: 'THREAT_INTEL_UNKNOWN',
        severity: 'info',
        title: 'Threat intelligence verdict unavailable',
        detail: `Could not verify ${id.publisher}.${id.name}@${id.version} against all configured threat-intel feeds.`,
        source: 'threat-intel',
      });
    }
    settledKeys.add(key);
    emitPartial();
  }

  // 3. Optional marketplace metadata (only when BOTH threatIntelEnabled && metadataEnabled).
  const metadataResults: MarketplaceMetadata[] = [];
  if (options.metadataEnabled && uniqueEntries.length > 0) {
    const toFetch: ExtensionId[] = [];
    for (const [key, id] of uniqueEntries) {
      const entry = cachedMetadata[key];
      if (entry && isCacheFresh(entry.fetchedAt, METADATA_TTL_MS, now)) {
        metadataResults.push(entry.value);
      } else {
        toFetch.push(id);
      }
    }

    if (toFetch.length > 0 && !options.signal?.aborted) {
      const adapter =
        metadataAdapter ??
        createMarketplaceMetadataAdapter({
          timeoutMs: options.timeoutMs,
          requests,
          diagnostics,
          onAttempt: emitPartial,
          fetchImpl: options.fetchImpl,
        });
      const combined = createAbortSignal(options.timeoutMs, options.signal);
      try {
        const fetchedMeta = await raceWithAbort(
          adapter.fetchMetadata(toFetch, combined.signal, telemetry),
          combined.signal,
        );
        for (const meta of fetchedMeta) {
          const key = extensionKey(meta.extension);
          metadataResults.push(meta);
          cachedMetadata[key] = {
            fetchedAt: now.toISOString(),
            value: meta,
          };
          fetchedFreshData = true;
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        diagnostics.push({
          level: 'warn',
          message: `Marketplace metadata adapter "${adapter.name}" failed: ${reason}.`,
        });
      } finally {
        combined.cleanup();
        emitPartial();
      }
    }

    for (const meta of metadataResults) {
      const key = extensionKey(meta.extension);
      for (const finding of evaluateMetadataFindings(meta, now)) {
        addFinding(findingsRaw, key, finding);
      }
    }
    emitPartial();
  }

  if (fetchedFreshData && options.onCacheWrite) {
    options.onCacheWrite({
      cacheVersion: 1,
      payload: {
        blocklist: nextBlocklist,
        metadata: cachedMetadata,
      },
    });
  }

  return {
    matches: allMatches,
    metadata: metadataResults,
    findingsByExtension: cloneFindingsMap(findingsRaw),
    requests,
    diagnostics,
  };
}
