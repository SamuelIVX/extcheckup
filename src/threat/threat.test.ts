/**
 * Contract tests for Spec 05: threat-intel blocklist, fail-closed merging,
 * HMAC-authenticated cache, HTTPS-only validation, metadata thresholds,
 * retry/timeout bounds, ambiguous dotted identities, and partial streaming.
 *
 * All tests use mocked fetch or fixture adapters — zero real network requests.
 */

import { mkdtempSync, readFileSync, rmSync, statSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  extensionKey,
  type InstalledExtension,
  type MarketplaceMetadata,
  type NetworkRequest,
  type ScanDiagnostic,
  type ThreatMatch,
} from '../types';
import {
  BLOCKLIST_TTL_MS,
  CACHE_FILENAME,
  type CachePayload,
  commitCache,
  MAX_CACHE_BYTES,
  METADATA_TTL_MS,
  readCache,
} from './cache';
import { fetchHttpsJson } from './http';
import {
  type EnrichPartial,
  enrichExtensions,
  type MarketplaceMetadataAdapter,
  mergeVerdicts,
  type ThreatIntelAdapter,
} from './index';
import { createIsMaliciousAdapter } from './ismalicious';
import { createMarketplaceMetadataAdapter, evaluateMetadataFindings } from './metadata';

const TEST_KEY = Buffer.alloc(32, 7);
const BLOCKLIST_URL = 'https://example.test/marketplace.json';
const FIXED_NOW = new Date('2026-12-22T00:00:00.000Z');

const tempDirs: string[] = [];
function makeTempDir(prefix = 'extcheckup-threat-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeExt(publisher: string, name: string, version = '1.0.0'): InstalledExtension {
  const id = { publisher: publisher.toLowerCase(), name: name.toLowerCase(), version };
  const installDir = `/roots/vscode/${id.publisher}.${id.name}-${version}`;
  return {
    id,
    displayName: name,
    description: 'SECRET_SOURCE_MARKER',
    installDir,
    installationKey: JSON.stringify([extensionKey(id), installDir]),
    manifestPath: `${installDir}/package.json`,
    mainEntry: null,
    manifest: { publisher: id.publisher, name: id.name, version },
    fork: 'vscode',
    rootPath: '/roots/vscode',
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (!dir) continue;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Spec 05 — master switch & blocklist', () => {
  it('disabledMakesNoNetworkCallsEvenWithMetadataEnabled', async () => {
    const fetchSpy = vi.fn(async () => jsonResponse({ malicious: [] }));
    const cacheDir = makeTempDir();
    const onCacheWrite = vi.fn();

    const res = await enrichExtensions([makeExt('acme', 'ext')], [], null, {
      threatIntelEnabled: false,
      metadataEnabled: true,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      onCacheWrite,
      fetchImpl: fetchSpy as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(onCacheWrite).not.toHaveBeenCalled();
    expect(res.requests).toEqual([]);
    expect(res.findingsByExtension.size).toBe(0);
  });

  it('blocklistMatchEmitsKnownMaliciousAndMixedCaseNormalizes', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ malicious: ['Acme.Evil'] }));
    const cacheDir = makeTempDir();
    const ext = makeExt('ACME', 'EVIL', '1.2.3');
    const writes: CachePayload[] = [];

    const res = await enrichExtensions([ext], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      onCacheWrite: (p) => writes.push(p),
      fetchImpl: fetchImpl as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    const findings = res.findingsByExtension.get(extensionKey(ext.id)) ?? [];
    expect(findings.map((f) => [f.code, f.severity, f.reference])).toEqual([
      ['KNOWN_MALICIOUS', 'critical', BLOCKLIST_URL],
    ]);
    expect(res.requests).toHaveLength(1);
    expect(res.requests[0]?.ok).toBe(true);
    expect(writes).toHaveLength(1);
    expect(writes[0]?.payload.blocklist.url).toBe(BLOCKLIST_URL);
    // enrichExtensions never writes the cache itself.
    expect(() => readFileSync(join(cacheDir, CACHE_FILENAME), 'utf8')).toThrow();
  });

  it('dottedIdentityNotMatchedInBlocklist', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ malicious: ['a.b.c'] }));
    const ext1 = makeExt('a.b', 'c', '1.0.0');
    const ext2 = makeExt('a', 'b.c', '1.0.0');

    const res = await enrichExtensions([ext1, ext2], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir: makeTempDir(),
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: fetchImpl as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(res.matches.every((m) => m.verdict === 'unknown')).toBe(true);
    expect(res.findingsByExtension.get(extensionKey(ext1.id))?.[0]?.code).toBe(
      'THREAT_INTEL_UNKNOWN',
    );
    expect(res.findingsByExtension.get(extensionKey(ext2.id))?.[0]?.code).toBe(
      'THREAT_INTEL_UNKNOWN',
    );
    expect(extensionKey(ext1.id)).not.toBe(extensionKey(ext2.id));
  });

  it('blocklistFailureAndHtml200FailClosedToUnknown', async () => {
    const htmlFetch = vi.fn(
      async () =>
        new Response('<html>error</html>', {
          status: 200,
          headers: { 'content-type': 'text/html' },
        }),
    );
    const ext = makeExt('acme', 'ok');

    const res = await enrichExtensions([ext], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir: makeTempDir(),
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: htmlFetch as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(res.matches[0]?.verdict).toBe('unknown');
    expect(res.findingsByExtension.get(extensionKey(ext.id))?.[0]?.code).toBe(
      'THREAT_INTEL_UNKNOWN',
    );
    expect(res.diagnostics.some((d) => d.level === 'warn')).toBe(true);
  });

  it('nonHttpsEndpointRejectedBeforeFetch', async () => {
    const fetchSpy = vi.fn(async () => jsonResponse({ malicious: [] }));
    const res = await enrichExtensions([makeExt('acme', 'a')], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir: makeTempDir(),
      blocklistUrl: 'http://insecure.example/blocklist.json',
      cacheKey: TEST_KEY,
      fetchImpl: fetchSpy as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(res.diagnostics.some((d) => d.level === 'error')).toBe(true);
    expect(res.matches[0]?.verdict).toBe('unknown');
  });
});

describe('Spec 05 — cache, HMAC, stale verdicts, and URL binding', () => {
  it('freshCacheAvoidsNetworkAndUrlMismatchRefetches', async () => {
    const cacheDir = makeTempDir();
    const payload: CachePayload = {
      cacheVersion: 1,
      payload: {
        blocklist: {
          fetchedAt: FIXED_NOW.toISOString(),
          url: BLOCKLIST_URL,
          ids: ['acme.bad'],
        },
        metadata: {},
      },
    };
    const writtenPath = commitCache(payload, cacheDir, TEST_KEY);
    expect(writtenPath).toBe(join(cacheDir, CACHE_FILENAME));

    const fetchSpy = vi.fn(async () => jsonResponse({ malicious: [] }));
    const onCacheWrite = vi.fn();

    const freshRes = await enrichExtensions([makeExt('acme', 'bad')], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      onCacheWrite,
      fetchImpl: fetchSpy as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(onCacheWrite).not.toHaveBeenCalled();
    expect(freshRes.matches[0]?.verdict).toBe('malicious');

    // Different URL must trigger refetch.
    await enrichExtensions([makeExt('acme', 'bad')], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: 'https://other.test/marketplace.json',
      cacheKey: TEST_KEY,
      onCacheWrite,
      fetchImpl: fetchSpy as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(onCacheWrite).toHaveBeenCalledTimes(1);
  });

  it('tamperedAndCorruptCacheTreatedAsEmpty', async () => {
    const cacheDir = makeTempDir();
    const payload: CachePayload = {
      cacheVersion: 1,
      payload: {
        blocklist: {
          fetchedAt: FIXED_NOW.toISOString(),
          url: BLOCKLIST_URL,
          ids: ['acme.bad'],
        },
        metadata: {},
      },
    };
    commitCache(payload, cacheDir, TEST_KEY);
    const path = join(cacheDir, CACHE_FILENAME);
    const raw = JSON.parse(readFileSync(path, 'utf8')) as {
      payload: { blocklist: { ids: string[] } };
    };
    // Tamper with payload without recomputing HMAC.
    raw.payload.blocklist.ids = [];
    writeFileSync(path, JSON.stringify(raw), 'utf8');

    const fetchSpy = vi.fn(async () => jsonResponse({ malicious: ['acme.bad'] }));
    const res = await enrichExtensions([makeExt('acme', 'bad')], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: fetchSpy as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(res.matches[0]?.verdict).toBe('malicious');
    expect(res.diagnostics.some((d) => d.message.includes('HMAC'))).toBe(true);
  });

  it('staleCleanYieldsUnknownAndStaleMaliciousKeptWithDiagnostic', async () => {
    const cacheDir = makeTempDir();
    const expired = new Date(FIXED_NOW.getTime() - BLOCKLIST_TTL_MS).toISOString();
    commitCache(
      {
        cacheVersion: 1,
        payload: {
          blocklist: {
            fetchedAt: expired,
            url: BLOCKLIST_URL,
            ids: ['acme.bad'],
          },
          metadata: {},
        },
      },
      cacheDir,
      TEST_KEY,
    );

    const failFetch = vi.fn(async () => new Response('boom', { status: 500 }));
    const bad = makeExt('acme', 'bad');
    const clean = makeExt('acme', 'clean');

    const res = await enrichExtensions([bad, clean], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: failFetch as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    const badMatch = res.matches.find((m) => m.extension.name === 'bad');
    const cleanMatch = res.matches.find((m) => m.extension.name === 'clean');
    expect(badMatch?.verdict).toBe('malicious');
    expect(cleanMatch?.verdict).toBe('unknown');
    expect(res.diagnostics.some((d) => d.message.includes('stale malicious'))).toBe(true);
  });
});

describe('Spec 05 — feed merge, retry, identity-only egress, metadata', () => {
  it('feedsMergeMaliciousWinsAndFailedFeedYieldsUnknown', () => {
    expect(mergeVerdicts(['clean', 'unknown'])).toBe('unknown');
    expect(mergeVerdicts(['clean', 'malicious', 'unknown'])).toBe('malicious');
    expect(mergeVerdicts(['clean', 'suspicious', 'unknown'])).toBe('suspicious');
    expect(mergeVerdicts(['clean', 'clean'])).toBe('clean');
    expect(mergeVerdicts([])).toBe('unknown');
  });

  it('requestRetriesAtMostOnceOn429', async () => {
    const fetchSpy = vi.fn(async () => new Response('rate limited', { status: 429 }));
    const requests: NetworkRequest[] = [];
    const diagnostics: ScanDiagnostic[] = [];
    const res = await fetchHttpsJson({
      url: BLOCKLIST_URL,
      purpose: 'blocklist',
      timeoutMs: 500,
      retryBackoffMs: 0,
      requests,
      diagnostics,
      fetchImpl: fetchSpy as unknown as typeof fetch,
    });
    expect(res.ok).toBe(false);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(requests).toHaveLength(2);
  });

  it('outboundPayloadContainsIdentityOnly', async () => {
    let capturedBody = '';
    const fetchImpl = vi.fn(async (_url: string, init?: RequestInit) => {
      capturedBody = String(init?.body ?? '');
      return jsonResponse({ results: [{ id: 'acme.ext', verdict: 'clean' }] });
    });

    const adapter = createIsMaliciousAdapter({
      apiKey: 'k',
      apiSecret: 's',
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    await adapter.check([makeExt('acme', 'ext', '1.0.0').id], new AbortController().signal);
    expect(capturedBody).toContain('acme.ext');
    expect(capturedBody).toContain('1.0.0');
    expect(capturedBody).not.toContain('SECRET_SOURCE_MARKER');
    expect(capturedBody).not.toContain('/roots/vscode');
  });

  it('metadataThresholdsEmitCorrectFindingsAndNullEmitsNothing', () => {
    const id = { publisher: 'acme', name: 'pkg', version: '1.0.0' };
    const staleDate = new Date(FIXED_NOW.getTime() - 20 * 31 * 24 * 60 * 60 * 1_000).toISOString();

    const meta: MarketplaceMetadata = {
      extension: id,
      publisherVerified: false,
      lastUpdated: staleDate,
      installCount: 999,
      averageRating: 4.5,
    };
    expect(evaluateMetadataFindings(meta, FIXED_NOW).map((f) => [f.code, f.severity])).toEqual([
      ['PUBLISHER_UNVERIFIED', 'medium'],
      ['LOW_INSTALL_COUNT', 'low'],
      ['STALE_EXTENSION', 'low'],
    ]);

    const boundaryMeta: MarketplaceMetadata = {
      extension: id,
      publisherVerified: true,
      lastUpdated: FIXED_NOW.toISOString(),
      installCount: 1000,
      averageRating: 4.5,
    };
    expect(evaluateMetadataFindings(boundaryMeta, FIXED_NOW)).toEqual([]);

    const nullMeta: MarketplaceMetadata = {
      extension: id,
      publisherVerified: null,
      lastUpdated: null,
      installCount: null,
      averageRating: null,
    };
    expect(evaluateMetadataFindings(nullMeta, FIXED_NOW)).toEqual([]);
  });

  it('enrichmentProgressStreamsPartialAndMetadataFailureDoesNotFailScan', async () => {
    const ext = makeExt('acme', 'a');
    const partials: EnrichPartial[] = [];
    const adapter: ThreatIntelAdapter = {
      name: 'fixture',
      async check(ids): Promise<ThreatMatch[]> {
        return ids.map((id) => ({
          extension: id,
          verdict: 'clean',
          source: 'fixture',
          fetchedAt: FIXED_NOW.toISOString(),
        }));
      },
    };
    const failingMeta: MarketplaceMetadataAdapter = {
      name: 'meta-fail',
      async fetchMetadata(): Promise<MarketplaceMetadata[]> {
        throw new Error('500 internal error');
      },
    };

    const res = await enrichExtensions([ext], [adapter], failingMeta, {
      threatIntelEnabled: true,
      metadataEnabled: true,
      timeoutMs: 1000,
      cacheDir: makeTempDir(),
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      onPartial: (p) => partials.push(p),
      fetchImpl: (async () => jsonResponse({ malicious: [] })) as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(partials.length).toBeGreaterThanOrEqual(2);
    expect(partials[partials.length - 1]?.settledExtensionKeys).toEqual([extensionKey(ext.id)]);
    expect(res.diagnostics.some((d) => d.level === 'warn' && d.message.includes('meta-fail'))).toBe(
      true,
    );
    expect(res.matches.every((m) => m.verdict === 'clean')).toBe(true);
  });

  it('metadataCacheRespects7DayTtl', async () => {
    const cacheDir = makeTempDir();
    const ext = makeExt('acme', 'cached');
    const freshMeta: MarketplaceMetadata = {
      extension: ext.id,
      publisherVerified: false,
      lastUpdated: FIXED_NOW.toISOString(),
      installCount: 5000,
      averageRating: 4.0,
    };
    commitCache(
      {
        cacheVersion: 1,
        payload: {
          blocklist: { fetchedAt: FIXED_NOW.toISOString(), url: BLOCKLIST_URL, ids: [] },
          metadata: {
            [extensionKey(ext.id)]: {
              fetchedAt: new Date(FIXED_NOW.getTime() - METADATA_TTL_MS + 10_000).toISOString(),
              value: freshMeta,
            },
          },
        },
      },
      cacheDir,
      TEST_KEY,
    );

    const metaSpy = vi.fn(async () => []);
    const res = await enrichExtensions(
      [ext],
      [],
      { name: 'meta', fetchMetadata: metaSpy },
      {
        threatIntelEnabled: true,
        metadataEnabled: true,
        timeoutMs: 1000,
        cacheDir,
        blocklistUrl: BLOCKLIST_URL,
        cacheKey: TEST_KEY,
        now: () => FIXED_NOW,
      },
    );

    expect(metaSpy).not.toHaveBeenCalled();
    expect(res.findingsByExtension.get(extensionKey(ext.id))?.[0]?.code).toBe(
      'PUBLISHER_UNVERIFIED',
    );
  });

  it('failedBlocklistWithFreshMetadataDoesNotCacheEmptyBlocklist', async () => {
    const cacheDir = makeTempDir();
    const ext = makeExt('acme', 'ext');
    const writes: CachePayload[] = [];
    const failFetch = vi.fn(async () => new Response('fail', { status: 500 }));
    const metaAdapter: MarketplaceMetadataAdapter = {
      name: 'meta-ok',
      async fetchMetadata(ids): Promise<MarketplaceMetadata[]> {
        return ids.map((id) => ({
          extension: id,
          publisherVerified: true,
          lastUpdated: FIXED_NOW.toISOString(),
          installCount: 5000,
          averageRating: 4.5,
        }));
      },
    };

    await enrichExtensions([ext], [], metaAdapter, {
      threatIntelEnabled: true,
      metadataEnabled: true,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      onCacheWrite: (p) => writes.push(p),
      fetchImpl: failFetch as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(writes).toHaveLength(1);
    const committed = writes[0];
    if (!committed) throw new Error('Expected cache payload');
    expect(committed.payload.blocklist.url).toBe('');
    commitCache(committed, cacheDir, TEST_KEY);

    // Next scan must still retry the blocklist rather than treating it as fresh clean.
    const secondFetch = vi.fn(async () => jsonResponse({ malicious: ['acme.ext'] }));
    const secondRes = await enrichExtensions([ext], [], metaAdapter, {
      threatIntelEnabled: true,
      metadataEnabled: true,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: secondFetch as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });
    expect(secondFetch).toHaveBeenCalledTimes(1);
    expect(secondRes.matches[0]?.verdict).toBe('malicious');
  });

  it('staleCutoffClampsMonthEndDay', () => {
    const aug31 = new Date('2026-08-31T00:00:00.000Z');
    const id = { publisher: 'acme', name: 'pkg', version: '1.0.0' };
    // Aug 31, 2026 - 18 months = Feb 28, 2025; Mar 1, 2025 must NOT be stale.
    const mar1 = {
      extension: id,
      publisherVerified: true,
      lastUpdated: '2025-03-01T00:00:00.000Z',
      installCount: 5000,
      averageRating: 4.5,
    };
    expect(evaluateMetadataFindings(mar1, aug31)).toEqual([]);

    const feb27 = { ...mar1, lastUpdated: '2025-02-27T00:00:00.000Z' };
    expect(evaluateMetadataFindings(feb27, aug31).map((f) => f.code)).toEqual(['STALE_EXTENSION']);
  });

  it('futureCacheTimestampTreatedAsStaleAndRefetched', async () => {
    const cacheDir = makeTempDir();
    const future = new Date(FIXED_NOW.getTime() + 60_000).toISOString();
    commitCache(
      {
        cacheVersion: 1,
        payload: {
          blocklist: { fetchedAt: future, url: BLOCKLIST_URL, ids: [] },
          metadata: {},
        },
      },
      cacheDir,
      TEST_KEY,
    );

    const fetchSpy = vi.fn(async () => jsonResponse({ malicious: ['acme.ext'] }));
    const res = await enrichExtensions([makeExt('acme', 'ext')], [], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir,
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: fetchSpy as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(res.matches[0]?.verdict).toBe('malicious');
  });

  it('defaultBlocklistStillRunsAlongsideOptionalAdapterAndRecordsTelemetry', async () => {
    const ext = makeExt('acme', 'evil', '1.0.0');
    const blocklistFetch = vi.fn(async () => jsonResponse({ malicious: ['acme.evil'] }));
    const keyedFetch = vi.fn(async () =>
      jsonResponse({ results: [{ id: 'acme.evil', version: '1.0.0', verdict: 'clean' }] }),
    );
    const keyedAdapter = createIsMaliciousAdapter({
      apiKey: 'k',
      apiSecret: 's',
      fetchImpl: keyedFetch as unknown as typeof fetch,
    });

    const res = await enrichExtensions([ext], [keyedAdapter], null, {
      threatIntelEnabled: true,
      metadataEnabled: false,
      timeoutMs: 1000,
      cacheDir: makeTempDir(),
      blocklistUrl: BLOCKLIST_URL,
      cacheKey: TEST_KEY,
      fetchImpl: blocklistFetch as unknown as typeof fetch,
      now: () => FIXED_NOW,
    });

    expect(blocklistFetch).toHaveBeenCalledTimes(1);
    expect(keyedFetch).toHaveBeenCalledTimes(1);
    expect(res.findingsByExtension.get(extensionKey(ext.id))?.[0]?.code).toBe('KNOWN_MALICIOUS');
    expect(res.requests.map((r) => r.purpose).sort()).toEqual(['blocklist', 'threat-feed']);
  });

  it('rejectsOversizedCacheAndWritesWithMode0600', () => {
    const dir = makeTempDir();
    const payload: CachePayload = {
      cacheVersion: 1,
      payload: {
        blocklist: { fetchedAt: FIXED_NOW.toISOString(), url: BLOCKLIST_URL, ids: [] },
        metadata: {},
      },
    };
    const written = commitCache(payload, dir, TEST_KEY);
    expect(written).not.toBeNull();
    if (process.platform !== 'win32' && written) {
      expect(statSync(written).mode & 0o777).toBe(0o600);
    }

    const hugePath = join(dir, CACHE_FILENAME);
    writeFileSync(hugePath, '', 'utf8');
    truncateSync(hugePath, MAX_CACHE_BYTES + 1);
    const diags: ScanDiagnostic[] = [];
    expect(readCache(dir, TEST_KEY, diags)).toBeNull();
    expect(diags.some((d) => d.message.includes('exceeds limit'))).toBe(true);
  });

  it('metadataAdapterBatchesLargeInventoriesAndKeepsSuccessfulBatches', async () => {
    const ids = Array.from({ length: 55 }, (_, i) => ({
      publisher: 'pub',
      name: `ext${i}`,
      version: '1.0.0',
    }));
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            results: [
              {
                extensions: [
                  {
                    publisher: { publisherName: 'pub', isDomainVerified: true },
                    extensionName: 'ext0',
                    lastUpdated: FIXED_NOW.toISOString(),
                    statistics: [{ statisticName: 'install', value: 5000 }],
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(new Response('bad request', { status: 400 }));

    const adapter = createMarketplaceMetadataAdapter({
      timeoutMs: 1000,
      requests: [],
      diagnostics: [],
      fetchImpl: fetchMock as unknown as typeof fetch,
    });
    const out = await adapter.fetchMetadata(ids, new AbortController().signal);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const requestedIds = fetchMock.mock.calls.flatMap((call) => {
      const body = JSON.parse((call[1] as RequestInit).body as string) as {
        filters: { criteria: { value: string }[] }[];
      };
      return body.filters[0]?.criteria.map((c) => c.value) ?? [];
    });
    expect(requestedIds).toEqual(ids.map((e) => `${e.publisher}.${e.name}`));
    expect(out.find((m) => m.extension.name === 'ext0')?.publisherVerified).toBe(true);
    expect(out.find((m) => m.extension.name === 'ext54')).toBeUndefined();
  });
});
