/**
 * SECURITY: HMAC-SHA256 authenticated on-disk cache for threat intel and
 * marketplace metadata (Spec 05 R5, R11, TM-03).
 *
 * `enrichExtensions` only reads and validates the cache; callers commit new
 * payloads atomically via `commitCache()` so `activity.filesWritten` stays
 * accurate even across worker crashes or hard kills.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { MarketplaceMetadata, ScanDiagnostic } from '../types';

export const CACHE_FILENAME = 'threat-cache.json';
export const MAX_CACHE_BYTES = 10 * 1024 * 1024;
export const BLOCKLIST_TTL_MS = 24 * 60 * 60 * 1_000;
export const METADATA_TTL_MS = 7 * 24 * 60 * 60 * 1_000;

export interface CachedMetadataEntry {
  readonly fetchedAt: string;
  readonly value: MarketplaceMetadata;
}

export interface CachePayload {
  readonly cacheVersion: 1;
  readonly payload: {
    readonly blocklist: {
      readonly fetchedAt: string;
      readonly url: string;
      readonly ids: readonly string[];
    };
    readonly metadata: Readonly<Record<string, CachedMetadataEntry>>;
  };
}

interface SignedCacheEnvelope extends CachePayload {
  readonly hmac: string;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${entries.join(',')}}`;
}

/**
 * Compute the HMAC-SHA256 hex digest over the canonical JSON of `payload`.
 */
export function computeCacheHmac(payload: CachePayload['payload'], cacheKey: Buffer): string {
  return createHmac('sha256', cacheKey).update(canonicalJson(payload), 'utf8').digest('hex');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidMetadataValue(value: unknown): value is MarketplaceMetadata {
  if (!isRecord(value)) return false;
  if (!isRecord(value.extension)) return false;
  const ext = value.extension;
  if (
    typeof ext.publisher !== 'string' ||
    typeof ext.name !== 'string' ||
    typeof ext.version !== 'string'
  ) {
    return false;
  }
  if (value.publisherVerified !== null && typeof value.publisherVerified !== 'boolean') {
    return false;
  }
  if (value.lastUpdated !== null && typeof value.lastUpdated !== 'string') {
    return false;
  }
  if (value.installCount !== null && typeof value.installCount !== 'number') {
    return false;
  }
  if (value.averageRating !== null && typeof value.averageRating !== 'number') {
    return false;
  }
  return true;
}

function isValidCachePayload(raw: unknown): raw is SignedCacheEnvelope {
  if (!isRecord(raw)) return false;
  if (raw.cacheVersion !== 1) return false;
  if (typeof raw.hmac !== 'string' || !/^[0-9a-f]{64}$/i.test(raw.hmac)) return false;
  if (!isRecord(raw.payload)) return false;

  const { blocklist, metadata } = raw.payload;
  if (!isRecord(blocklist)) return false;
  if (typeof blocklist.fetchedAt !== 'string' || typeof blocklist.url !== 'string') {
    return false;
  }
  if (!Array.isArray(blocklist.ids) || blocklist.ids.some((id) => typeof id !== 'string')) {
    return false;
  }
  if (!isRecord(metadata)) return false;
  for (const entry of Object.values(metadata)) {
    if (!isRecord(entry) || typeof entry.fetchedAt !== 'string') return false;
    if (!isValidMetadataValue(entry.value)) return false;
  }
  return true;
}

/**
 * SECURITY: Read and verify the on-disk cache file.
 *
 * Returns `null` (treating the cache as empty) if the file is missing,
 * corrupt, wrong version, fails schema checks, or fails HMAC verification.
 */
export function readCache(
  cacheDir: string,
  cacheKey: Buffer,
  diagnostics: ScanDiagnostic[],
): CachePayload | null {
  const filePath = join(cacheDir, CACHE_FILENAME);
  let rawText: string;
  try {
    const fileStat = statSync(filePath);
    if (!fileStat.isFile()) {
      diagnostics.push({
        level: 'warn',
        message: 'Threat-intel cache is not a regular file; treating as empty.',
        path: filePath,
      });
      return null;
    }
    if (fileStat.size > MAX_CACHE_BYTES) {
      diagnostics.push({
        level: 'warn',
        message: `Threat-intel cache size (${fileStat.size} bytes) exceeds limit (${MAX_CACHE_BYTES} bytes); treating as empty.`,
        path: filePath,
      });
      return null;
    }
    rawText = readFileSync(filePath, 'utf8');
  } catch (err) {
    const code =
      typeof err === 'object' && err !== null && 'code' in err
        ? (err as { code?: string }).code
        : undefined;
    if (code === 'ENOENT') {
      return null;
    }
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'warn',
      message: `Could not read threat-intel cache; treating as empty: ${message}`,
      path: filePath,
    });
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    diagnostics.push({
      level: 'warn',
      message: 'Threat-intel cache is malformed JSON; treating as empty.',
      path: filePath,
    });
    return null;
  }

  if (!isValidCachePayload(parsed)) {
    diagnostics.push({
      level: 'warn',
      message: 'Threat-intel cache failed version or schema validation; treating as empty.',
      path: filePath,
    });
    return null;
  }

  const expectedHex = computeCacheHmac(parsed.payload, cacheKey);
  const actualBuf = Buffer.from(parsed.hmac.toLowerCase(), 'hex');
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), 'hex');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    diagnostics.push({
      level: 'warn',
      message: 'Threat-intel cache failed HMAC verification; treating as empty.',
      path: filePath,
    });
    return null;
  }

  return {
    cacheVersion: 1,
    payload: parsed.payload,
  };
}

/**
 * SECURITY: Caller-owned atomic cache commit.
 *
 * Signs `payload.payload` with HMAC-SHA256 using `cacheKey`, writes to a temp
 * file in `cacheDir`, and renames it atomically onto `threat-cache.json`.
 *
 * @returns The written cache file path, or `null` on failure.
 */
export function commitCache(
  payload: CachePayload,
  cacheDir: string,
  cacheKey: Buffer,
): string | null {
  const finalPath = join(cacheDir, CACHE_FILENAME);
  const tempPath = join(cacheDir, `${CACHE_FILENAME}.${process.pid}.${Date.now()}.tmp`);

  try {
    mkdirSync(cacheDir, { recursive: true });
    const hmac = computeCacheHmac(payload.payload, cacheKey);
    const envelope: SignedCacheEnvelope = {
      cacheVersion: 1,
      payload: payload.payload,
      hmac,
    };
    writeFileSync(tempPath, JSON.stringify(envelope), { encoding: 'utf8', mode: 0o600 });
    renameSync(tempPath, finalPath);
    return finalPath;
  } catch {
    try {
      rmSync(tempPath, { force: true });
    } catch {
      // Best-effort temp cleanup.
    }
    return null;
  }
}

/**
 * Return `true` when `fetchedAt` is not in the future and strictly within `ttlMs` of `now`.
 */
export function isCacheFresh(fetchedAt: string, ttlMs: number, now: Date): boolean {
  const fetchedMs = Date.parse(fetchedAt);
  if (!Number.isFinite(fetchedMs)) return false;
  const age = now.getTime() - fetchedMs;
  return age >= 0 && age < ttlMs;
}
