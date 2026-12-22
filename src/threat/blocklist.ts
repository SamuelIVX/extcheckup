/**
 * Zero-auth public malicious-extension blocklist fetching and unambiguous
 * dot-joined identity matching (Spec 05 R2, R3, R4, Failure 5a).
 */

import type { ExtensionId, NetworkRequest, ScanDiagnostic } from '../types';
import { fetchHttpsJson } from './http';

/**
 * Return `true` when `id` cannot be unambiguously represented in the
 * dot-joined `publisher.name` blocklist format (contains `.` in either part).
 */
export function isAmbiguousBlocklistId(id: ExtensionId): boolean {
  return id.publisher.includes('.') || id.name.includes('.');
}

/**
 * Lowercased `publisher.name` identifier used only for unambiguous ids.
 */
export function dotJoinedId(id: ExtensionId): string {
  return `${id.publisher.toLowerCase()}.${id.name.toLowerCase()}`;
}

export type BlocklistFetchResult =
  | { readonly ok: true; readonly ids: readonly string[]; readonly fetchedAt: string }
  | { readonly ok: false; readonly aborted: boolean };

/**
 * Fetch and validate the public blocklist JSON (`{ malicious: string[] }`).
 */
export async function fetchBlocklist(options: {
  readonly url: string;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly now: Date;
  readonly requests: NetworkRequest[];
  readonly diagnostics: ScanDiagnostic[];
  readonly onAttempt?: () => void;
  readonly fetchImpl?: typeof fetch;
}): Promise<BlocklistFetchResult> {
  const result = await fetchHttpsJson({
    url: options.url,
    purpose: 'blocklist',
    method: 'GET',
    timeoutMs: options.timeoutMs,
    signal: options.signal,
    requests: options.requests,
    diagnostics: options.diagnostics,
    onAttempt: options.onAttempt,
    fetchImpl: options.fetchImpl,
  });

  if (!result.ok) {
    return { ok: false, aborted: result.aborted };
  }

  const data = result.data;
  if (
    typeof data !== 'object' ||
    data === null ||
    !('malicious' in data) ||
    !Array.isArray((data as { malicious?: unknown }).malicious) ||
    (data as { malicious: unknown[] }).malicious.some((item) => typeof item !== 'string')
  ) {
    options.diagnostics.push({
      level: 'warn',
      message: `Blocklist response from "${options.url}" failed shape validation (expected { malicious: string[] }).`,
    });
    return { ok: false, aborted: false };
  }

  const ids = [
    ...new Set(
      (data as { malicious: string[] }).malicious
        .map((id) => id.trim().toLowerCase())
        .filter(Boolean),
    ),
  ].sort();

  return {
    ok: true,
    ids,
    fetchedAt: options.now.toISOString(),
  };
}
