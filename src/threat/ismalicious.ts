/**
 * Optional keyed adapter for the isMalicious threat-intel API.
 *
 * Not enabled by default; callers must pass credentials retrieved from VS Code
 * `SecretStorage`. Sends extension identity only (never source or paths).
 */

import type { ExtensionId, NetworkRequest, ScanDiagnostic, ThreatMatch } from '../types';
import { isAmbiguousBlocklistId } from './blocklist';
import { fetchHttpsJson, isValidHttpsUrl } from './http';
import type { AdapterTelemetry, ThreatIntelAdapter } from './index';

export interface IsMaliciousOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly endpointUrl?: string;
  readonly timeoutMs?: number;
  readonly requests?: NetworkRequest[];
  readonly diagnostics?: ScanDiagnostic[];
  readonly onAttempt?: () => void;
  readonly fetchImpl?: typeof fetch;
}

const DEFAULT_ISMALICIOUS_URL = 'https://api.ismalicious.com/v1/check';

/**
 * Create a `ThreatIntelAdapter` backed by the optional isMalicious API.
 */
export function createIsMaliciousAdapter(options: IsMaliciousOptions): ThreatIntelAdapter {
  const endpoint = options.endpointUrl ?? DEFAULT_ISMALICIOUS_URL;
  const token = Buffer.from(`${options.apiKey}:${options.apiSecret}`, 'utf8').toString('base64');

  return {
    name: 'ismalicious',
    async check(
      extensions: readonly ExtensionId[],
      signal: AbortSignal,
      telemetry?: AdapterTelemetry,
    ): Promise<ThreatMatch[]> {
      const payload = {
        extensions: extensions.map((ext) => ({
          id: `${ext.publisher.toLowerCase()}.${ext.name.toLowerCase()}`,
          version: ext.version,
        })),
      };

      const response = await fetchHttpsJson({
        url: endpoint,
        purpose: 'threat-feed',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': token,
        },
        body: JSON.stringify(payload),
        timeoutMs: options.timeoutMs ?? 20_000,
        signal,
        requests: telemetry?.requests ?? options.requests ?? [],
        diagnostics: telemetry?.diagnostics ?? options.diagnostics ?? [],
        onAttempt: telemetry?.onAttempt ?? options.onAttempt,
        fetchImpl: options.fetchImpl,
      });

      if (!response.ok) {
        throw new Error(`isMalicious request failed: ${response.reason}`);
      }

      const data = response.data as {
        readonly results?: readonly {
          readonly id?: string;
          readonly version?: string;
          readonly verdict?: 'malicious' | 'suspicious' | 'clean' | 'unknown';
          readonly reference?: string;
        }[];
      };

      if (!Array.isArray(data?.results)) {
        throw new Error('isMalicious response failed shape validation');
      }

      const byIdVersion = new Map<
        string,
        { readonly verdict: ThreatMatch['verdict']; readonly reference?: string }
      >();
      const byIdOnly = new Map<
        string,
        { readonly verdict: ThreatMatch['verdict']; readonly reference?: string }
      >();
      const versionCounts = new Map<string, number>();
      for (const ext of extensions) {
        if (!isAmbiguousBlocklistId(ext)) {
          const joined = `${ext.publisher.toLowerCase()}.${ext.name.toLowerCase()}`;
          versionCounts.set(joined, (versionCounts.get(joined) ?? 0) + 1);
        }
      }

      for (const item of data.results) {
        if (typeof item.id !== 'string') continue;
        const verdict =
          item.verdict === 'malicious' ||
          item.verdict === 'suspicious' ||
          item.verdict === 'clean' ||
          item.verdict === 'unknown'
            ? item.verdict
            : 'unknown';
        const reference =
          typeof item.reference === 'string' && isValidHttpsUrl(item.reference)
            ? item.reference
            : undefined;
        const normalizedId = item.id.toLowerCase();
        if (typeof item.version === 'string' && item.version.length > 0) {
          byIdVersion.set(JSON.stringify([normalizedId, item.version]), { verdict, reference });
        } else {
          byIdOnly.set(normalizedId, { verdict, reference });
        }
      }

      const fetchedAt = new Date().toISOString();
      return extensions.map((ext) => {
        if (isAmbiguousBlocklistId(ext)) {
          return { extension: ext, verdict: 'unknown', source: 'ismalicious', fetchedAt };
        }
        const joined = `${ext.publisher.toLowerCase()}.${ext.name.toLowerCase()}`;
        const exact = byIdVersion.get(JSON.stringify([joined, ext.version]));
        // Only accept a versionless response item when a single version of this id was queried.
        const fallback =
          exact ?? ((versionCounts.get(joined) ?? 0) === 1 ? byIdOnly.get(joined) : undefined);
        return {
          extension: ext,
          verdict: fallback?.verdict ?? 'unknown',
          source: 'ismalicious',
          ...(fallback?.reference ? { reference: fallback.reference } : {}),
          fetchedAt,
        };
      });
    },
  };
}
