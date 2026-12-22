/**
 * Optional keyed adapter for the isMalicious threat-intel API.
 *
 * Not enabled by default; callers must pass credentials retrieved from VS Code
 * `SecretStorage`. Sends extension identity only (never source or paths).
 */

import type { ExtensionId, NetworkRequest, ScanDiagnostic, ThreatMatch } from '../types';
import { fetchHttpsJson, isValidHttpsUrl } from './http';
import type { ThreatIntelAdapter } from './index';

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
    async check(extensions: readonly ExtensionId[], signal: AbortSignal): Promise<ThreatMatch[]> {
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
        requests: options.requests ?? [],
        diagnostics: options.diagnostics ?? [],
        onAttempt: options.onAttempt,
        fetchImpl: options.fetchImpl,
      });

      if (!response.ok) {
        throw new Error(`isMalicious request failed: ${response.reason}`);
      }

      const data = response.data as {
        readonly results?: readonly {
          readonly id?: string;
          readonly verdict?: 'malicious' | 'suspicious' | 'clean' | 'unknown';
          readonly reference?: string;
        }[];
      };

      if (!Array.isArray(data?.results)) {
        throw new Error('isMalicious response failed shape validation');
      }

      const byId = new Map<
        string,
        { readonly verdict: ThreatMatch['verdict']; readonly reference?: string }
      >();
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
        byId.set(item.id.toLowerCase(), { verdict, reference });
      }

      const fetchedAt = new Date().toISOString();
      return extensions.map((ext) => {
        const hit = byId.get(`${ext.publisher.toLowerCase()}.${ext.name.toLowerCase()}`);
        return {
          extension: ext,
          verdict: hit?.verdict ?? 'unknown',
          source: 'ismalicious',
          ...(hit?.reference ? { reference: hit.reference } : {}),
          fetchedAt,
        };
      });
    },
  };
}
