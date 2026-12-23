/**
 * Optional Marketplace metadata lookup (public gallery query endpoint) and
 * threshold-based metadata finding rules (Spec 05 R8, R9).
 */

import type {
  ExtensionId,
  Finding,
  MarketplaceMetadata,
  NetworkRequest,
  ScanDiagnostic,
} from '../types';
import { fetchHttpsJson } from './http';
import type { MarketplaceMetadataAdapter } from './index';

export const MARKETPLACE_QUERY_URL =
  'https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery';
export const LOW_INSTALL_THRESHOLD = 1_000;
const STALE_MONTHS = 18;

/**
 * Return `true` if `lastUpdated` is strictly older than 18 months before `now`.
 */
export function isStaleExtension(lastUpdated: string | null, now: Date): boolean {
  if (!lastUpdated) return false;
  const updatedMs = Date.parse(lastUpdated);
  if (!Number.isFinite(updatedMs)) return false;

  // Clamp day to the last valid day of the target month (avoid Aug 31 -> Mar 3 rollover).
  const totalMonths = now.getUTCFullYear() * 12 + now.getUTCMonth() - STALE_MONTHS;
  const targetYear = Math.floor(totalMonths / 12);
  const targetMonth = ((totalMonths % 12) + 12) % 12;
  const daysInTargetMonth = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
  const clampedDay = Math.min(now.getUTCDate(), daysInTargetMonth);
  const cutoffMs = Date.UTC(
    targetYear,
    targetMonth,
    clampedDay,
    now.getUTCHours(),
    now.getUTCMinutes(),
    now.getUTCSeconds(),
    now.getUTCMilliseconds(),
  );
  return updatedMs < cutoffMs;
}

/**
 * Evaluate metadata-backed risk findings per Spec 05 R8.
 *
 * `null` fields produce no finding.
 */
export function evaluateMetadataFindings(meta: MarketplaceMetadata, now: Date): Finding[] {
  const findings: Finding[] = [];

  if (meta.publisherVerified === false) {
    findings.push({
      code: 'PUBLISHER_UNVERIFIED',
      severity: 'medium',
      title: 'Unverified marketplace publisher',
      detail: `Publisher "${meta.extension.publisher}" is not marked verified in marketplace metadata.`,
      source: 'threat-intel',
    });
  }

  if (meta.installCount !== null && meta.installCount < LOW_INSTALL_THRESHOLD) {
    findings.push({
      code: 'LOW_INSTALL_COUNT',
      severity: 'low',
      title: 'Low marketplace install count',
      detail: `Extension reports ${meta.installCount} installs (below ${LOW_INSTALL_THRESHOLD}).`,
      source: 'threat-intel',
    });
  }

  if (isStaleExtension(meta.lastUpdated, now)) {
    findings.push({
      code: 'STALE_EXTENSION',
      severity: 'low',
      title: 'Stale extension (unmaintained > 18 months)',
      detail: `Last marketplace update was ${meta.lastUpdated}, more than 18 months ago.`,
      source: 'threat-intel',
    });
  }

  return findings;
}

interface GalleryExtension {
  readonly publisher?: { readonly publisherName?: string; readonly isDomainVerified?: boolean };
  readonly extensionName?: string;
  readonly lastUpdated?: string;
  readonly statistics?: readonly { readonly statisticName?: string; readonly value?: number }[];
}

function extractStat(
  stats: readonly { readonly statisticName?: string; readonly value?: number }[] | undefined,
  name: string,
): number | null {
  if (!Array.isArray(stats)) return null;
  const match = stats.find((s) => s.statisticName === name);
  return typeof match?.value === 'number' && Number.isFinite(match.value) ? match.value : null;
}

/**
 * Create the default public VS Code Marketplace metadata adapter.
 */
export function createMarketplaceMetadataAdapter(options: {
  readonly url?: string;
  readonly timeoutMs: number;
  readonly requests: NetworkRequest[];
  readonly diagnostics: ScanDiagnostic[];
  readonly onAttempt?: () => void;
  readonly fetchImpl?: typeof fetch;
}): MarketplaceMetadataAdapter {
  const url = options.url ?? MARKETPLACE_QUERY_URL;
  return {
    name: 'vscode-marketplace',
    async fetchMetadata(
      extensions: readonly ExtensionId[],
      signal: AbortSignal,
    ): Promise<MarketplaceMetadata[]> {
      if (extensions.length === 0) return [];

      const METADATA_BATCH_SIZE = 50;
      const uniqueIds = [
        ...new Set(extensions.map((e) => `${e.publisher.toLowerCase()}.${e.name.toLowerCase()}`)),
      ];
      const byId = new Map<string, GalleryExtension>();
      const succeededIds = new Set<string>();
      let anyBatchSucceeded = false;

      for (let i = 0; i < uniqueIds.length; i += METADATA_BATCH_SIZE) {
        if (signal.aborted) break;
        const batch = uniqueIds.slice(i, i + METADATA_BATCH_SIZE);
        const body = JSON.stringify({
          filters: [
            {
              criteria: batch.map((value) => ({ filterType: 7, value })),
              pageSize: batch.length,
            },
          ],
          flags: 0x1 | 0x2 | 0x4 | 0x100,
        });

        const response = await fetchHttpsJson({
          url,
          purpose: 'metadata',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json;api-version=3.0-preview.1',
          },
          body,
          timeoutMs: options.timeoutMs,
          signal,
          requests: options.requests,
          diagnostics: options.diagnostics,
          onAttempt: options.onAttempt,
          fetchImpl: options.fetchImpl,
        });

        if (!response.ok) {
          continue;
        }

        const data = response.data as {
          readonly results?: readonly { readonly extensions?: readonly GalleryExtension[] }[];
        };
        const items = data?.results?.[0]?.extensions;
        if (!Array.isArray(items)) {
          options.diagnostics.push({
            level: 'warn',
            message: 'Marketplace metadata response failed shape validation.',
          });
          continue;
        }

        anyBatchSucceeded = true;
        for (const id of batch) {
          succeededIds.add(id);
        }
        for (const item of items) {
          const pub = item.publisher?.publisherName?.toLowerCase();
          const name = item.extensionName?.toLowerCase();
          if (pub && name) {
            // Key by tuple JSON so dotted publisher/name pairs can never collide.
            byId.set(JSON.stringify([pub, name]), item);
          }
        }
      }

      if (!anyBatchSucceeded) {
        return [];
      }

      // Emit records only for IDs covered by a successful batch so failed/aborted
      // batches are never cached as resolved null metadata.
      return extensions
        .filter((ext) =>
          succeededIds.has(`${ext.publisher.toLowerCase()}.${ext.name.toLowerCase()}`),
        )
        .map((ext) => {
          const item = byId.get(
            JSON.stringify([ext.publisher.toLowerCase(), ext.name.toLowerCase()]),
          );
          return {
            extension: ext,
            publisherVerified:
              typeof item?.publisher?.isDomainVerified === 'boolean'
                ? item.publisher.isDomainVerified
                : null,
            lastUpdated: typeof item?.lastUpdated === 'string' ? item.lastUpdated : null,
            installCount: extractStat(item?.statistics, 'install'),
            averageRating: extractStat(item?.statistics, 'averagerating'),
          };
        });
    },
  };
}
