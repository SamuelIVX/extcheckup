/**
 * Shared HTTPS-only fetch helper with timeout, parent-signal cancellation,
 * bounded retry (at most once), and `NetworkRequest` activity recording.
 */

import type { NetworkRequest, ScanDiagnostic } from '../types';

export interface HttpJsonOptions {
  readonly url: string;
  readonly purpose: NetworkRequest['purpose'];
  readonly method?: 'GET' | 'POST';
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly retryBackoffMs?: number;
  readonly requests: NetworkRequest[];
  readonly diagnostics: ScanDiagnostic[];
  readonly onAttempt?: () => void;
  readonly fetchImpl?: typeof fetch;
}

export type HttpJsonResult =
  | { readonly ok: true; readonly data: unknown; readonly status: number }
  | {
      readonly ok: false;
      readonly aborted: boolean;
      readonly status?: number;
      readonly reason: string;
    };

/**
 * Validate that `rawUrl` parses cleanly as an `https:` URL.
 */
export function isValidHttpsUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function createCombinedSignal(
  timeoutMs: number,
  parent?: AbortSignal,
): {
  readonly signal: AbortSignal;
  readonly cleanup: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(
    () => {
      controller.abort(new DOMException('Request timed out', 'TimeoutError'));
    },
    Math.max(1, timeoutMs),
  );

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
    signal: controller.signal,
    cleanup(): void {
      clearTimeout(timer);
      if (parent) {
        parent.removeEventListener('abort', onParentAbort);
      }
    },
  };
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (ms <= 0) return Promise.resolve(!signal?.aborted);
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve(false);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Perform an HTTPS JSON request with per-attempt timeout, at most one retry
 * with backoff, and fail-closed diagnostics.
 */
export async function fetchHttpsJson(options: HttpJsonOptions): Promise<HttpJsonResult> {
  if (!isValidHttpsUrl(options.url)) {
    options.diagnostics.push({
      level: 'error',
      message: `Rejected non-HTTPS or invalid ${options.purpose} URL: "${options.url}".`,
    });
    return { ok: false, aborted: false, reason: 'invalid-url' };
  }

  if (options.signal?.aborted) {
    return { ok: false, aborted: true, reason: 'aborted' };
  }

  const doFetch = options.fetchImpl ?? globalThis.fetch;
  const maxAttempts = 2; // Initial try + at most 1 retry.
  const backoffMs = options.retryBackoffMs ?? 150;

  let lastStatus: number | undefined;
  let lastReason = 'request-failed';

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (options.signal?.aborted) {
      return { ok: false, aborted: true, status: lastStatus, reason: 'aborted' };
    }

    const combined = createCombinedSignal(options.timeoutMs, options.signal);
    try {
      const response = await doFetch(options.url, {
        method: options.method ?? 'GET',
        headers: options.headers,
        body: options.body,
        redirect: 'error',
        signal: combined.signal,
      });
      const status = response.status;
      lastStatus = status;

      if (!response.ok) {
        await response.body?.cancel().catch(() => {});
        options.requests.push({ url: options.url, purpose: options.purpose, ok: false, status });
        options.onAttempt?.();
        lastReason = `HTTP ${status}`;
        const retryable = status === 429 || status >= 500;
        if (attempt < maxAttempts && retryable && !options.signal?.aborted) {
          combined.cleanup();
          const waited = await sleepWithAbort(backoffMs, options.signal);
          if (!waited) {
            return { ok: false, aborted: true, status, reason: 'aborted' };
          }
          continue;
        }
        options.diagnostics.push({
          level: 'warn',
          message: `Threat intel ${options.purpose} request to "${options.url}" failed with HTTP ${status}.`,
        });
        return { ok: false, aborted: false, status, reason: lastReason };
      }

      const text = await response.text();
      let data: unknown;
      try {
        data = JSON.parse(text);
      } catch {
        options.requests.push({ url: options.url, purpose: options.purpose, ok: false, status });
        options.onAttempt?.();
        options.diagnostics.push({
          level: 'warn',
          message: `Threat intel ${options.purpose} response from "${options.url}" was not valid JSON.`,
        });
        return { ok: false, aborted: false, status, reason: 'invalid-json' };
      }

      options.requests.push({ url: options.url, purpose: options.purpose, ok: true, status });
      options.onAttempt?.();
      return { ok: true, data, status };
    } catch (err) {
      const aborted = options.signal?.aborted === true;
      lastReason = err instanceof Error ? err.message : String(err);
      options.requests.push({ url: options.url, purpose: options.purpose, ok: false });
      options.onAttempt?.();

      if (aborted) {
        return { ok: false, aborted: true, reason: 'aborted' };
      }
      if (attempt < maxAttempts) {
        combined.cleanup();
        const waited = await sleepWithAbort(backoffMs, options.signal);
        if (!waited) {
          return { ok: false, aborted: true, reason: 'aborted' };
        }
        continue;
      }
      options.diagnostics.push({
        level: 'warn',
        message: `Threat intel ${options.purpose} request to "${options.url}" failed: ${lastReason}.`,
      });
      return { ok: false, aborted: false, reason: lastReason };
    } finally {
      combined.cleanup();
    }
  }

  return { ok: false, aborted: false, status: lastStatus, reason: lastReason };
}

/**
 * Run async tasks with at most `limit` in flight at once, preserving result order.
 */
export async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  const effectiveLimit = Math.max(1, limit);
  let nextIndex = 0;

  const runner = async (): Promise<void> => {
    while (nextIndex < items.length) {
      const idx = nextIndex++;
      const item = items[idx];
      if (item === undefined) break;
      results[idx] = await worker(item, idx);
    }
  };

  const workers = Array.from({ length: Math.min(effectiveLimit, items.length) }, () => runner());
  await Promise.all(workers);
  return results;
}
