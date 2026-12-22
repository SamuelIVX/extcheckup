# Spec: Threat Intel and Marketplace Metadata Enrichment

## Objective
Correlate each installed extension's identity against external threat intelligence and
marketplace metadata, with two hard rules: **only identity leaves the machine, never source**,
and **a failed lookup is `unknown`, never `clean`**. This phase adds the highest-confidence
signal in the tool — a direct hit on a published malicious-extension blocklist — plus weaker
metadata signals (staleness, unverified publisher, low adoption) that are useful in combination
with the static findings from 04.

## Scope
- Package: `extcheckup` / `src/threat/`
- Modifies (creates): `src/threat/index.ts`, `src/threat/blocklist.ts`, `src/threat/ismalicious.ts`,
  `src/threat/metadata.ts`, `src/threat/cache.ts`, `src/threat/http.ts`
- Off-limits: `src/types.ts`, `src/config.ts` (`01`); `src/inventory/` (`02`);
  `src/analysis/` (`03`, `04`); `src/scoring/` (`06`); `src/report/` (`07`). This spec performs
  network I/O and cache I/O only — it does not scan code, score, or render.

## Non-Goals
- Sending extension source, file hashes of user files, or evidence to any endpoint.
- Installing, blocking, or removing extensions (that is an install-time firewall's job).
- Scraping the marketplace website or bypassing API auth.
- Shipping a keyed feed as a required dependency. The zero-auth blocklist is the default; keyed
  adapters are optional and interface-ready.

## Invariants
- **Identity-only egress.** Outbound payloads contain only `publisher.name` (and `version` where
  a feed supports it). No file contents, no paths, no evidence, no user identifiers.
- **Opt-in network, one master switch.** `threatIntelEnabled` gates **all** outbound network:
  with `extCheckup.threatIntel.enabled: false` (default), this module makes zero network requests
  regardless of `metadataEnabled`; metadata is fetched only when both are true.
- **Fail-closed.** Any feed error, timeout, non-JSON, or malformed shape yields `unknown`, never
  `clean`.
- **HTTPS only.** Every endpoint URL must parse as `https:`; anything else is rejected before
  the request.
- **Cache is untrusted.** The on-disk cache is validated for schema + version **and** an
  HMAC-SHA256 over its canonical JSON keyed by a random per-install key held in
  `SecretStorage`; a bad, unsigned, or edited cache is treated as absent (refetch), never
  authoritative.

## Requirements
1. WHEN `threatIntelEnabled` is `false`, THE SYSTEM SHALL make zero network requests (including
   metadata) and SHALL emit no `KNOWN_MALICIOUS`, `THREAT_INTEL_UNKNOWN`, or metadata findings.
   `metadataEnabled` has no effect unless `threatIntelEnabled` is also `true`.
2. WHEN `threatIntelEnabled` is `true`, THE SYSTEM SHALL fetch the blocklist URL over HTTPS and
   SHALL accept it only if it parses as JSON with a `malicious` array of strings; it SHALL match
   by lowercased `publisher.name` (identity-level, all versions) **only for identities the
   dot-joined feed format represents unambiguously — neither `publisher` nor `name` contains a
   `.`**. An identity with a `.` in either part (e.g. `a.b` + `c` vs `a` + `b.c`, both mapping
   to `a.b.c`) SHALL NOT be matched against the blocklist; its blocklist verdict is `unknown`
   (fail-closed), and the JSON `extensionKey` does not resolve this earlier ambiguity.
3. WHEN an extension's unambiguous id is present in the blocklist, THE SYSTEM SHALL emit
   `KNOWN_MALICIOUS` (critical) with the blocklist URL in `Finding.reference` (https URL only).
4. WHEN the blocklist request fails, times out, returns a non-2xx status, returns non-JSON, or
   fails the shape check, THE SYSTEM SHALL record a `warn` diagnostic and SHALL emit
   `THREAT_INTEL_UNKNOWN` (info) for each extension — and SHALL NOT emit `clean`.
5. WHEN a fresh cache entry exists (within its TTL) **and its recorded source URL equals the
   configured endpoint** (`blocklistUrl` for the blocklist), THE SYSTEM SHALL use it and SHALL
   NOT make a network request for that data; a URL mismatch SHALL be treated as a cache miss
   and refetched.
6. WHEN transmitting to any feed, THE SYSTEM SHALL send only extension identity
   (`publisher.name` and, where supported, `version`); it SHALL never send file contents, paths,
   or evidence.
7. WHEN a configured endpoint is not `https:`, THE SYSTEM SHALL reject it with an `error`
   diagnostic and SHALL NOT make the request.
8. WHEN `threatIntelEnabled` is `true` and `metadataEnabled` is `true`, THE SYSTEM SHALL fetch
   marketplace metadata and emit:
   - `STALE_EXTENSION` (low) when `lastUpdated` is older than 18 months;
   - `PUBLISHER_UNVERIFIED` (medium) when `publisherVerified === false`;
   - `LOW_INSTALL_COUNT` (low) when `installCount < 1000`.
   A `null`/unknown field SHALL produce no finding.
9. WHEN a metadata fetch fails, THE SYSTEM SHALL record a `warn` diagnostic and continue with no
   metadata findings — it SHALL NOT fail the scan.
10. WHEN calling any feed, THE SYSTEM SHALL enforce a per-request timeout of
    `options.timeoutMs`, at most one retry with backoff, and a bounded concurrency (at most 2
    requests in flight), and SHALL derive every request's abort signal from `options.signal`;
    an aborted call SHALL fail closed (`unknown`) without throwing.
11. WHEN a fresh fetch yields data to persist, THE SYSTEM SHALL build a `CachePayload` and
    invoke `EnrichOptions.onCacheWrite(payload)` at most once; `enrichExtensions` SHALL NOT
    write cache files itself. The **caller** (in-process `runScan` or the 08 runner) SHALL own
    the commit via `commitCache(payload, cacheDir, cacheKey)`: write atomically (temp file +
    rename) under `cacheDir` with a `cacheVersion` and an HMAC-SHA256 over the canonical JSON
    payload keyed by the per-install secret in `SecretStorage` (created on first use), return
    the written path, and record it in its own `activity.filesWritten`. On read, version,
    schema, and HMAC are validated and an invalid or unsigned cache is treated as empty. The
    blocklist payload SHALL record the `url` it was fetched from and be reused only when that
    URL matches the configured `blocklistUrl` (R5). Because the parent owns the commit and its
    accounting, a worker crash or kill immediately after the rename cannot omit the path from
    `filesWritten`.
12. WHEN an expired cache entry said an extension was **not listed** (`clean`) and the refresh
    fails, THE SYSTEM SHALL report `unknown` (never `clean`); WHEN the expired entry said
    `malicious`, THE SYSTEM SHALL keep `malicious` and record a `warn` diagnostic that the
    verdict is stale.
13. WHEN any request is attempted (successful or not), THE SYSTEM SHALL append a `NetworkRequest`
    (`url`, `purpose`, `ok`, `status?`) to `EnrichResult.requests`; with `threatIntelEnabled`
    false it SHALL be empty.
14. WHEN enrichment makes progress (after each attempted request and each settled extension
    verdict), THE SYSTEM SHALL report a partial snapshot (`EnrichPartial`: findings by
    `extensionKey`, `settledExtensionKeys`, `requests`, `diagnostics`) through
    `EnrichOptions.onPartial`, so the runner in 08 can retain completed results if the worker
    is terminated.

## Failure Modes & Edge Cases
1. WHEN offline, THE SYSTEM SHALL emit `THREAT_INTEL_UNKNOWN` (when enabled) and continue the
   local scan.
2. WHEN the blocklist returns an empty `malicious` array, THE SYSTEM SHALL treat every
   extension as `clean` (not listed) **for that feed** and emit no blocklist finding; this
   blocklist verdict is then merged with any other feeds per Failure 8 (another feed's
   `malicious` still wins; a failed feed still yields `unknown`).
3. WHEN the blocklist returns an HTML error page (HTTP 200), THE SYSTEM SHALL reject it as
   non-JSON and fail closed (R4).
4. WHEN a feed returns HTTP 429, THE SYSTEM SHALL record a `warn` diagnostic, emit `unknown`,
   and not retry more than once.
5. WHEN an extension id has mixed casing, THE SYSTEM SHALL normalize both sides to lowercase
   before matching.
5a. WHEN an extension's publisher or name contains `.`, its `publisher.name` feed id is
   ambiguous; THE SYSTEM SHALL NOT match it against the blocklist and SHALL treat that feed's
   verdict for it as `unknown` (R2).
6. WHEN the cache directory does not exist, THE SYSTEM SHALL create it; if creation fails, THE
   SYSTEM SHALL skip caching with a `warn` diagnostic and still return results.
7. WHEN a cache entry is expired, THE SYSTEM SHALL refetch; if the refetch fails, a stale
   `malicious` entry SHALL be kept (with a stale diagnostic), while a stale `clean`/absence
   entry SHALL become `unknown` (R12).
8. WHEN multiple feeds return verdicts for the same extension, THE SYSTEM SHALL merge them as:
   any `malicious` wins; else any `suspicious`; else if any queried feed failed (`unknown`) the
   merged verdict is `unknown` (a failed lookup never downgrades to `clean`); `clean` only when
   every queried feed succeeded and none listed the extension.
9. WHEN `options.signal` aborts (the enrichment deadline), THE SYSTEM SHALL abort in-flight
   requests, keep every already-settled verdict, finding, diagnostic, and request record, treat
   only extensions without a settled verdict as failed (`unknown`), and return promptly with
   those partial results.

## Acceptance Criteria
- With intel disabled (even with `metadataEnabled: true`), a spy on `fetch`/`https.request`
  observes zero calls (R1).
- With intel enabled and metadata enabled, a failed refresh of an expired `clean` entry yields
  `unknown`; a stale `malicious` entry stays `malicious` with a diagnostic (R12).
- With the fixture blocklist containing `acme.evil`, that extension gets `KNOWN_MALICIOUS`
  (critical) with the reference URL (R2, R3).
- A 500/HTML/timeout response yields `THREAT_INTEL_UNKNOWN` and no `clean` (R4, Failure 3).
- A fresh cache entry prevents the network call; an expired one triggers a refetch (R5).
- An intercepted outbound payload contains only ids/versions — asserted by serializing the
  request body and checking for absence of fixture source markers (R6).
- A non-HTTPS URL is rejected before any request (R7).
- Metadata fixtures produce `STALE_EXTENSION`, `PUBLISHER_UNVERIFIED`, `LOW_INSTALL_COUNT`
  exactly at their boundaries, and nothing for `null` fields (R8).
- A metadata 500 does not fail the scan (R9).
- A corrupt/old-version/unsigned/HMAC-mismatched cache is treated as empty (R11, Failure 6).
- `onCacheWrite` is invoked only on a run that fetched fresh data; a fresh-cache run and a
  failed write emit no committed path (R11, R5).
- A malicious feed plus a failed feed yields `malicious`; a clean feed plus a failed feed yields
  `unknown`, never `clean` (Failure 8).

## Design
```ts
// src/threat/index.ts
export interface ThreatIntelAdapter {
  readonly name: string;
  /** Checks identity only. Must never receive source. */
  check(extensions: readonly ExtensionId[], signal: AbortSignal): Promise<ThreatMatch[]>;
}
export interface MarketplaceMetadataAdapter {
  readonly name: string;
  fetchMetadata(
    extensions: readonly ExtensionId[],
    signal: AbortSignal,
  ): Promise<MarketplaceMetadata[]>;
}
export interface EnrichOptions {
  readonly threatIntelEnabled: boolean; // master switch for ALL network in this module
  readonly metadataEnabled: boolean;    // effective only when threatIntelEnabled is true
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;        // enrichment deadline (06 R8, 08); aborts in-flight requests
  readonly onPartial?: (partial: EnrichPartial) => void; // progress snapshots for 06/08 retention
  readonly onCacheWrite?: (payload: CachePayload) => void; // caller commits atomically (R11)
  readonly cacheDir: string;
  readonly blocklistUrl: string;
  readonly cacheKey: Buffer;            // per-install HMAC key for cache read validation (and caller commit)
}
export interface CachePayload {
  readonly cacheVersion: 1;
  readonly payload: {
    readonly blocklist: { readonly fetchedAt: string; readonly url: string; readonly ids: readonly string[] };
    readonly metadata: Readonly<Record<string, { readonly fetchedAt: string; readonly value: MarketplaceMetadata }>>;
  };
}
/** Caller-owned atomic cache commit: HMAC + temp-file + rename; returns path or null on failure. */
export function commitCache(payload: CachePayload, cacheDir: string, cacheKey: Buffer): string | null;
export interface EnrichPartial {
  readonly findingsByExtension: ReadonlyMap<string, readonly Finding[]>; // by extensionKey
  readonly settledExtensionKeys: readonly string[]; // extensionKeys with a final verdict
  readonly requests: readonly NetworkRequest[];     // every attempt so far
  readonly diagnostics: readonly ScanDiagnostic[];
}
export interface EnrichResult {
  readonly matches: readonly ThreatMatch[];
  readonly metadata: readonly MarketplaceMetadata[];
  readonly findingsByExtension: ReadonlyMap<string, readonly Finding[]>;
  readonly requests: readonly NetworkRequest[]; // every attempted request, for the activity log
  readonly diagnostics: readonly ScanDiagnostic[];
}
export function enrichExtensions(
  extensions: readonly InstalledExtension[],
  adapters: readonly ThreatIntelAdapter[],
  metadataAdapter: MarketplaceMetadataAdapter | null,
  options: EnrichOptions,
): Promise<EnrichResult>;
```

**Adapters**

- **`blocklist.ts` (default, zero-auth).** `GET https://main.vscode-cdn.net/extensions/marketplace.json`
  → `{ "malicious": ["publisher.name", ...] }`. [verified: the endpoint returns this shape on
  2026-12-20; it is a public CDN file] Match lowercased id. Identity-level (no version). This is
  the default adapter and the only one shipped enabled in v1. The URL comes from the
  machine-scoped `extCheckup.threatIntel.blocklistUrl` setting (workspace settings cannot
  override it); a feed can only add a verdict — it never removes a local finding, and any
  failure yields `unknown`.
- **`ismalicious.ts` (optional, keyed).** `https://api.ismalicious.com` with `X-API-KEY` (base64
  `apiKey:apiSecret`), 500 free requests/month. [verified: public API docs] Key lives only in
  `context.secrets` (VS Code `SecretStorage`), never in settings or the cache. Adapter exists
  behind the interface; not enabled by default.
- **`metadata.ts` (optional).** Marketplace metadata via the public gallery query endpoint
  (`https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery`, POST). [assumed]
  undocumented and unversioned; treat every field as nullable and fail closed. If the shape
  changes, metadata findings simply disappear — the scan still succeeds.
- **Socket.dev** (experimental extension scanning) is noted as a future adapter; not implemented.

**Cache (`cache.ts`).** The on-disk file is `{ cacheVersion: 1, payload: { blocklist:
{ fetchedAt, url, ids: string[] }, metadata: { [extensionKey]: { fetchedAt, value:
MarketplaceMetadata } } }, hmac }` where `hmac` is HMAC-SHA256 over the canonical JSON of
`payload` with `cacheKey`; the blocklist entry is reused only when `url` equals the configured
`blocklistUrl`. `enrichExtensions` only reads and validates; when new data should be persisted
it calls `onCacheWrite(payload)`, and the caller invokes `commitCache(payload, cacheDir,
cacheKey)` (exported from `src/threat/cache.ts`) to write atomically and record the path in its
own activity accounting (R11). TTL: blocklist 24 h,
metadata 7 d (from each metadata entry's own `fetchedAt`, not `lastUpdated`). Read → validate
version + schema + HMAC → use; write atomically under `cacheDir`. Never stores source or
evidence. Threat-model note: the HMAC stops a malicious extension from editing the cache to hide
itself; an attacker who can read `SecretStorage` already has extension-host code execution and
is outside this control's scope.

**Findings owned here:** `KNOWN_MALICIOUS` (critical), `THREAT_INTEL_UNKNOWN` (info),
`STALE_EXTENSION` (low), `PUBLISHER_UNVERIFIED` (medium), `LOW_INSTALL_COUNT` (low). The map is
keyed by `extensionKey` (identity, 01's unambiguous `JSON.stringify([publisher, name,
version])` encoding — distinct identities can never collide): the same extension installed in
two forks gets the same verdict and metadata findings on both installations (06 applies them
per installation).

**Wording constraint (honest note):** a `clean` verdict from a blocklist means *"not present on
this blocklist"* and MUST be rendered that way — never as "safe". This is enforced in 07's copy.

## Current State
- Zero-auth blocklist: `https://main.vscode-cdn.net/extensions/marketplace.json` returns
  `{"malicious":[...]}`. [verified: fetched 2026-12-20] Exact ownership/update cadence is
  [unverified]; treat as best-effort and fail closed.
- isMalicious API exists with `X-API-KEY`, 500 free requests/month. [verified: docs]
- Socket scans VS Code Marketplace and Open VSX extensions; VS Code support was listed
  "in progress". [verified: Socket docs, 2026] Not implemented in v1.
- Marketplace gallery query endpoint is public but undocumented. [assumed] Falsified if it
  rejects unauthenticated POSTs; metadata findings then simply stay `null`.

## Tests
- `disabledMakesNoNetworkCalls` (R1)
- `blocklistMatchEmitsKnownMalicious` (R2, R3)
- `blocklistFailureFailsClosedToUnknown` (R4, Failure 3)
- `freshCacheAvoidsNetwork` (R5)
- `requestsLogRecordsAttemptsAndIsEmptyWhenDisabled` (R13)
- `outboundPayloadContainsIdentityOnly` (R6)
- `nonHttpsEndpointRejected` (R7)
- `metadataThresholdsEmitCorrectFindings` (R8)
- `metadataNullFieldsEmitNothing` (R8)
- `metadataFailureDoesNotFailScan` (R9)
- `requestTimesOutAndRetriesAtMostOnce` (R10, Failure 4)
- `corruptOrOldCacheTreatedAsEmpty` (R11, Failure 6)
- `tamperedCacheFailsHmacAndRefetches` (R11)
- `metadataNotFetchedWhenMasterSwitchOff` (R1)
- `staleCleanRefreshFailureYieldsUnknown` (R12)
- `staleMaliciousKeptWithDiagnostic` (R12)
- `feedsMergeMaliciousWinsAndFailedFeedYieldsUnknown` (Failure 8)
- `cacheWriteDelegatedToCallerOnlyWhenFetched` (R11)
- `dottedIdentityNotMatchedInBlocklist` (R2, Failure 5a)
- `mixedCaseIdMatchesLowercased` (Failure 5)
- `emptyBlocklistMergesWithOtherFeeds` (Failure 2, Failure 8)
- `cacheBoundToSourceUrl` (R5, R11)
- `enrichmentProgressStreamsPartialResults` (R14)
- `identityKeysAreUnambiguous` (collision cases: `a.b`/`c` vs `a`/`b.c`; `thing@1`@v2 vs `thing`@v1@2)
- High-risk mutants to kill: failure branch returning `clean` instead of `unknown` (R4); stale
  `clean` fallback returning `clean` (R12); HMAC verification skipped (R11); metadata fetched
  when the master switch is off (R1);
  cache TTL comparison `<` vs `<=` (R5); metadata threshold `< 1000` vs `<= 1000`; retry loop
  allowing 2 retries; dropping the `https:` check; feed merge letting `clean` outrank a failed
  feed's `unknown` (Failure 8); reusing a cached blocklist after `blocklistUrl` changed (R5);
  dropping settled verdicts, findings, or request records on abort (Failure 9); matching a
  dotted-publisher identity against the blocklist (R2, Failure 5a); `enrichExtensions` writing
  the cache itself instead of delegating to the caller (R11).

## Constraints
- Dependencies: `01-project-scaffold.md`, `02-extension-inventory.md`.
- Backward compatibility: `ThreatIntelAdapter`, `MarketplaceMetadataAdapter`, `enrichExtensions`,
  and `EnrichResult` are consumed by 06; additive changes only after 06 merges.
- Oracle Contract: tests use `FixtureFeedAdapter` / `FixtureMetadataAdapter` returning fixed
  verdicts; **no test makes a real network request**. The corpus expects deterministic verdicts
  from these fixtures.
- Security: this spec implements THREAT-MODEL TM-01 (spoofing/forgery), TM-03 (cache
  poisoning), TM-05 (no exfiltration), TM-08 (feed DoS). Keyed credentials stay in
  `SecretStorage`.

## Context
- isMalicious threat-intel API docs (`https://ismalicious.com/api-docs`).
- Socket.dev VS Code extension scanning (experimental).
- `https://main.vscode-cdn.net/extensions/marketplace.json` — public malicious-id blocklist.
