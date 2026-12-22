# Spec: Risk Scoring and the Scan Orchestrator

## Objective
Turn the heterogeneous findings from 03, 04, and 05 into one explainable, deterministic verdict
per extension — a 0–100 score, a severity, and plain-English reasons — and compose every phase
into the single `runScan()` entry point that returns a `ScanReport`. Scoring is where the tool
earns trust: a number with no reason is a black box, so every point is attributed to a named
finding, and dangerous *combinations* (e.g. reading sensitive paths **and** making network calls)
escalate above what any single signal would.

## Scope
- Package: `extcheckup` / `src/scoring/` and `src/scan.ts`
- Modifies (creates): `src/scoring/index.ts`, `src/scoring/weights.ts`,
  `src/scoring/reasons.ts`, `src/scoring/escalate.ts`, `src/scan.ts`
- Off-limits: `src/types.ts`, `src/config.ts` (`01`); `src/inventory/` (`02`);
  `src/analysis/` (`03`, `04`); `src/threat/` (`05`); `src/report/` (`07`). This spec composes
  the others and computes risk; it does not discover, scan, call the network, or render.

## Non-Goals
- Rendering the report (`07`).
- Changing how any finding is detected (`03`–`05`).
- Machine-learned or probabilistic scoring. The rubric is a fixed table so two people (or two
  runs) get the same number from the same findings.

## Invariants
- **Deterministic:** `scoreExtension` is a pure function of `(extension, findings)`. Same input,
  same `ExtensionRisk`.
- **Attributable:** `score === min(100, sum(reason.contribution))` — every point, including an
  escalation adjustment, is attributed to a `RiskReason`.
- **Bounded:** `score` is clamped to `[0, 100]`.
- **No silent drops:** a failure in one extension's scan becomes a diagnostic; it never aborts
  the whole report.

## Requirements
1. WHEN `scoreExtension(ext, findings)` runs, THE SYSTEM SHALL compute `raw = sum(weight(code)
   for each distinct finding code)`, apply escalations (R4) to get `adjusted`, and set
   `score = min(100, adjusted)`.
2. WHEN `findings` contains `KNOWN_MALICIOUS`, THE SYSTEM SHALL set `score = 100` and
   `severity = 'critical'` regardless of every other finding.
3. WHEN `raw` (after escalations) is `>= 80` SHALL be `critical`, `>= 55` `high`, `>= 30`
   `medium`, `>= 10` `low`, otherwise `info`.
4. WHEN any escalation in Design applies, THE SYSTEM SHALL take the highest matching floor
   (`high` = 55, `critical` = 100; ties keep the first listed), set `adjusted = max(raw, floor)`,
   and SHALL add one `RiskReason` describing the combination with `contribution = floor - raw`
   (0 when `raw` already meets the floor) — so the adjustment is attributed, not silently
   injected. Only the highest escalation adds a contribution.
5. WHEN building `reasons`, THE SYSTEM SHALL emit one `RiskReason` per distinct finding code,
   with `contribution = weight(code)` and plain-English `text` from `reasons.ts`, plus the
   escalation reason from R4, sorted by `contribution` desc then `code` asc; the sum of all
   `contribution`s SHALL equal `adjusted` (and `min(100, sum) === score`).
6. WHEN `findings` is empty, THE SYSTEM SHALL return `score: 0`, `severity: 'info'`, and
   `reasons: []`.
7. WHEN `findings` contains a code with no weight entry, THE SYSTEM SHALL assign it weight `0`
   and still include it in `reasons` with generic text (never throw).
8. WHEN `runScan(options)` runs, THE SYSTEM SHALL execute: discover (02) → manifest analysis
   (03) → graph analysis (03, collecting its diagnostics) → static scan (04) → threat
   intel/metadata (05) → merge findings → score each extension (06) → assemble `ScanReport`
   through the pure `finalizeScan` helper (Design), which the isolated runner in `08` also uses.
   The threat-intel step SHALL be bounded by an enrichment deadline of `2 * config.timeoutMs +
   2_000` ms (one request timeout, its single retry, and 2 s grace), passed to
   `enrichExtensions` as `EnrichOptions.signal`; WHEN the deadline fires, enrichment is aborted
   and handled as Failure 5 — the local results are always preserved.
9. WHEN `runScan` builds the report, THE SYSTEM SHALL sort `extensions` by severity desc, then
   `extensionKey` asc (plain string comparison of the encoded key — never by comparing
   `installationKey`, whose nested JSON encoding reorders e.g. publishers `a` and `a-`), then
   `installationKey` asc only as the tie-break for duplicate identities (same `extensionKey`
   installed in multiple roots); it SHALL compute `summary` counts (`total` plus one per
   `Severity`) over the extensions included after the threshold filter.
10. WHEN `config.severityThreshold` is set, THE SYSTEM SHALL exclude extensions whose
    `severity` ranks below it from `report.extensions` and from `summary`, and SHALL set
    `report.discovered` to the number of installations discovered before filtering.
11. WHEN `runScan` is called, THE SYSTEM SHALL embed `generatedAt` from the injected `now()`
    clock and `toolVersion` from the caller, and SHALL collect every phase's diagnostics into
    `report.diagnostics`.
12. WHEN a single extension's scan throws, THE SYSTEM SHALL catch it, record an `error`
    diagnostic, score that extension on the findings gathered before the failure, and continue.
13. WHEN `scanHandler` runs, THE SYSTEM SHALL read config via `readConfig`, call `runScan`, store
    the resulting report in `context.workspaceState` under `extCheckup.lastReport`, and then call
    `showReportHandler` (owned by 07) to display it.
14. WHEN `onProgress` is provided, THE SYSTEM SHALL call it after each extension finishes
    scanning with `(done, total)`; `total` is the number of discovered installations.
15. WHEN `runScan` builds the report, THE SYSTEM SHALL populate `report.activity`:
    `filesRead`/`filesSkipped`/`bytesRead` summed from the 04 `ScanStats` with
    `filesSkippedLowerBound` true when any extension's `ScanStats.filesSkippedLowerBound` is
    true, `networkRequests` from `EnrichResult.requests` (empty when intel is disabled),
    `filesWritten` listing `ScanPhaseOutput.cachePath` when the caller committed the cache this
    run (05 R11), and `threatIntelRequested` / `metadataRequested` reflecting the effective
    settings.

## Failure Modes & Edge Cases
1. WHEN the sum of weights exceeds 100, THE SYSTEM SHALL clamp to 100 and SHALL still list every
   reason (contributions are not scaled).
2. WHEN a combo's member finding is absent, THE SYSTEM SHALL NOT apply that combo.
3. WHEN the same code appears multiple times in `findings`, THE SYSTEM SHALL count its weight
   once.
4. WHEN `runScan` finds zero extensions, THE SYSTEM SHALL return a valid `ScanReport` with
   `discovered: 0`, `extensions: []`, zeroed `summary`, and the discovery diagnostics.
5. WHEN the threat-intel phase throws unexpectedly, THE SYSTEM SHALL catch it, record an
   `error` diagnostic, emit `THREAT_INTEL_UNKNOWN` (info) for every discovered extension when
   threat intel was enabled (a failed lookup is never `clean`, per 05 R4), and score from
   manifest/graph/code findings plus that unknown finding. WHEN the enrichment deadline fires
   (R8), THE SYSTEM SHALL use the partial `EnrichResult` returned on abort: every settled
   verdict, finding, diagnostic, and request record is kept; only extensions without a settled
   verdict get `THREAT_INTEL_UNKNOWN`; a `warn` diagnostic records the deadline. The local scan
   results are always preserved and the scan never fails because enrichment did.
6. WHEN `now()` returns an invalid date, THE SYSTEM SHALL still emit a string timestamp (the
   report must never throw on formatting).
7. WHEN two extensions have the same score and severity, THE SYSTEM SHALL order them by
   `extensionKey` asc, then `installationKey` asc for duplicate identities (same `extensionKey`),
   so ordering is stable and the installation tie-break never overrides `extensionKey` order.

## Acceptance Criteria
- A table-driven test asserts `score`/`severity` for a representative finding set per threshold
  boundary (R1, R3).
- `KNOWN_MALICIOUS` + nothing else yields `100`/`critical`; `KNOWN_MALICIOUS` + `EVAL` still
  yields `100` (R2, Failure 1).
- `READS_SENSITIVE_PATH` + `NETWORK_REQUEST` (raw 38 → medium) escalates to `high` with a
  combo reason contributing 17 (R4).
- `INVISIBLE_UNICODE` alone (raw 40) escalates to `high` with a combo reason contributing 15
  (R4).
- Reasons are sorted and `min(100, sum(contributions)) === score`; for an unclamped score the
  sum equals the adjusted score (R5).
- Empty findings → `0`/`info`/`[]` (R6).
- An unknown code does not throw and adds a `0`-contribution reason (R7).
- `runScan` on a fixture root returns a report whose extensions are sorted and whose summary
  counts match the list (R8–R11).
- A default-config `runScan` reports `activity.networkRequests: []` and
  `activity.filesWritten: []` (R15).
- With intel enabled, `activity.networkRequests` lists the blocklist URL with its purpose and
  status, and `activity.filesWritten` lists only the storage cache path committed by the caller
  (R15).
- Tied extensions with publishers `a` and `a-` sort `a` before `a-`; duplicate identities sort
  by `installationKey` without overriding `extensionKey` order (R9, Failure 7).
- A `severityThreshold: 'high'` report contains only `high`/`critical` extensions (R10).
- `activity.filesSkippedLowerBound` is true when any extension's scan stopped at
  `maxFilesPerExtension` and false when all skips were exact (R15).
- A throwing scanner is caught and the report still contains the extension (R12).
- A throwing threat-intel phase yields an `error` diagnostic plus `THREAT_INTEL_UNKNOWN` on
  each extension when intel was enabled, and still produces scored extensions (Failure 5).
- An enrichment deadline abort keeps a completed `KNOWN_MALICIOUS` verdict and its request
  record, marks only unsettled extensions `THREAT_INTEL_UNKNOWN`, and still scores everything
  (R8, Failure 5).

## Design
```ts
// src/scoring/weights.ts
export const CODE_WEIGHTS: Readonly<Record<FindingCode, number>>; // full table below

// src/scoring/index.ts
export function scoreExtension(
  ext: InstalledExtension,
  findings: readonly Finding[],
): ExtensionRisk;

// src/scan.ts
export interface RunScanOptions {
  readonly config: ExtCheckupConfig;
  readonly homeDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly extraRoots?: readonly RootSpec[];
  readonly threatIntel?: {
    readonly adapters: readonly ThreatIntelAdapter[];
    readonly metadataAdapter: MarketplaceMetadataAdapter | null;
    readonly cacheDir: string;
    readonly cacheKey: Buffer;      // per-install HMAC key; only loaded/created when intel is enabled
  };
  readonly now?: () => Date;       // default: () => new Date()
  readonly toolVersion: string;
  readonly signal?: AbortSignal;   // added in 08; additive
  readonly onProgress?: (done: number, total: number) => void; // added in 08; additive
}
export function runScan(options: RunScanOptions): Promise<ScanReport>;

/** Raw phase outputs collected by runScan or the worker runner in 08. */
export interface ScanPhaseOutput {
  readonly config: ExtCheckupConfig;
  readonly toolVersion: string;
  readonly generatedAt: string;
  readonly roots: readonly ScannedRoot[];
  readonly extensions: readonly InstalledExtension[];
  readonly manifestFindings: ReadonlyMap<string, readonly Finding[]>;
  readonly graphFindings: ReadonlyMap<string, readonly Finding[]>;
  readonly codeResults: ReadonlyMap<string, ScanResult>; // by installationKey
  readonly intelFindings: ReadonlyMap<string, readonly Finding[]>; // by extensionKey (identity)
  readonly enrich: Pick<EnrichResult, 'requests' | 'diagnostics'>;
  readonly cachePath?: string; // set when this run's caller committed a cache file (05 R11)
  readonly threatIntelRequested: boolean;
  readonly metadataRequested: boolean;
  readonly diagnostics: readonly ScanDiagnostic[]; // discovery + any phase-level diagnostics
}
/** Pure: merges findings per installation, scores, applies the threshold, sorts, summarizes,
 *  and collects diagnostics from every phase input into the final ScanReport. */
export function finalizeScan(output: ScanPhaseOutput): ScanReport;
```

**Weight table** (`weights.ts`):

| Code | Weight | | Code | Weight |
|---|---:|---|---|---:|
| `KNOWN_MALICIOUS` | 100 (forced) | | `DYNAMIC_REQUIRE` | 15 |
| `INVISIBLE_UNICODE` | 40 | | `TRANSITIVE_DEPENDENCY` | 12 |
| `READS_SENSITIVE_PATH` | 30 | | `BASE64_BLOB` | 12 |
| `CHILD_PROCESS` | 25 | | `HARDCODED_IP` | 10 |
| `WASM_INSTANTIATE` | 20 | | `PUBLISHER_UNVERIFIED` | 10 |
| `CRYPTO_DECRYPT` | 20 | | `SUSPICIOUS_VERSION` | 10 |
| `MANIFEST_INVALID` | 20 | | `HAS_EXTENSION_PACK` | 10 |
| `EVAL` | 18 | | `HAS_EXTENSION_DEPENDENCIES` | 10 |
| `NEW_FUNCTION` | 18 | | `NETWORK_REQUEST` | 8 |
| `MISSING_DEPENDENCY` | 8 | | `STALE_EXTENSION` | 8 |
| `FS_WRITE` | 6 | | `ACTIVATION_BROAD` | 6 |
| `LOW_INSTALL_COUNT` | 6 | | `DEPENDENCY_CYCLE` | 5 |
| `MISSING_REPOSITORY` | 4 | | `ACTIVATION_STARTUP` | 3 |
| `THREAT_INTEL_UNKNOWN` | 0 | | | |

**Escalations** (`escalate.ts`), applied as a floor after the sum; the delta `floor - raw` is
attributed to the highest matching escalation's `RiskReason` (R4):
- `KNOWN_MALICIOUS` → floor `critical` (100).
- `INVISIBLE_UNICODE` → floor `high` (55).
- `READS_SENSITIVE_PATH` + `NETWORK_REQUEST` → floor `high` (55) — credential-exfil shape.
- `CHILD_PROCESS` + `NETWORK_REQUEST` → floor `high` (55) — download-and-execute shape.
- `CRYPTO_DECRYPT` + `EVAL` → floor `high` (55) — runtime-decrypted loader shape.

**Reasons** (`reasons.ts`): a `Record<FindingCode, string>` of plain-English sentences (e.g.
`CHILD_PROCESS: "Runs external programs via child_process — a capability used to execute shell
commands."`). Kept in one file so wording is reviewed once.

**Cache commit (`runScan`):** `runScan` supplies `onCacheWrite` to `enrichExtensions` and
commits via 05's `commitCache(payload, cacheDir, cacheKey)`, recording the returned path as
`ScanPhaseOutput.cachePath` so `finalizeScan` can list it in `activity.filesWritten` even if
the write happened just before a worker was terminated (05 R11, 08).

**Orchestration order** (`runScan`): sequential discovery; manifest + graph findings computed
in memory (graph diagnostics kept); `scanExtension` run per extension with `config.concurrency`
bounded in flight; one `enrichExtensions` call for all extensions under the enrichment deadline
(R8, Failure 5) — on abort it returns the settled findings, diagnostics, and request records and
only unsettled extensions get the unknown finding; an unexpected throw yields unknown for every
extension; raw phase outputs handed to `finalizeScan`, which merges findings per installation,
scores, applies the threshold, sorts, and builds the summary.

**`scanHandler` body (`src/commands.ts`).** Reads `readConfig(...)` from workspace config,
resolves the threat-intel adapters (`blocklist` adapter always; `isMalicious` adapter only when a
key exists in `context.secrets`), and **only when `threatIntelEnabled` is true** loads or
creates the per-install cache HMAC key in `context.secrets` (`extCheckup.cacheKey`) and passes
it as `RunScanOptions.threatIntel.cacheKey` together with `cacheDir:
context.globalStorageUri.fsPath`; with intel disabled it neither reads nor creates the key and
passes no `threatIntel` object. It then runs the scan, persists the report to
`workspaceState`, and calls `showReportHandler`. In 08
the scan is executed through the isolated runner (`runScanInWorker` in `src/scanRunner.ts`):
a prepare worker runs discovery/manifest/graph under a hard prepare deadline, an enrich worker
runs threat intel concurrently with the static scans under its own deadline (a timeout or
failure degrades to `THREAT_INTEL_UNKNOWN` and keeps the local results), a pool of task workers
runs `scanExtension` per extension with a hard per-extension timeout, and `finalizeScan`
assembles the report from the collected results.

## Current State
- Nothing exists beyond 01–05. [verified]
- The escalation combinations mirror the observed malware shapes: GlassWorm (crypto decrypt +
  eval), MaliciousCorgi (sensitive-path read + network), download-and-execute loaders
  (child_process + network). [verified: public reporting, 2025–2026] The weights are a
  judgment call, [assumed] and are tunable in one table; falsified if the corpus oracle says a
  clean fixture crosses a threshold (then the fixture or the weight is wrong, and that is a
  review finding).

## Tests
- `scoreThresholdBoundaries` (R1, R3) — 9/10, 29/30, 54/55, 79/80
- `knownMaliciousForcesCritical100` (R2)
- `sumClampsAt100AndKeepsAllReasons` (Failure 1)
- `comboEscalatesAndAddsZeroContributionReason` (R4)
- `invisibleUnicodeEscalatesToHigh` (R4)
- `reasonsSortedAndSumToRaw` (R5)
- `emptyFindingsIsInfoZero` (R6)
- `unknownCodeWeighsZeroWithoutThrowing` (R7)
- `duplicateCodeCountedOnce` (Failure 3)
- `runScanSortsAndSummarizes` (R8–R11)
- `severityThresholdFiltersExtensions` (R10)
- `throwingScannerIsCaughtAndExtensionStillPresent` (R12, Failure 4–5)
- `throwingThreatIntelYieldsUnknownAndStillScores` (Failure 5)
- `enrichDeadlineAbortYieldsUnknownAndKeepsLocalResults` (R8, Failure 5)
- `tiedExtensionsSortByExtensionKeyThenInstallationKey` (R9, Failure 7)
- `activityListsCacheCommittedByCaller` (R15)
- `disabledIntelNeverCreatesCacheKey` (R13, Failure 5)
- `emptyRootYieldsValidReport` (Failure 4)
- High-risk mutants to kill: threshold `>=` vs `>` at each boundary (R3); escalation delta
  computed as `floor` instead of `floor - raw` (R4); duplicate codes summed twice (Failure 3);
  summary counting filtered extensions (R10); `KNOWN_MALICIOUS` branch ordered after the clamp
  so it can be diluted (R2); sorting by `installationKey` before `extensionKey` or omitting the
  duplicate-identity `installationKey` tie-break (R9, Failure 7).

## Constraints
- Dependencies: `01`, `02`, `03`, `04`, `05` — this is the first phase that imports all of them.
- Backward compatibility: `scoreExtension`, `RunScanOptions`, `runScan`, and `ScanReport` are
  consumed by 07; additive changes only after 07 merges.
- Oracle Contract: `runScan` is the candidate entry point for the set-level fixture oracle
  (`docs/specs/README.md`). Scoring fixtures assert exact `score`/`severity`.
- Security: this spec composes TM-05/TM-09-safe modules; it adds no I/O of its own beyond what
  the phases it calls already perform.

## Context
- OWASP Risk Rating Methodology — likelihood × impact framing that informed the weighting.
- The GlassWorm / MaliciousCorgi / IoliteLabs incident reports cited in 04.
