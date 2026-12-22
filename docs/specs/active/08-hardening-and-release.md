# Spec: Hardening, Self-Review, and Release

## Objective
Make ExtCheckup safe to ship: keep the scan off the extension host's critical path, bound every
resource an attacker-controlled extension could abuse (huge files, deep symlinks, endless loops),
enforce the "no telemetry, no egress by default, never execute, never modify" invariants with
tests rather than promises, prove the auditor's own STRIDE model holds, and package/publish a
VSIX with a repeatable release checklist.

## Scope
- Package: `extcheckup` — cross-cutting hardening across `src/`, plus release artifacts
  at the repo root and `.github/`.
- Modifies (creates): `src/scanWorker.ts`, `src/scanRunner.ts`, `src/commands.ts` (scanHandler
  body moved to the worker runner), `src/log.ts`, `docs/THREAT-MODEL.md`, `docs/RELEASE.md`,
  `SECURITY.md`, `README.md`, `CHANGELOG.md`, `LICENSE`, `.vscodeignore`, `icon.png`,
  `.github/workflows/ci.yml`, `.github/workflows/publish.yml`, and boundary/self-audit tests.
- Off-limits: the pure logic of `02`–`07` (only additive changes allowed; any bug found here is
  fixed in its owning spec and covered by that spec's tests).

## Non-Goals
- Auto-updating extensions, quarantining, or uninstalling anything (read-only tool).
- A hosted service, accounts, billing, or telemetry.
- A shipped standalone CLI in v1. The pure-Node core boundary (R1) keeps that door open as a v2
  convenience (`npx extcheckup`); v1 exposes `runScan` only through a dev script (R18).
- Windows/macOS code signing of the VSIX (the Marketplace handles extension signing).
- Publishing to Open VSX (documented as an optional later step, not required for v1).

## Invariants
- **Read-only on the user's machine.** A scan never writes, moves, or deletes an installed
  extension file.
- **No telemetry.** Zero analytics, zero crash reporting, zero usage pings.
- **Offline by default.** Network egress occurs only when `threatIntelEnabled` is true, and then
  only extension identity leaves the machine (05).
- **Never execute audited code.** No `require`, `import()`, `eval`, or `child_process` of any
  extension under audit; the auditor's own source contains none of these.
- **Fail visible.** Every caught error produces a diagnostic or a user-visible message; no
  empty catch blocks, no silent fallbacks.
- **Bounded.** Every loop over attacker-controlled input has a byte, count, or time cap.

## Requirements
1. WHEN any module under `src/inventory/`, `src/analysis/`, `src/threat/`, `src/scoring/`,
   `src/scan.ts`, or `src/report/` is compiled, IT SHALL NOT import `vscode`; a test SHALL read
   those files and fail on a `vscode` import so the core stays worker-safe and unit-testable.
2. WHEN the `extCheckup.scan` command runs, THE SYSTEM SHALL execute the scan through
   `runScanInWorker`: a prepare task worker runs discovery and manifest/graph analysis; a
   dedicated enrich task worker runs threat-intel/metadata enrichment concurrently with the
   static scans and under its own deadline (a timeout, crash, or error keeps the prepared local
   results and the last streamed partial enrichment, marks only extensions without a settled
   verdict `THREAT_INTEL_UNKNOWN` when intel was enabled); a pool of at most `config.concurrency` task workers runs
   `scanExtension` per extension; `{ done, total }` progress is forwarded to a
   `vscode.window.withProgress` notification; and the extension host stays responsive.
3. WHEN the user cancels the progress notification, THE SYSTEM SHALL terminate every scan
   worker and show "ExtCheckup: scan cancelled." without an error dialog; WHEN `runScan`
   receives an aborted `signal`, it SHALL stop starting new extension scans and reject with an
   `AbortError`.
4. WHEN scanning, THE SYSTEM SHALL enforce `maxFileBytes`, `maxFilesPerExtension`,
   `maxTotalBytesPerExtension`, `timeoutMs`, and `concurrency`; it SHALL skip an over-limit file
   with a diagnostic and SHALL NOT read it fully into memory.
5. WHEN any operation in `src/` throws, THE SYSTEM SHALL surface it as a diagnostic or a
   user-visible message; a test SHALL assert no `catch {}` / `catch (e) {}` with an empty body
   exists in `src/`.
6. WHEN the extension runs with default configuration, THE SYSTEM SHALL make zero network
   requests and SHALL write files only under `context.globalStorageUri` (cache) or the
   configured export directory; VS Code-managed stores (`workspaceState` for the last report,
   `SecretStorage` for the per-install cache key) are the only other persistence.
7. WHEN writing files, THE SYSTEM SHALL write only inside `globalStorageUri` (cache) or
   `exportDirectory` (exports); extension-derived ids SHALL never be used to build write paths.
8. WHEN a scan completes, a before/after hash+mtimes snapshot of the scanned roots SHALL be
   identical (read-only proof).
9. WHEN logging, THE SYSTEM SHALL write to an "ExtCheckup" `OutputChannel` and SHALL NOT log
   extension source contents or evidence beyond what the report already contains.
10. WHEN preparing a release, THE SYSTEM SHALL pass the review gate: CodeRabbit CLI
    (`code-review`), `owasp-security`, `ponytail-review`, and `better-accessibility` +
    `better-interface` on the webview; valid findings SHALL be fixed before tagging.
11. WHEN running `vsce package`, THE SYSTEM SHALL produce a VSIX containing only `dist/`,
    `package.json`, `README.md`, `CHANGELOG.md`, `LICENSE`, and `icon.png`; `.vscodeignore`
    SHALL exclude `src/`, tests, fixtures, configs, and source maps; `vsce ls` output SHALL be
    reviewed before publishing.
12. WHEN `package.json` is prepared for publishing, IT SHALL declare `publisher: "samuelivx"`,
    `license: "MIT"`, `repository`, `bugs`, `homepage`, `icon`, `categories`
    (`["Linters", "Other"]`), and security keywords; the runtime bundle SHALL contain exactly
    one bundled runtime dependency (`acorn`).
13. WHEN CI runs on push/PR, THE SYSTEM SHALL run `npm ci`, typecheck, lint, tests,
    `npm run self-scan` (R18), and `vsce package` (`@vscode/vsce` >= 4.0.0), and SHALL upload
    the VSIX and the self-scan report as artifacts on Node 22.
14. WHEN a `v*` tag is pushed, THE SYSTEM SHALL run the **only** publish workflow, in a protected
    GitHub Environment with a required reviewer, with `permissions: contents: write`,
    `id-token: write`, `attestations: write`. It SHALL verify the tag matches `package.json`
    version, build from the tag, package the VSIX once, create a GitHub Release carrying that
    VSIX + its SHA-256 + a per-file hash manifest + the self-scan report, attach SLSA build
    provenance to that same VSIX via `actions/attest-build-provenance`, and only then run
    `vsce publish --oidc --packagePath <attested.vsix>` on the already-attested archive
    (never re-package at publish time), authenticated by Marketplace Trusted Publishing (a
    policy pinned to the repo, workflow `publish.yml`, and environment `release` — no stored
    PAT). An OIDC token-exchange failure SHALL fail the job
    before any Marketplace mutation; a non-tag ref SHALL be refused. No human publishes from a
    laptop.
15. WHEN a release is cut, THE SYSTEM SHALL follow `docs/RELEASE.md`: 2FA on the Marketplace
    account, a Trusted Publishing policy for `publish.yml` in environment `release`, branch
    protection on `main`, tag protection on `v*`, environment approval; version
    bump, CHANGELOG, green checks, `vsce ls`, package, `npm run verify-release -- --vsix
    <vsix> --ref HEAD` (R19), install the VSIX into a clean profile via
    `code --extensions-dir <tmp> --install-extension <vsix>`, smoke scan, open report, export
    both formats, uninstall, tag, publish, then verify the published VSIX downloaded from the
    GitHub Release with `npm run verify-release -- --vsix <downloaded> --ref <tag>` and verify
    the Marketplace listing from a clean profile. Release notes SHALL include the self-scan
    result and MAY link third-party scans (Socket / isMalicious / VirusTotal) of the VSIX.
16. WHEN the repo is published, IT SHALL include `README.md` — what/install/usage/finding
    table/**"Why trust ExtCheckup?"** with a capabilities table (what it reads, writes, and sends;
    what it never does) and how to verify a release — plus `SECURITY.md` (private vulnerability
    reporting), `LICENSE` (MIT), `CHANGELOG.md` (Keep a Changelog), and `docs/THREAT-MODEL.md`
    with a Verification column mapping every TM-01…TM-12 to its test and a "Trust in ExtCheckup
    itself" section.
17. WHEN the self-audit test runs, IT SHALL assert that `src/` contains no `eval`, no
    `new Function`, no `child_process` import, no `http://` endpoint, and no `require(` of
    extension paths.
18. WHEN `npm run self-scan` runs (a dev script `scripts/self-scan.ts` importing `runScan` from
    the pure core, not a shipped CLI), IT SHALL scan the built extension itself and write
    `self-scan-report.md`/`.json`; it SHALL fail if `score > 30` or any of `KNOWN_MALICIOUS`,
    `INVISIBLE_UNICODE`, `CHILD_PROCESS`, `EVAL`, `CRYPTO_DECRYPT` is present, and SHALL print
    the report. The report SHALL show `activity.networkRequests: []` under default config.
19. WHEN `npm run verify-release -- --vsix <path> [--ref <tag|ref>]` runs, IT SHALL rebuild the
    package from the given git ref (default `HEAD`: `npm ci && npm run build && vsce package
    --no-dependencies`), extract both VSIXes, and compare the **complete** per-file SHA-256
    manifest — every file present in either VSIX, with no allowlist of expected files; any
    differing, missing, or extra file SHALL exit non-zero naming the first such path. The VSIX
    zip container itself may not be byte-identical (timestamps), so the per-file manifest is
    the comparison unit and SHALL be published in the GitHub Release.
20. WHEN the README "Why trust ExtCheckup?" section is written, IT SHALL state, in a table: reads
    = extension directories under the discovered roots plus editor profile `extensions.json`
    files under user-data directories; writes = `globalStorageUri` cache, the export directory,
    the last report in `workspaceState`, and the per-install cache key in `SecretStorage`;
    sends = nothing by default, extension identity only when threat intel is enabled; never =
    startup activation, executing extension code, writing to extension directories, telemetry,
    `child_process`/`eval`, remote assets in the webview. It SHALL link the source, the
    self-scan report, and the release verification steps.

## Failure Modes & Edge Cases
1. WHEN a scan task worker crashes or exits non-zero while scanning an extension, THE SYSTEM
   SHALL record an `error` diagnostic naming the extension, keep the findings, diagnostics, and
   stats from the extension's last `partial` snapshot with `stats.timedOut` left as recorded
   (never forced to `true`), spawn a replacement worker, and continue with the remaining
   extensions; WHEN the prepare worker crashes or exits non-zero, THE SYSTEM SHALL show an
   error notification with a "Show Logs" action and leave the last stored report untouched;
   WHEN the enrich task worker crashes or exits non-zero, THE SYSTEM SHALL record an `error`
   diagnostic, keep the prepared local results and static scans, keep the last streamed
   `EnrichPartial` (settled verdicts, findings, request records, diagnostics), emit
   `THREAT_INTEL_UNKNOWN` only for extensions without a settled verdict when intel was enabled
   (06 Failure 5), and continue.
2. WHEN an extension scan exceeds the per-extension hard timeout (`config.timeoutMs` + 2 s
   grace), THE SYSTEM SHALL terminate that worker, construct the extension's partial
   `ScanResult` from the last `partial` snapshot — findings, accumulated diagnostics, and stats
   — with `stats.timedOut: true` forced (even when no snapshot was sent: empty findings and
   diagnostics, zeroed stats, `timedOut: true`), record a `warn` diagnostic, spawn a
   replacement worker, and continue; WHEN the prepare task (discovery/manifest/graph) exceeds
   `config.timeoutMs` + 2 s, THE SYSTEM SHALL terminate it and report a timeout error; WHEN the
   enrich task exceeds its deadline (`2 * config.timeoutMs` + 2 s), THE SYSTEM SHALL terminate
   it, record a `warn` diagnostic, keep the prepared local results and static scans, and keep
   the last streamed `EnrichPartial`: settled verdicts, findings, diagnostics, and request
   records survive, and `THREAT_INTEL_UNKNOWN` is emitted only for extensions without a settled
   verdict when intel was enabled.
3. WHEN `globalStorageUri` is missing or unwritable, THE SYSTEM SHALL create it; if creation
   fails, it SHALL warn and skip caching, and the scan SHALL still return a report.
4. WHEN the disk is full during export, THE SYSTEM SHALL fail the export with an error
   notification and leave no partial file.
5. WHEN a symlink loop exists under an extension directory, discovery SHALL terminate within
   its caps and emit a diagnostic (verified by a loop fixture).
6. WHEN a file is larger than `maxFileBytes` (e.g. a 500 MB bundle), THE SYSTEM SHALL skip it
   with a diagnostic and SHALL NOT read it into memory.
7. WHEN the extension host restarts mid-scan, no partial report SHALL be persisted — the
   report is stored only on success.
8. WHEN `code` CLI is unavailable in the release checklist, the step SHALL be performed
   manually and noted in the PR.
9. WHEN the publish job cannot exchange a GitHub OIDC token for a Marketplace credential (no
   Trusted Publishing policy, mismatched workflow/environment, or missing `id-token: write`), it
   SHALL fail before any publish and SHALL NOT attempt an anonymous or PAT fallback publish.
10. WHEN a publish is attempted from a non-tag ref or the tag/version mismatch check fails, the
    workflow SHALL stop before building or attesting.
11. WHEN provenance attestation fails, the publish job SHALL fail before `vsce publish`.
12. WHEN `self-scan` exceeds the budget or finds a forbidden code, CI SHALL fail naming the code
    and score.
13. WHEN `verify-release` finds a differing, missing, or extra file, it SHALL exit non-zero and
    name the first such path; a missing `icon.png` in the VSIX is a mismatch, not a skip.

## Acceptance Criteria
- The boundary test fails if `vscode` is imported in a core module (R1).
- A scan of the corpus runs in workers; the extension host receives progress and a final
  report; cancelling terminates every worker; a hung extension scan is killed at the hard
  timeout while completed extensions and the hung extension's streamed partial findings and
  diagnostics survive, with `stats.timedOut: true` (R2, R3, Failure 2).
- A hung enrich feed is terminated at its deadline while the prepared local results, completed
  static scans, settled enrichment verdicts/findings, and request records survive, with
  `THREAT_INTEL_UNKNOWN` only on extensions without a settled verdict when intel was enabled
  (R2, Failure 2).
- A worker crash before the deadline keeps the last snapshot with `timedOut` unchanged and
  records an `error` diagnostic (Failure 1).
- Oversize-file and symlink-loop fixtures complete within bounds with diagnostics (R4,
  Failure 5–6).
- The empty-catch test and self-audit test pass (R5, R17).
- Default-config run performs zero network calls and writes only under storage/export dirs (R6,
  R7).
- Before/after snapshot of fixture roots is identical after a scan (R8).
- `vsce ls` shows only the allowed files; the VSIX installs and runs in a clean profile (R11,
  R15).
- CI is green; the publish workflow fails clearly when OIDC token exchange is denied (R13, R14).
- `docs/THREAT-MODEL.md` maps every TM-01…TM-12 to an existing test name, and has the
  "Trust in ExtCheckup itself" section (R16).
- `npm run self-scan` passes in CI and its report shows `networkRequests: []` (R18).
- `npm run verify-release` passes on the published VSIX and fails on a modified, missing, or
  extra file (R19).
- The publish workflow refuses non-tag refs, lacks any laptop-publish path, and publishes the
  exact attested VSIX via `--packagePath` (R14, Failure 10).
- README contains the capabilities table and verification steps (R20).

## Design
**Worker boundary.**
```ts
// src/scanWorker.ts (worker_threads task worker; imports core modules only)
type WorkerTask =
  | { type: 'prepare'; options: SerializedScanOptions }
  | { type: 'enrich'; extensions: readonly InstalledExtension[]; options: SerializedScanOptions }
  | { type: 'scan'; installationKey: string; extension: InstalledExtension; options: ScanOptions };
type WorkerResponse =
  | { type: 'prepared'; prepared: PreparedScan }
  | { type: 'enriched'; enrich: EnrichResult }
  | { type: 'enrichPartial'; partial: EnrichPartial }
  | { type: 'cacheWrite'; payload: CachePayload }
  | { type: 'partial'; installationKey: string; findings: readonly Finding[];
      diagnostics: readonly ScanDiagnostic[]; stats: ScanStats }
  | { type: 'scanned'; installationKey: string; result: ScanResult }
  | { type: 'error'; installationKey?: string; message: string };

// src/scanRunner.ts (extension host)
export interface RunScanInWorkerOptions {
  readonly options: SerializedScanOptions;
  readonly token?: vscode.CancellationToken;
  readonly onProgress?: (done: number, total: number) => void;
}
export function runScanInWorker(opts: RunScanInWorkerOptions): Promise<ScanReport>;
```
`SerializedScanOptions` is `RunScanOptions` minus functions (`now` is sent as an ISO string, the
worker builds `now = () => new Date(iso)`; progress arrives via worker messages, not a
callback), plus adapter names (workers construct the blocklist/metadata adapters themselves;
the cache HMAC key from `SecretStorage` is serialized as base64 `cacheKeyBase64` and passed
only when threat intel is enabled; the worker uses it to validate cache reads, and the parent
keeps the `Buffer` for commits; no keyed feed secret is passed unless configured). For
tests, `SerializedScanOptions.threatIntel.fixture` MAY carry plain serializable fixture data —
`{ verdicts: Record<string, 'malicious' | 'suspicious' | 'clean' | 'unknown'>; metadata:
Record<string, MarketplaceMetadata> }` — from which the worker constructs `FixtureFeedAdapter`
/ `FixtureMetadataAdapter`; the production handler never sets it, and the worker-path oracle
test uses it with no network access. `PreparedScan` carries the extensions, roots,
manifest/graph findings, effective request flags, and diagnostics from discovery and
manifest/graph analysis. The `enrich` task streams `EnrichPartial` snapshots (`enrichPartial`
messages) and returns the final `EnrichResult`; its `onCacheWrite` callback posts a
`cacheWrite` message instead of touching disk, and the runner commits the payload via 05's
`commitCache(payload, cacheDir, cacheKey)`, keeping the returned `cachePath` in its own phase
output so `activity.filesWritten` always includes it — even if the worker crashes or is killed
immediately after the rename (05 R11). On failure, timeout, or crash the runner keeps the last
partial snapshot and synthesizes `THREAT_INTEL_UNKNOWN` findings only for extensions without a
settled verdict. Workers import only core modules — hence R1.

**Isolation model.** `runScanInWorker` keeps the extension host responsive and isolates every
attacker-influenced phase without losing completed work: (1) one task worker runs `prepare`
(discovery 02, manifest 03, graph 03) under a hard deadline of `config.timeoutMs + 2_000` ms;
a prepare crash or timeout is fatal to the scan (Failure 1–2); (2) on `prepared`, the runner
starts one `enrich` task worker in parallel with the static scans under a hard deadline of
`2 * config.timeoutMs + 2_000` ms; cache writes are committed by the parent runner (never the
worker), so `activity.filesWritten` survives a crash or kill — if it crashes, errors, or
exceeds the deadline, the worker is terminated and the runner continues with the last streamed
`EnrichPartial` (settled verdicts, findings, diagnostics, request records), emitting
`THREAT_INTEL_UNKNOWN` only for extensions without a settled verdict when intel was enabled and
recording a `warn` (deadline) or `error` (crash) diagnostic, so a hung feed can never lose the
local report or completed verdicts; (3) the runner dispatches one `scan` task per
extension to a pool of at most `config.concurrency` task workers, and each task's `onPartial`
callback is forwarded as a `partial` message (findings, diagnostics, stats) after every file;
(4) the runner arms a per-task timer at `config.timeoutMs + 2_000` ms — when it fires, it
terminates that worker, keeps the extension's last `partial` snapshot with `stats.timedOut`
forced to `true` (including when no snapshot arrived), adds a `warn` diagnostic, spawns a
replacement worker, and continues with the remaining extensions; (5) a worker crash during a
`scan` task keeps the last `partial` snapshot as-is (its `stats.timedOut` is not forced; only
the timeout path forces `true`) and adds an `error` diagnostic; (6) on cancel, every worker is
terminated and the promise rejects with `AbortError`; (7) the collected phase results are handed
to the pure `finalizeScan` (06) to build the `ScanReport`. The in-process `runScan` remains the
entry point for tests and `self-scan.ts`.

**Resource guards** live in the owning specs (02/04) and are re-asserted here by fixture tests:
byte/count caps, per-extension timeout, bounded concurrency, symlink containment, no symlink
following for writes (there are none).

**Logging (`src/log.ts`).** A single lazily-created `OutputChannel('ExtCheckup')` with
`log(level, message)`; no source text, no evidence, no secret values. `showLogs` command? Add
`extCheckup.showLogs` command and config key? That adds to `package.json` contributions — allowed
by the registry ("a later spec adds the key and records it"). Keep it: add `extCheckup.showLogs`
command; no new config key.

**Review gate.** Before the release commit: `cr review --agent` on the diff, plus
`owasp-security` (check secret handling, URL validation, path traversal, CSP), `ponytail-review`
(unneeded code, over-abstraction), `better-accessibility` + `better-interface` on the webview
markup. Findings triaged per `Github/git-and-pr-workflows.md` §4.1; valid ones fixed with tests.

**Release artifacts.**
- `.vscodeignore`: `src/**`, `test/**`, `fixtures/**`, `**/*.map`, `tsconfig*.json`,
  `vitest.config.*`, `biome.json`, `.github/**`, `node_modules/**` (bundled by tsup).
- `ci.yml`: Node 22, `npm ci`, `npm run typecheck`, `npm run lint`, `npm test`,
  `npm run self-scan`, `npm run package` (`vsce package --no-dependencies`), upload `*.vsix` +
  `self-scan-report.*`.
- `publish.yml`: trigger `push: tags: ['v*']` only; Node 22 with `@vscode/vsce` >= 4.0.0;
  `environment: release` (required reviewer); `permissions: { contents: write, id-token: write,
  attestations: write }`; check tag == `package.json` version; `npm ci && npm run build &&
  npm run self-scan`; `vsce package`; `actions/attest-build-provenance` on the VSIX; create
  GitHub Release with VSIX + SHA-256 + `release-manifest.json` (per-file hashes) + self-scan
  report; `vsce publish --oidc --packagePath <attested.vsix>` via Marketplace Trusted
  Publishing (policy: repo owner, repo, workflow `publish.yml`, environment `release`; the
  15-minute credential is exchanged once per run; fail clearly on token-exchange error, no PAT
  fallback) — the single packaged VSIX that was attested and released is the one published. A non-tag ref never reaches this
  workflow.
- `scripts/self-scan.ts`: imports `runScan` from `src/scan.ts`, scans the built extension, writes
  `self-scan-report.{md,json}`, enforces the R18 budget. Dev-only — not in the VSIX.
- `scripts/verify-release.ts`: R19 rebuild from `--ref` + complete per-file hash comparison
  against `--vsix`; `npm run verify-release -- --vsix <path> [--ref <tag|ref>]`.
- `docs/THREAT-MODEL.md` §4 "Trust in ExtCheckup itself": least privilege, observability
  (activity log), reproducible/attributable build, dogfooding, publisher hygiene — each mapped
  to its control and test.
- `README.md` "Why trust ExtCheckup?" table (R20) + "Verify a release" steps (hash, provenance,
  self-scan, rebuild).
- `docs/THREAT-MODEL.md`: threat model plus a `Verification` column.
- `docs/RELEASE.md`: the checklist from R15.

**Performance targets (measured, recorded in the PR).** Corpus scan < 10 s total; a 50-extension
real-world scan < 30 s; report render < 500 ms; worker peak RSS < 256 MB. Targets, not hard CI
gates except the 10 s oracle bound.

## Current State
- Repo does not exist yet; 01 scaffolds it. [verified]
- VS Code 1.85 ships Electron 25 / Node 18.15, where `worker_threads` is stable. [verified:
  VS Code 1.85 release notes] `AbortController` is available; `AbortSignal.timeout` is avoided
  in favor of a manual timer for portability. [assumed]
- `vsce` is the official packaging tool; `vsce ls` lists package contents. Marketplace Trusted
  Publishing (GitHub OIDC, `vsce publish --oidc`) needs `@vscode/vsce` >= 4.0.0 and Node 22, a
  policy pinned to repo + workflow + environment, and a 15-minute credential exchanged once per
  run; PAT publishing still works, but global PATs retire 2027-01-27. [verified: VS Code
  publishing docs + Microsoft Trusted Publishing announcement, 2026-10-28]
- The Marketplace has no "Security" category; `Linters` + `Other` are valid. [verified:
  extension manifest docs] Falsified if `vsce` rejects the combination; then `Other` alone.
- `acorn` is MIT-licensed and bundles cleanly with tsup. [verified: acorn repo] Bundle size
  [unverified] until measured.
- GitHub Actions supports build-provenance attestations (`actions/attest-build-provenance`) and
  OIDC (`id-token: write`) for public repos. [verified: GitHub docs] Protected environments with
  required reviewers and tag protection are available on public repos. [verified: GitHub docs]
- A VSIX is a zip; `vsce` does not guarantee byte-identical archives across builds (entry
  timestamps/order). [assumed] Hence R19 compares extracted per-file hashes, not the archive
  hash. Falsified if `vsce` is byte-reproducible — then the archive hash can be compared too.
- Marketplace signing is transport/integrity signing, not a statement that the code is benign.
  [verified: VS Code extension runtime security docs]

## Tests
- `coreModulesDoNotImportVscode` (R1)
- `scanRunsInWorkerAndReportsProgress` (R2)
- `cancelTerminatesWorker` (R3, Acceptance)
- `hungExtensionKilledAndOthersSurvive` (R2, Failure 2)
- `partialFindingsSurviveHardKill` (R2, Failure 2)
- `partialSnapshotKeepsDiagnostics` (R2, Failure 2)
- `hardKillMarksTimedOutEvenWithoutSnapshot` (Failure 2)
- `enrichmentTimeoutKeepsLocalReportAndUnknownVerdicts` (R2, Failure 2)
- `enrichmentTimeoutKeepsCompletedVerdictsAndRequests` (R2, Failure 2)
- `enrichWorkerCrashKeepsCompletedVerdicts` (Failure 1)
- `cacheWriteRecordedEvenWhenWorkerTerminated` (05 R11, Failure 2)
- `workerCrashDoesNotMarkTimedOut` (Failure 1)
- `workerPathOracleUsesFixtureTablesWithoutNetwork` (Constraints)
- `workerCrashContinuesRemainingExtensions` (Failure 1)
- `oversizeFileSkippedWithoutReading` (R4, Failure 6)
- `symlinkLoopTerminates` (Failure 5)
- `noEmptyCatchBlocksInSrc` (R5)
- `defaultConfigMakesNoNetworkCalls` (R6)
- `writesStayInsideStorageAndExportDirs` (R7)
- `scanIsReadOnlyOnFixtureRoots` (R8)
- `selfAuditForbiddenTokens` (R17)
- `threatModelMapsEveryThreatToATest` (R16)
- `packageManifestHasPublishFields` (R12)
- `selfScanStaysWithinBudget` (R18)
- `verifyReleaseDetectsModifiedBundle` (R19)
- `verifyReleaseDetectsExtraOrMissingFile` (R19, Failure 13)
- `publishWorkflowRequiresTagAndEnvironment` (R14, Failure 10)
- `publishWorkflowPublishesAttestedPackagePath` (R14)
- `readmeContainsCapabilitiesAndVerification` (R20)
- High-risk mutants to kill: self-scan budget check off-by-one or skipped (R18); verify-release
  comparing only the archive hash or skipping a file (R19); verify-release checking an allowlist
  instead of the complete file set (R19); hard-timeout path dropping completed extension results
  (Failure 2); publish workflow losing the tag guard or environment (R14); removing the `vscode`
  boundary check (R1); dropping `worker.terminate()` on cancel (R3); reading an oversize file
  before checking its size (R4); logging evidence text (R9); write-path built from an extension
  id (R7); publish workflow silently succeeding without a token (R14); hard-kill result keeping
  `timedOut: false` from the last snapshot or dropping its streamed diagnostics (Failure 2);
  enrichment sharing the prepare deadline so a slow feed discards local results (R2); forcing
  `timedOut: true` on a worker crash (Failure 1); discarding settled enrichment verdicts or
  request records on deadline/crash (Failure 2); publish workflow re-packaging instead of
  publishing the attested `--packagePath` archive (R14); the worker writing the cache itself
  instead of the parent committing it, so a post-rename crash drops `filesWritten` (05 R11).

## Constraints
- Dependencies: all of `01`–`07`. This is the final gate.
- Backward compatibility: additive only — `signal` on `RunScanOptions` (declared in 06), a new
  `extCheckup.showLogs` command in `package.json`.
- Oracle Contract: the corpus runs through the worker runner in at least one test using the
  serializable fixture tables (`fixture` in `SerializedScanOptions`); oracle semantics (exact
  finding sets, 10 s bound, no network) are unchanged.
- Security: this spec hardens THREAT-MODEL TM-07 (resource exhaustion / bounded work), TM-10
  (symlink/path containment), TM-05 (no exfiltration / offline default), and TM-06 (evidence
  and log leakage); the tool's own supply-chain controls are THREAT-MODEL §4 "Trust in
  ExtCheckup itself" (no TM id).

## Context
- VS Code extension publishing docs (`vsce`, Trusted Publishing / `--oidc`, `.vscodeignore`).
- PR review triage workflow — classify each comment as valid / low-value / risky / escalate.
- CodeRabbit CLI — local pre-push review gate for substantial changes.
- CI conventions — required checks, SHA-pinned actions, concurrency groups.
- `docs/THREAT-MODEL.md` — STRIDE model and invariants (TM-01…TM-12).
