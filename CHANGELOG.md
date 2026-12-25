# Changelog

All notable changes to ExtCheckup are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] — 2026-12-25

### Added
- Scan diff (`diffReports()`) comparing each scan against the previous saved report, surfacing `newly reported`, `no longer reported`, and `updated` extensions (version, score, severity, assessment deltas, `newFindingCodes`, and `removedFindingCodes`) while preserving separate `custom` roots (PR #26).
- Webview assessment filter chips (`suspicious / malicious`, `high privilege`, `moderate privilege`) backed by exported pure `matchesCardFilter()` helper (PR #26).
- Bounded, IDE-agnostic content-addressed SHA-256 intra-scan parse cache (`MAX_PARSE_CACHE_ENTRIES = 1_000`, `MAX_CACHED_MATCHES_PER_FILE = 100`) per persistent `scanPool` worker so byte-identical bundles across all VS Code-compatible forks and shared libraries skip re-decoding, Unicode scanning, parsing, and AST walking (PR #27).

### Changed
- Tightened `isValidStoredReport()` to allowlist optional `assessment`, `capabilityLevel`, `codeContext`, and validate optional `diff` objects and entries before rendering (PR #26).
- Added actionable `extCheckup.scan.maxFileBytes` hint on oversized-bundle skip warnings (reporting the 50 MB maximum when a file exceeds it) (PR #26).

## [0.3.0] — 2026-12-24

### Added
- Two-axis trust & scoring model adding optional `assessment` (`malicious | suspicious | high-privilege | moderate-privilege | low-risk`) and `capabilityLevel` (`high | medium | low`) fields on `ExtensionRisk`, keeping `schemaVersion: 1` (PR #24).
- Informational `codeContext` tags (`runtime | dependency | test-or-script`) on code findings (`[dep]` / `[test/script]` in reports) with `mainEntry` and install scripts tagged as `runtime`; never suppresses escalation (PR #24).
- Two-sided calibration suite (`src/scoring/calibration.test.ts`) verifying both legitimate high-privilege tools and malicious/obfuscated/evasion cases (PR #24).

### Changed
- Reserved `high` and `critical` strictly for `KNOWN_MALICIOUS`, obfuscation (`INVISIBLE_UNICODE`), staged loaders (`CRYPTO_DECRYPT + EVAL`), or exfil/exec combos paired with provenance red flags; capability-only extensions cap transparently at `54` (`medium` / neutral `HIGH PRIVILEGE` badge) with an explicit `RiskReason` matching the computed assessment (PR #24).
- Made scattered zero-width `INVISIBLE_UNICODE` detection UTF-8 byte-density-aware (`>= 12` and `>= 5` per 100 KB; consecutive runs `>= 3` still always flagged) and exempted only exact Unicode TR51 RGI subdivision flag sequences (`gbeng`, `gbsct`, `gbwls`) (PR #24).
- Updated HTML and Markdown reports with `MALICIOUS`, `SUSPICIOUS`, neutral `HIGH PRIVILEGE` / `MODERATE PRIVILEGE` badges, one-line plain-English context note, and guarded `typeof risk.assessment === 'string'` checks (PR #24).

## [0.2.1] — 2026-12-23

### Changed
- Lowered default `extCheckup.scan.concurrency` from `4` to `2` to reduce peak CPU usage during scans (PR #21).
- Replaced per-extension worker creation with a persistent reusable `scanPool` worker pool (`taskId` correlation, graceful shutdown, immediate cancellation, and per-task hard timeout/crash respawn preserving partial snapshots) (PR #21).
- Extracted incremental `CodeMatchAggregator` (eliminating quadratic partial re-aggregation), hoisted `UTF8_DECODER`, parsed `.cjs` files script-first, split `sourceLines` lazily, replaced `Object.values(node)` in AST traversal with filtered `for...in`, and added an ASCII fast path in `detectInvisibleUnicode` (PR #21).
- Tuned `INVISIBLE_UNICODE` zero-width detection to require a consecutive run of `>= 3` or `>= 12` total non-emoji zero-width characters (tag characters and variation-selector runs unchanged) to reduce false positives on legitimate bundles (PR #22).

### Fixed
- Resolved extensionless and directory `main` entries in Node CommonJS resolution order (`.js`, `.json`, `.node`, trailing-separator preservation, bounded nested `package.json` via `readContainedFile`, nested `main` dir `index.*` before outer `index.*`, strict escape and malformed-config rejection) (PR #21).
- Formatted dependency and cycle paths as `publisher.name@version` with install-dir disambiguation on identity collisions and separate distinct-installation counts for truncation notices (PR #21).
- Resolved `%key%` `displayName` and `description` placeholders from a bounded, contained `package.nls.json` read (supporting both string and `{ message }` entries) (PR #22).

## [0.2.0] — 2026-12-23

### Added
- Scan coverage model (`complete | partial | failed | not-started`) with `COMPLETE / PARTIAL / FAILED` report banners, `intel: unknown` badges, and threshold visibility for incomplete extensions (PR #13).
- Inventory failure and unindexed/obsolete/older/duplicate directory accounting across reports (PR #14).
- Synthetic golden corpus (`fixtures/corpus/`, `fixtures/expected/manifest.json`, `corpus.test.ts`), unsupported non-JS artifact diagnostics, and `smoke-vsix` packaged VSIX smoke test wired into CI (PRs #16, #18).
- `schemaVersion: 1` on `ScanReport`, inline-vs-worker parity test, and manifest/runtime config default parity test (PR #19).

### Changed
- Hardened `ci.yml` and `publish.yml` with SHA-pinned actions, full tag-time verify gates, `verify-release` on both fresh and resume paths, and draft-then-publish GitHub Releases with `--skip-duplicate` resume support (PR #15).
- Refined IANA special-use IPv4 filtering (preserving `192.0.0.9`/`10`), direct/transitive/self dependency wording, heuristic score framing, and `read-only with respect to scanned extensions` documentation (PRs #16, #19).

### Fixed
- Bounded `threat-cache.json` reads (10 MiB cap, `0600` temp file mode), O(1)-memory streaming Unicode detector, findings-immediate/progress-throttled partial snapshots, config upper bounds (with matching `package.json` `maximum`s), and batched Marketplace metadata queries that do not cache failed batches (PRs #17–#19).
- Validated `inventoryFailures` and `unindexedCandidates` in `isValidStoredReport()` and caught all scanner/discovery/enrichment timeout & I/O failure paths in coverage classification (PRs #14–#19).

## [0.1.2] — 2026-12-22

### Fixed
- Bundled `acorn` directly into `dist/extension.js` and `dist/scanWorker.js` via `tsup.config.ts` so activating `samuelivx.extcheckup` from a packaged VSIX (`--no-dependencies`) no longer fails with `Cannot find module 'acorn'`.

## [0.1.1] — 2026-12-22

### Changed
- Updated `README.md` for the published release (status badges, Marketplace and GitHub Releases links, removed pre-release/planned sections).
- Added SHA-pinned security workflows (`codeql`, `dependency-review`, `gitleaks`, `sbom`).

## [0.1.0] — 2026-12-22

### Added
- Project scaffold, strict TypeScript/Biome/Vitest/CI toolchain, and canonical `src/types.ts` contracts (Spec 01).
- Cross-fork read-only extension inventory with profile unioning, containment checks, and SemVer-aware ordering (Spec 02).
- Pure manifest analysis and root-scoped transitive dependency graph with bounded Johnson cycle enumeration (Spec 03).
- Non-executing static code scanner using `acorn` + linear-time text fallback, invisible Unicode detection, structural evidence redaction, and resource/deadline caps (Spec 04).
- Opt-in identity-only threat-intelligence enrichment, HTTPS-only fetching, fail-closed verdict merging, HMAC-SHA256 cache validation, and Marketplace metadata thresholds (Spec 05).
- Deterministic, explainable risk scoring rubric with combination escalations and `runScan()` orchestrator (Spec 06).
- CSP-locked webview report with nonce'd styles/scripts, honest wording, `https:`-only link handling, and escaped Markdown/JSON export (Spec 07).
- Isolated `worker_threads` scan runner (`src/scanRunner.ts`, `src/scanWorker.ts`), `OutputChannel` logger (`extCheckup.showLogs`), `self-scan`, `verify-release`, CI packaging, and OIDC Trusted Publishing workflow (Spec 08).
