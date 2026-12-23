# Changelog

All notable changes to ExtCheckup are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
