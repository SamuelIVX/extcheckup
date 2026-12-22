# Changelog

All notable changes to ExtCheckup are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
