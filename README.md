# ExtCheckup

A VS Code extension that audits the editor extensions **already installed on this machine** and
tells the user, per extension and in plain English, how risky each one is. It is `npm audit` for
the editor: it inventories every extension across VS Code and its forks (Cursor, VSCodium,
Windsurf, Antigravity, VS Code Insiders/Server), reads each manifest and bundled JavaScript
**without ever executing it**, and produces an explainable, offline-first risk report.

**Status:** spec set complete (8 specs, reviewed); implementation has not started. Specs live
under [`docs/specs/active/`](docs/specs/active/), the threat model under
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

The problem, stated straight: a VS Code extension is **not sandboxed**. Once installed it
runs in the extension host with the editor's own permissions — file reads, environment
variables, network, and child processes. Trust is granted once, at install, and the extension
runs on every launch afterward (MITRE ATT&CK [T1176.002, IDE Extensions](https://attack.mitre.org/techniques/T1176/002/)).
Microsoft ships a one-time publisher-trust dialog and package signing, but **nothing built
into the editor tells a developer what is already sitting there**.

The field is no longer empty [checked 2026-12]: Nifty Extension Audit (capability listing,
scoring, allowlist), ExtGuard Audit (local scan, bundled threat DB), Extension Security
Inspector (metadata review), extcheck (blocklist/registry check), and ShieldX all exist, most
with low install counts. ExtCheckup's bet is depth: manifest capability + dependency graph,
AST-based static scan with evidence, explainable scoring with combo escalation, and verifiable
provenance of the tool itself.

This is not a hypothetical threat. [verified via public reporting, 2025-10 → 2026-10]:

- **GlassWorm** — self-propagating worm through VS Code/OpenVSX extensions, ~35,800 installs,
  invisible-Unicode payload, Solana-blockchain C2, stole npm/GitHub/Git credentials and crypto
  wallets.
- **MaliciousCorgi** — two "AI coding" extensions, ~1.5M installs combined, base64-uploading
  every opened file to remote servers.
- **IoliteLabs** — Solidity extensions dormant since 2018, then backdoored in 2026 with the
  payload hidden inside a tampered `pako` npm dependency.
- **Nx Console** — malicious build shipped through auto-update; CISA KEV (CVE-2026-48027); used
  to reach a GitHub employee and exfiltrate internal repositories.
- **Claude Code on Cursor** — trojanized for ~11 hours, SSH backdoor, up to ~5,000 developers.

**Language:** TypeScript — VS Code extension host (Node.js) plus a CSP-locked webview report.
Specs 01–08, all under `src/`. [verified: TypeScript is the VS Code extension API language]

## Specs (dependency order)

| # | Spec | One-line summary |
|---|------|------------------|
| 01 | [`project-scaffold`](docs/specs/active/01-project-scaffold.md) | Repo layout, build/test/lint/typecheck/CI, the extension shell (manifest, commands, config), and the canonical shared types every later phase reads. |
| 02 | [`extension-inventory`](docs/specs/active/02-extension-inventory.md) | Discover installed extensions across every editor fork and normalize each `package.json` into one `InstalledExtension` model; robust to missing/garbled manifests and duplicates. |
| 03 | [`manifest-and-graph-analysis`](docs/specs/active/03-manifest-and-graph-analysis.md) | Manifest risk signals (broad activation, suspicious version, missing repository) plus the transitive `extensionDependencies`/`extensionPack` graph that catches indirect delivery. |
| 04 | [`static-code-scan`](docs/specs/active/04-static-code-scan.md) | Parse bundled JS with a real parser and flag dangerous capabilities and obfuscation **without executing anything**; text heuristics as a fallback for unparseable bundles. |
| 05 | [`threat-intel-and-metadata`](docs/specs/active/05-threat-intel-and-metadata.md) | Correlate extension identity against a zero-auth public blocklist and optional keyed feeds, plus marketplace metadata (publisher verification, staleness, install count); offline cache, fail-closed. |
| 06 | [`risk-scoring`](docs/specs/active/06-risk-scoring.md) | Deterministic, explainable rubric that turns all findings into a per-extension score, with combo escalation (e.g. sensitive-path read + network call) and the `runScan` orchestrator. |
| 07 | [`report-and-ui`](docs/specs/active/07-report-and-ui.md) | CSP-locked webview report, per-extension detail, and Markdown/JSON export; every manifest-derived string escaped so a malicious manifest cannot inject into our own UI. |
| 08 | [`hardening-and-release`](docs/specs/active/08-hardening-and-release.md) | Worker isolation, privacy/resource/error hardening, the auditor's own STRIDE self-review and "why trust ExtCheckup" controls, self-scan, provenance-attested CI publish, `vsce` packaging, and the release checklist. |

## Dependency graph

```
                 01 project-scaffold
                         |
                         v
                 02 extension-inventory
                         |
        +----------------+----------------+
        v                v                v
 03 manifest+graph   04 code-scan    05 threat-intel
        \                |                /
         \               |               /
          +--------------+--------------+
                         v
                 06 risk-scoring  (runScan orchestrator)
                         |
                         v
                 07 report-and-ui
                         |
                         v
                 08 hardening-and-release
```

03, 04, and 05 are independent of each other and all consume 02; 06 is the only phase that
composes their outputs. 08 is cross-cutting and final.

## Time estimate

| Phase | Estimate |
|-------|----------|
| 01 project scaffold (toolchain + shell + types) | ~2 days |
| 02 extension inventory (cross-fork discovery) | ~2 days |
| 03 manifest + dependency graph | ~2–3 days |
| 04 static code scan (the core) | ~5 days |
| 05 threat intel + metadata + cache | ~3 days |
| 06 risk scoring + orchestrator | ~2 days |
| 07 report + webview UI | ~3–4 days |
| 08 hardening + release | ~2–3 days |
| **Total** | **~3 weeks part-time** |

## Definition of done

- All 8 specs implemented with their named tests green, `tsc --noEmit`, lint, and build passing.
- `extCheckup.scan` inventories every detected fork on the machine, produces a report, and the
  fixture corpus (below) matches its expected findings exactly.
- A synthetic corpus entry shaped like GlassWorm (invisible Unicode + `eval` + base64 blob) is
  flagged `critical`; a clean theme-shaped entry is not flagged above `info`.
- A default-config report shows `activity.networkRequests: []` — the "What ExtCheckup did" section
  proves no network was touched.
- The webview renders a malicious `displayName`/`description` containing `<script>` as inert
  text (no execution), verified by test.
- The scanner **never executes extension code and never transmits extension source** — proven by
  a test that spies on `child_process`, `eval`, and outbound `fetch`/`https`.
- `vsce package` produces a VSIX that installs and runs from a clean profile.
- `npm run self-scan` passes with ExtCheckup's own report published, and `npm run verify-release`
  matches the published VSIX's per-file manifest.

## Cross-Spec Seams & Interface Registry

Defects cluster in the **seams**, not inside modules. Every shared contract has exactly one
owner.

| Shared Contract / Type / File | Canonical Owner | Consumer Specs | Contract Stability |
|---|---|---|---|
| `src/types.ts` — `ExtensionId`, `EditorFork`, `ExtensionManifest`, `InstalledExtension`, `Finding`, `FindingCode`, `Severity`, `DependencyGraph`, `ThreatMatch`, `MarketplaceMetadata`, `ExtensionRisk`, `RiskReason`, `ScanReport`, `ScanDiagnostic` | `01-project-scaffold.md` | `02`–`08` | **Frozen after 02**; additive changes only (new optional fields / new `FindingCode` members), never rename/remove |
| `src/config.ts` — `ExtCheckupConfig`, `DEFAULT_CONFIG`, `readConfig()` | `01-project-scaffold.md` | `06`, `07`, `08` | Additive |
| `package.json` `contributes` (commands + configuration keys) | `01-project-scaffold.md` | `06`, `07` | 01 creates; 06/07 add only the command/config keys they own, documented in their spec |
| `src/commands.ts` — `scanHandler` stub | `01-project-scaffold.md` | body implemented by `06` | Signature frozen in 01 |
| `src/commands.ts` — `showReportHandler`, `exportReportHandler` stubs | `01-project-scaffold.md` | bodies implemented by `07` | Signatures frozen in 01 |
| `discoverExtensions()` — `src/inventory/index.ts` | `02-extension-inventory.md` | `06` | Stable |
| `analyzeManifest()`, `buildDependencyGraph()`, `analyzeGraph()` — `src/analysis/manifest.ts`, `src/analysis/graph.ts` | `03-manifest-and-graph-analysis.md` | `06` | Stable |
| `scanExtension()`, `ScanOptions` — `src/analysis/scanner.ts` | `04-static-code-scan.md` | `06` | Stable |
| `ThreatIntelAdapter`, `enrichExtensions()` — `src/threat/` | `05-threat-intel-and-metadata.md` | `06` | Stable |
| `scoreExtension()`, `runScan()` — `src/scoring/`, `src/scan.ts` | `06-risk-scoring.md` | `07` | Stable |
| `renderReportHtml()`, `renderReportMarkdown()`, `renderReportJson()` — `src/report/` | `07-report-and-ui.md` | `07` command wiring, `08` release checks | Stable |

**Ownership rule for `package.json`:** 01 creates the file with the full command + config
surface. If a later spec needs a new setting, it adds the key and records it in this table —
it does not restructure 01's contributions.

## Differential Oracle Contract

This project has a **fixture oracle** because the scanner's correctness is a set-membership
question ("does the tool find exactly the signals a human curator says are there?"), not a
numeric one. It is defined once here so every phase tests against the same semantics.

- **Baseline (oracle):** `fixtures/corpus/<fixture>/` — synthetic extension directories (a
  `package.json` + bundled JS + optional `node_modules/`), each paired with
  `fixtures/expected/<fixture>.json`. The expected file lists, per extension, the exact set of
  `FindingCode`s and their `Severity`, plus the expected `ExtensionRisk.severity`. Curated by
  hand, reviewed like test code, and **never generated from the scanner** (that would make the
  oracle agree with the bug).
- **Candidate:** `runScan(fixturesRoot, { threatIntel: FixtureFeedAdapter, roots: [fixtureRoot] })`.
- **Equivalence semantics:**
  - **Finding sets:** exact set equality of `FindingCode` per extension (order-independent). A
    missing expected code is a false negative; an extra code is a false positive; both fail.
  - **Severity:** exact equality per code.
  - **Score:** exact equality for fixtures that declare `expectedScore`; otherwise the
    `ExtensionRisk.severity` bucket must match.
  - **Threat intel:** the fixture adapter returns a fixed verdict table; no network is used.
- **Execution bounds:** 10 s per fixture, deterministic (no clock/random/order dependence), no
  filesystem writes, no network. Tests run the corpus in a stable sorted order.
- **Anti-cheat rule:** a fixture is added **before** the rule that must catch it (red first).
  Deleting or weakening a fixture to make the suite green is prohibited (AGENTS.md §5).

## Honest note (what this tool can and cannot claim)

1. **It flags, it does not certify.** Static analysis of minified or runtime-decrypted bundles is
   heuristic. A clean report means "no known-bad signal found", not "safe". The UI and every
   export must say so, and `THREAT_INTEL_UNKNOWN` must render as *unknown*, never *safe*.
2. **The blocklist is identity-level.** The public blocklist matches a whole
   `publisher.name`; it does not vouch for a version. A version-level verdict needs a keyed feed
   (isMalicious) and is optional. Absence from the blocklist is not a clean bill of health.
3. **Fork coverage is best-effort.** Paths are discovered and overridable; a fork not in the
   default set is missed unless the user adds its directory. The report always lists which roots
   were scanned so a gap is visible, not silent.
4. **No AI, by design.** The tool is deterministic and offline-first. A supply-chain auditor that
   cannot explain *why* it scored something is worse than useless.

The auditor's own security posture (it reads attacker-controlled code and renders it into a
webview) is specified in [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).
