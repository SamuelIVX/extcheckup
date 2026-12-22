# ExtCheckup — Spec Set

The design baseline for ExtCheckup. Eight specs in dependency order, a shared seam registry,
and the differential oracle contract every phase tests against. The public overview lives in
the repository [`README.md`](../../README.md); the auditor's own attack surface is modeled in
[`../THREAT-MODEL.md`](../THREAT-MODEL.md).

## Specs (dependency order)

| # | Spec | One-line summary |
|---|------|------------------|
| 01 | [`project-scaffold`](active/01-project-scaffold.md) | Repo layout, build/test/lint/typecheck/CI, the extension shell (manifest, commands, config), and the canonical shared types every later phase reads. |
| 02 | [`extension-inventory`](active/02-extension-inventory.md) | Discover installed extensions across every editor fork and normalize each `package.json` into one `InstalledExtension` model; robust to missing/garbled manifests and duplicates. |
| 03 | [`manifest-and-graph-analysis`](active/03-manifest-and-graph-analysis.md) | Manifest risk signals (broad activation, suspicious version, missing repository) plus the transitive `extensionDependencies`/`extensionPack` graph that catches indirect delivery. |
| 04 | [`static-code-scan`](active/04-static-code-scan.md) | Parse bundled JS with a real parser and flag dangerous capabilities and obfuscation **without executing anything**; text heuristics as a fallback for unparseable bundles. |
| 05 | [`threat-intel-and-metadata`](active/05-threat-intel-and-metadata.md) | Correlate extension identity against a zero-auth public blocklist and optional keyed feeds, plus marketplace metadata (publisher verification, staleness, install count); offline cache, fail-closed. |
| 06 | [`risk-scoring`](active/06-risk-scoring.md) | Deterministic, explainable rubric that turns all findings into a per-extension score, with combo escalation (e.g. sensitive-path read + network call) and the `runScan` orchestrator. |
| 07 | [`report-and-ui`](active/07-report-and-ui.md) | CSP-locked webview report, per-extension detail, and Markdown/JSON export; every manifest-derived string escaped so a malicious manifest cannot inject into our own UI. |
| 08 | [`hardening-and-release`](active/08-hardening-and-release.md) | Worker isolation, privacy/resource/error hardening, the auditor's own STRIDE self-review and "why trust ExtCheckup" controls, self-scan, provenance-attested CI publish, `vsce` packaging, and the release checklist. |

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
- A synthetic corpus entry shaped like GlassWorm (invisible Unicode + `eval` + a base64 blob +
  a `crypto.createDecipheriv` call reported as `CRYPTO_DECRYPT` — 40+18+12+20 = 90 → `critical`)
  is flagged `critical`; a clean theme-shaped entry is not flagged above `info`.
- A default-config report shows `activity.networkRequests: []` — the "What ExtCheckup did" section
  proves no network was touched.
- The webview renders a malicious `displayName`/`description` containing `<script>` as inert
  text (no execution), verified by test.
- The scanner **never executes extension code and never transmits extension source** — proven by
  a test that spies on `child_process`, `eval`, and outbound `fetch`/`https`.
- A hung extension scan is killed at the per-extension hard timeout while completed extensions
  and the hung extension's streamed partial findings survive, verified by test.
- `vsce package` produces a VSIX that installs and runs from a clean profile.
- `npm run self-scan` passes with ExtCheckup's own report published, and `npm run verify-release`
  matches the published VSIX's complete per-file manifest.

## Cross-Spec Seams & Interface Registry

Defects cluster in the **seams**, not inside modules. Every shared contract has exactly one
owner.

| Shared Contract / Type / File | Canonical Owner | Consumer Specs | Contract Stability |
|---|---|---|---|
| `src/types.ts` — `ExtensionId`, `EditorFork`, `ExtensionManifest`, `InstalledExtension` (incl. `rootPath`), `ScannedRoot`, `Finding` (incl. `reference?`), `FindingCode`, `Severity`, `DependencyGraph`, `ThreatMatch`, `MarketplaceMetadata`, `ExtensionRisk`, `RiskReason`, `ScanReport` (incl. `roots: ScannedRoot[]`), `ScanDiagnostic` | `01-project-scaffold.md` | `02`–`08` | **Frozen after 02**; additive changes only (new optional fields / new `FindingCode` members), never rename/remove |
| `src/config.ts` — `ExtCheckupConfig`, `DEFAULT_CONFIG`, `readConfig()` | `01-project-scaffold.md` | `06`, `07`, `08` | Additive |
| `package.json` `contributes` (commands + configuration keys, all `scope: "machine"`) | `01-project-scaffold.md` | `06`, `07`, `08` | 01 creates; later specs add only the command/config keys they own, documented in their spec — `scope: "machine"` is required for every `extCheckup.*` key |
| `src/commands.ts` — `scanHandler` stub | `01-project-scaffold.md` | body implemented by `06`; moved onto `runScanInWorker` by `08` | Signature frozen in 01 |
| `src/commands.ts` — `showReportHandler`, `exportReportHandler` stubs | `01-project-scaffold.md` | bodies implemented by `07` | Signatures frozen in 01 |
| `discoverExtensions()` — `src/inventory/index.ts` | `02-extension-inventory.md` | `06`, `08` | Stable |
| `analyzeManifest()`, `buildDependencyGraph()` → `GraphBuildResult`, `analyzeGraph()` → `GraphAnalysisResult` — `src/analysis/manifest.ts`, `src/analysis/graph.ts` | `03-manifest-and-graph-analysis.md` | `06`, `08` | Stable |
| `scanExtension()`, `ScanOptions` (incl. `onPartial`), `ScanStats` (incl. `filesRead`, `bytesRead`, `filesSkipped`, `filesSkippedLowerBound`), `ScanResult` — `src/analysis/scanner.ts` | `04-static-code-scan.md` | `06`, `08` | Stable |
| `ThreatIntelAdapter`, `MarketplaceMetadataAdapter`, `EnrichOptions` (incl. `signal`, `onPartial`, `onCacheWrite`), `EnrichPartial`, `EnrichResult`, `CachePayload`, `commitCache()`, `enrichExtensions()` — `src/threat/` | `05-threat-intel-and-metadata.md` | `06`, `08` | Stable |
| `scoreExtension()`, `runScan()`, `RunScanOptions` (incl. `threatIntel.cacheKey`), `ScanPhaseOutput` (incl. `cachePath?`), `finalizeScan()` — `src/scoring/`, `src/scan.ts` | `06-risk-scoring.md` | `07`, `08` | Stable |
| `renderReportHtml()`, `renderReportMarkdown()`, `renderReportJson()` — `src/report/` | `07-report-and-ui.md` | `07` command wiring, `08` release checks | Stable |
| `runScanInWorker()`, `SerializedScanOptions` (incl. `threatIntel.cacheKeyBase64` and test-only `fixture` tables), `WorkerResponse` (incl. `enrichPartial`, `cacheWrite`) — `src/scanRunner.ts` | `08-hardening-and-release.md` | `src/commands.ts` (08) | Stable |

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
- **Candidate:** `runScan` with the fixture root injected as an extra root, discovery isolated
  from the developer's machine, and fixed fixture adapters:

  ```ts
  const report = await runScan({
    config: {
      ...DEFAULT_CONFIG,
      threatIntelEnabled: true,
      // 05 R8: metadata is fetched only when both switches are true — set true for fixtures
      // that expect metadata findings, false otherwise
      metadataEnabled: expectsMetadataFindings,
    },
    homeDir: emptyTempHome,          // isolates discovery from the developer's machine
    env: {},                         // ignore VSCODE_EXTENSIONS
    extraRoots: [{ path: fixtureRoot, fork: 'custom' }],
    threatIntel: {
      adapters: [new FixtureFeedAdapter(verdictTable)],
      metadataAdapter: new FixtureMetadataAdapter(metadataTable), // or null
      cacheDir: perTestTempCacheDir, // never under fixtures/
      cacheKey: Buffer.alloc(32, 1),  // fixed test key; never a real install secret
    },
    toolVersion: 'test',
    now: () => new Date(0),
  });
  ```
- **Equivalence semantics:**
  - **Finding sets:** exact set equality of `FindingCode` per extension (order-independent). A
    missing expected code is a false negative; an extra code is a false positive; both fail.
  - **Severity:** exact equality per code.
  - **Score:** exact equality for fixtures that declare `expectedScore`; otherwise the
    `ExtensionRisk.severity` bucket must match.
  - **Threat intel:** the fixture adapter returns a fixed verdict table; no network is used.
    The worker-path run passes the same tables as plain serializable fixtures in
    `SerializedScanOptions.threatIntel.fixture` (08), so the runner path is oracle-equivalent.
- **Execution bounds:** 10 s per fixture, deterministic (no clock/random/order dependence), no
  filesystem writes under `fixtures/` (cache writes, when intel is enabled, go to the per-test
  temp `cacheDir`), no network. Tests run the corpus in a stable sorted order.
- **Anti-cheat rule:** a fixture is added **before** the rule that must catch it (red first).
  Deleting or weakening a fixture to make the suite green is prohibited (AGENTS.md §5).
