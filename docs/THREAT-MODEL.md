# ExtCheckup — Threat Model (the auditor's own attack surface)

> This document models threats **against the auditor itself**, not the extensions it scans.
> ExtCheckup reads attacker-controlled code and renders attacker-controlled strings into a
> webview, so it is itself a security-sensitive program. Methodology: STRIDE (Microsoft) with
> OWASP risk rating; mapped to MITRE ATT&CK where useful.

## 1. System, assets, and trust boundaries

**What ExtCheckup is:** a VS Code extension (Node.js extension host) plus a webview report. It
reads extension directories under the user's home, parses manifests and JS, optionally calls
threat-intel feeds, and writes a report.

**Assets**
- **A1 — Extension inventory.** The list of installed `publisher.name@version` and their paths.
  Low confidentiality, but a fingerprint of the developer's toolchain.
- **A2 — Extension source read by the scanner.** Confidential. A user's installed extensions
  can contain proprietary code and embedded secrets. **Must never leave the machine.**
- **A3 — Threat-intel cache.** Low sensitivity; must be integrity-checked (poisoning A3 can
  suppress a `KNOWN_MALICIOUS` verdict).
- **A4 — The rendered report.** Reveals which vulnerable extensions the user has; treat as
  confidential to the user.
- **A5 — The webview.** Renders untrusted manifest strings; an injection here is XSS in the
  editor.
- **A6 — The user's filesystem.** The scanner reads it; it must read *only* extension
  directories and profile `extensions.json` files, and never write outside the extension's own
  `globalStorage`, the user-chosen export directory, and VS Code's `workspaceState`/`SecretStorage`.

**Entry points / trust boundaries**
- **TB1 — Extension bundles (untrusted → scanner).** `package.json`, JS, WASM, native binaries.
  Attacker-controlled.
- **TB2 — Network (feeds → cache → scorer).** Optional. Responses are untrusted data, never code.
- **TB3 — Webview (scanner → user).** All manifest-derived strings cross here.
- **TB4 — Filesystem (scanner → OS).** Paths, symlinks, file sizes are untrusted.
- **TB5 — VS Code command/config surface.** User-invoked commands and settings.

```
 [ untrusted extension dirs ] --read-only--> [ scanner ] --findings--> [ scorer ]
        (TB1, TB4)                              |                          |
                                                | (no exec, no net of A2)  |
                                                v                          v
                                        [ threat-intel cache ] <--HTTPS-- [ webview report ]
                                             (TB2, untrusted data)          (TB3, untrusted strings)
```

## 2. STRIDE analysis

| ID | STRIDE | Threat | Component | Likelihood | Impact | Severity | Mitigation (owned by spec) | Verification |
|----|--------|--------|-----------|-----------|--------|----------|----------------------------|--------------|
| TM-01 | **S**poofing | A MITM or typosquatted feed returns a forged blocklist that marks a malicious extension "clean" (or a benign one "malicious"). | TB2 feed | Med | High | **High** | HTTPS only; the default endpoint is the Microsoft-hosted CDN blocklist, and overriding `blocklistUrl` is machine-scoped (workspace settings cannot change it); validate the response shape (`malicious` array of strings); non-JSON/HTML/malformed responses fail closed to `unknown`, never `clean`; a feed can only add a verdict and never removes a local finding. `05` | `nonHttpsEndpointRejectedBeforeFetch`, `blocklistFailureAndHtml200FailClosedToUnknown`, `manifestConfigIsMachineScoped` |
| TM-02 | **T**ampering | A malicious manifest or feed response injects script into the report and executes in the webview. | TB3 webview | High | High | **Critical** | Escape **every** manifest-derived string (`displayName`, `description`, `publisher`, evidence) with a single `escapeHtml`; strict CSP `default-src 'none'; script-src 'nonce-…'; style-src 'nonce-…'`; no inline handlers; no remote content. `07` | `escapesScriptAndImgPayloadsInHtml`, `cspMetaHasDefaultSrcNoneStyleNonceAndNoInlineHandlers` |
| TM-03 | **T**ampering | Poisoned cache on disk flips a stored verdict. | A3 cache | Low | Med | **Medium** | Cache under `globalStorageUri` only; validate schema + `cacheVersion` + an HMAC-SHA256 keyed by a per-install secret in `SecretStorage`; treat unreadable/old/unsigned/HMAC-mismatched cache as empty (re-fetch), never as authoritative; stale `clean` on failed refresh becomes `unknown`. `05` | `tamperedAndCorruptCacheTreatedAsEmpty`, `staleCleanYieldsUnknownAndStaleMaliciousKeptWithDiagnostic`, `futureCacheTimestampTreatedAsStaleAndRefetched` |
| TM-04 | **R**epudiation | A user cannot tell when/with what tool version a report was produced, or which roots were scanned. | A4 report | Med | Low | **Low** | Every `ScanReport` embeds `generatedAt`, `toolVersion`, `roots[]`, and `diagnostics[]`; exports are self-describing. `06`/`07` | `emptyRootYieldsValidReport`, `jsonExportDeepEqualsReport`, `activitySectionShowsZeroNetworkLowerBoundAndMissingRoots` |
| TM-05 | **I**nformation disclosure | The scanner exfiltrates extension source (A2) — via telemetry, an "enrichment" call that sends code, or an error report. | TB2 | Med | **Critical** if it happens | **Critical** | **Invariant:** no extension file contents or evidence ever leave the machine over the network. Feeds receive only `publisher.name@version`; no telemetry; evidence snippets are redacted/structural and truncated before being written to the local report or export (never transmitted); outbound calls are audited in tests. `04`/`05`/`08` | `outboundPayloadContainsIdentityOnly`, `disabledMakesNoNetworkCallsEvenWithMetadataEnabled`, `defaultConfigMakesNoNetworkCalls` |
| TM-06 | **I**nformation disclosure | Evidence snippets leak embedded secrets (tokens, keys) into the report or logs. | A4 | Med | High | **High** | AST-derived evidence replaces string/template/regex literal contents with `…` (so literal-embedded credentials cannot leak); text-fallback evidence is a short excerpt (≤120 chars) with known prefixes, `Basic <base64>` tokens, and high-entropy runs masked; sensitive-path/crypto lines are fully redacted; never log raw file contents; `SECURITY:`-flag the evidence function. `04` | `evidenceTruncatedAndSecretsRedacted`, `evalAndNewFunctionDetected`, `unparseableBundleFallsBackToTextRulesWithoutLeakingLiterals`, `astRedactsCredentialAssignmentLineEvidence` |
| TM-07 | **D**enial of service | A malicious or huge extension (multi-GB bundle, zip-bomb-like node_modules, deeply nested AST, ReDoS in a rule) hangs or OOMs the editor. | TB1/TB4 | Med | High | **High** | Per-file size cap, per-extension file/byte cap, per-extension wall-clock budget with abort, concurrency limit, parse-depth guard, and **linear-time regexes only** (no nested quantifiers). `04`/`08` | `oversizedFileSkippedAndMarkedTruncated`, `fileCountCapStopsEnumeratingScansCollectedAndMarksLowerBound`, `totalBytesCapCountsExactSkipped`, `timeoutReturnsPartialWithTimedOutAndPartialSnapshotIncludesDiagnostics` |
| TM-08 | **D**enial of service | Feed endpoint hangs or rate-limits; scan never returns. | TB2 | Med | Med | **Medium** | Request timeout, bounded retries with backoff, per-scan feed budget; a failed feed degrades to `THREAT_INTEL_UNKNOWN`, never blocks the local scan. `05` | `requestRetriesAtMostOnceOn429`, `throwingThreatIntelYieldsUnknownAndStillScores` |
| TM-09 | **E**levation of privilege | The scanner **executes** attacker code while "analyzing" it (e.g. `require()`ing a bundle, running an extension script, `eval`ing a sample). | TB1 | Low (if designed right) | **Critical** | **Critical** | **Invariant:** analysis is read-only. Never `require`/`import`/`eval`/`new Function`/`child_process` on scanned files. Parse with a pure JS parser (acorn) over strings only. Proven by a test spying on those APIs. `04`/`08` | `scannerNeverExecutesScannedCode`, `selfAuditForbiddenTokens` |
| TM-10 | **E**levation of privilege | Symlink traversal: an extension dir contains a symlink to `~/.ssh` or `/etc`, and the scanner reads outside the extension root. | TB4 | Low | High | **High** | `realpath` every candidate file (including `package.json`); skip (with a diagnostic) any file whose resolved path is not under the extension root's `realpath`. `02`/`04` | `symlinkEscapingRootAndManifestAreSkipped`, `symlinkedMetadataFilesOutsideExpectedDirAreSkipped`, `symlinkOutsideRootSkipped` |
| TM-11 | **E**levation of privilege | A malicious manifest abuses `repository`/`icon`/link fields to make the report open an attacker URL or run a `command:` URI. | TB3 | Med | Med | **Medium** | Only open links via `vscode.env.openExternal` after validating the scheme is `https:`; never render `command:` or `file:` links from manifest data. `07` | `rejectsNonHttpsReferenceUrl` |
| TM-12 | **T**ampering | The scanner follows `main` into a directory outside the extension root (path traversal in manifest `main`). | TB4 | Low | Med | **Medium** | Resolve `main` and enforce containment under the extension root; reject `..` escapes with a diagnostic. `02`/`04` | `mainPathTraversalYieldsNullEntry` |

## 3. Component-threat matrix

| Component | S | T | R | I | D | E | Overall |
|-----------|----|----|----|----|----|----|---------|
| Feed client (`src/threat/`) | H | M | L | H | M | L | **High** |
| Webview renderer (`src/report/`) | L | **H** | L | M | L | M | **High** |
| Static scanner (`src/analysis/scanner.ts`) | N | L | L | **H** | **H** | **H** | **Critical** |
| Inventory / filesystem (`src/inventory/`) | N | L | L | M | M | **H** | **High** |
| Scorer (`src/scoring/`) | N | L | L | L | L | N | Low |

The two Critical rows are load-bearing: the scanner must never execute (TM-09) or exfiltrate
(TM-05); the webview must never trust a manifest string (TM-02).

## 4. Trust in ExtCheckup itself

ExtCheckup judges other extensions, so the obvious question is "why trust the judge?" It cannot
prove its own innocence from inside; trust comes from properties a skeptic can check externally.
Each control is owned by a spec:

| Question | Control | Spec |
|---|---|---|
| Does it run when I'm not looking? | No `activationEvents` (commands only), no startup activation; inert until invoked. | `01`, `08` |
| What can it access? | `extensionKind: ["ui"]`, no `extensionDependencies`/`extensionPack`, untrusted-workspace safe; reads only discovered extension roots and profile `extensions.json` files, writes only `globalStorageUri` + export dir (plus VS Code `workspaceState`/`SecretStorage`), never writes extension dirs. | `01`, `02`, `08` |
| What leaves my machine? | Nothing by default (`threatIntelEnabled` is the single network master switch); when enabled, only `publisher.name`/version. | `05`, `08` |
| How do I see what it did? | Report "What ExtCheckup did" activity section: files read/skipped, files written, every network request (empty on a default run), intel opt-in state. | `06`, `07` |
| Could the binary differ from the source? | Public MIT repo; CI-only publish from protected `v*` tag in a protected environment; lockfile + `npm ci`; one bundled dep (`acorn`); GitHub Release with VSIX + SHA-256 + per-file manifest + SLSA provenance; `npm run verify-release` rebuilds and compares. | `08` |
| Is it itself clean? | `npm run self-scan` runs the auditor on its own built extension in CI; the report is published in the release; a regression above budget fails CI. | `08` |
| Could an update turn malicious? | Account/update-path hygiene: 2FA, branch/tag protection, environment approval, OIDC Trusted Publishing (no stored PAT); static self-audit tests for `eval`/`child_process`/`http://`; review gate on every substantial change. | `08` |

**Residual risk (cannot be removed by in-repo controls):** Marketplace install is
trust-on-first-use; a compromised publisher account can still ship a malicious update (the Nx
Console incident). Mitigations are tiny blast radius, a CI-only update path, version pinning, and
the changelog — not a cryptographic proof. A shipped standalone CLI from the same pure-Node core
is a v2 option that would let a skeptic run the scan without installing any extension.

## 5. Security invariants (must be asserted in tests)

1. **No execution.** `scanExtension` reads bytes and parses strings. A test stubs
   `child_process.*`, `eval`, `new Function`, and `require` and asserts none are called on
   scanned input.
2. **No exfiltration.** A test intercepts `fetch`/`https.request`/`http.request` during a scan
   and asserts the only outbound payloads are extension IDs/versions (and only when a feed is
   enabled), never file contents.
3. **Webview escaping.** A fixture manifest whose `displayName` is
   `<img src=x onerror=alert(1)>` renders as inert text; no `onerror`, no `<script>` survives.
4. **Containment.** A fixture with a symlink escaping the root is skipped with a diagnostic and
   produces no findings from outside files.
5. **Fail-closed intel.** A feed timeout/parse error yields `THREAT_INTEL_UNKNOWN`, never
   `clean`.
6. **Bounded work.** A fixture with an oversized file / file count is truncated and reported in
   `diagnostics`, and the scan still terminates within budget.

## 6. Out of scope

- Protecting the user from an extension they deliberately install *after* a scan (this is a
  point-in-time auditor, not a firewall). Socket Firewall / enterprise proxy is the right tool
  for install-time blocking.
- Sandboxing the editor itself.
- Verifying package signatures (we read what is installed; signature verification is the
  Marketplace's job and is noted as a limitation, not re-implemented).
