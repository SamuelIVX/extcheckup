# ExtCheckup

**Audit the editor extensions already installed on your machine — read-only, offline-first, and
without ever executing a line of their code.**

ExtCheckup is a free, open-source VS Code extension. Think of it as `npm audit` for your editor:
it inventories every extension installed across VS Code and its forks (Cursor, VSCodium,
Windsurf, Antigravity, Insiders, Server), reads each extension's manifest and bundled JavaScript,
and produces a plain-English risk report — what each extension can do, why it got its score, and
what the scan itself read, wrote, or sent.

> **Status: released (`v0.1.0`).** Available on the
> [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=samuelivx.extcheckup)
> and on [GitHub Releases](https://github.com/SamuelIVX/extcheckup/releases/tag/v0.1.0) with
> build-provenance attestation, SHA-256 checksums, and a self-scan report. Design documents live
> in [`docs/specs/`](docs/specs/README.md) and the threat model in
> [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## The problem

A VS Code extension is **not sandboxed**. Once installed it runs in the extension host with the
editor's own permissions: it can read your files, environment variables and credentials, make
network requests, and spawn processes. That trust is granted once, at install, and the extension
runs on every launch afterward (MITRE ATT&CK
[T1176.002, IDE Extensions](https://attack.mitre.org/techniques/T1176/002/)).

- **Nothing built into the editor tells you what is already installed** and what it can do.
  Marketplace review, publisher-trust dialogs, and package signing are install-time gates, not an
  audit of the extensions sitting on your disk today.
- **The marketplace is an active attack surface.** Public reporting in 2025–2026 documented
  GlassWorm (self-propagating worm using invisible Unicode and blockchain C2), MaliciousCorgi
  (extensions uploading opened files), IoliteLabs (a backdoor hidden inside a tampered npm
  dependency), the Nx Console auto-update compromise (CVE-2026-48027), and a trojanized build of
  Claude Code on Cursor.
- **Every editor fork keeps its own extension folder.** Checking `~/.vscode/extensions` misses
  whatever is installed in Cursor, Windsurf, VSCodium, or the other editors on the same machine —
  exactly the blind spot a hidden extension wants.

## What ExtCheckup does

1. **Inventories the whole machine.** Discovers extensions across VS Code, Insiders, VSCodium,
   Cursor, Windsurf, Antigravity, and VS Code Server (best-effort), including non-default profile
   install lists and custom directories. It reports which roots were scanned, so a gap is visible
   rather than silent.
2. **Reads, never runs.** Parses each manifest and bundled JavaScript with a real JS parser
   (acorn), falling back to text heuristics for bundles the parser cannot read. It never
   `require`s, `import`s, `eval`s, or spawns anything from the code it audits.
3. **Checks the manifest and dependency graph.** Broad activation (`*`, `onStartupFinished`),
   `extensionPack` / `extensionDependencies` entries (including indirect delivery chains through
   extensions you did not install directly), missing repositories, suspicious `0.0.x` versions,
   and invalid manifests or `main` paths.
4. **Scans the code for dangerous capabilities and obfuscation.**

   | Signal | What it looks like | Severity |
   |---|---|---|
   | Child process execution | `child_process.exec` / `spawn` / `fork` (directly or via an aliased binding) | high |
   | WebAssembly instantiation | `WebAssembly.instantiate` / `compile` and streaming variants | high |
   | Runtime decryption | `crypto.createDecipheriv`, `crypto.subtle.decrypt` — the shape of a runtime-decrypted loader | high |
   | Reads sensitive paths | References to `.ssh`, `.aws`, `.npmrc`, keychain, browser cookies/login data, wallet files | high |
   | Invisible Unicode | Tag characters, long runs of variation selectors, zero-width characters used for steganography | high |
   | Dynamic code | `eval(...)`, `new Function(...)` | medium |
   | Dynamic require/import | `require(expr)` / `import(expr)` where the target is not a literal | medium |
   | Network requests | `fetch`, `http(s).request`, `WebSocket`, raw sockets | medium |
   | Hardcoded public IP | A public IPv4 literal in the code | medium |
   | Large base64 blobs | Long base64 string literals or `Buffer.from(literal, 'base64')` | low |
   | Filesystem writes | `fs.writeFile`, `rm`, `chmod`, `rename`, and similar | low |

   Signals are aggregated once per extension, with file, line, match count, and a short
   sanitized evidence snippet.
5. **Optionally checks threat intelligence — off by default.** When you turn it on, ExtCheckup
   checks extension identity against a public malicious-extension blocklist (no account or API
   key needed) and can optionally fetch marketplace metadata (publisher verification, staleness,
   install count) or use a keyed feed. A failed or malformed lookup is reported as **unknown**,
   never as clean.
6. **Scores every extension with reasons.** A fixed, deterministic 0–100 rubric turns findings
   into a score and severity. Every point is attributed to a named finding, and dangerous
   combinations escalate — for example, reading sensitive paths **and** making network requests.
7. **Shows and exports the report.** A report panel in the editor (and Markdown or JSON export)
   lists each extension with its score, severity, reasons, findings, and a **"What ExtCheckup
   did"** section: roots scanned, files read/skipped, files written, and every network request
   (empty on a default run).

## How it works

```
discover installed extensions
        → read manifests + build dependency graph
        → static code scan (AST + text fallback)
        → optional threat-intel + metadata lookup
        → merge findings → deterministic score + reasons
        → report panel / Markdown / JSON export
```

Scoring is always deterministic for a given set of findings. With threat intel off (the
default), completed scans are deterministic too — the same extensions, files, and settings
produce the same findings and scores, and only the report's `generatedAt` timestamp changes. A
scan that hits the per-extension time budget returns the partial findings reached before the
deadline, so those partial results can vary between runs. With threat intel on, feed results
can change between runs, so findings can change as feeds update. There is no AI in the loop by design: an auditor that cannot explain *why* it scored
something is worse than useless.

## Why trust ExtCheckup?

ExtCheckup reads attacker-controlled code and renders attacker-controlled strings into an
editor panel, so it is itself security-sensitive. Its controls are meant to be checkable, not
taken on faith:

| Question | Answer |
|---|---|
| **What does it read?** | Extension directories under the roots it discovers (manifests and bundled JavaScript), plus editor profile `extensions.json` files under user-data directories (to learn which extensions each profile has installed). It does not read your workspace files. |
| **What does it write?** | The last report in VS Code's `workspaceState`, a small cache in the extension's own storage (only when threat intel is enabled), the per-install cache key in VS Code's `SecretStorage`, and the report files you explicitly export. It never writes to extension directories. |
| **What does it send?** | **Nothing by default.** Network access is off unless you enable threat intel. When enabled, only extension identity (`publisher.name`, and version where a feed supports it) is sent to the configured feed — never source code, file paths, or evidence. |
| **What does it never do?** | Run on startup, execute extension code, write to extension directories, send telemetry, use `child_process`/`eval` on scanned code, or load remote assets in its report UI. |

Additional properties:

- **Machine-scoped settings.** Every ExtCheckup setting is machine-scoped, so a repository's
  `.vscode/settings.json` cannot change what gets scanned, where reports go, or which endpoint is
  contacted.
- **Locked-down report UI.** The report panel runs under a strict Content Security Policy with no
  remote resources, and every extension-supplied string (name, description, evidence, paths) is
  escaped — a malicious manifest cannot inject into the editor.
- **No telemetry, no account, no API key required.** The default blocklist lookup needs no
  credentials; any optional keyed feed keeps its key in VS Code's `SecretStorage`.
- **Verifiable releases.** Source is public and MIT-licensed. When a release ships, CI (never a
  laptop) publishes from a protected tag with a build-provenance attestation and OIDC
  authentication, and the GitHub Release includes the VSIX, its SHA-256, a per-file hash
  manifest, and ExtCheckup's own self-scan report. A `verify-release` script rebuilds from the
  tag and compares every packaged file against the published VSIX.

The full threat model — including what ExtCheckup cannot protect itself from — is in
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## Limitations

- **It flags; it does not certify.** Static analysis of minified or runtime-decrypted bundles is
  heuristic. A clean report means "no known-bad signal found", not "safe". Unknown threat-intel
  results are shown as *unknown*, never *safe* or *clean*.
- **The public blocklist is identity-level.** It matches a whole `publisher.name`, not a specific
  version. Version-level verdicts require an optional keyed feed. Absence from the blocklist is
  not a clean bill of health.
- **It is a point-in-time audit, not a firewall.** It does not block a future install or stop a
  malicious update; install-time blocking is a different job (Socket Firewall, enterprise
  proxies). It is also read-only: it will not disable or remove anything for you.
- **Fork coverage is best-effort.** Paths are discovered and overridable; an editor not in the
  default set is missed unless you add its extension directory. The report always lists which
  roots were scanned.
- **No runtime monitoring or signature verification.** It reads what is installed; it does not
  sandbox an extension or re-verify Marketplace package signatures.
- **VS Code family only.** It does not audit JetBrains, browser, or other editors' extensions.

## Usage

Install **`samuelivx.extcheckup`** from the VS Code Extensions view (or download the VSIX from
[GitHub Releases](https://github.com/SamuelIVX/extcheckup/releases/latest)).

- **Commands:**
  - `ExtCheckup: Scan Installed Extensions` (`extCheckup.scan`)
  - `ExtCheckup: Show Last Report` (`extCheckup.showReport`)
  - `ExtCheckup: Export Report` (`extCheckup.exportReport`, Markdown or JSON)
  - `ExtCheckup: Show Logs` (`extCheckup.showLogs`)
- **Settings (all machine-scoped):**
  - `extCheckup.roots` — extra extension directories to scan.
  - `extCheckup.threatIntel.enabled` — master network switch (default `false`).
  - `extCheckup.threatIntel.blocklistUrl` — blocklist endpoint (defaults to the public
    Microsoft-hosted blocklist).
  - `extCheckup.threatIntel.metadataEnabled` — marketplace metadata lookup (default `false`;
    requires threat intel enabled).
  - `extCheckup.scan.maxFileBytes`, `maxFilesPerExtension`, `maxTotalBytesPerExtension`,
    `timeoutMs`, `concurrency` — resource caps.
  - `extCheckup.severityThreshold` — hide extensions below a severity (`info` by default).
  - `extCheckup.export.directory` — default export folder.
- **Requirements:** VS Code 1.85 or newer (or a compatible fork). No account, no API key, no
  telemetry.

## Prior art

Other extension auditors exist (checked December 2026): Nifty Extension Audit, ExtGuard Audit,
Extension Security Inspector, extcheck, and ShieldX, most with low install counts. ExtCheckup's
bet is depth: cross-fork inventory, manifest plus dependency-graph analysis, AST-based static
scanning with evidence, explainable scoring with combination escalation, and verifiable
provenance of the tool itself.

## Development

All 8 design specs ([`docs/specs/`](docs/specs/README.md)) are implemented and covered by
automated checks. Requires Node 22:

```bash
npm ci
npm run typecheck
npm run lint
npm test          # builds bundles via pretest, then runs Vitest
npm run package   # builds dist/ and packages extcheckup-<version>.vsix
npm run self-scan -- --vsix extcheckup-<version>.vsix
npm run verify-release -- --vsix extcheckup-<version>.vsix --ref HEAD
```

Releases are published exclusively by [`.github/workflows/publish.yml`](.github/workflows/publish.yml)
via VS Code Marketplace Trusted Publishing (OIDC). See [`docs/RELEASE.md`](docs/RELEASE.md) and
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## License

[MIT](LICENSE)
