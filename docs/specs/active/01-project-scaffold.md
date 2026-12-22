# Spec: Project Scaffold, Shared Types, and Extension Shell

## Objective
Stand up the repository so that build, typecheck, lint, test, and CI are green before any real
logic exists, and freeze the two contracts every later phase depends on: the canonical shared
types in `src/types.ts` and the configuration model in `src/config.ts`. This spec also creates
the VS Code extension shell — the manifest, the three commands, the configuration keys, and the
`activate()` entry point — so phases 02–08 slot into a stable, typed surface instead of inventing
their own.

## Scope
- Package: `extcheckup` (extension id `samuelivx.extcheckup`) / repository root and `src/`
- Modifies (creates): `package.json`, `tsconfig.json`, `biome.json`, `vitest.config.ts`,
  `.gitignore`, `.vscodeignore`, `.github/workflows/ci.yml`, `.coderabbit.yaml`,
  `README.md`, `LICENSE` (MIT), `src/extension.ts`, `src/commands.ts`, `src/types.ts`,
  `src/config.ts`, `src/version.ts`, `src/test/setup.ts`
- Off-limits: `src/inventory/` (`02-extension-inventory.md`), `src/analysis/`
  (`03-manifest-and-graph-analysis.md`, `04-static-code-scan.md`), `src/threat/`
  (`05-threat-intel-and-metadata.md`), `src/scoring/` and `src/scan.ts`
  (`06-risk-scoring.md`), `src/report/` and `src/webview/` (`07-report-and-ui.md`). This spec
  defines types, config, and the command shell only — no discovery, scanning, or rendering.

## Non-Goals
- Discovering or reading any extension (`02`).
- Any analysis, scanning, scoring, or report rendering (`03`–`07`).
- Shipping a marketplace publisher account or CI publish credentials (`08`).

## Invariants
- `src/types.ts` is the single source of truth for cross-phase contracts; no later spec may
  redefine or rename these types. Changes are additive only (new optional fields, new
  `FindingCode` members).
- The extension performs **no network I/O and no filesystem scan at activation**. Activation only
  registers commands.
- No secret is stored in `package.json` or any committed file. The optional keyed threat-intel
  credential (phase 05) lives only in `context.secrets` (VS Code `SecretStorage`).
- `tsc --noEmit` passes under `"strict": true` at every phase boundary.
- **Minimal manifest surface:** no `activationEvents`, no `extensionDependencies`, no
  `extensionPack`, `extensionKind: ["ui"]`. The extension asks for nothing it does not need.

## Requirements
1. WHEN the extension is packaged, THE SYSTEM SHALL declare exactly the commands `extCheckup.scan`,
   `extCheckup.showReport`, and `extCheckup.exportReport`, and the `extCheckup.*` configuration keys
   listed in Design, in `package.json` — and SHALL NOT declare a manual `activationEvents` entry
   (VS Code ≥ 1.74 derives activation from `contributes.commands`).
2. WHEN any module imports shared contracts, THE SYSTEM SHALL import them from `src/types.ts`,
   and the project SHALL compile under `tsc --noEmit` with `strict: true` and
   `noUncheckedIndexedAccess: true`.
3. WHEN a configuration setting is unset, THE SYSTEM SHALL apply the documented default from
   `DEFAULT_CONFIG`.
4. WHEN a configuration setting is the wrong type or out of range, THE SYSTEM SHALL fall back to
   the default and record a `ScanDiagnostic` of level `warn`, rather than throwing. The empty
   string is a valid sentinel for `extCheckup.export.directory` (07 resolves it to the user's
   home directory), not an invalid value.
5. WHEN the extension activates, THE SYSTEM SHALL register each of the three commands exactly
   once and SHALL return a disposable subscription for each.
6. WHEN a command is invoked before its owning phase implements the handler, THE SYSTEM SHALL
   show an informational message identifying the command and SHALL NOT surface an unhandled
   rejection.
7. WHEN the extension activates, THE SYSTEM SHALL NOT run a scan automatically and SHALL NOT be
   activated by the `*` activation event.
8. WHEN CI runs on a push or pull request, THE SYSTEM SHALL run `tsc --noEmit`, `biome check`,
   `vitest run`, and the build, and SHALL fail the job if any step fails.
9. WHEN installed in an untrusted workspace, THE SYSTEM SHALL still activate (it reads extension
   directories, not workspace code) by declaring `capabilities.untrustedWorkspaces.supported:
   true` and `capabilities.virtualWorkspaces.supported: true`.
10. WHEN the extension activates, THE SYSTEM SHALL perform zero network requests and SHALL read
    no extension files.
11. WHEN the extension is packaged, THE SYSTEM SHALL declare `extensionKind: ["ui"]` and SHALL
    NOT declare `activationEvents`, `extensionDependencies`, or `extensionPack`; a test SHALL
    assert the absence of those keys.
12. WHEN the extension is packaged, every `extCheckup.*` configuration property SHALL declare
    `"scope": "machine"`, so a workspace's settings cannot override scan roots, endpoints, caps,
    or export paths; a test SHALL assert it. `readConfig` reads `vscode.workspace.getConfiguration('extCheckup')`,
    which honors the machine scope and ignores workspace values for these keys.

## Failure Modes & Edge Cases
1. WHEN `package.json` `engines.vscode` is higher than the running editor, THE SYSTEM SHALL rely
   on VS Code's install-time refusal (documented in README) and SHALL NOT attempt a runtime
   version check.
2. WHEN a configuration value is `null`, an empty string, a negative number, or a number above
   its documented maximum, THE SYSTEM SHALL substitute the default and emit one `warn`
   diagnostic naming the key (R4) — except `extCheckup.export.directory`, where the empty
   string is a valid sentinel meaning the user's home directory and emits no warning.
3. WHEN `severityThreshold` is not one of `info|low|medium|high|critical`, THE SYSTEM SHALL
   default to `info`.
4. WHEN `concurrency` is `0` or non-integer, THE SYSTEM SHALL substitute the default (`4`) and
   emit one `warn` diagnostic naming the key (R4).
5. WHEN the same command id is registered twice (e.g. a double `activate`), THE SYSTEM SHALL not
   throw; registration is idempotent within a session.

## Acceptance Criteria
- `package.json` contains the three commands and the documented config keys; a test parses the
  manifest and asserts the exact id set (R1).
- `tsc --noEmit` exits `0` (R2).
- `readConfig({}).config` deep-equals `DEFAULT_CONFIG` with no diagnostics;
  `readConfig({ 'extCheckup.scan.timeoutMs': -5 }).config` returns the default and one
  diagnostic (R3, R4).
- Activating a mock `ExtensionContext` registers exactly the three command ids (R5).
- Invoking a stub handler resolves with an informational message and does not reject (R6).
- The manifest has no `"*"` in `activationEvents` and no `activationEvents` key at all (R7).
- CI workflow file references all four checks and is the required status check (R8).
- A static test asserts `src/extension.ts` imports no network or fs modules (R10).
- The manifest declares `extensionKind: ["ui"]` and has no `activationEvents`,
  `extensionDependencies`, or `extensionPack` keys (R11).
- Every `extCheckup.*` configuration property in `package.json` declares
  `"scope": "machine"` (R12).

## Design

### `package.json` (manifest, abridged)
```jsonc
{
  "name": "extcheckup",
  "displayName": "ExtCheckup — Audit Your Installed Extensions",
  "description": "Audit the editor extensions already installed on this machine for supply-chain risk.",
  "publisher": "samuelivx",
  "version": "0.1.0",
  "license": "MIT",
  "engines": { "vscode": "^1.85.0" },
  "categories": ["Other", "Linters"],
  "capabilities": {
    "untrustedWorkspaces": { "supported": true },
    "virtualWorkspaces": { "supported": true }
  },
  "extensionKind": ["ui"],
  // Deliberately absent: activationEvents (derived from commands), extensionDependencies,
  // extensionPack. A static test asserts their absence (R11).
  "main": "./dist/extension.js",
  "contributes": {
    "commands": [
      { "command": "extCheckup.scan", "title": "ExtCheckup: Scan Installed Extensions" },
      { "command": "extCheckup.showReport", "title": "ExtCheckup: Show Last Report" },
      { "command": "extCheckup.exportReport", "title": "ExtCheckup: Export Report" }
    ],
    "configuration": {
      "title": "ExtCheckup",
      "properties": {
        "extCheckup.roots": {
          "type": "array", "items": { "type": "string" }, "default": [], "scope": "machine"
        },
        "extCheckup.threatIntel.enabled": {
          "type": "boolean", "default": false, "scope": "machine"
        },
        "extCheckup.threatIntel.blocklistUrl": {
          "type": "string",
          "default": "https://main.vscode-cdn.net/extensions/marketplace.json",
          "scope": "machine"
        },
        "extCheckup.threatIntel.metadataEnabled": {
          "type": "boolean", "default": false, "scope": "machine"
        },
        "extCheckup.scan.maxFileBytes": {
          "type": "number", "default": 5000000, "minimum": 1024, "scope": "machine"
        },
        "extCheckup.scan.maxFilesPerExtension": {
          "type": "number", "default": 5000, "minimum": 1, "scope": "machine"
        },
        "extCheckup.scan.maxTotalBytesPerExtension": {
          "type": "number", "default": 100000000, "minimum": 1024, "scope": "machine"
        },
        "extCheckup.scan.timeoutMs": {
          "type": "number", "default": 20000, "minimum": 1000, "scope": "machine"
        },
        "extCheckup.scan.concurrency": {
          "type": "number", "default": 4, "minimum": 1, "maximum": 16, "scope": "machine"
        },
        "extCheckup.severityThreshold": {
          "type": "string",
          "enum": ["info", "low", "medium", "high", "critical"],
          "default": "info",
          "scope": "machine"
        },
        "extCheckup.export.directory": {
          "type": "string", "default": "", "scope": "machine"
        }
      }
    }
  },
  "scripts": {
    "build": "tsup src/extension.ts --format cjs --external vscode --out-dir dist",
    "typecheck": "tsc --noEmit",
    "lint": "biome check src",
    "test": "vitest run",
    "package": "vsce package"
  }
}
```

### `src/types.ts` (canonical contracts — frozen after 02)
```ts
/** Identity of one installed extension; `key()` is the stable map key. */
export interface ExtensionId {
  readonly publisher: string; // lowercased
  readonly name: string;      // lowercased
  readonly version: string;   // verbatim manifest version
}
export function extensionKey(id: ExtensionId): string; // JSON.stringify([publisher, name, version]) — unambiguous, collision-free

export type EditorFork =
  | 'vscode' | 'vscode-insiders' | 'vscode-oss' | 'cursor'
  | 'windsurf' | 'antigravity' | 'vscode-server' | 'custom';

export interface ExtensionManifest {
  readonly name: string;
  readonly publisher: string;
  readonly version: string;
  readonly displayName?: string;
  readonly description?: string;
  readonly engines?: { readonly vscode?: string };
  readonly activationEvents?: readonly string[];
  readonly main?: string;
  readonly extensionDependencies?: readonly string[];
  readonly extensionPack?: readonly string[];
  readonly repository?: string | { readonly url?: string };
  readonly license?: string;
}

export interface InstalledExtension {
  readonly id: ExtensionId;
  readonly displayName: string;
  readonly description: string;
  readonly installDir: string;   // absolute, realpath'd
  readonly installationKey: string; // JSON.stringify([extensionKey(id), installDir]) — unique, unambiguous per installation
  readonly manifestPath: string; // <installDir>/package.json
  readonly mainEntry: string | null;
  readonly manifest: ExtensionManifest;
  readonly fork: EditorFork;
  readonly rootPath: string;     // realpath of the discovered root this installation lives under (dependency-resolution scope)
}

export interface ScannedRoot {
  readonly path: string;          // existing root: realpath; missing root: absolute probe path (no realpath exists)
  readonly fork: EditorFork;
  readonly exists: boolean;
  readonly extensionCount: number;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingCode =
  // manifest (03)
  | 'ACTIVATION_BROAD' | 'ACTIVATION_STARTUP' | 'HAS_EXTENSION_PACK'
  | 'HAS_EXTENSION_DEPENDENCIES' | 'MISSING_REPOSITORY' | 'SUSPICIOUS_VERSION'
  | 'MANIFEST_INVALID'
  // graph (03)
  | 'TRANSITIVE_DEPENDENCY' | 'MISSING_DEPENDENCY' | 'DEPENDENCY_CYCLE'
  // code (04)
  | 'CHILD_PROCESS' | 'FS_WRITE' | 'NETWORK_REQUEST' | 'EVAL' | 'NEW_FUNCTION'
  | 'WASM_INSTANTIATE' | 'BASE64_BLOB' | 'CRYPTO_DECRYPT' | 'INVISIBLE_UNICODE'
  | 'DYNAMIC_REQUIRE' | 'HARDCODED_IP' | 'READS_SENSITIVE_PATH'
  // threat intel + metadata (05)
  | 'KNOWN_MALICIOUS' | 'THREAT_INTEL_UNKNOWN' | 'STALE_EXTENSION'
  | 'PUBLISHER_UNVERIFIED' | 'LOW_INSTALL_COUNT';

export interface Finding {
  readonly code: FindingCode;
  readonly severity: Severity;
  readonly title: string;   // plain-English one-liner
  readonly detail: string;  // why, with evidence
  readonly source: 'manifest' | 'graph' | 'code' | 'threat-intel';
  readonly file?: string;   // path relative to installDir
  readonly line?: number;
  readonly evidence?: string; // sanitized, <= 120 chars, secrets masked
  readonly reference?: string; // https URL only (e.g. the blocklist that flagged it)
}

export interface DependencyEdge {
  readonly from: string; // installationKey
  readonly to: string;   // installationKey, or the raw id when unresolved
  readonly kind: 'dependency' | 'pack';
  readonly resolved: boolean;
}
export interface DependencyGraph {
  readonly nodes: ReadonlyMap<string, InstalledExtension>; // keyed by installationKey
  readonly edges: readonly DependencyEdge[];
}

export interface ThreatMatch {
  readonly extension: ExtensionId;
  readonly verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  readonly source: string;
  readonly reference?: string; // https URL only
  readonly fetchedAt: string;  // ISO
}
export interface MarketplaceMetadata {
  readonly extension: ExtensionId;
  readonly publisherVerified: boolean | null;
  readonly lastUpdated: string | null; // ISO date
  readonly installCount: number | null;
  readonly averageRating: number | null;
}

export interface RiskReason {
  readonly code: FindingCode;
  readonly text: string;
  readonly contribution: number; // points added to the score
}
export interface ExtensionRisk {
  readonly extension: InstalledExtension;
  readonly score: number; // 0..100
  readonly severity: Severity;
  readonly findings: readonly Finding[];
  readonly reasons: readonly RiskReason[];
}
export interface ScanDiagnostic {
  readonly level: 'info' | 'warn' | 'error';
  readonly message: string;
  readonly path?: string;
}
export interface NetworkRequest {
  readonly url: string;              // https only
  readonly purpose: 'blocklist' | 'threat-feed' | 'metadata';
  readonly ok: boolean;
  readonly status?: number;
}
export interface ScanActivity {
  readonly filesRead: number;
  readonly filesSkipped: number;
  readonly filesSkippedLowerBound: boolean; // true when any extension hit maxFilesPerExtension
  readonly bytesRead: number;
  readonly networkRequests: readonly NetworkRequest[]; // empty on a default run
  readonly filesWritten: readonly string[];            // cache paths only (scan phase)
  readonly threatIntelRequested: boolean;
  readonly metadataRequested: boolean;                 // effective (master switch applied)
}
export interface ScanReport {
  readonly generatedAt: string; // ISO
  readonly toolVersion: string;
  readonly roots: readonly ScannedRoot[]; // every probed root with exists/extensionCount
  readonly discovered: number; // installations discovered before threshold filtering
  readonly extensions: readonly ExtensionRisk[];
  readonly summary: { readonly total: number } & Record<Severity, number>;
  readonly activity: ScanActivity;
  readonly diagnostics: readonly ScanDiagnostic[];
}
```

### `src/config.ts`
```ts
export interface ExtCheckupConfig {
  readonly roots: readonly string[];
  readonly threatIntelEnabled: boolean;
  readonly blocklistUrl: string;
  readonly metadataEnabled: boolean;
  readonly maxFileBytes: number;
  readonly maxFilesPerExtension: number;
  readonly maxTotalBytesPerExtension: number;
  readonly timeoutMs: number;
  readonly concurrency: number;
  readonly severityThreshold: Severity;
  readonly exportDirectory: string;
}
export const DEFAULT_CONFIG: ExtCheckupConfig;
export interface ConfigResult { readonly config: ExtCheckupConfig; readonly diagnostics: readonly ScanDiagnostic[]; }
export function readConfig(raw: Record<string, unknown>): ConfigResult;
```

### `src/extension.ts` and `src/commands.ts`
```ts
// src/extension.ts
export function activate(context: vscode.ExtensionContext): void;
export function deactivate(): void;

// src/commands.ts — 01 owns signatures; 06 and 07 own the bodies (see seam registry)
export async function scanHandler(context: vscode.ExtensionContext): Promise<void>;
export async function showReportHandler(context: vscode.ExtensionContext): Promise<void>;
export async function exportReportHandler(context: vscode.ExtensionContext): Promise<void>;
```
In 01, all three handlers resolve after showing `vscode.window.showInformationMessage("ExtCheckup:
<command> is not implemented yet.")`. `activate()` registers them via
`vscode.commands.registerCommand` and pushes each disposable onto `context.subscriptions`.

## Current State
- Nothing exists. [verified] Empty repo.
- TypeScript is the VS Code extension language; `vscode` is an ambient module supplied by the
  editor, not an npm dependency to bundle. [verified: VS Code extension docs]
- VS Code ≥ 1.74 derives `activationEvents` from `contributes.commands`, so none is declared.
  [verified: VS Code 1.74 release notes] `engines.vscode: ^1.85.0` is a chosen floor, not a
  requirement. [assumed] Falsified if a used API needs a newer floor.
- `acorn` (phase 04) and `vitest`/`biome`/`tsup` are the intended toolchain. [assumed] Exact
  versions are pinned at scaffold time; falsified if a chosen version is unavailable.

## Tests
- `manifestDeclaresExactlyTheThreeCommands` (R1)
- `manifestDeclaresNoActivationEvents` (R1, R7)
- `tscStrictCompiles` (R2) — run in CI, not a unit test
- `readConfigEmptyReturnsDefaults` (R3)
- `readConfigWrongTypeFallsBackWithDiagnostic` (R4)
- `readConfigFallsBackOnBadConcurrencyAndSeverity` (R4, Failure 3–4)
- `activateRegistersThreeCommandsOnce` (R5, Failure 5)
- `stubHandlersResolveWithoutRejection` (R6)
- `extensionModuleImportsNoFsOrNetwork` (R10)
- `manifestDeclaresUntrustedWorkspaceSupport` (R9)
- `manifestConfigIsMachineScoped` (R12)
- High-risk mutants to kill: accepting `concurrency: 0` instead of falling back to the default
  (Failure 4); returning the raw value instead of the default in `readConfig` (R4); registering
  the command outside the subscriptions array (R5); dropping `scope: "machine"` from a setting
  (R12).

## Constraints
- Dependencies: none. Phase 01 of a greenfield project.
- Backward compatibility: n/a (greenfield). After 02, `src/types.ts` changes are additive only.
- Oracle Contract: this spec seeds the fixture layout (`fixtures/corpus/`, `fixtures/expected/`)
  referenced by the set-level Differential Oracle Contract in `docs/specs/README.md`; it adds no
  oracle logic itself.

## Context
- [VS Code Extension API](https://code.visualstudio.com/api) — activation events, contributes,
  `SecretStorage`.
- [VS Code 1.74 release notes](https://code.visualstudio.com/updates/v1_74) — auto-generated
  activation events.
- [Workspace Trust extension guide](https://code.visualstudio.com/api/extension-guides/workspace-trust)
  — `capabilities.untrustedWorkspaces`.
