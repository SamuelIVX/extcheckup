# Spec: Extension Inventory Across Editor Forks

## Objective
Turn "whatever extensions are installed on this machine" into one normalized, deterministic
`InstalledExtension[]`, regardless of which editor installed them. VS Code and every fork keep
their own extension folder (Cursor, VSCodium, Windsurf, Antigravity, Insiders, Server), so an
inventory scoped to a single `.vscode/extensions` silently misses most of the machine — which is
exactly the blind spot that lets a malicious extension hide. This phase owns discovery and
manifest normalization; every later analysis phase consumes its output.

## Scope
- Package: `extcheckup` / `src/inventory/`
- Modifies (creates): `src/inventory/index.ts`, `src/inventory/roots.ts`,
  `src/inventory/manifest.ts`, `src/inventory/extensions-json.ts`, `src/inventory/package-info.ts`
- Off-limits: `src/types.ts`, `src/config.ts` (`01-project-scaffold.md` owns them — consume,
  do not modify); `src/analysis/` (`03`, `04`), `src/threat/` (`05`), `src/scoring/` (`06`),
  `src/report/` (`07`). This spec reads the filesystem and parses manifests only — it performs
  no risk analysis and no scanning of JS.

## Non-Goals
- Deciding whether an extension is risky (03–06).
- Reading or parsing bundled JavaScript (04).
- Executing, requiring, or loading any extension (prohibited project-wide; see THREAT-MODEL
  TM-09).
- Installing, updating, or removing extensions.

## Invariants
- Discovery is **read-only**: it never writes to an extension directory.
- Every path placed in `InstalledExtension` is a `realpath` that resolves **under** a discovered
  root; an entry that escapes (symlink) is skipped, never followed.
- Output ordering is deterministic (sorted by `extensionKey`, then `installationKey`) so reports
  and tests are stable.
- A single bad extension or unreadable root never aborts discovery; it becomes a diagnostic.

## Requirements
1. WHEN `discoverExtensions()` runs with default options, THE SYSTEM SHALL probe every default
   root for the forks in Design, plus any path from `extCheckup.roots` and the `VSCODE_EXTENSIONS`
   environment variable, and SHALL record each probed root with `exists` and `extensionCount`.
2. WHEN a probed root does not exist, THE SYSTEM SHALL record `exists: false` and continue
   without emitting an error; its `ScannedRoot.path` SHALL be the absolute probe path as given
   (a missing path has no `realpath`; `realpath` is required only for existing roots).
3. WHEN a root exists but cannot be read (`EACCES`/`EPERM`), THE SYSTEM SHALL record a `warn`
   diagnostic naming the path and continue.
4. WHEN a root contains a parseable `extensions.json` state file, THE SYSTEM SHALL use it as the
   authoritative installed list for that root (id, version, location) — and SHALL NOT treat
   it as the complete list for the fork: non-default profiles keep their own `extensions.json`
   under `<userDataDir>/profiles/<location>/extensions.json` and may reference extensions the
   default file does not. The system SHALL union the default file with every profile file for
   that fork and dedupe by `installationKey` (install path). Each entry's `location` SHALL be
   accepted as `{ path }`, `{ relativeLocation }` (resolved against the extensions root), or a
   string path (absolute, else resolved against the extensions root); R8 containment applies
   after resolution.
5. WHEN `extensions.json` is absent or fails at the **file level** (unreadable, malformed JSON,
   or top-level value is not an array), THE SYSTEM SHALL fall back to scanning immediate
   subdirectories whose name matches `publisher.name-<semver>`. A structurally valid array is
   authoritative: per-entry validation errors skip only that entry (Failure 8) and SHALL NOT
   trigger directory fallback.
6. WHEN a candidate extension's `package.json` is missing, unparseable, or lacks a non-empty
   `name`, `publisher`, or `version`, THE SYSTEM SHALL skip it, record an `error` diagnostic
   naming the path, and SHALL NOT throw.
7. WHEN falling back to directory scanning in a root (no parseable `extensions.json` for that
   root) and more than one version of the same `publisher.name` is present, THE SYSTEM SHALL
   keep the highest semver and SHALL record a `warn` diagnostic listing the versions seen.
   WHEN an `extensions.json` state file (default or profile) lists installations, THE SYSTEM
   SHALL keep every listed installation regardless of other versions of the same id in that
   root (R4, R10) — a profile pinning an older version is a real installation, not a duplicate.
8. WHEN resolving an extension directory or its manifest, THE SYSTEM SHALL `realpath` both the
   extension directory and its `package.json` and SHALL skip (with a `warn` diagnostic) any
   entry whose real extension directory is not contained under the root's `realpath`, or whose
   manifest path is not contained under the resolved `installDir`'s `realpath` (so a manifest
   symlink cannot borrow a sibling extension's manifest even within the same root).
9. WHEN a manifest declares `main`, THE SYSTEM SHALL resolve it against `installDir`; if the
   resolved path escapes `installDir` or does not exist, THE SYSTEM SHALL set `mainEntry` to
   `null` (the escaping case also records a `warn` diagnostic).
10. WHEN discovery completes, THE SYSTEM SHALL return extensions sorted by `extensionKey` then
    `installationKey`, and SHALL return at most one entry per `installationKey` — distinct
    installations of the same `publisher.name@version` in different forks (or paths) SHALL all
    be kept.
11. WHEN two existing probed roots resolve to the same `realpath`, THE SYSTEM SHALL scan it
    once and attribute it to the first fork that named it.
12. WHEN `extCheckup.roots` or `VSCODE_EXTENSIONS` supplies a path, THE SYSTEM SHALL tag its
    extensions with fork `custom`.
13. WHEN a fork's user-data directory exists, THE SYSTEM SHALL enumerate
    `<userDataDir>/profiles/*/extensions.json` and merge those entries with the default root's
    `extensions.json`; an unreadable or malformed profile file SHALL produce a `warn` diagnostic
    and SHALL NOT abort discovery.
14. WHEN falling back to directory scanning in a root that has a `.obsolete` file, THE SYSTEM
    SHALL skip directories named in `.obsolete` (uninstalled remnants), and SHALL record an
    `info` diagnostic for each skipped directory.
15. WHEN discovery records an installation, THE SYSTEM SHALL set `rootPath` to the realpath of
    the discovered root it lives under; keys SHALL be built with 01's `extensionKey` /
    `installationKey` encodings (unambiguous, collision-free).

## Failure Modes & Edge Cases
1. WHEN `homeDir` is empty or the home directory has a trailing separator, THE SYSTEM SHALL
   still resolve roots correctly.
2. WHEN a directory name does not match the `publisher.name-version` pattern, THE SYSTEM SHALL
   skip it with an `info`-level diagnostic and SHALL NOT guess.
3. WHEN a version string is non-semver (e.g. `1.0.0-beta.1`, `2.0.0+local`), THE SYSTEM SHALL
   accept it as a string and SHALL order by semver-aware comparison that treats prerelease as
   lower than the release.
4. WHEN an extension directory name and its manifest disagree on publisher/name/version, THE
   SYSTEM SHALL trust the **manifest** and record a `warn` diagnostic. A directory name that can
   parse more than one way (e.g. `pub.demo-1.0.0-2.0.0` as `demo` + `1.0.0-2.0.0` or
   `demo-1.0.0` + `2.0.0`) SHALL be disambiguated using the manifest's publisher/name/version
   before reporting a disagreement or grouping versions; a warning is emitted only when no valid
   split matches the manifest.
5. WHEN a manifest is valid JSON but a field has the wrong type (e.g. `publisher: 42`), THE
   SYSTEM SHALL treat it as missing and skip with an `error` diagnostic.
6. WHEN the same extension id appears via two forks (e.g. installed in both VS Code and Cursor),
   THE SYSTEM SHALL keep both (they are distinct installations) — dedupe is per
   `installationKey`, not per id.
7. WHEN `extensions.json` lists a path that no longer exists, THE SYSTEM SHALL skip that entry
   with a `warn` diagnostic and continue with the remaining entries.
8. WHEN an `extensions.json` entry has no usable location (missing or non-string `path`,
   `relativeLocation`, or string `location`), THE SYSTEM SHALL skip that entry with a `warn`
   diagnostic rather than rejecting the whole file.

## Acceptance Criteria
- A temp home with `vscode`, `cursor`, and `vscode-oss` roots yields extensions from all three,
  each tagged with the correct `EditorFork` (R1).
- A missing root appears in `roots[]` with `exists: false` and produces no error diagnostic (R2).
- An `EACCES` root (simulated) yields one `warn` diagnostic and discovery still returns the other
  roots' extensions (R3).
- With a valid `extensions.json`, exactly its listed extensions are returned even if extra
  folders exist on disk (R4).
- State-file entries using `location.relativeLocation` or a string `location` resolve against
  the extensions root and are discovered; an entry with no usable location is skipped with a
  `warn` diagnostic; an entry whose resolved location escapes the root is skipped (R4, R8,
  Failure 8).
- A profile-only extension listed in `profiles/<id>/extensions.json` but absent from the
  default file is discovered (R4, R13).
- A parseable `extensions.json` with one unusable entry and one valid entry keeps the valid
  entry and does not fall back to directory scanning (R5, Failure 8).
- `pub.demo-1.0.0-2.0.0` containing a manifest `pub.demo@1.0.0-2.0.0` is parsed as name `demo`
  with no disagreement warning (Failure 4).
- The same `publisher.name@version` installed under two forks yields two entries with distinct
  `installationKey`s (R10, Failure 6).
- A `.obsolete` directory is skipped in fallback mode with an `info` diagnostic (R14).
- Without `extensions.json`, folder-name parsing yields the same ids (R5).
- A malformed `package.json` is skipped with an `error` diagnostic and the scan returns the rest
  (R6).
- Two versions of one extension in fallback mode yield one entry (highest) plus a `warn`
  diagnostic (R7).
- Two profiles in one fork referencing two different versions of the same extension yield two
  installations (R4, R7, R10).
- A symlinked extension dir pointing outside the root is skipped with a diagnostic (R8).
- A custom root of `/` (or a Windows drive root ending in a separator) accepts extensions
  directly inside it while still rejecting sibling-prefix lookalikes (R8).
- A `package.json` symlink pointing outside the root — or to a sibling extension's manifest
  inside the same root — is skipped with a diagnostic (R8).
- A `main` of `../../evil.js` yields `mainEntry: null` and a `warn` diagnostic (R9).
- Output is sorted by `extensionKey` then `installationKey` and unique by `installationKey`
  (R10, R11).

## Design
```ts
// src/inventory/roots.ts
export interface RootSpec { readonly path: string; readonly fork: EditorFork; }
export interface ProfileStateFile { readonly path: string; readonly fork: EditorFork; }
/** Pure: computes the default roots for a home dir + env, per fork. */
export function defaultRoots(homeDir: string, env: NodeJS.ProcessEnv): RootSpec[];
/** Pure: computes `<userDataDir>/profiles/*` state-file candidates per fork. */
export function profileStateDirs(homeDir: string, env: NodeJS.ProcessEnv): ProfileStateFile[];

// src/inventory/index.ts
export interface DiscoverOptions {
  readonly extraRoots?: readonly RootSpec[];
  readonly homeDir?: string;             // default: os.homedir()
  readonly env?: NodeJS.ProcessEnv;      // default: process.env
  readonly defaultRoots?: readonly RootSpec[]; // injectable for tests
}
// ScannedRoot is defined in 01's src/types.ts (path, fork, exists, extensionCount).
export interface DiscoverResult {
  readonly extensions: readonly InstalledExtension[];
  readonly roots: readonly ScannedRoot[];
  readonly diagnostics: readonly ScanDiagnostic[];
}
export function discoverExtensions(options?: DiscoverOptions): Promise<DiscoverResult>;
```

**Default roots** (home-relative; `[verified]` paths from public docs, except where noted):

| Fork | Path | Source |
|---|---|---|
| vscode | `~/.vscode/extensions` | [verified] |
| vscode-insiders | `~/.vscode-insiders/extensions` | [verified] |
| vscode-oss (VSCodium) | `~/.vscode-oss/extensions` | [verified] |
| cursor | `~/.cursor/extensions` | [verified] |
| windsurf | `~/.windsurf/extensions` **and** `~/.codeium/windsurf/extensions` | [verified] both reported; probe both |
| antigravity | `~/.antigravity-ide/extensions` | [verified] |
| vscode-server | `~/.vscode-server/extensions` | [assumed] falsified if Server uses a different layout |
| custom | `extCheckup.roots[]` + `VSCODE_EXTENSIONS` | [verified] `VSCODE_EXTENSIONS` documented |

**Per-profile state files** (all profiles share the fork's extensions folder; each profile's
`extensions.json` lists what is installed for it): `<userDataDir>/profiles/*/extensions.json`
where `<userDataDir>` is the fork's `User` dir — macOS `~/Library/Application Support/<App>/User`,
Linux `~/.config/<App>/User`, Windows `%APPDATA%/<App>/User` — with `<App>` = `Code`,
`Code - Insiders`, `VSCodium`, `Cursor`, `Windsurf`, `Antigravity` [assumed for the last three];
`vscode-server`: `~/.vscode-server/data/User` [assumed]. [verified: profile `extensions.json`
layout from VS Code discussions, 2026] Probe only existing dirs; a missing profile dir is not an
error.

**Directory-name parse** (fallback when `extensions.json` is absent):
`^(?<publisher>[^.]+)\.(?<name>.+)-(?<version>\d+\.\d+\.\d+(?:[-+].*)?)$` — the version is
anchored on a leading `major.minor.patch` so a `-` inside the name (e.g.
`ms-vscode.cpptools-1.2.3`) is not mis-split. The pattern is still ambiguous for numeric
prereleases (`pub.demo-1.0.0-2.0.0`), so when the directory has a readable manifest, candidate
splits are compared against the manifest's publisher/name/version and the matching split wins
before any disagreement warning or version grouping; manifest wins on disagreement (Failure 4).

**`extensions.json` handling** (`src/inventory/extensions-json.ts`): the state file is an array
of `{ identifier: { id }, version, location: { path } | { relativeLocation } | string,
metadata?: { ... } }`. [assumed] exact shape; parse defensively, resolve `relativeLocation` or a
relative string `location` against the extensions root (absolute paths are used as-is), apply
R8 containment to the resolved directory, and validate each element. File-level errors
(unreadable, malformed JSON, non-array top level) trigger directory-scan fallback; per-entry
errors (missing identifier/version or unusable location) skip only that entry with a `warn`
diagnostic and keep the file authoritative (R5, Failure 8). [verified] the file exists at the extensions root in recent VS Code builds;
shape is [assumed].

**Containment** (`src/inventory/manifest.ts`): a helper `isInside(root, p)` returns
`p === root || p.startsWith(root.endsWith(sep) ? root : root + sep)` — appending `sep` only
when `root` does not already end with one, so filesystem roots (`/`, Windows drive roots)
accept their children while non-root prefixes still reject sibling lookalikes (`/root-evil`).
For each candidate: `const root = await realpath(rootPath)`; `const real = await
realpath(candidate)`; skip unless `isInside(root, real)`. The manifest is then checked against
the resolved `installDir` itself: `const dir = await realpath(installDir)`; `const manifest =
await realpath(dir + '/package.json')`; skip unless `isInside(dir, manifest)` — so a manifest
symlink cannot pull in a sibling extension's manifest even inside the same root. This is the
single chokepoint that enforces TM-10. Each installed extension records `rootPath = root`.
Missing roots are never passed through `realpath`: they are recorded with `exists: false` and
their absolute probe path (R2).

## Current State
- Fork extension paths: see the table above; the five mainstream ones are [verified] from public
  documentation, `vscode-server` is [assumed].
- `extensions.json` exists and is authoritative in recent builds. [verified: it is read by the
  editor; exact schema assumed] Falsified if a build omits it — the directory-scan fallback
  covers that.
- Non-default profiles each keep their own `extensions.json` under
  `<userDataDir>/profiles/<location>/extensions.json`; all profiles share one extensions
  folder. [verified: VS Code discussions / profiles docs, 2026] Uninstalled extensions can
  remain on disk and are listed in `.obsolete`. [verified: same source]
- Directory names follow `publisher.name-version`. [verified: "one subfolder per installed
  version, named `publisher.name-version`"].
- The `VSCODE_EXTENSIONS` env var overrides the root. [verified: documented] `--extensions-dir`
  is a CLI flag not reliably visible to a running extension host, so it is not read here.

## Tests
- `discoversAcrossVscodeCursorAndOssRoots` (R1)
- `missingRootIsRecordedNotErrored` (R2)
- `unreadableRootWarnsAndContinues` (R3)
- `extensionsJsonIsAuthoritativeWhenPresent` (R4)
- `stateFileLocationFormsResolved` (R4, Failure 8)
- `stateFileEntryErrorDoesNotTriggerDirectoryFallback` (R5, Failure 8)
- `numericPrereleaseDirNameDisambiguatedByManifest` (Failure 4)
- `filesystemRootContainmentAcceptsChildren` (R8)
- `fallsBackToDirectoryScanWithoutExtensionsJson` (R5)
- `malformedManifestSkippedWithErrorDiagnostic` (R6)
- `multipleVersionsKeepHighestInFallbackAndWarn` (R7)
- `profileStateKeepsMultipleVersions` (R4, R7, R10)
- `symlinkEscapingRootIsSkipped` (R8, TM-10)
- `symlinkedManifestEscapingRootIsSkipped` (R8, TM-10)
- `mainPathTraversalYieldsNullEntry` (R9, TM-12)
- `profileOnlyExtensionDiscovered` (R4, R13)
- `malformedProfileStateFileWarnsAndContinues` (R13)
- `obsoleteDirSkippedInFallback` (R14)
- `sameExtensionInTwoForksKeptWithDistinctInstallationKeys` (R10, Failure 6)
- `outputSortedAndUniqueByInstallationKey` (R10)
- `duplicateRootRealpathScannedOnce` (R11)
- `extraRootTaggedCustom` (R12)
- `prereleaseVersionOrderedBelowRelease` (Failure 3)
- High-risk mutants to kill: `startsWith(root)` without the separator guard (would accept
  `/root-evil`); unconditional `root + sep` breaking a `/` root (R8); `<` vs `<=` in semver
  comparison (R7); swallowing the `EACCES` instead of recording it (R3); containment checked on
  the extension directory but not on `package.json` (R8); rejecting the whole state file or
  skipping entries when `location.relativeLocation` or a string `location` is present (R4);
  falling back to directory scanning on a per-entry error in a valid array (R5, Failure 8);
  first-regex-split parsing `pub.demo-1.0.0-2.0.0` as `demo-1.0.0`@`2.0.0` and emitting a false
  disagreement warning (Failure 4).

## Constraints
- Dependencies: `01-project-scaffold.md`.
- Backward compatibility: `discoverExtensions` and `DiscoverResult` are consumed by 06; changes
  must be additive after 06 merges.
- Oracle Contract: discovery has its own temp-home fixtures (not the malicious corpus); the
  corpus in `fixtures/` is exercised by 04–06.

## Context
- VSCodium migration guide — `~/.vscode-oss` layout.
- Public fork-path tables (Cursor/Windsurf/Antigravity/VSCodium) — see the roots table.
- MITRE ATT&CK T1176.002 — IDE extensions run with the editor's permissions, which is why a
  complete inventory (every fork) matters.
