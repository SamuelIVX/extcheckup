# Spec: Manifest Analysis and Transitive Dependency Graph

## Objective
Turn each `InstalledExtension` into manifest-level risk findings and a dependency graph over
installed extensions. The graph is not academic: GlassWorm hid delivery inside `extensionPack`
and `extensionDependencies`, so a benign-looking extension could silently pull in a malicious one
after trust was already established. This phase surfaces the signals a manifest alone can give
(broad activation, suspicious version, missing repository, declared dependencies) and the
transitive delivery paths across the installed set.

## Scope
- Package: `extcheckup` / `src/analysis/`
- Modifies (creates): `src/analysis/manifest.ts`, `src/analysis/graph.ts`,
  `src/analysis/rules-manifest.ts`
- Off-limits: `src/types.ts`, `src/config.ts` (owned by `01-project-scaffold.md`);
  `src/inventory/` (`02-extension-inventory.md`); `src/analysis/scanner.ts` and
  `src/analysis/rules-code.ts` (`04-static-code-scan.md` owns all code scanning);
  `src/threat/` (`05`), `src/scoring/` (`06`), `src/report/` (`07`). This spec reads parsed
  manifests and the in-memory extension list only — no filesystem, no network, no JS parsing.

## Non-Goals
- Reading bundled JavaScript (`04`).
- Marketplace metadata such as publisher verification, install count, or last-updated date
  (`05` owns all network-backed signals).
- Scoring or severity aggregation (`06`).
- Resolving dependencies that are not installed.

## Invariants
- Manifest analysis is a **pure function** of `InstalledExtension` — same input, same findings.
- Graph traversal is bounded by the node set and terminates on cycles.
- Every finding's `source` is `'manifest'` or `'graph'`.
- Findings are returned in a deterministic order (severity desc, then code asc).

## Requirements
1. WHEN `analyzeManifest(ext)` runs, THE SYSTEM SHALL return findings covering only manifest
   signals, each with the documented code and severity:
   - `activationEvents` contains `*` → `ACTIVATION_BROAD` (medium).
   - `activationEvents` contains `onStartupFinished` and not `*` → `ACTIVATION_STARTUP` (low).
   - `extensionPack` non-empty → `HAS_EXTENSION_PACK` (medium).
   - `extensionDependencies` non-empty → `HAS_EXTENSION_DEPENDENCIES` (medium).
   - `repository` absent or empty → `MISSING_REPOSITORY` (low).
   - `version` matches `^0\.0\.\d+$` → `SUSPICIOUS_VERSION` (medium).
   - `engines.vscode` absent, or `main` declared but `mainEntry === null` → `MANIFEST_INVALID`
     (medium).
2. WHEN `activationEvents` contains `*`, THE SYSTEM SHALL NOT also emit `ACTIVATION_STARTUP`
   (the broader finding subsumes it).
3. WHEN `buildDependencyGraph(extensions)` runs, THE SYSTEM SHALL create one node per
   `installationKey`, and for every `extensionDependencies` and `extensionPack` entry create an
   edge whose `to` resolves to an installed installation with the matching `publisher.name`
   (highest installed version when several exist; if several installations share that version,
   prefer one in the same fork as the source, else the lexicographically smallest
   `installationKey`), or to the raw id with `resolved: false` when not installed.
4. WHEN an extension is the target of at least one resolved edge, THE SYSTEM SHALL emit
   `TRANSITIVE_DEPENDENCY` (medium) on that extension, naming the source extension(s) and whether
   the edge was a dependency or a pack entry.
5. WHEN an `extensionDependencies` entry is unresolved, THE SYSTEM SHALL emit
   `MISSING_DEPENDENCY` (medium) on the declaring extension. Unresolved `extensionPack` entries
   SHALL NOT emit a finding (packs are optional recommendations).
6. WHEN the graph contains a cycle, THE SYSTEM SHALL enumerate **every** simple cycle (including
   cycles that share nodes or edges — a plain DFS that marks a node black can miss them), emit
   `DEPENDENCY_CYCLE` (low) once per canonical cycle on each member installation, with the
   canonical cycle path in `detail`, and SHALL terminate. Enumeration SHALL use a bounded
   algorithm (Johnson's) with a hard cap of 200 cycles per graph; when the cap is hit, it SHALL
   emit an `info` diagnostic and stop enumerating. Canonical form: rotate the cycle so the
   lexicographically smallest `installationKey` is first (direction preserved).
7. WHEN `buildDependencyGraph` receives an empty list, THE SYSTEM SHALL return an empty graph
   and no findings.
8. WHEN the same `publisher.name` is installed at multiple versions, THE SYSTEM SHALL resolve
   edges to the highest version and SHALL NOT create duplicate edges to each version. Two
   installations of the same version in different forks are distinct nodes; an edge resolves to
   exactly one of them by the R3 tie-break.
9. WHEN analysis completes, THE SYSTEM SHALL return findings grouped by `installationKey` in a
   `ReadonlyMap`, with each installation's findings sorted deterministically.

## Failure Modes & Edge Cases
1. WHEN `extensionDependencies` is `undefined`, `null`, or an empty array, THE SYSTEM SHALL treat
   it as absent and emit no dependency finding.
2. WHEN a dependency id is malformed (no `.`, empty string, wrong type), THE SYSTEM SHALL ignore
   it with an `info` diagnostic and continue.
3. WHEN an extension depends on itself, THE SYSTEM SHALL treat it as a cycle of length 1 and
   emit `DEPENDENCY_CYCLE`.
4. WHEN two extensions declare each other, THE SYSTEM SHALL emit one cycle finding per member
   for the two-node cycle.
4a. WHEN the graph has A→B, B→D, D→A, A→C, C→D, THE SYSTEM SHALL report both A→B→D→A and
    A→C→D→A (a shared-path case a black-marking DFS misses).
5. WHEN `activationEvents` is absent, THE SYSTEM SHALL NOT emit any activation finding (the
   default for modern VS Code is command-driven activation).
6. WHEN `version` is `0.0.10`, THE SYSTEM SHALL still match `^0\.0\.\d+$`; when it is `0.1.0`,
   THE SYSTEM SHALL NOT.
7. WHEN `repository` is an object without `url`, THE SYSTEM SHALL treat it as missing.

## Acceptance Criteria
- Each manifest rule has a fixture and a test asserting the exact `(code, severity)` pair (R1).
- `*` yields only `ACTIVATION_BROAD`, not `ACTIVATION_STARTUP` (R2).
- A three-node chain A→B→C yields `TRANSITIVE_DEPENDENCY` on B and C (R4).
- An unresolved `extensionDependencies` yields `MISSING_DEPENDENCY`; an unresolved
  `extensionPack` does not (R5).
- A→B→A yields `DEPENDENCY_CYCLE` on both and terminates (R6).
- The shared-path graph A→B→D→A, A→C→D→A yields both cycles (R6, Failure 4a).
- A dense cyclic graph stops at the 200-cycle cap with an `info` diagnostic (R6).
- Empty input yields an empty graph and empty findings map (R7).
- Two installed versions of B resolve edges only to the higher version (R8).
- Findings are sorted deterministically across runs (R9).

## Design
```ts
// src/analysis/manifest.ts
/** Pure manifest-signal analysis. No I/O. */
export function analyzeManifest(ext: InstalledExtension): Finding[];

// src/analysis/graph.ts
/** Builds nodes + resolved/unresolved edges. No findings. */
export function buildDependencyGraph(extensions: readonly InstalledExtension[]): DependencyGraph;

/** Derives graph findings (transitive, missing, cycle) grouped by installationKey. */
export function analyzeGraph(
  graph: DependencyGraph,
): ReadonlyMap<string, readonly Finding[]>;
```

**Resolution rule:** `extensionDependencies` / `extensionPack` entries are `publisher.name`
strings (no version). Index installations by `publisher.name` → highest version; resolve an edge
to that version's installation (same-fork first, else smallest `installationKey`), else keep the
raw string with `resolved: false`.

**Cycle enumeration:** Johnson's algorithm over the simple directed graph (nodes =
`installationKey`), bounded at 200 cycles per graph; report each simple cycle once
(canonicalize by rotating to the lexicographically smallest member so A→B→A and B→A→B are the
same cycle). On the cap, emit an `info` diagnostic and stop. Each cycle is attached to every
member installation.

**Finding codes owned here:** `ACTIVATION_BROAD`, `ACTIVATION_STARTUP`, `HAS_EXTENSION_PACK`,
`HAS_EXTENSION_DEPENDENCIES`, `MISSING_REPOSITORY`, `SUSPICIOUS_VERSION`, `MANIFEST_INVALID`,
`TRANSITIVE_DEPENDENCY`, `MISSING_DEPENDENCY`, `DEPENDENCY_CYCLE`.

## Current State
- Nothing exists beyond 01–02. [verified]
- `extensionPack` / `extensionDependencies` are the manifest relationships GlassWorm abused for
  transitive delivery. [verified: Socket reporting, 2026-03] This is the reason the graph exists.
- The `0.0.1` "evil twin" pattern (republishing a real extension name at `0.0.1`) is documented.
  [verified: Manifold Security, 2026] The regex also catches `0.0.0` and `0.0.N`.
- VS Code activates command-contributed extensions without an explicit `activationEvents` entry.
  [verified: VS Code 1.74] Hence absent `activationEvents` is not itself a finding.

## Tests
- `manifestFlagsBroadActivation` (R1)
- `manifestFlagsStartupActivationWhenNotBroad` (R1, R2)
- `manifestFlagsPackAndDependencies` (R1)
- `manifestFlagsMissingRepository` (R1, Failure 7)
- `suspiciousVersionMatchesZeroZeroN` (R1, Failure 6)
- `manifestInvalidWhenEnginesOrMainMissing` (R1)
- `graphResolvesDependencyToHighestVersion` (R3, R8)
- `graphMarksUnresolvedDependency` (R3, R5)
- `transitiveDependencyOnTarget` (R4)
- `unresolvedPackIsNotAFinding` (R5)
- `cycleDetectedOncePerMemberAndTerminates` (R6, Failure 3–4)
- `emptyInputYieldsEmptyGraph` (R7)
- `findingsSortedDeterministically` (R9)
- High-risk mutants to kill (existing list, plus cycle cap off-by-one and edge resolution
  ignoring fork tie-break): `*` check using substring match that also matches `onStartupFinished`
  (R2); version regex missing the `$` anchor (would match `0.0.1-beta`); cycle walk lacking a
  visited set (would loop); unresolved-pack mistakenly emitting `MISSING_DEPENDENCY` (R5).

## Constraints
- Dependencies: `01-project-scaffold.md`, `02-extension-inventory.md`.
- Backward compatibility: `analyzeManifest`, `buildDependencyGraph`, and `analyzeGraph` are
  consumed by 06; additive changes only after 06 merges.
- Oracle Contract: manifest/graph rules are exercised through the set-level fixture oracle
  (`fixtures/corpus/` + `fixtures/expected/`), defined in `README.md`.

## Context
- Socket, "72 Malicious Open VSX Extensions Linked to GlassWorm … Using Transitive Dependencies"
  (2026-03) — `extensionPack` / `extensionDependencies` as delivery vectors.
- Manifold Security, "Open VSX evil twin extensions" (2026) — republished real names at `0.0.1`.
- VS Code extension manifest reference — `activationEvents`, `extensionDependencies`,
  `extensionPack`, `engines`.
