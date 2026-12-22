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
   edge whose `to` resolves to an installation with the matching `publisher.name` **among
   installations under the source installation's `rootPath`** (the same discovered root — one
   editor installation or one custom `extCheckup.roots` directory; only those are visible to
   the source editor) — highest installed version when several exist, and if several
   installations share that version, the lexicographically smallest `installationKey`. When no
   installation with that id exists under the source's `rootPath`, the edge SHALL point to the
   raw id with `resolved: false` (an installation in another fork or another custom root does
   not satisfy the dependency).
4. WHEN an extension is the target of at least one resolved edge, THE SYSTEM SHALL emit
   `TRANSITIVE_DEPENDENCY` (medium) on that extension, naming in `detail` up to 10 delivery
   paths from the declaring root installation(s) to the target (e.g. `A → B → C`), whether the
   final edge was a dependency or a pack entry. Direct resolved edges into the target SHALL be
   retained first, sources in `installationKey` asc order, **capped at 10 direct paths** — so a
   direct delivery edge is never lost to the work cap, while the overall 10-path limit still
   holds; when more than 10 direct sources point at the target, the retained paths are the 10
   lexicographically smallest source keys and `detail` SHALL disclose the omitted direct sources
   ("showing first 10 of at least N direct paths"). If fewer than 10 direct paths are retained,
   remaining paths are enumerated in deterministic order (roots by `installationKey` asc, edges
   by target key asc) under a hard work cap of 10,000 visited path prefixes per target; it SHALL
   NOT compute an exact total, which can be factorial on dense graphs. When more than 10 paths
   exist, or the work cap is reached,
   `detail` SHALL state a lower bound ("showing first 10 of at least N paths"; "enumeration
   stopped at the cap, at least N paths") instead of an exact count. The path SHALL be in the
   finding itself so the chain stays visible when intermediate extensions are filtered out by
   `severityThreshold`.
5. WHEN an `extensionDependencies` entry is unresolved, THE SYSTEM SHALL emit
   `MISSING_DEPENDENCY` (medium) on the declaring extension. Unresolved `extensionPack` entries
   SHALL NOT emit a finding (packs are optional recommendations).
6. WHEN the graph contains a cycle, THE SYSTEM SHALL enumerate **every** simple cycle (including
   cycles that share nodes or edges — a plain DFS that marks a node black can miss them), emit
   `DEPENDENCY_CYCLE` (low) once per canonical cycle on each member installation, with the
   canonical cycle path in `detail`, and SHALL terminate. Enumeration SHALL use a bounded
   algorithm (Johnson's) with a hard cap of 200 cycles per graph; when the cap is hit, it SHALL
   emit an `info` diagnostic and stop enumerating. Node order and each node's neighbor order
   SHALL be ascending by `installationKey` before enumeration, so the search and the first 200
   cycles it reports are deterministic. Canonical form: rotate the cycle so the lexicographically
   smallest `installationKey` is first (direction preserved).
7. WHEN `buildDependencyGraph` receives an empty list, THE SYSTEM SHALL return an empty graph
   and no findings.
8. WHEN the same `publisher.name` is installed at multiple versions under one `rootPath`, THE
   SYSTEM SHALL resolve edges from that root to the highest version and SHALL NOT create
   duplicate edges to each version. Two installations of the same version under different roots
   (forks or custom roots) are distinct nodes; an edge resolves to exactly one of them by the
   R3 tie-break.
9. WHEN analysis completes, THE SYSTEM SHALL return findings grouped by `installationKey` in a
   `ReadonlyMap`, with each installation's findings sorted deterministically, and SHALL return
   diagnostics (malformed dependency ids, cycle-cap truncation) alongside the findings in the
   result objects defined in Design.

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
8. WHEN an extension depends on an id that is installed only in a different fork or a
   different custom root, THE SYSTEM SHALL leave the edge unresolved (`resolved: false`) and
   emit `MISSING_DEPENDENCY` for a dependency (no finding for a pack entry) — the other
   root's installation is not visible to the source editor.
9. WHEN delivery-path enumeration reaches the 10,000-prefix work cap, THE SYSTEM SHALL stop
   enumerating, keep the first 10 paths in deterministic order, report the lower bound in
   `detail` (R4), emit an `info` diagnostic naming the target, and continue with the rest of
   the graph.

## Acceptance Criteria
- Each manifest rule has a fixture and a test asserting the exact `(code, severity)` pair (R1).
- `*` yields only `ACTIVATION_BROAD`, not `ACTIVATION_STARTUP` (R2).
- A three-node chain A→B→C yields `TRANSITIVE_DEPENDENCY` on B and C, and C's `detail` names
  `A → B → C` (R4).
- A dependency installed only in another fork or another custom root is unresolved and emits
  `MISSING_DEPENDENCY` (R3, Failure 8).
- An unresolved `extensionDependencies` yields `MISSING_DEPENDENCY`; an unresolved
  `extensionPack` does not (R5).
- A→B→A yields `DEPENDENCY_CYCLE` on both and terminates (R6).
- The shared-path graph A→B→D→A, A→C→D→A yields both cycles (R6, Failure 4a).
- A dense cyclic graph stops at the 200-cycle cap with an `info` diagnostic, reporting the
  exact first 200 cycles found under the sorted node/neighbor ordering (R6).
- Empty input yields an empty graph and empty findings map (R7).
- Two installed versions of B resolve edges only to the higher version (R8).
- A dense graph whose simple-path count would be huge terminates within the 10,000-prefix cap,
  lists the first 10 paths deterministically, and reports a lower bound rather than an exact
  total (R4, Failure 9).
- A direct edge to the target is retained even when an earlier sorted branch exhausts the
  10,000-prefix cap before DFS reaches it (R4).
- With 11 direct sources into one target, the finding lists the 10 smallest source
  `installationKey`s and discloses that at least one direct source was omitted (R4).
- Findings are sorted deterministically across runs (R9).

## Design
```ts
// src/analysis/manifest.ts
/** Pure manifest-signal analysis. No I/O. */
export function analyzeManifest(ext: InstalledExtension): Finding[];

// src/analysis/graph.ts
export interface GraphBuildResult {
  readonly graph: DependencyGraph;
  readonly diagnostics: readonly ScanDiagnostic[];
}
export interface GraphAnalysisResult {
  readonly findingsByExtension: ReadonlyMap<string, readonly Finding[]>;
  readonly diagnostics: readonly ScanDiagnostic[];
}
/** Builds nodes + resolved/unresolved edges and diagnostics for malformed ids. No findings. */
export function buildDependencyGraph(
  extensions: readonly InstalledExtension[],
): GraphBuildResult;

/** Derives graph findings (transitive, missing, cycle) grouped by installationKey. */
export function analyzeGraph(graph: DependencyGraph): GraphAnalysisResult;
```

**Resolution rule:** `extensionDependencies` / `extensionPack` entries are `publisher.name`
strings (no version). Index installations by `publisher.name` → `rootPath` → highest version; an
edge resolves only against installations under the source installation's `rootPath` (the
source editor can only load its own extensions directory), to that version's installation
(smallest `installationKey` on a tie), else keeps the raw string with `resolved: false`.

**Delivery-path enumeration:** for each target, first add direct resolved edges into the
target as one-hop paths (sources sorted by `installationKey`), retaining at most 10; if more
than 10 direct sources exist, the retained 10 are kept, the omitted direct-source count is
disclosed, and no DFS is needed. Otherwise DFS from every resolved root in `installationKey`
order over resolved edges, visiting simple paths in sorted-neighbor order, keeping the first 10
distinct paths that end at the target and counting every visited prefix against a 10,000 cap
per target. A `truncated` flag (more than 10 paths found or the cap hit) switches the `detail`
wording to a lower bound (`at least N`) and adds the Failure 9 diagnostic; retained paths are
sorted lexicographically before formatting.

**Cycle enumeration:** Johnson's algorithm over the simple directed graph (nodes =
`installationKey`), bounded at 200 cycles per graph; nodes and each node's neighbor list are
sorted ascending by `installationKey` before the search, and cycles are explored in that fixed
order, so which 200 cycles are reported before the cap is deterministic. Report each simple
cycle once (canonicalize by rotating to the lexicographically smallest member so A→B→A and
B→A→B are the same cycle). On the cap, emit an `info` diagnostic and stop. Each cycle is
attached to every member installation.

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
- `dependencyResolvesOnlyWithinSourceFork` (R3, Failure 8)
- `transitiveDependencyOnTarget` (R4)
- `transitiveDependencyNamesFullPath` (R4)
- `transitiveDependencyPathsBoundedAndDeterministic` (R4, Failure 9)
- `directDeliveryEdgeSurvivesPrefixCap` (R4)
- `moreThanTenDirectSourcesCappedAndDisclosed` (R4)
- `customRootsAreIsolatedForDependencyResolution` (R3, Failure 8)
- `unresolvedPackIsNotAFinding` (R5)
- `malformedDependencyIdYieldsDiagnostic` (Failure 2)
- `cycleDetectedOncePerMemberAndTerminates` (R6, Failure 3–4)
- `cycleCapYieldsInfoDiagnostic` (R6)
- `cycleEnumerationFollowsSortedNodeAndNeighborOrder` (R6)
- `emptyInputYieldsEmptyGraph` (R7)
- `findingsSortedDeterministically` (R9)
- High-risk mutants to kill (existing list, plus cycle cap off-by-one and edge resolution
  ignoring `rootPath` scope): activation subsumption check dropped (emits both `ACTIVATION_BROAD` and
  `ACTIVATION_STARTUP` for `activationEvents: ['*']`, R2); version regex missing the `$` anchor
  (would match `0.0.1-beta`); cycle walk lacking a visited set (would loop); unresolved-pack
  mistakenly emitting `MISSING_DEPENDENCY` (R5); `TRANSITIVE_DEPENDENCY` naming only the direct
  parent instead of the full path (R4); delivery-path walk without the work cap or reporting
  an exact count after truncation (R4, Failure 9); direct-edge seeding dropped so a direct
  delivery edge is lost when the prefix cap hits (R4); retaining more than 10 direct paths or
  silently dropping direct sources beyond 10 without disclosure (R4); unsorted node/neighbor
  iteration before the cycle cap so which cycles survive the cap changes (R6).

## Constraints
- Dependencies: `01-project-scaffold.md`, `02-extension-inventory.md`.
- Backward compatibility: `analyzeManifest`, `buildDependencyGraph`, and `analyzeGraph` are
  consumed by 06; additive changes only after 06 merges.
- Oracle Contract: manifest/graph rules are exercised through the set-level fixture oracle
  (`fixtures/corpus/` + `fixtures/expected/`), defined in `docs/specs/README.md`.

## Context
- Socket, "72 Malicious Open VSX Extensions Linked to GlassWorm … Using Transitive Dependencies"
  (2026-03) — `extensionPack` / `extensionDependencies` as delivery vectors.
- Manifold Security, "Open VSX evil twin extensions" (2026) — republished real names at `0.0.1`.
- VS Code extension manifest reference — `activationEvents`, `extensionDependencies`,
  `extensionPack`, `engines`.
