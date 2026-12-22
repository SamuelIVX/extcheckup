# Spec: Static Code Scan of Extension Bundles

## Objective
Read each extension's bundled JavaScript and flag the capabilities and obfuscation patterns that
real extension malware uses — `child_process`, `eval`, runtime decryption, base64 blobs,
sensitive-path reads, invisible Unicode, hardcoded IPs — **without ever executing a byte of the
scanned code**. This is the phase that turns "a manifest looks odd" into "this bundle does X".
It parses with a real JS parser (acorn) and falls back to text heuristics for bundles the parser
cannot read (minified/obfuscated code is exactly where a fallback matters).

## Scope
- Package: `extcheckup` / `src/analysis/`
- Modifies (creates): `src/analysis/scanner.ts`, `src/analysis/rules-code.ts`,
  `src/analysis/unicode.ts`, `src/analysis/evidence.ts`, `src/analysis/ast-walk.ts`
- Off-limits: `src/types.ts`, `src/config.ts` (`01`); `src/inventory/` (`02`);
  `src/analysis/manifest.ts`, `src/analysis/graph.ts`, `src/analysis/rules-manifest.ts`
  (`03`); `src/threat/` (`05`); `src/scoring/` (`06`); `src/report/` (`07`). This spec reads
  files and returns findings; it does not score, render, or call the network.

## Non-Goals
- Scoring, severity aggregation, or report rendering (`06`, `07`).
- Threat-intel lookups (`05`).
- Detecting native binaries or inspecting `.wasm` bytecode semantics. A shipped `.wasm` file is
  not by itself a finding; `WebAssembly.instantiate` in JS is (`WASM_INSTANTIATE`).
- Proving an extension is safe. This phase flags; it does not certify (see README honest note).

## Invariants
- **Never execute.** The scanner only calls `fs.readFile` and pure string/AST operations. It
  never `require`s/`import`s, `eval`s, `new Function`s, or spawns a process on scanned files.
- **Read-only.** No writes anywhere under the scanned extension.
- **Contained.** Every file read has a `realpath` under the extension's `realpath`.
- **Bounded.** File-size, file-count, byte-total, and wall-clock caps are enforced before work
  can run away; hitting a cap yields partial findings plus a diagnostic, never a hang.
- **Deterministic.** Same extension + same options → same findings, in the same order.
- **No secret leakage.** Evidence snippets are sanitized and truncated before they leave this
  module.

## Requirements
1. WHEN `scanExtension(ext, options)` runs, THE SYSTEM SHALL enumerate `.js`, `.mjs`, and
   `.cjs` files under `ext.installDir` (including `node_modules`), sorted lexicographically,
   and SHALL honor the caps in `ScanOptions`.
2. WHEN a file is larger than `maxFileBytes`, THE SYSTEM SHALL skip it, increment `filesSkipped`,
   set `truncated: true`, record a `warn` diagnostic naming the path, and continue.
3. WHEN `ext.mainEntry` is non-null, THE SYSTEM SHALL include it first as a candidate, counting
   toward `maxFilesPerExtension` (a JS `mainEntry` already in the enumerated set is the same
   candidate, not a duplicate). WHEN selection reaches `maxFilesPerExtension`, THE SYSTEM SHALL
   stop walking immediately (it SHALL NOT continue enumerating solely to count remaining
   candidates), keep the mainEntry plus the lexicographically first remaining candidates up to
   the cap, add any further entries observed but not collected to `filesSkipped`, set
   `filesSkippedLowerBound: true`, set `truncated: true`, record a `warn` diagnostic naming the
   cap, and then **scan the collected candidates** before returning (a collected candidate is
   never dropped unscanned because of the count cap; it may still be skipped for bytes, time,
   or unreadability under the normal skip rules, with `mainEntry` skipped only for those
   reasons and any such skip reported in stats/diagnostics). WHEN reading would exceed
   `maxTotalBytesPerExtension`, THE SYSTEM SHALL stop reading at the cap, add the exact number
   of candidates left unscanned (the candidate list is already complete) to `filesSkipped`, set
   `truncated: true`, record a `warn` diagnostic, and return the findings gathered so far.
   Skips observed directly (oversize file, escaping symlink, unreadable entry) SHALL be counted
   exactly and SHALL NOT set `filesSkippedLowerBound`.
4. WHEN the elapsed time exceeds `timeoutMs`, THE SYSTEM SHALL stop at the next deadline check
   (before each file, and every 1,000 AST nodes during traversal), set `timedOut: true`, record
   a `warn` diagnostic, and return partial findings. A single synchronous acorn parse cannot be
   interrupted mid-call, so the hard bound is enforced by the runner in `08`: the extension's
   worker is terminated at `timeoutMs` + 2 s grace and the findings and diagnostics streamed
   through `ScanOptions.onPartial` (called after each file) are kept for that extension — the
   soft check makes overruns rare and the hard kill makes them bounded without losing the rest
   of the scan.
5. WHEN a candidate file's `realpath` is not under `ext.installDir`'s `realpath`, THE SYSTEM
   SHALL skip it with a `warn` diagnostic (symlink containment; TM-10).
6. WHEN a JS file parses with acorn, THE SYSTEM SHALL run the AST rules; WHEN parsing fails,
   THE SYSTEM SHALL run the text-fallback rules and record an `info` diagnostic (not a finding).
7. WHEN a rule matches in more than one file, THE SYSTEM SHALL emit that `FindingCode` **once per
   extension**, with `file`/`line` of the first occurrence and the match count in `detail`.
8. WHEN scanning completes, THE SYSTEM SHALL detect each code with the severity in the rules
   table (Design) and SHALL sort findings by severity desc, then code asc.
9. WHEN producing evidence, THE SYSTEM SHALL truncate to ≤ 120 characters, strip control
   characters, and redact secrets **before** attaching it, and neither `evidence` nor `detail`
   SHALL embed raw string/template/regex literal contents from the scanned code:
   (a) AST-derived evidence SHALL replace every string, template, and regex literal with `…`
   (e.g. `eval("…")`), so arbitrary literal-embedded credentials (such as a short base64
   `Basic <token>` argument) can never appear; the finding still names the rule, file, line,
   and match count;
   (b) for text-fallback evidence, render the matched construct **structurally** too: the
   fallback matcher replaces the contents of every string/template literal it reports with `…`
   (e.g. `eval("…")`) before evidence is built, so arbitrary literal contents (such as
   `eval("rosebud7")` or a short credential) never reach `evidence` or `detail`; it additionally
   redacts known credential prefixes regardless of length (`sk_live_`, `sk_test_`, `rk_`,
   `ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`, `glpat-`, `xox[baprs]-`, `AKIA`, `AIza`,
   `npm_`, `eyJ`), a `Basic <base64>` token, and any high-entropy run ≥ 20 chars → `[redacted]`;
   when a fallback excerpt cannot be rendered structurally, it SHALL be omitted entirely;
   (c) when the line matches a credential-assignment pattern
   (`password|secret|token|api[_-]?key|authorization` followed by `:`/`=`/quote) or was matched
   by `READS_SENSITIVE_PATH`/`CRYPTO_DECRYPT`, the raw excerpt SHALL be omitted entirely and
   replaced by `[redacted: sensitive line]`.
10. WHEN the extension contains no scannable files (no `.js`/`.mjs`/`.cjs` files and no
    non-JS `mainEntry` to scan as text), THE SYSTEM SHALL return empty findings and
    `filesRead: 0` without error.
11. WHEN scanning, THE SYSTEM SHALL NOT invoke `require`, `import`, `eval`, `new Function`,
    or any `child_process` method on scanned content.
12. WHEN the same extension is scanned twice with the same options and neither scan hits the
    time budget (`timedOut: false`), THE SYSTEM SHALL return identical findings and stats. A
    timed-out scan returns the partial findings reached before the deadline, so its findings
    and stats are not guaranteed identical across runs (scoring of any fixed finding set stays
    deterministic per 06).
13. WHEN scanning decoded text, THE SYSTEM SHALL emit `INVISIBLE_UNICODE` (high) when any of:
    tag characters `U+E0000–U+E007F` are present; a run of ≥ 4 variation selectors
    (`U+FE00–U+FE0F` or `U+E0100–U+E01EF`) occurs; or zero-width characters (`U+200B`, `U+200C`,
    `U+2060`, `U+FEFF`, and `U+200D` outside emoji ZWJ sequences) total ≥ 3 in the file. The
    finding SHALL report the codepoint ranges and counts, not the raw characters.

## Failure Modes & Edge Cases
1. WHEN a JS file contains invalid UTF-8, THE SYSTEM SHALL decode with replacement characters
   and continue (invisible-Unicode detection still runs on the decoded text).
2. WHEN a file is empty or whitespace-only, THE SYSTEM SHALL skip analysis for it silently;
   it still counts in `filesRead`/`bytesRead` because it was read and decoded.
3. WHEN a minified bundle is too large to parse quickly, THE SYSTEM SHALL fall back to text
   rules and still enforce the wall-clock budget.
4. WHEN a regex rule would backtrack catastrophically, THE SYSTEM SHALL not contain one: every
   rule regex uses linear-time patterns (no nested quantifiers). Enforced by review and a
   ReDoS-style fixture test.
5. WHEN an AST node is a dynamic `require(expr)` where `expr` is a string literal (e.g.
   `require('fs')`), THE SYSTEM SHALL treat it as static and NOT emit `DYNAMIC_REQUIRE`; only
   non-literal expressions emit it.
6. WHEN an IPv4 literal is loopback/private (`127.0.0.1`, `10.x`, `192.168.x`, `172.16–31.x`,
   `0.0.0.0`), THE SYSTEM SHALL NOT emit `HARDCODED_IP`.
7. WHEN a file contains a single emoji variation selector (e.g. `❤️`) or an emoji ZWJ sequence
   (e.g. `👨‍👩‍👧`, which contains multiple `U+200D`), THE SYSTEM SHALL NOT emit `INVISIBLE_UNICODE`;
   it SHALL emit only for the patterns in R13.
8. WHEN `ext.mainEntry` is non-null, THE SYSTEM SHALL include it in the enumerated set even if
   its extension is unusual (e.g. `.ts` compiled path), give it selection priority under
   `maxFilesPerExtension` (R3), and SHALL scan it as text if not JS.
9. WHEN a directory entry is unreadable (`EACCES`), THE SYSTEM SHALL record a `warn` diagnostic
   and continue.

## Acceptance Criteria
- A fixture per rule produces the expected `(code, severity)` with the right first `file` (R8).
- A fixture with the same signal in three files yields one finding with count 3 (R7).
- A clean fixture (plain theme-like JS with no dangerous calls) yields no findings above `info`
  (R8, R12).
- An unparseable obfuscated fixture still yields `EVAL`/`BASE64_BLOB`/`INVISIBLE_UNICODE` via
  fallback (R6).
- A file over `maxFileBytes`, a tree over `maxFilesPerExtension`, and a slow fixture each set
  the matching stat/diagnostic and still terminate; the oversize file increments `filesSkipped`
  exactly; the file-count cap stops enumeration, counts only observed candidates, and sets
  `filesSkippedLowerBound: true` (R2–R4).
- A file with no JS and no `mainEntry` yields `filesRead: 0`; a non-JS `mainEntry` is
  scanned as text (R10, Failure 8).
- With `maxFilesPerExtension: 1`, the single collected candidate is still scanned and its
  finding is reported (R3).
- A whitespace-only file increments `filesRead`/`bytesRead` and produces no findings (Failure 2).
- A symlinked file outside the root is skipped (R5).
- A spy on `child_process`, `eval`, and `new Function` is never called during a scan (R11).
- Two completed (non-timed-out) runs return deep-equal findings and stats (R12); timed-out
  partial results are explicitly exempt from deep-equality.
- Evidence longer than 120 chars is truncated and a 500-char base64 literal appears as
  `[redacted]` (R9).
- A short `sk_live_` key and a credential-assignment line never appear in evidence; the latter
  becomes `[redacted: sensitive line]` (R9). AST-derived evidence for `eval("Basic
  dXNlcjpwYXNz")` renders as `eval("…")` with no literal contents (R9); text-fallback evidence
  for the unparseable line `eval("rosebud7"); @` renders structurally as `eval("…")` — the
  literal never appears (R9).
- A single emoji variation selector and a family emoji ZWJ sequence do not emit
  `INVISIBLE_UNICODE` (Failure 7, R13).
- An AST walk on a large synthetic file stops at the deadline check with `timedOut: true` (R4).

## Design
```ts
// src/analysis/scanner.ts
export interface ScanOptions {
  readonly maxFileBytes: number;
  readonly maxFilesPerExtension: number;
  readonly maxTotalBytesPerExtension: number;
  readonly timeoutMs: number;
  readonly concurrency: number;
  /** Optional progress snapshot after each file; the runner in 08 uses it to keep
   *  partial findings if the worker must be terminated on the hard timeout. */
  readonly onPartial?: (snapshot: {
    readonly findings: readonly Finding[];
    readonly diagnostics: readonly ScanDiagnostic[];
    readonly stats: ScanStats;
  }) => void;
}
export interface ScanStats {
  readonly filesRead: number;     // files opened and decoded (incl. whitespace-only, read but not analyzed)
  readonly filesSkipped: number;  // exact for observed skips; lower bound if filesSkippedLowerBound
  readonly filesSkippedLowerBound: boolean; // true when enumeration stopped at maxFilesPerExtension
  readonly bytesRead: number;     // decoded bytes of filesRead
  readonly truncated: boolean;
  readonly timedOut: boolean;
}
export interface ScanResult {
  readonly findings: readonly Finding[];
  readonly diagnostics: readonly ScanDiagnostic[];
  readonly stats: ScanStats;
}
export function scanExtension(
  ext: InstalledExtension,
  options: ScanOptions,
): Promise<ScanResult>;
```

**Rules table** (code → severity → detection):

| Code | Sev | AST / text detection |
|---|---|---|
| `CHILD_PROCESS` | high | call to `child_process.{exec,execSync,spawn,spawnSync,execFile,fork}` or a call through a `child_process` import/require binding |
| `WASM_INSTANTIATE` | high | `WebAssembly.{instantiate,instantiateStreaming,compile,compileStreaming}` |
| `CRYPTO_DECRYPT` | high | `crypto.createDecipheriv`, `crypto.createDecipher`, `crypto.subtle.decrypt` |
| `READS_SENSITIVE_PATH` | high | string literal containing `.ssh`, `.aws`, `.npmrc`, `.netrc`, `.git-credentials`, `keychain`, `id_rsa`, `authorized_keys`, `Login Data`, `Cookies`, `.docker/config.json`, `.kube/config`, `wallet` (case-insensitive) |
| `INVISIBLE_UNICODE` | high | see R13 / `unicode.ts` |
| `EVAL` | medium | call to `eval(...)` |
| `NEW_FUNCTION` | medium | `new Function(...)` or `Function(...)` |
| `DYNAMIC_REQUIRE` | medium | `require(expr)` / `import(expr)` where `expr` is not a string literal |
| `NETWORK_REQUEST` | medium | `fetch(...)`, `http(s).request`, `http(s).get`, `net.connect`, `tls.connect`, `WebSocket`, `dgram` |
| `HARDCODED_IP` | medium | string literal that is a public IPv4 or an `http(s)://<ip>` URL (R6) |
| `BASE64_BLOB` | low | string literal ≥ 512 chars matching the base64 alphabet, or `Buffer.from(<large literal>, 'base64')` |
| `FS_WRITE` | low | `fs.{writeFile,writeFileSync,appendFile,createWriteStream,rm,unlink,rename,copyFile,chmod,mkdir,rmdir}` |

**Invisible Unicode (`src/analysis/unicode.ts`, R13):** flag when any of:
- tag characters `U+E0000–U+E007F` are present (always malicious in source);
- a run of ≥ 4 variation selectors (`U+FE00–U+FE0F` or `U+E0100–U+E01EF`) occurs;
- zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+2060`, `U+FEFF`) total ≥ 3 in the
  file — except `U+200D` occurrences that are emoji ZWJ joiners (preceded by an emoji-capable
  codepoint per `\p{Extended_Pictographic}`/`\p{Emoji_Presentation}` and followed by `U+FE0F`
  or another emoji-capable codepoint), which are not counted.
A single emoji variation selector is exempt (Failure 7). The finding reports the codepoint
ranges found and their count, not the raw characters.

**AST walk (`src/analysis/ast-walk.ts`):** a small recursive visitor over the acorn AST tracking
import/require bindings so `const cp = require('child_process'); cp.exec(...)` is caught, not
just the inline form. Uses acorn's `walk`-equivalent written locally (no extra dependency).

**Evidence (`src/analysis/evidence.ts`):** `sanitizeEvidence(raw: string): string` — (1) if the
line matches a credential-assignment pattern or comes from a sensitive-path/crypto rule, return
`[redacted: sensitive line]` (no raw excerpt); (2) replace known credential prefixes
(`sk_live_…`, `ghp_…`, `AKIA…`, `eyJ…`, etc.), `Basic <base64>` tokens, and high-entropy runs
≥ 20 chars (`/[A-Za-z0-9+/_-]{20,}={0,2}/g`, `/[0-9a-f]{20,}/gi`) with `[redacted]`; (3) strip
C0 control characters, collapse whitespace, truncate to 120 chars with `…`. Both evidence
paths are rendered **structurally** so literal contents never reach `sanitizeEvidence` or
`detail`: the AST walker emits the matched call/identifier with every string, template, and
regex literal replaced by `…` (e.g. `eval("…")`), and the text-fallback matcher emits the
matched construct with every string/template literal's contents replaced by `…` before
evidence is built (a fallback excerpt that cannot be rendered structurally is omitted). Marked
`SECURITY:` and tested against a short-key fixture, a `Basic` credential literal, and the
unparseable `eval("rosebud7"); @` line.

**Concurrency + budget:** a tiny limiter (≤ `options.concurrency` in flight) with a monotonic
deadline checked between files, before each parse, and every 1,000 AST nodes inside the walk
(the walk throws an internal `DeadlineExceeded`, caught at the file loop to return partial
results). The hard bound for a single uninterruptible parse is the worker termination in `08`.

## Current State
- Nothing exists beyond 01–03. [verified]
- acorn parses modern JS including minified bundles and ES modules. [assumed] Falsified if a
  fixture uses syntax acorn rejects; the text fallback is the safety net.
- GlassWorm's loader decrypted an AES-256-CBC blob and `eval`ed it; MaliciousCorgi base64-encoded
  every opened file; IoliteLabs hid code in a tampered `pako` dependency. [verified: public
  reporting, 2025–2026] Each maps to a rule above (`CRYPTO_DECRYPT`/`EVAL`/`BASE64_BLOB`,
  `NETWORK_REQUEST`/`READS_SENSITIVE_PATH`, and scanning `node_modules` at all).
- The Unicode ranges for variation selectors, tag characters, and zero-width characters are
  standard Unicode blocks. [verified: Unicode standard]

## Tests
- `childProcessDetectedViaRequireBinding` (R8)
- `wasmInstantiateDetected` (R8)
- `cryptoDecryptDetected` (R8)
- `sensitivePathReadDetected` (R8)
- `invisibleUnicodeTagCharsFlagged` (R8, R13)
- `variationSelectorRunFlagged` (R13)
- `singleEmojiVariationSelectorNotFlagged` (Failure 7)
- `emojiZwjSequenceNotFlagged` (R13, Failure 7)
- `zeroWidthRunFlagged` (R13)
- `evalAndNewFunctionDetected` (R8)
- `dynamicRequireFlaggedButStaticRequireIsNot` (R8, Failure 5)
- `networkRequestAndHardcodedIpDetected` (R8)
- `privateAndLoopbackIpNotFlagged` (Failure 6)
- `base64BlobDetected` (R8)
- `fsWriteDetected` (R8)
- `findingAggregatedOncePerExtension` (R7)
- `unparseableBundleFallsBackToTextRules` (R6)
- `oversizedFileSkippedAndMarkedTruncated` (R2)
- `fileCountCapTruncatesWithDiagnostic` (R3)
- `fileCountCapStopsEnumeratingAndMarksLowerBound` (R3)
- `totalBytesCapCountsExactSkipped` (R3)
- `partialSnapshotIncludesDiagnostics` (R4, 08)
- `timeoutReturnsPartialWithTimedOut` (R4)
- `symlinkOutsideRootSkipped` (R5)
- `cleanFixtureYieldsNoHighFindings` (R8)
- `scannerNeverExecutesScannedCode` (R11, TM-09)
- `evidenceTruncatedAndBase64Redacted` (R9, TM-06)
- `evalLiteralContentsNeverInEvidence` (R9, TM-06)
- `textFallbackLiteralContentsNeverInEvidence` (R9: unparseable `eval("rosebud7"); @`)
- `fileCountCapScansCollectedCandidates` (R3: `maxFilesPerExtension: 1`)
- `mainEntryPriorityUnderFileCap` (R3, Failure 8: `maxFilesPerExtension: 1`, `a.js` + `z.ts`)
- `deterministicAcrossRuns` (R12)
- High-risk mutants to kill (plus: sanitizer dropping the prefix check for short keys, and the
  deadline check moved outside the AST walk): containment check using `includes(root)` instead of prefix +
  separator; `>=` vs `>` on `maxFileBytes`; dropping the `visited` set in the AST walker (infinite
  recursion on cyclic AST nodes); `evidence` truncation at 120 vs 121; variation-selector run
  threshold `>= 4` vs `>= 3`; ZWJ exemption disabled (flags family emoji); AST evidence keeping
  literal text instead of `…` (R9); text-fallback evidence keeping literal text instead of `…`
  (R9); returning after the count cap without scanning collected candidates (R3); dropping a
  non-JS `mainEntry` when the count cap is reached (R3, Failure 8).

## Constraints
- Dependencies: `01-project-scaffold.md`, `02-extension-inventory.md`.
- New dependency: `acorn` (small, zero-dependency parser). Justified in the PR body per AGENTS.md
  §7; alternative was regex-only, rejected because regex misreads minified code and misses
  aliased bindings.
- Backward compatibility: `scanExtension`, `ScanOptions`, `ScanResult` are consumed by 06;
  additive changes only after 06 merges.
- Oracle Contract: this phase is the primary candidate under the fixture oracle in
  `docs/specs/README.md`; `fixtures/expected/*.json` is the ground truth, never generated from
  scanner output.

## Context
- GlassWorm loader analysis — AES-256-CBC decrypt + `eval`; invisible Unicode variation
  selectors (Koi Security / Socket / Palo Alto, 2025–2026).
- MaliciousCorgi — base64 file exfiltration to remote servers (Koi Security, 2026-01).
- IoliteLabs — payload hidden in a tampered `pako` dependency, 5 obfuscation layers
  (StepSecurity, 2026-03).
- MITRE ATT&CK T1059 (Command and Scripting Interpreter), T1059.007 (JavaScript), T1027
  (Obfuscated Files or Information).
