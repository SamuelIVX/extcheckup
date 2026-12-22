# Spec: Report Rendering, Webview UI, and Export

## Objective
Present the `ScanReport` to the user as a readable, accessible, CSP-locked webview — and as
Markdown/JSON files on disk — while treating every string in that report as **attacker-controlled
untrusted input**. Extension names, descriptions, evidence snippets, and paths all originate from
extensions the tool is auditing; they must render as inert text, never as markup or script. This
phase also wires the two report commands (`extCheckup.showReport`, `extCheckup.exportReport`).

## Scope
- Package: `extcheckup` / `src/report/`, `src/webview/`, `src/commands.ts`
- Modifies (creates): `src/report/escape.ts`, `src/report/html.ts`, `src/report/markdown.ts`,
  `src/report/json.ts`, `src/report/index.ts`, `src/webview/panel.ts`, and the bodies of
  `showReportHandler` / `exportReportHandler` in `src/commands.ts`.
- Off-limits: `src/types.ts`, `src/config.ts` (`01`); discovery (`02`); analysis (`03`, `04`);
  threat intel (`05`); scoring and `runScan` (`06`). This spec renders a report; it does not
  produce, rescore, or mutate one.

## Non-Goals
- Editing findings or suppressing them from the UI (a future feature; not v1).
- Remote assets, web fonts, analytics, or telemetry in the webview.
- A hosted dashboard or sharing service.
- Rich charts. A sorted list with severity labels and expandable findings is the v1 UI.

## Invariants
- **Untrusted by default.** Every dynamic value is HTML-escaped at render time; no exception.
- **No script from data.** The webview loads only a nonce'd local script; report data is never
  interpolated into executable context.
- **Links are https-only.** A URL from the report or a message is opened externally only after
  `new URL(url).protocol === 'https:'`.
- **Honest wording.** The UI never presents "not listed" or "unknown" as "safe".

## Requirements
1. WHEN `renderReportHtml(report, options)` runs, THE SYSTEM SHALL return a complete HTML document
   whose `<meta http-equiv="Content-Security-Policy">` sets `default-src 'none'`,
   `style-src ${cspSource} 'nonce-${nonce}'`, `script-src 'nonce-${nonce}'`, and
   `img-src ${cspSource} data:` — and nothing else. The `<style>` element SHALL carry the same
   nonce (inline styles are blocked without it).
2. WHEN rendering any dynamic string (extension `displayName`, `description`, `publisher`,
   `name`, `version`, finding evidence, reason text, path, diagnostic message, reference URL
   text), THE SYSTEM SHALL escape `&`, `<`, `>`, `"`, `'` before interpolation.
3. WHEN embedding report data for the webview script, THE SYSTEM SHALL encode it as JSON with
   `<` replaced by `\u003c`, `>` by `\u003e`, and `&` by `\u0026`; the script SHALL never assign
   raw data to `innerHTML`.
4. WHEN the user activates a reference link, THE SYSTEM SHALL validate the URL parses with
   `protocol === 'https:'` before calling `vscode.env.openExternal`; any other scheme SHALL be
   rejected and logged as a diagnostic.
5. WHEN `showReportHandler` runs and no report is stored in `context.workspaceState` under
   `extCheckup.lastReport`, THE SYSTEM SHALL show an information message directing the user to run
   `ExtCheckup: Scan Extensions` and SHALL NOT open a panel.
6. WHEN `showReportHandler` runs with a stored report, THE SYSTEM SHALL create the panel or
   reveal and update the existing one (one panel instance only), with the same CSP and nonce.
7. WHEN `exportReportHandler` runs, THE SYSTEM SHALL prompt for a format (Markdown / JSON), resolve
   the output directory as `config.exportDirectory` or `os.homedir()` when it is the empty
   sentinel (01's default), write UTF-8 there as `extcheckup-report-<YYYYMMDD-HHmmss>.<ext>`,
   create the directory if needed, and show a notification with the path and an "Open" action.
8. WHEN exporting Markdown, THE SYSTEM SHALL include the disclaimer, scan metadata (`generatedAt`,
   `toolVersion`, roots), summary counts, each extension's score/severity/reasons/findings, and
   diagnostics; **every** untrusted value — in headings, bullets, and table cells — SHALL pass
   through `escapeMarkdown()`, which SHALL first encode control characters visibly and
   reversibly — CR → `\r`, LF → `\n`, TAB → `\t`, other C0 controls, DEL, U+0085, U+2028, U+2029
   → `\uXXXX` (literal backslash-u-hex) — so no raw newline or control character survives (a
   value cannot break out of a heading, table row, or list item) while distinct inputs stay
   distinguishable (`/tmp/ext\nstore` and `/tmp/ext store` export differently); it SHALL then
   backslash-escape `\` first, replace `&` with `&amp;` (so `/tmp/a&amp;b` renders as the
   literal path and stays distinguishable from `/tmp/a&b`), and backslash-escape the
   Markdown/HTML metacharacters `` ` ``, `*`, `_`, `{`, `}`, `[`, `]`, `(`, `)`, `#`, `+`, `-`,
   `.`, `!`, `<`, `>`, `|` so a value like `![x](https://host/pixel)` cannot become an image or
   link. JSON export keeps the raw strings.
9. WHEN exporting JSON, THE SYSTEM SHALL emit `JSON.stringify(report, null, 2)` — the complete
   `ScanReport` with no field dropped.
10. WHEN displaying severity, THE SYSTEM SHALL show a text label (`critical`, `high`, `medium`,
    `low`, `info`) in addition to any color, so meaning never depends on color alone.
11. WHEN `report.extensions` is empty, THE SYSTEM SHALL distinguish the two cases using
    `report.discovered`: when `discovered === 0`, render "No extensions were found in the scanned
    roots."; when `discovered > 0`, render "No extensions met the severity threshold
    (`extCheckup.severityThreshold`); N extension(s) were discovered." and SHALL NOT claim nothing
    was found.
12. WHEN an extension's threat-intel verdict is `unknown`, THE SYSTEM SHALL render it as
    "Unknown — feed unavailable", and SHALL NOT render it as "clean" or "safe".
13. WHEN rendering the webview, THE SYSTEM SHALL use no inline event handlers (`onclick`),
    no `eval`/`new Function`, and no remote resources; only the nonce'd local script.
14. WHEN rendering the webview, THE SYSTEM SHALL use semantic landmarks and headings, real
    `<button>` controls, visible focus, keyboard-operable filters, and an `aria-live` region for
    the filtered-result count.
15. WHEN rendering HTML or Markdown, THE SYSTEM SHALL include a **"What ExtCheckup did"** activity
    section from `report.activity`: roots scanned with fork, existence, and extension count from
    `report.roots` (`exists: false` SHALL render as "not found", never omitted), files read /
    skipped and bytes read, files written, threat-intel/metadata requested state, and the
    network-request list. When
    `activity.filesSkippedLowerBound` is true, the skipped count SHALL render as `≥ N` (never a
    bare exact number). When `networkRequests` is empty it SHALL read "No network requests were
    made during this scan." — never omit the section.

## Failure Modes & Edge Cases
1. WHEN a stored report fails to parse or lacks required fields, THE SYSTEM SHALL treat it as
   absent, show a warning, and NOT open the panel.
2. WHEN `displayName` contains `</script><script>alert(1)</script>`, THE SYSTEM SHALL render it
   as visible text with no executable effect (R2, R3).
3. WHEN `description` contains HTML like `<img src=x onerror=alert(1)>`, THE SYSTEM SHALL render
   it as escaped text (R2).
4. WHEN a reference URL is `javascript:alert(1)` or `data:...`, THE SYSTEM SHALL refuse to open
   it (R4).
5. WHEN `exportDirectory` is not writable, THE SYSTEM SHALL show an error notification and SHALL
   NOT leave a partial file (write temp + rename).
6. WHEN the report has many findings, THE SYSTEM SHALL truncate each evidence snippet to 200
   characters and offer per-extension expand/collapse; it SHALL NOT drop findings.
7. WHEN a report is refreshed while the panel is open, THE SYSTEM SHALL replace the content and
   preserve the panel instance (R6).
8. WHEN two extensions share a score/severity, THE SYSTEM SHALL keep the report's order
   (already deterministic from 06).

## Acceptance Criteria
- A snapshot/DOM test renders a report with `<script>` and `<img onerror>` in `displayName` and
  `description` and asserts the raw tags do not appear unescaped in the HTML (R2, Failure 2–3).
- The rendered HTML contains a CSP meta with `default-src 'none'` and a nonce, and no `onclick=`
  or remote `src=`/`href=` (R1, R13).
- A message carrying `javascript:` or `data:` URL is rejected and `openExternal` is never called
  (R4, Failure 4).
- `showReportHandler` with no stored report shows an info message and opens nothing (R5).
- `showReportHandler` twice reuses one panel (R6).
- `exportReportHandler` writes a Markdown and a JSON file whose contents round-trip to the
  report; JSON parses to a deep-equal `ScanReport` (R7–R9).
- Severity labels are present as text in the HTML (R10).
- Empty report shows the empty state (R11).
- `THREAT_INTEL_UNKNOWN` renders as "Unknown — feed unavailable" and never as "safe"/"clean"
  (R12).
- Keyboard/focus/ARIA checks pass on the rendered markup (R14).
- With the default empty `exportDirectory`, export writes under the mocked home directory and
  never attempts to create an empty path (R7).
- Markdown export renders a root named `/tmp/a&amp;b` as the literal path `/tmp/a&amp;b`
  (distinct from `/tmp/a&b`), and renders a missing root as "not found" with its count (R8,
  R15).

## Design
```ts
// src/report/index.ts
export interface HtmlRenderOptions {
  readonly nonce: string;
  readonly cspSource: string;
}
export function renderReportHtml(report: ScanReport, options: HtmlRenderOptions): string;
export function renderReportMarkdown(report: ScanReport): string;
export function renderReportJson(report: ScanReport): string;

// src/report/escape.ts
export function escapeHtml(value: string): string;
export function escapeMarkdown(value: string): string;   // encodes control chars visibly (\r \n \t \uXXXX), then escapes \, replaces & with &amp;, and escapes ` * _ { } [ ] ( ) # + - . ! < > |
export function safeJsonForScript(value: unknown): string; // escapes <, >, &

// src/webview/panel.ts
export function showReportPanel(context: vscode.ExtensionContext, report: ScanReport): void;
```

**Rendering approach.** The report HTML is rendered server-side in TypeScript with `escapeHtml`
applied to every dynamic value; the Markdown export applies `escapeMarkdown` to every dynamic
value (headings, bullets, tables alike). The webview script is a small static, nonce'd script that only:
(1) toggles per-extension details via `aria-expanded`, (2) filters rows by severity button and a
text input, (3) updates an `aria-live` count, and (4) posts `{ type: 'openExternal', url }` /
`{ type: 'export' }` messages back to the extension. It never receives raw report data to
interpolate — only `data-*` attributes that are read as strings.

**CSP meta:**
`default-src 'none'; style-src ${cspSource} 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src ${cspSource} data:;`
with a fresh random nonce per render, applied to both the `<style nonce="…">` and
`<script nonce="…">` elements. Styles use VS Code theme variables
(`var(--vscode-foreground)`, `var(--vscode-editor-background)`, `var(--vscode-errorForeground)`,
etc.) so the panel matches light/dark/high-contrast themes; severity is also labeled in text.

**Panel lifecycle.** `showReportPanel` keeps a module-level `WebviewPanel | undefined`; if set and
not disposed it calls `reveal()` and updates `webview.html`, otherwise it creates a panel in the
active column with `enableScripts: true`, `localResourceRoots: []` (no local resources needed),
and a disposal handler. On `onDidReceiveMessage`, it handles `openExternal` (https-only) and
`export` (invokes the export flow).

**Commands (`src/commands.ts` bodies).**
- `showReportHandler`: read `context.workspaceState.get<ScanReport>('extCheckup.lastReport')`,
  validate minimal shape, call `showReportPanel`.
- `exportReportHandler`: QuickPick `['Markdown', 'JSON']`; output directory
  `config.exportDirectory || os.homedir()` (created if missing); atomic write (`.tmp` then
  `rename`); notification with `Open` → `vscode.window.showTextDocument`.
- The scan handler (owned by 06) stores the report via `workspaceState.update('extCheckup.lastReport',
  report)` and then calls `showReportHandler` to display it.

**Markdown export shape:**
```md
# ExtCheckup Report — <generatedAt>
> ExtCheckup flags known-bad signals. It does not certify an extension as safe.
- Tool version: ...
- Roots scanned: ...

## What ExtCheckup did
- Files read: N (M skipped, X bytes)
- Files written: <cache path or "none">
- Network requests: none / <url (purpose, status)>
- Threat intel requested: yes/no

## Summary
| Severity | Count |
...

## Extensions
### <publisher.name>@<version> — <severity> (<score>/100)
- **Reason** (+N): text
...
```

**Wording rules (enforced by test):** the disclaimer sentence is present in HTML and Markdown;
"not listed" / "unknown" / "feed unavailable" never collapse into "safe" or "clean" in UI copy.

## Current State
- Nothing exists beyond 01–06. [verified]
- VS Code webviews support a strict CSP meta and nonce'd scripts/styles. [verified: VS Code
  webview docs — inline `<style>` needs a nonce in `style-src`] `localResourceRoots: []` is
  sufficient because all CSS/JS is inline and carries the per-render nonce.
- `vscode.env.openExternal` accepts `Uri`; scheme validation is ours. [verified: VS Code API]

## Tests
- `escapesScriptAndImgPayloadsInHtml` (R2, Failure 2–3)
- `cspMetaHasDefaultSrcNoneAndNonce` (R1, R13)
- `noInlineHandlersOrRemoteResources` (R13)
- `rejectsNonHttpsReferenceUrl` (R4, Failure 4)
- `showReportWithoutStoredReportShowsInfo` (R5)
- `showReportReusesSinglePanel` (R6, Failure 7)
- `exportWritesMarkdownAndJson` (R7–R9)
- `jsonExportDeepEqualsReport` (R9)
- `severityRenderedAsTextLabel` (R10)
- `emptyReportRendersEmptyState` (R11)
- `filteredEmptyReportDoesNotClaimNothingFound` (R11)
- `markdownExportEscapesImageAndLinkSyntax` (R8)
- `markdownExportEncodesControlCharsReversibly` (R8) — a publisher containing `\n\n# injected`
  or `\n| forged | row |` stays on one line with visible `\n` escapes; `/tmp/ext\nstore` and
  `/tmp/ext store` export differently; no raw CR/LF/control character appears in the output
- `activitySectionShowsZeroNetworkByDefault` (R15)
- `activitySectionRendersLowerBoundSkippedCount` (R15)
- `activitySectionListsFeedRequestsWhenEnabled` (R15)
- `styleElementCarriesNonceAndCspAllowsIt` (R1)
- `unknownIntelRenderedAsUnknownNotSafe` (R12)
- `invalidStoredReportTreatedAsAbsent` (Failure 1)
- `exportFailureLeavesNoPartialFile` (Failure 5)
- High-risk mutants to kill: dropping the escape call on one field (R2); accepting `http:` in
  the URL check (R4); rendering `unknown` as `clean` (R12); creating a second panel (R6);
  omitting the disclaimer (Acceptance); JSON export dropping `diagnostics` (R9); dropping the
  Markdown escape on headings or bullets (R8); omitting control-character encoding in
  `escapeMarkdown` (R8); flattening control chars to a space instead of encoding them (R8);
  not escaping `&` to `&amp;` so `/tmp/a&amp;b` collapses to `/tmp/a&b` (R8); writing to the
  literal empty export path instead of the home directory (R7); omitting missing roots from the
  activity section (R15);
  omitting the style nonce (R1); conflating filtered-empty with discovered-empty (R11).

## Constraints
- Dependencies: `01` (types, command stubs, config), `06` (`ScanReport` producer). Consumes
  `02`–`05` only through the report.
- Backward compatibility: `renderReportHtml/Markdown/Json` signatures are the seam in the
  `docs/specs/README.md` registry; 08 runs them against the release checklist.
- Oracle Contract: HTML/Markdown/JSON snapshots for the fixture corpus live under
  `fixtures/expected/`; the HTML snapshot asserts escaped payloads, not pixel output.
- Security: implements THREAT-MODEL TM-02 (webview script injection) and TM-11 (untrusted
  manifest links/URLs); export escaping and evidence redaction (04 R9) cover the
  report-injection surface; all URL opening is https-only.

## Context
- VS Code Webview API — CSP, nonce, `postMessage`, `localResourceRoots`.
- Web design ruleset — semantic tokens, WCAG 2.2 AA contrast, keyboard reachability, and
  `prefers-reduced-motion` expectations applied to the webview where VS Code theme variables
  allow.
