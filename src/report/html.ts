/**
 * SECURITY: CSP-locked HTML renderer for the ExtCheckup webview report.
 *
 * Every dynamic value is HTML-escaped at render time. Uses a strict per-render
 * nonce on both `<style>` and `<script>`, zero inline event handlers, zero
 * remote assets, and `https:`-only external link buttons.
 */

import { isValidHttpsUrl } from '../threat/http';
import type { ExtensionRisk, ScanReport, Severity } from '../types';
import { escapeHtml, truncateEvidence } from './escape';
import { REPORT_DISCLAIMER } from './markdown';

export interface HtmlRenderOptions {
  readonly nonce: string;
  readonly cspSource: string;
}

const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/**
 * Pure card-filter predicate shared by the inline webview script and unit tests.
 */
export function matchesCardFilter(
  sev: string,
  assess: string,
  hay: string,
  activeSeverity: string,
  activeAssessment: string,
  query: string,
): boolean {
  const matchFilter = activeAssessment
    ? activeAssessment === 'flagged'
      ? assess === 'malicious' || assess === 'suspicious'
      : assess === activeAssessment
    : activeSeverity === 'all' || sev === activeSeverity;
  const matchText = !query || hay.includes(query);
  return matchFilter && matchText;
}

function renderActivity(report: ScanReport): string {
  const skipped = report.activity.filesSkippedLowerBound
    ? `≥ ${report.activity.filesSkipped}`
    : String(report.activity.filesSkipped);

  const rootsHtml =
    report.roots.length === 0
      ? '<li>No roots probed.</li>'
      : report.roots
          .map((root) => {
            const state = root.exists ? `${root.extensionCount} extension(s)` : 'not found';
            return `<li><strong>${escapeHtml(root.fork)}</strong>: <code>${escapeHtml(root.path)}</code> (${escapeHtml(state)})</li>`;
          })
          .join('');

  const filesWrittenHtml =
    report.activity.filesWritten.length === 0
      ? 'none'
      : report.activity.filesWritten.map((p) => `<code>${escapeHtml(p)}</code>`).join(', ');

  const networkHtml =
    report.activity.networkRequests.length === 0
      ? '<p>No network requests were made during this scan.</p>'
      : `<ul>${report.activity.networkRequests
          .map((req) => {
            const status = req.status !== undefined ? String(req.status) : req.ok ? 'ok' : 'failed';
            return `<li><code>${escapeHtml(req.url)}</code> — ${escapeHtml(req.purpose)} (${escapeHtml(status)})</li>`;
          })
          .join('')}</ul>`;

  return `
  <section class="card" aria-labelledby="activity-heading">
    <h2 id="activity-heading">What ExtCheckup did</h2>
    <dl class="activity-grid">
      <dt>Files read</dt><dd>${report.activity.filesRead}</dd>
      <dt>Files skipped</dt><dd>${escapeHtml(skipped)}</dd>
      <dt>Bytes read</dt><dd>${report.activity.bytesRead}</dd>
      <dt>Files written</dt><dd>${filesWrittenHtml}</dd>
      <dt>Threat intel requested</dt><dd>${report.activity.threatIntelRequested ? 'yes' : 'no'}</dd>
      <dt>Metadata requested</dt><dd>${report.activity.metadataRequested ? 'yes' : 'no'}</dd>
    </dl>
    <h3>Roots scanned</h3>
    <ul>${rootsHtml}</ul>
    <h3>Network requests</h3>
    ${networkHtml}
  </section>`;
}

function renderExtensionCard(risk: ExtensionRisk, index: number): string {
  const { extension } = risk;
  const fullId = `${extension.id.publisher}.${extension.id.name}@${extension.id.version}`;
  const detailId = `ext-detail-${index}`;
  const searchKey =
    `${fullId} ${extension.displayName} ${extension.description} ${extension.fork}`.toLowerCase();

  const reasonsHtml =
    risk.reasons.length === 0
      ? '<p class="muted">No risk score contributions.</p>'
      : `<ul>${risk.reasons
          .map((r) => {
            const sign = r.contribution >= 0 ? '+' : '';
            return `<li><strong>${escapeHtml(r.code)}</strong> (${sign}${r.contribution}): ${escapeHtml(r.text)}</li>`;
          })
          .join('')}</ul>`;

  const findingsHtml =
    risk.findings.length === 0
      ? '<p class="muted">No findings.</p>'
      : `<ul class="findings">${risk.findings
          .map((f) => {
            const title =
              f.code === 'THREAT_INTEL_UNKNOWN' ? 'Unknown — feed unavailable' : f.title;
            const ctxBadge =
              f.codeContext === 'dependency'
                ? ' <span class="badge badge-ctx">dep</span>'
                : f.codeContext === 'test-or-script'
                  ? ' <span class="badge badge-ctx">test/script</span>'
                  : '';
            const loc =
              f.file !== undefined
                ? ` <span class="muted">(${escapeHtml(f.file)}${f.line !== undefined ? `:${f.line}` : ''})</span>`
                : '';
            const evidence =
              f.evidence !== undefined
                ? `<div class="evidence"><code>${escapeHtml(truncateEvidence(f.evidence))}</code></div>`
                : '';
            const ref =
              f.reference !== undefined && isValidHttpsUrl(f.reference)
                ? `<div><button type="button" class="link-btn" data-open-url="${escapeHtml(f.reference)}">${escapeHtml(f.reference)}</button></div>`
                : '';
            return `<li><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>${ctxBadge} <strong>${escapeHtml(f.code)}</strong>: ${escapeHtml(title)}${loc}<div class="muted">${escapeHtml(f.detail)}</div>${evidence}${ref}</li>`;
          })
          .join('')}</ul>`;

  const assessmentBadge =
    typeof risk.assessment === 'string' && risk.assessment !== 'low-risk'
      ? `<span class="badge ${risk.assessment === 'malicious' || risk.assessment === 'suspicious' ? 'sev-critical' : 'badge-priv'}">${escapeHtml(risk.assessment.replaceAll('-', ' '))}</span>`
      : '';
  const assessmentNote =
    risk.assessment === 'high-privilege'
      ? '<p class="muted">High-privilege tool — no known-bad, obfuscation, or suspicious provenance-combo signals detected. Elevated capabilities are expected only if you intentionally use this extension.</p>'
      : '';
  const covBadge =
    risk.coverage && risk.coverage.status !== 'complete'
      ? `<span class="badge sev-medium">${escapeHtml(risk.coverage.status)}</span>`
      : '';
  const intelBadge = risk.findings.some((f) => f.code === 'THREAT_INTEL_UNKNOWN')
    ? '<span class="badge sev-info">intel: unknown</span>'
    : '';
  const covReason =
    risk.coverage && risk.coverage.status !== 'complete' && risk.coverage.reason
      ? `<p class="muted">Coverage (${escapeHtml(risk.coverage.status)}): ${escapeHtml(risk.coverage.reason)}</p>`
      : '';

  const assessmentAttr = typeof risk.assessment === 'string' ? risk.assessment : 'low-risk';
  return `
  <article class="ext-card" data-severity="${escapeHtml(risk.severity)}" data-assessment="${escapeHtml(assessmentAttr)}" data-search="${escapeHtml(searchKey)}">
    <div class="ext-header">
      <div>
        <span class="badge sev-${escapeHtml(risk.severity)}">${escapeHtml(risk.severity)}</span>
        ${assessmentBadge}${covBadge}${intelBadge}
        <span class="score">${risk.score}/100</span>
        <h3 class="ext-title">${escapeHtml(extension.displayName)}</h3>
        <div class="muted">${escapeHtml(fullId)} · ${escapeHtml(extension.fork)}</div>
        ${assessmentNote}
        ${covReason}
        ${extension.description ? `<p class="desc">${escapeHtml(extension.description)}</p>` : ''}
      </div>
      <button type="button" class="toggle-btn" aria-expanded="false" aria-controls="${detailId}">Details</button>
    </div>
    <div id="${detailId}" class="ext-detail" hidden>
      <h4>Score reasons</h4>
      ${reasonsHtml}
      <h4>Findings</h4>
      ${findingsHtml}
    </div>
  </article>`;
}

/**
 * Render a complete, CSP-locked HTML document for a `ScanReport`.
 */
export function renderReportHtml(report: ScanReport, options: HtmlRenderOptions): string {
  const nonce = escapeHtml(options.nonce);
  const cspSource = escapeHtml(options.cspSource);
  const csp = `default-src 'none'; style-src ${cspSource} 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src ${cspSource} data:;`;

  const flaggedCount = report.extensions.filter(
    (r) => r.assessment === 'malicious' || r.assessment === 'suspicious',
  ).length;
  const highPrivCount = report.extensions.filter((r) => r.assessment === 'high-privilege').length;
  const modPrivCount = report.extensions.filter(
    (r) => r.assessment === 'moderate-privilege',
  ).length;

  const summaryButtons = [
    `<button type="button" class="filter-btn active" data-filter="all" aria-pressed="true">all (${report.summary.total})</button>`,
    `<button type="button" class="filter-btn" data-filter-assessment="flagged" aria-pressed="false">suspicious / malicious (${flaggedCount})</button>`,
    `<button type="button" class="filter-btn" data-filter-assessment="high-privilege" aria-pressed="false">high privilege (${highPrivCount})</button>`,
    `<button type="button" class="filter-btn" data-filter-assessment="moderate-privilege" aria-pressed="false">moderate privilege (${modPrivCount})</button>`,
    ...SEVERITY_ORDER.map(
      (sev) =>
        `<button type="button" class="filter-btn" data-filter="${sev}" aria-pressed="false">${sev} (${report.summary[sev]})</button>`,
    ),
  ].join('');

  let extensionsBody: string;
  if (report.extensions.length === 0) {
    extensionsBody =
      report.discovered === 0
        ? '<p class="empty">No extensions were found in the scanned roots.</p>'
        : `<p class="empty">No extensions met the severity threshold (<code>extCheckup.severityThreshold</code>); ${report.discovered} extension(s) were discovered.</p>`;
  } else {
    extensionsBody = report.extensions.map((risk, idx) => renderExtensionCard(risk, idx)).join('');
  }

  const invFailuresHtml =
    report.inventoryFailures && report.inventoryFailures.length > 0
      ? `<section class="card" aria-labelledby="inv-failures-heading">
      <h2 id="inv-failures-heading">Inventory failures (${report.inventoryFailures.length})</h2>
      <ul>${report.inventoryFailures
        .map(
          (f) =>
            `<li><strong>[${escapeHtml(f.fork)}]</strong> <code>${escapeHtml(f.path)}</code> — ${escapeHtml(f.reason)}</li>`,
        )
        .join('')}</ul>
    </section>`
      : '';

  const unindexedHtml =
    report.unindexedCandidates && report.unindexedCandidates.length > 0
      ? `<section class="card" aria-labelledby="unindexed-heading">
      <h2 id="unindexed-heading">Unindexed / excluded directories (${report.unindexedCandidates.length})</h2>
      <ul>${report.unindexedCandidates
        .map(
          (c) =>
            `<li><strong>[${escapeHtml(c.reason)}]</strong> <code>${escapeHtml(c.dirName)}</code> (${escapeHtml(c.fork)}, <code>${escapeHtml(c.path)}</code>)</li>`,
        )
        .join('')}</ul>
    </section>`
      : '';

  const diagnosticsHtml =
    report.diagnostics.length === 0
      ? '<p class="muted">No diagnostics.</p>'
      : `<ul>${report.diagnostics
          .map((d) => {
            const loc = d.path ? ` (<code>${escapeHtml(d.path)}</code>)` : '';
            return `<li><strong>[${escapeHtml(d.level)}]</strong> ${escapeHtml(d.message)}${loc}</li>`;
          })
          .join('')}</ul>`;

  const statusBanner = report.coverage
    ? `<section class="card status-banner status-${escapeHtml(report.coverage.status)}" role="status" aria-label="Overall audit status">
      <strong>Audit status: ${escapeHtml(report.coverage.status.toUpperCase())}</strong>
      — complete: ${report.coverage.complete}, partial: ${report.coverage.partial}, failed: ${report.coverage.failed}, not-started: ${report.coverage.notStarted}, timed-out: ${report.coverage.timedOut}
    </section>`
    : '';

  let diffHtml = '';
  if (report.diff) {
    const { diff } = report;
    const totalChanges = diff.added.length + diff.changed.length + diff.removed.length;
    if (totalChanges === 0) {
      diffHtml = `<section class="card" aria-labelledby="diff-heading">
      <h2 id="diff-heading">Changes since last scan</h2>
      <p class="muted">No changes since ${escapeHtml(diff.previousGeneratedAt)}.</p>
    </section>`;
    } else {
      const items: string[] = [];
      for (const entry of diff.added) {
        const codes =
          entry.newFindingCodes.length > 0
            ? ` <span class="muted">[${escapeHtml(entry.newFindingCodes.join(', '))}]</span>`
            : '';
        items.push(
          `<li><span class="badge badge-priv">newly reported</span> <code>${escapeHtml(`${entry.id}@${entry.version}`)}</code> (${escapeHtml(entry.fork)}) — ${escapeHtml(entry.severity)} (${entry.score}/100)${codes}</li>`,
        );
      }
      for (const entry of diff.changed) {
        const assessDelta =
          entry.previousAssessment !== undefined &&
          entry.assessment !== undefined &&
          entry.previousAssessment !== entry.assessment
            ? ` · ${escapeHtml(entry.previousAssessment)} → ${escapeHtml(entry.assessment)}`
            : '';
        const codes =
          entry.newFindingCodes.length > 0
            ? ` <span class="muted">new: ${escapeHtml(entry.newFindingCodes.join(', '))}</span>`
            : '';
        const removedCodes =
          entry.removedFindingCodes && entry.removedFindingCodes.length > 0
            ? ` <span class="muted">removed: ${escapeHtml(entry.removedFindingCodes.join(', '))}</span>`
            : '';
        items.push(
          `<li><span class="badge sev-medium">updated</span> <code>${escapeHtml(entry.id)}</code> (${escapeHtml(entry.fork)}): ${escapeHtml(entry.previousVersion ?? '')} → ${escapeHtml(entry.version)} · ${escapeHtml(entry.previousSeverity ?? '')} (${entry.previousScore ?? 0}) → ${escapeHtml(entry.severity)} (${entry.score})${assessDelta}${codes}${removedCodes}</li>`,
        );
      }
      for (const rem of diff.removed) {
        items.push(
          `<li><span class="badge sev-info">no longer reported</span> <code>${escapeHtml(rem)}</code></li>`,
        );
      }
      diffHtml = `<section class="card" aria-labelledby="diff-heading">
      <h2 id="diff-heading">Changes since last scan (${totalChanges})</h2>
      <p class="muted">Compared against ${escapeHtml(diff.previousGeneratedAt)}.</p>
      <ul>${items.join('')}</ul>
    </section>`;
    }
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ExtCheckup Report</title>
  <style nonce="${nonce}">
    :root {
      color-scheme: light dark;
      font-family: var(--vscode-font-family, system-ui, sans-serif);
      color: var(--vscode-foreground, #1f2328);
      background: var(--vscode-editor-background, #ffffff);
    }
    body { margin: 0; padding: 1.25rem; line-height: 1.45; }
    header, main { max-width: 960px; margin: 0 auto; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: start; gap: 1rem; margin-bottom: 1rem; }
    h1 { margin: 0 0 0.25rem; font-size: 1.4rem; }
    h2 { margin: 0 0 0.75rem; font-size: 1.1rem; }
    h3 { margin: 0.5rem 0 0.25rem; font-size: 1rem; }
    h4 { margin: 0.75rem 0 0.25rem; font-size: 0.9rem; }
    .disclaimer { margin: 0; font-size: 0.875rem; opacity: 0.85; }
    .muted { font-size: 0.85rem; opacity: 0.8; }
    .card, .ext-card { border: 1px solid var(--vscode-panel-border, #d0d7de); border-radius: 6px; padding: 0.9rem 1rem; margin-bottom: 0.9rem; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 0.9rem; }
    button { font: inherit; color: var(--vscode-button-foreground, inherit); background: var(--vscode-button-secondaryBackground, transparent); border: 1px solid var(--vscode-panel-border, #8c959f); border-radius: 4px; padding: 0.3rem 0.6rem; cursor: pointer; }
    button.active { background: var(--vscode-button-background, #0969da); color: var(--vscode-button-foreground, #fff); border-color: transparent; }
    button:focus-visible, input:focus-visible { outline: 2px solid var(--vscode-focusBorder, #0969da); outline-offset: 2px; }
    .link-btn { background: none; border: none; padding: 0; color: var(--vscode-textLink-foreground, #0969da); text-decoration: underline; text-align: left; }
    input[type="search"] { font: inherit; padding: 0.3rem 0.5rem; border: 1px solid var(--vscode-input-border, #8c959f); border-radius: 4px; background: var(--vscode-input-background, transparent); color: var(--vscode-input-foreground, inherit); }
    .ext-header { display: flex; justify-content: space-between; gap: 1rem; align-items: start; }
    .ext-title { display: inline; margin: 0; }
    .desc { margin: 0.35rem 0 0; }
    .badge { display: inline-block; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; padding: 0.1rem 0.45rem; border-radius: 999px; border: 1px solid currentColor; margin-right: 0.35rem; }
    .sev-critical, .sev-high { color: var(--vscode-errorForeground, #cf222e); }
    .sev-medium { color: var(--vscode-editorWarning-foreground, #9a6700); }
    .sev-low, .sev-info { color: var(--vscode-descriptionForeground, #57606a); }
    .badge-priv { color: var(--vscode-textLink-foreground, #0969da); }
    .badge-ctx { color: var(--vscode-descriptionForeground, #57606a); }
    .score { font-weight: 600; margin-right: 0.5rem; }
    .activity-grid { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0 0 0.5rem; }
    .activity-grid dt { font-weight: 600; }
    .activity-grid dd { margin: 0; }
    .evidence code { display: inline-block; max-width: 100%; overflow-wrap: anywhere; }
    .findings li { margin-bottom: 0.5rem; }
    .empty { font-style: italic; }
    .status-banner { border-left-width: 4px; }
    .status-complete { border-left-color: var(--vscode-testing-iconPassed, #1a7f37); }
    .status-partial { border-left-color: var(--vscode-editorWarning-foreground, #9a6700); }
    .status-failed { border-left-color: var(--vscode-errorForeground, #cf222e); }
    @media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>ExtCheckup Report</h1>
      <p class="disclaimer">${escapeHtml(REPORT_DISCLAIMER)}</p>
      <p class="muted">Generated ${escapeHtml(report.generatedAt)} · Tool v${escapeHtml(report.toolVersion)} · ${report.discovered} discovered</p>
    </div>
    <button type="button" id="export-btn">Export report</button>
  </header>
  <main>
    ${statusBanner}
    ${diffHtml}
    ${renderActivity(report)}
    <section aria-labelledby="extensions-heading">
      <h2 id="extensions-heading">Extensions</h2>
      <div class="toolbar" role="group" aria-label="Filter extensions by severity">
        ${summaryButtons}
        <label class="muted" for="search-input">Search</label>
        <input id="search-input" type="search" placeholder="Filter by id, name, or fork" />
      </div>
      <p id="result-count" class="muted" aria-live="polite">Showing ${report.extensions.length} of ${report.extensions.length} extension(s).</p>
      <div id="extension-list">${extensionsBody}</div>
    </section>
    ${invFailuresHtml}
    ${unindexedHtml}
    <section class="card" aria-labelledby="diagnostics-heading">
      <h2 id="diagnostics-heading">Diagnostics</h2>
      ${diagnosticsHtml}
    </section>
  </main>
  <script nonce="${nonce}">
    (function () {
      const vscode = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : null;
      const cards = Array.from(document.querySelectorAll('.ext-card'));
      const filterBtns = Array.from(document.querySelectorAll('.filter-btn'));
      const searchInput = document.getElementById('search-input');
      const countEl = document.getElementById('result-count');
      let activeSeverity = 'all';
      let activeAssessment = '';

      function applyFilters() {
        const query = searchInput ? searchInput.value.trim().toLowerCase() : '';
        let visible = 0;
        for (const card of cards) {
          const sev = card.getAttribute('data-severity') || '';
          const assess = card.getAttribute('data-assessment') || '';
          const hay = card.getAttribute('data-search') || '';
          const matchFilter = activeAssessment
            ? activeAssessment === 'flagged'
              ? assess === 'malicious' || assess === 'suspicious'
              : assess === activeAssessment
            : activeSeverity === 'all' || sev === activeSeverity;
          const matchText = !query || hay.includes(query);
          const show = matchFilter && matchText;
          card.hidden = !show;
          if (show) visible++;
        }
        if (countEl) {
          countEl.textContent = 'Showing ' + visible + ' of ' + cards.length + ' extension(s).';
        }
      }

      for (const btn of filterBtns) {
        btn.addEventListener('click', function () {
          activeAssessment = btn.getAttribute('data-filter-assessment') || '';
          activeSeverity = activeAssessment ? '' : (btn.getAttribute('data-filter') || 'all');
          for (const b of filterBtns) {
            const isActive = b === btn;
            b.classList.toggle('active', isActive);
            b.setAttribute('aria-pressed', String(isActive));
          }
          applyFilters();
        });
      }

      if (searchInput) {
        searchInput.addEventListener('input', applyFilters);
      }

      for (const btn of document.querySelectorAll('.toggle-btn')) {
        btn.addEventListener('click', function () {
          const targetId = btn.getAttribute('aria-controls');
          const detail = targetId ? document.getElementById(targetId) : null;
          if (!detail) return;
          const expanded = btn.getAttribute('aria-expanded') === 'true';
          btn.setAttribute('aria-expanded', String(!expanded));
          detail.hidden = expanded;
        });
      }

      for (const linkBtn of document.querySelectorAll('.link-btn')) {
        linkBtn.addEventListener('click', function () {
          const url = linkBtn.getAttribute('data-open-url');
          if (url && vscode) {
            vscode.postMessage({ type: 'openExternal', url });
          }
        });
      }

      const exportBtn = document.getElementById('export-btn');
      if (exportBtn) {
        exportBtn.addEventListener('click', function () {
          if (vscode) {
            vscode.postMessage({ type: 'export' });
          }
        });
      }
    })();
  </script>
</body>
</html>`;
}
