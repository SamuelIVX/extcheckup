/**
 * Markdown report exporter with reversible control-character encoding and full
 * metacharacter escaping on every untrusted value (Spec 07 R8, R12, R15).
 */

import type { ScanReport, Severity } from '../types';
import { escapeMarkdown, truncateEvidence } from './escape';

export const REPORT_DISCLAIMER =
  'ExtCheckup flags known-bad signals using a heuristic risk signal score (not a probability of malware). It does not certify an extension as safe.';

const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function formatSkipped(count: number, isLowerBound: boolean): string {
  return isLowerBound ? `≥ ${count}` : String(count);
}

/**
 * Render a `ScanReport` as safe, escaped Markdown.
 */
export function renderReportMarkdown(report: ScanReport): string {
  const lines: string[] = [];

  lines.push(`# ExtCheckup Report — ${escapeMarkdown(report.generatedAt)}`);
  lines.push(`> ${REPORT_DISCLAIMER}`);
  lines.push('');
  if (report.coverage) {
    const cov = report.coverage;
    lines.push(
      `**Audit status: ${cov.status.toUpperCase()}** — complete: ${cov.complete}, partial: ${cov.partial}, failed: ${cov.failed}, not-started: ${cov.notStarted}, timed-out: ${cov.timedOut}`,
    );
    lines.push('');
  }
  if (report.diff) {
    const { diff } = report;
    const totalChanges = diff.added.length + diff.changed.length + diff.removed.length;
    lines.push(`## Changes since last scan (${escapeMarkdown(diff.previousGeneratedAt)})`);
    if (totalChanges === 0) {
      lines.push('No changes since last scan.');
    } else {
      for (const entry of diff.added) {
        const addedCodes =
          entry.newFindingCodes.length > 0 ? ` [${entry.newFindingCodes.join(', ')}]` : '';
        lines.push(
          `- [newly reported] ${escapeMarkdown(`${entry.id}@${entry.version}`)} (${escapeMarkdown(entry.fork)}) — ${entry.severity} (${entry.score}/100)${escapeMarkdown(addedCodes)}`,
        );
      }
      for (const entry of diff.changed) {
        const assessDelta =
          entry.previousAssessment !== undefined &&
          entry.assessment !== undefined &&
          entry.previousAssessment !== entry.assessment
            ? ` · ${escapeMarkdown(entry.previousAssessment)} → ${escapeMarkdown(entry.assessment)}`
            : '';
        const newCodes =
          entry.newFindingCodes.length > 0 ? ` · new: ${entry.newFindingCodes.join(', ')}` : '';
        const removedCodes =
          entry.removedFindingCodes && entry.removedFindingCodes.length > 0
            ? ` · removed: ${entry.removedFindingCodes.join(', ')}`
            : '';
        lines.push(
          `- [updated] ${escapeMarkdown(entry.id)} (${escapeMarkdown(entry.fork)}): ${escapeMarkdown(entry.previousVersion ?? '')} → ${escapeMarkdown(entry.version)} · ${entry.previousSeverity} (${entry.previousScore}) → ${entry.severity} (${entry.score})${assessDelta}${escapeMarkdown(newCodes)}${escapeMarkdown(removedCodes)}`,
        );
      }
      for (const rem of diff.removed) {
        lines.push(`- [no longer reported] ${escapeMarkdown(rem)}`);
      }
    }
    lines.push('');
  }
  lines.push(`- Tool version: ${escapeMarkdown(report.toolVersion)}`);
  lines.push(`- Extensions discovered: ${report.discovered}`);
  lines.push(`- Roots probed: ${report.roots.length}`);
  lines.push('');

  lines.push('## What ExtCheckup did');
  lines.push(
    `- Files read: ${report.activity.filesRead} (${formatSkipped(report.activity.filesSkipped, report.activity.filesSkippedLowerBound)} skipped, ${report.activity.bytesRead} bytes)`,
  );
  if (report.activity.filesWritten.length === 0) {
    lines.push('- Files written: none');
  } else {
    lines.push(
      `- Files written: ${report.activity.filesWritten.map((p) => escapeMarkdown(p)).join(', ')}`,
    );
  }
  lines.push(`- Threat intel requested: ${report.activity.threatIntelRequested ? 'yes' : 'no'}`);
  lines.push(`- Metadata requested: ${report.activity.metadataRequested ? 'yes' : 'no'}`);

  if (report.activity.networkRequests.length === 0) {
    lines.push('- Network requests: No network requests were made during this scan.');
  } else {
    lines.push('- Network requests:');
    for (const req of report.activity.networkRequests) {
      const statusText = req.status !== undefined ? String(req.status) : req.ok ? 'ok' : 'failed';
      lines.push(
        `  - ${escapeMarkdown(req.url)} (${escapeMarkdown(req.purpose)}, ${escapeMarkdown(statusText)})`,
      );
    }
  }

  lines.push('');
  lines.push('### Roots scanned');
  if (report.roots.length === 0) {
    lines.push('- none');
  } else {
    for (const root of report.roots) {
      const status = root.exists ? `${root.extensionCount} extension(s)` : 'not found';
      lines.push(`- ${escapeMarkdown(root.fork)} — ${escapeMarkdown(root.path)} (${status})`);
    }
  }
  lines.push('');

  lines.push('## Summary');
  lines.push('| Severity | Count |');
  lines.push('| --- | ---: |');
  lines.push(`| total | ${report.summary.total} |`);
  for (const sev of SEVERITY_ORDER) {
    lines.push(`| ${sev} | ${report.summary[sev]} |`);
  }
  lines.push('');

  lines.push('## Extensions');
  if (report.extensions.length === 0) {
    if (report.discovered === 0) {
      lines.push('No extensions were found in the scanned roots.');
    } else {
      lines.push(
        `No extensions met the severity threshold (\`extCheckup.severityThreshold\`); ${report.discovered} extension(s) were discovered.`,
      );
    }
  } else {
    for (const risk of report.extensions) {
      const { id } = risk.extension;
      const covTag =
        risk.coverage && risk.coverage.status !== 'complete'
          ? ` [${risk.coverage.status.toUpperCase()}]`
          : '';
      const intelTag = risk.findings.some((f) => f.code === 'THREAT_INTEL_UNKNOWN')
        ? ' [INTEL UNKNOWN]'
        : '';
      const assessmentTag =
        typeof risk.assessment === 'string' && risk.assessment !== 'low-risk'
          ? ` [${risk.assessment.replaceAll('-', ' ').toUpperCase()}]`
          : '';
      lines.push(
        `### ${escapeMarkdown(`${id.publisher}.${id.name}@${id.version}`)} — ${risk.severity} (${risk.score}/100)${assessmentTag}${covTag}${intelTag}`,
      );
      if (risk.assessment === 'high-privilege') {
        lines.push(
          '- Assessment: High-privilege tool — no known-bad, obfuscation, or suspicious provenance-combo signals detected. Elevated capabilities are expected only if you intentionally use this extension.',
        );
      }
      if (risk.coverage && risk.coverage.status !== 'complete' && risk.coverage.reason) {
        lines.push(
          `- Coverage: ${escapeMarkdown(risk.coverage.status)} — ${escapeMarkdown(risk.coverage.reason)}`,
        );
      }
      lines.push(`- Display name: ${escapeMarkdown(risk.extension.displayName)}`);
      if (risk.extension.description.length > 0) {
        lines.push(`- Description: ${escapeMarkdown(risk.extension.description)}`);
      }
      lines.push(`- Fork: ${escapeMarkdown(risk.extension.fork)}`);

      if (risk.reasons.length > 0) {
        lines.push('- Reasons:');
        for (const reason of risk.reasons) {
          const sign = reason.contribution >= 0 ? '+' : '';
          lines.push(
            `  - **${escapeMarkdown(reason.code)}** (${sign}${reason.contribution}): ${escapeMarkdown(reason.text)}`,
          );
        }
      }

      if (risk.findings.length > 0) {
        lines.push('- Findings:');
        for (const finding of risk.findings) {
          const title =
            finding.code === 'THREAT_INTEL_UNKNOWN' ? 'Unknown — feed unavailable' : finding.title;
          const ctxTag =
            finding.codeContext === 'dependency'
              ? ' [dep]'
              : finding.codeContext === 'test-or-script'
                ? ' [test/script]'
                : '';
          const loc =
            finding.file !== undefined
              ? ` (${escapeMarkdown(finding.file)}${finding.line !== undefined ? `:${finding.line}` : ''})`
              : '';
          lines.push(
            `  - [${finding.severity}] **${escapeMarkdown(finding.code)}**${ctxTag}: ${escapeMarkdown(title)}${loc} — ${escapeMarkdown(finding.detail)}`,
          );
          if (finding.evidence !== undefined) {
            lines.push(`    - Evidence: ${escapeMarkdown(truncateEvidence(finding.evidence))}`);
          }
          if (finding.reference !== undefined) {
            lines.push(`    - Reference: ${escapeMarkdown(finding.reference)}`);
          }
        }
      }
      lines.push('');
    }
  }

  if (report.inventoryFailures && report.inventoryFailures.length > 0) {
    lines.push('');
    lines.push('## Inventory failures');
    for (const fail of report.inventoryFailures) {
      lines.push(
        `- [${escapeMarkdown(fail.fork)}] ${escapeMarkdown(fail.path)} — ${escapeMarkdown(fail.reason)}`,
      );
    }
  }

  if (report.unindexedCandidates && report.unindexedCandidates.length > 0) {
    lines.push('');
    lines.push('## Unindexed / excluded directories');
    for (const cand of report.unindexedCandidates) {
      lines.push(
        `- [${escapeMarkdown(cand.reason)}] ${escapeMarkdown(cand.dirName)} (${escapeMarkdown(cand.fork)}, ${escapeMarkdown(cand.path)})`,
      );
    }
  }

  lines.push('## Diagnostics');
  if (report.diagnostics.length === 0) {
    lines.push('- none');
  } else {
    for (const diag of report.diagnostics) {
      const loc = diag.path ? ` (${escapeMarkdown(diag.path)})` : '';
      lines.push(`- [${diag.level}] ${escapeMarkdown(diag.message)}${loc}`);
    }
  }

  return `${lines.join('\n')}\n`;
}
