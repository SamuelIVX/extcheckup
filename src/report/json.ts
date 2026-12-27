/**
 * JSON report exporter preserving the complete `ScanReport` without dropping fields.
 */

import type { ScanReport } from '../types';

/**
 * Render a `ScanReport` as pretty-printed JSON with raw strings intact.
 */
export function renderReportJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

/** Export fixed counters only. The report may exclude lower-severity extensions. */
export function renderReportCounts(report: ScanReport): string {
  const reportedSeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  const reportedCoverage = { complete: 0, partial: 0, failed: 0, 'not-started': 0, unknown: 0 };
  for (const risk of report.extensions) {
    const status = risk.coverage?.status;
    if (typeof status === 'string' && Object.hasOwn(reportedCoverage, status)) {
      reportedCoverage[status]++;
    } else {
      reportedCoverage.unknown++;
    }
    if (typeof risk.severity === 'string' && Object.hasOwn(reportedSeverity, risk.severity)) {
      reportedSeverity[risk.severity]++;
    } else {
      reportedSeverity.unknown++;
    }
  }
  return JSON.stringify(
    {
      reportedExtensions: report.extensions.length,
      reportedSeverity,
      reportedCoverage,
      inventoryFailures: report.inventoryFailures?.length ?? null,
      unindexedCandidates: report.unindexedCandidates?.length ?? null,
    },
    null,
    2,
  );
}
