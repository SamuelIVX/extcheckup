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
