/**
 * Report rendering barrel exports for ExtCheckup (Spec 07).
 */

export { escapeHtml, escapeMarkdown, safeJsonForScript, truncateEvidence } from './escape';
export { type HtmlRenderOptions, renderReportHtml } from './html';
export { renderReportCounts, renderReportJson } from './json';
export { REPORT_DISCLAIMER, renderReportMarkdown } from './markdown';
