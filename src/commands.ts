/**
 * Command handlers for ExtCheckup.
 *
 * Phase 06 wires `scanHandler`; phase 07 implements `showReportHandler` and
 * `exportReportHandler`; phase 08 moves `scanHandler` onto the worker runner.
 */

import { randomBytes } from 'node:crypto';
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import * as vscode from 'vscode';
import { readConfig } from './config';
import { log, showLogs } from './log';
import { renderReportCounts, renderReportJson, renderReportMarkdown } from './report';
import { diffReports } from './report/diff';
import { runScanInWorker } from './scanRunner';
import type { SerializedScanOptions } from './scanWorker';
import type { ScanDiagnostic, ScanReport } from './types';
import { TOOL_VERSION } from './version';
import { showReportPanel } from './webview/panel';

export const LAST_REPORT_KEY = 'extCheckup.lastReport';
export const CACHE_KEY_SECRET = 'extCheckup.cacheKey';
export const ISMALICIOUS_API_KEY_SECRET = 'extCheckup.ismalicious.apiKey';
export const ISMALICIOUS_API_SECRET_SECRET = 'extCheckup.ismalicious.apiSecret';

const CONFIG_KEYS = [
  'roots',
  'threatIntel.enabled',
  'threatIntel.blocklistUrl',
  'threatIntel.metadataEnabled',
  'scan.maxFileBytes',
  'scan.maxFilesPerExtension',
  'scan.maxTotalBytesPerExtension',
  'scan.timeoutMs',
  'scan.concurrency',
  'severityThreshold',
  'export.directory',
] as const;

function readWorkspaceRawConfig(): Record<string, unknown> {
  const ws = vscode.workspace.getConfiguration('extCheckup');
  const raw: Record<string, unknown> = {};
  for (const key of CONFIG_KEYS) {
    const value: unknown = ws.get(key);
    if (value !== undefined) {
      raw[`extCheckup.${key}`] = value;
    }
  }
  return raw;
}

const pendingCacheKeys = new WeakMap<vscode.ExtensionContext, Promise<Buffer>>();

function getOrCreateCacheKey(context: vscode.ExtensionContext): Promise<Buffer> {
  const inflight = pendingCacheKeys.get(context);
  if (inflight) {
    return inflight;
  }
  const promise = (async (): Promise<Buffer> => {
    const existing = await context.secrets.get(CACHE_KEY_SECRET);
    if (existing) {
      const buf = Buffer.from(existing, 'base64');
      if (buf.length === 32) {
        return buf;
      }
    }
    const generated = randomBytes(32);
    await context.secrets.store(CACHE_KEY_SECRET, generated.toString('base64'));
    return generated;
  })().finally(() => {
    pendingCacheKeys.delete(context);
  });
  pendingCacheKeys.set(context, promise);
  return promise;
}

const VALID_ASSESSMENTS = new Set([
  'malicious',
  'suspicious',
  'high-privilege',
  'moderate-privilege',
  'low-risk',
]);
const VALID_CAPABILITY_LEVELS = new Set(['high', 'medium', 'low']);
const VALID_CODE_CONTEXTS = new Set(['runtime', 'dependency', 'test-or-script']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Runtime validator for a stored `ScanReport`, checking nested `activity`,
 * `summary`, `roots`, `extensions`, and `diagnostics` fields.
 */
export function isValidStoredReport(value: unknown): value is ScanReport {
  if (!isRecord(value)) return false;
  if (
    typeof value.generatedAt !== 'string' ||
    typeof value.toolVersion !== 'string' ||
    typeof value.discovered !== 'number' ||
    !Array.isArray(value.roots) ||
    !Array.isArray(value.extensions) ||
    !isRecord(value.summary) ||
    !isRecord(value.activity) ||
    !Array.isArray(value.diagnostics)
  ) {
    return false;
  }

  const s = value.summary;
  if (
    typeof s.total !== 'number' ||
    typeof s.critical !== 'number' ||
    typeof s.high !== 'number' ||
    typeof s.medium !== 'number' ||
    typeof s.low !== 'number' ||
    typeof s.info !== 'number'
  ) {
    return false;
  }

  const a = value.activity;
  if (
    typeof a.filesRead !== 'number' ||
    typeof a.filesSkipped !== 'number' ||
    typeof a.filesSkippedLowerBound !== 'boolean' ||
    typeof a.bytesRead !== 'number' ||
    !Array.isArray(a.networkRequests) ||
    !Array.isArray(a.filesWritten) ||
    typeof a.threatIntelRequested !== 'boolean' ||
    typeof a.metadataRequested !== 'boolean'
  ) {
    return false;
  }

  for (const req of a.networkRequests) {
    if (
      !isRecord(req) ||
      typeof req.url !== 'string' ||
      typeof req.purpose !== 'string' ||
      typeof req.ok !== 'boolean' ||
      (req.status !== undefined && typeof req.status !== 'number')
    ) {
      return false;
    }
  }

  for (const written of a.filesWritten) {
    if (typeof written !== 'string') {
      return false;
    }
  }

  for (const root of value.roots) {
    if (
      !isRecord(root) ||
      typeof root.path !== 'string' ||
      typeof root.fork !== 'string' ||
      typeof root.exists !== 'boolean' ||
      typeof root.extensionCount !== 'number'
    ) {
      return false;
    }
  }

  for (const risk of value.extensions) {
    if (
      !isRecord(risk) ||
      !isRecord(risk.extension) ||
      !isRecord(risk.extension.id) ||
      typeof risk.extension.id.publisher !== 'string' ||
      typeof risk.extension.id.name !== 'string' ||
      typeof risk.extension.id.version !== 'string' ||
      typeof risk.extension.displayName !== 'string' ||
      typeof risk.extension.description !== 'string' ||
      typeof risk.extension.fork !== 'string' ||
      typeof risk.score !== 'number' ||
      typeof risk.severity !== 'string' ||
      !Array.isArray(risk.findings) ||
      !Array.isArray(risk.reasons)
    ) {
      return false;
    }

    if (
      (risk.assessment !== undefined &&
        (typeof risk.assessment !== 'string' || !VALID_ASSESSMENTS.has(risk.assessment))) ||
      (risk.capabilityLevel !== undefined &&
        (typeof risk.capabilityLevel !== 'string' ||
          !VALID_CAPABILITY_LEVELS.has(risk.capabilityLevel)))
    ) {
      return false;
    }

    for (const f of risk.findings) {
      if (
        !isRecord(f) ||
        typeof f.code !== 'string' ||
        typeof f.severity !== 'string' ||
        typeof f.title !== 'string' ||
        typeof f.detail !== 'string' ||
        (f.file !== undefined && typeof f.file !== 'string') ||
        (f.line !== undefined && typeof f.line !== 'number') ||
        (f.codeContext !== undefined &&
          (typeof f.codeContext !== 'string' || !VALID_CODE_CONTEXTS.has(f.codeContext))) ||
        (f.evidence !== undefined && typeof f.evidence !== 'string') ||
        (f.reference !== undefined && typeof f.reference !== 'string')
      ) {
        return false;
      }
    }

    for (const r of risk.reasons) {
      if (
        !isRecord(r) ||
        typeof r.code !== 'string' ||
        typeof r.text !== 'string' ||
        typeof r.contribution !== 'number'
      ) {
        return false;
      }
    }
  }

  for (const diag of value.diagnostics) {
    if (
      !isRecord(diag) ||
      typeof diag.level !== 'string' ||
      typeof diag.message !== 'string' ||
      (diag.path !== undefined && typeof diag.path !== 'string')
    ) {
      return false;
    }
  }

  if (value.inventoryFailures !== undefined) {
    if (!Array.isArray(value.inventoryFailures)) return false;
    for (const fail of value.inventoryFailures) {
      if (
        !isRecord(fail) ||
        typeof fail.path !== 'string' ||
        typeof fail.rootPath !== 'string' ||
        typeof fail.fork !== 'string' ||
        typeof fail.reason !== 'string'
      ) {
        return false;
      }
    }
  }

  if (value.unindexedCandidates !== undefined) {
    if (!Array.isArray(value.unindexedCandidates)) return false;
    for (const cand of value.unindexedCandidates) {
      if (
        !isRecord(cand) ||
        typeof cand.dirName !== 'string' ||
        typeof cand.path !== 'string' ||
        typeof cand.rootPath !== 'string' ||
        typeof cand.fork !== 'string' ||
        typeof cand.reason !== 'string'
      ) {
        return false;
      }
    }
  }

  if (value.diff !== undefined) {
    if (
      !isRecord(value.diff) ||
      typeof value.diff.previousGeneratedAt !== 'string' ||
      !Array.isArray(value.diff.added) ||
      !Array.isArray(value.diff.removed) ||
      !Array.isArray(value.diff.changed)
    ) {
      return false;
    }
    if (value.diff.removed.some((item) => typeof item !== 'string')) {
      return false;
    }
    const isValidDiffEntry = (entry: unknown): boolean =>
      isRecord(entry) &&
      typeof entry.id === 'string' &&
      typeof entry.fork === 'string' &&
      typeof entry.version === 'string' &&
      typeof entry.score === 'number' &&
      typeof entry.severity === 'string' &&
      Array.isArray(entry.newFindingCodes) &&
      entry.newFindingCodes.every((c) => typeof c === 'string') &&
      (entry.removedFindingCodes === undefined ||
        (Array.isArray(entry.removedFindingCodes) &&
          entry.removedFindingCodes.every((c) => typeof c === 'string'))) &&
      (entry.previousVersion === undefined || typeof entry.previousVersion === 'string') &&
      (entry.previousScore === undefined || typeof entry.previousScore === 'number') &&
      (entry.previousSeverity === undefined || typeof entry.previousSeverity === 'string') &&
      (entry.previousAssessment === undefined ||
        (typeof entry.previousAssessment === 'string' &&
          VALID_ASSESSMENTS.has(entry.previousAssessment))) &&
      (entry.assessment === undefined ||
        (typeof entry.assessment === 'string' && VALID_ASSESSMENTS.has(entry.assessment)));
    if (!value.diff.added.every(isValidDiffEntry) || !value.diff.changed.every(isValidDiffEntry)) {
      return false;
    }
  }

  return true;
}

function formatExportTimestamp(date: Date): string {
  const pad = (n: number): string => String(n).padStart(2, '0');
  return `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}-${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
}

/**
 * Atomically write UTF-8 report contents to `targetDir` via temp file + rename.
 * Leaves no partial file behind if writing fails.
 */
export function writeReportAtomic(targetDir: string, filename: string, contents: string): string {
  mkdirSync(targetDir, { recursive: true });
  const finalPath = join(targetDir, filename);
  const tempPath = join(targetDir, `${filename}.${process.pid}.${Date.now()}.tmp`);
  try {
    writeFileSync(tempPath, contents, { encoding: 'utf8', mode: 0o600 });
    renameSync(tempPath, finalPath);
    return finalPath;
  } catch (err) {
    try {
      rmSync(tempPath, { force: true });
    } catch {
      // Best-effort cleanup of temp file.
    }
    throw err;
  }
}

/**
 * Handler for `extCheckup.scan`.
 *
 * Executes the scan across isolated worker threads with progress reporting and
 * cancellation support, degrading cleanly to a local scan if secret storage
 * is unavailable.
 */
export async function scanHandler(context: vscode.ExtensionContext): Promise<void> {
  const { config, diagnostics: configDiagnostics } = readConfig(readWorkspaceRawConfig());
  const extraDiagnostics: ScanDiagnostic[] = [...configDiagnostics];

  let threatIntel: SerializedScanOptions['threatIntel'];
  if (config.threatIntelEnabled) {
    try {
      const cacheKey = await getOrCreateCacheKey(context);
      const apiKey = await context.secrets.get(ISMALICIOUS_API_KEY_SECRET);
      const apiSecret = await context.secrets.get(ISMALICIOUS_API_SECRET_SECRET);
      threatIntel = {
        cacheDir: context.globalStorageUri.fsPath,
        cacheKeyBase64: cacheKey.toString('base64'),
        ...(apiKey && apiSecret ? { isMalicious: { apiKey, apiSecret } } : {}),
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      extraDiagnostics.push({
        level: 'warn',
        message: `Threat-intel enrichment unavailable (secret storage error); running local scan only: ${message}`,
      });
      log('warn', `SecretStorage unavailable for threat intel: ${message}`);
    }
  }

  const options: SerializedScanOptions = {
    config,
    threatIntel,
    nowIso: new Date().toISOString(),
    toolVersion: TOOL_VERSION,
  };

  let rawReport: ScanReport;
  try {
    rawReport = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: 'ExtCheckup: Scanning installed extensions',
        cancellable: true,
      },
      async (progress, token) => {
        let lastDone = 0;
        return runScanInWorker({
          options,
          token,
          onProgress: (done, total) => {
            const delta = done - lastDone;
            lastDone = done;
            const increment = total > 0 ? (delta / total) * 100 : 0;
            progress.report({ message: `${done}/${total}`, increment });
          },
        });
      },
    );
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      await vscode.window.showInformationMessage('ExtCheckup: scan cancelled.');
      log('info', 'Scan cancelled by user.');
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    log('error', `Scan failed: ${message}`);
    const choice = await vscode.window.showErrorMessage(
      `ExtCheckup: Scan failed: ${message}`,
      'Show Logs',
    );
    if (choice === 'Show Logs') {
      showLogs();
    }
    return;
  }

  const prevStored: unknown = context.workspaceState.get(LAST_REPORT_KEY);
  const previousReport = isValidStoredReport(prevStored) ? prevStored : null;
  const baseReport: ScanReport =
    extraDiagnostics.length > 0
      ? { ...rawReport, diagnostics: [...extraDiagnostics, ...rawReport.diagnostics] }
      : rawReport;
  const report: ScanReport = previousReport
    ? { ...baseReport, diff: diffReports(previousReport, baseReport) }
    : baseReport;

  await context.workspaceState.update(LAST_REPORT_KEY, report);
  log(
    'info',
    `Scan completed: ${report.discovered} discovered, ${report.extensions.length} reported.`,
  );
  await showReportHandler(context);
}

/**
 * Handler for `extCheckup.showLogs`.
 */
export async function showLogsHandler(_context: vscode.ExtensionContext): Promise<void> {
  showLogs();
}

/**
 * Handler for `extCheckup.showReport`.
 *
 * Shows an info/warning message when no valid stored report exists; otherwise
 * opens or refreshes the single report webview panel.
 */
export async function showReportHandler(context: vscode.ExtensionContext): Promise<void> {
  const stored: unknown = context.workspaceState.get(LAST_REPORT_KEY);
  if (stored === undefined || stored === null) {
    await vscode.window.showInformationMessage(
      'ExtCheckup: No scan report available yet. Run "ExtCheckup: Scan Installed Extensions" first.',
    );
    return;
  }
  if (!isValidStoredReport(stored)) {
    await vscode.window.showWarningMessage(
      'ExtCheckup: Stored scan report is invalid. Run "ExtCheckup: Scan Installed Extensions" to regenerate it.',
    );
    return;
  }
  showReportPanel(context, stored, async () => {
    await exportReportHandler(context);
  });
}

/**
 * Handler for `extCheckup.exportReport`.
 *
 * Prompts for Markdown, JSON or counts only, resolves `config.exportDirectory || os.homedir()`,
 * writes atomically, and offers an "Open" notification action.
 */
export async function exportReportHandler(context: vscode.ExtensionContext): Promise<void> {
  const stored: unknown = context.workspaceState.get(LAST_REPORT_KEY);
  if (stored === undefined || stored === null) {
    await vscode.window.showInformationMessage(
      'ExtCheckup: No scan report available to export. Run "ExtCheckup: Scan Installed Extensions" first.',
    );
    return;
  }
  if (!isValidStoredReport(stored)) {
    await vscode.window.showWarningMessage(
      'ExtCheckup: Stored scan report is invalid and cannot be exported.',
    );
    return;
  }

  const format = await vscode.window.showQuickPick(['Markdown', 'JSON', 'Counts only (JSON)'], {
    placeHolder: 'Choose export format for ExtCheckup report',
  });
  if (format !== 'Markdown' && format !== 'JSON' && format !== 'Counts only (JSON)') {
    return;
  }

  const { config } = readConfig(readWorkspaceRawConfig());
  const targetDir = config.exportDirectory.trim().length > 0 ? config.exportDirectory : homedir();
  const ext = format === 'Markdown' ? 'md' : 'json';
  const suffix = randomBytes(4).toString('hex');
  const prefix = format === 'Counts only (JSON)' ? 'extcheckup-counts' : 'extcheckup-report';
  const filename = `${prefix}-${formatExportTimestamp(new Date())}-${suffix}.${ext}`;
  const render = {
    Markdown: renderReportMarkdown,
    JSON: renderReportJson,
    'Counts only (JSON)': renderReportCounts,
  };
  const contents = render[format](stored);

  let writtenPath: string;
  try {
    writtenPath = writeReportAtomic(targetDir, filename, contents);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await vscode.window.showErrorMessage(`ExtCheckup: Failed to export report: ${message}`);
    return;
  }

  const choice = await vscode.window.showInformationMessage(
    `ExtCheckup: Report exported to ${writtenPath}`,
    'Open',
  );
  if (choice === 'Open') {
    await vscode.window.showTextDocument(vscode.Uri.file(writtenPath));
  }
}
