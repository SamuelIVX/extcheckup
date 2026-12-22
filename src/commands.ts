/**
 * Command handlers for ExtCheckup.
 *
 * Phase 06 wires `scanHandler` to `runScan`; phase 07 implements
 * `showReportHandler` and `exportReportHandler`; phase 08 moves `scanHandler`
 * onto the isolated worker runner.
 */

import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import { readConfig } from './config';
import { runScan } from './scan';
import type { ThreatIntelAdapter } from './threat';
import { createIsMaliciousAdapter } from './threat/ismalicious';
import { TOOL_VERSION } from './version';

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

async function getOrCreateCacheKey(context: vscode.ExtensionContext): Promise<Buffer> {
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
}

/**
 * Handler for `extCheckup.scan`.
 *
 * Reads machine-scoped settings, resolves optional threat-intel adapters and
 * cache HMAC key only when `threatIntelEnabled` is true, runs `runScan`, saves
 * the report in `workspaceState`, and invokes `showReportHandler`.
 */
export async function scanHandler(context: vscode.ExtensionContext): Promise<void> {
  const { config } = readConfig(readWorkspaceRawConfig());

  let threatIntel:
    | {
        readonly adapters: readonly ThreatIntelAdapter[];
        readonly metadataAdapter: null;
        readonly cacheDir: string;
        readonly cacheKey: Buffer;
      }
    | undefined;

  if (config.threatIntelEnabled) {
    const cacheKey = await getOrCreateCacheKey(context);
    const adapters: ThreatIntelAdapter[] = [];
    const apiKey = await context.secrets.get(ISMALICIOUS_API_KEY_SECRET);
    const apiSecret = await context.secrets.get(ISMALICIOUS_API_SECRET_SECRET);
    if (apiKey && apiSecret) {
      adapters.push(createIsMaliciousAdapter({ apiKey, apiSecret, timeoutMs: config.timeoutMs }));
    }
    threatIntel = {
      adapters,
      metadataAdapter: null,
      cacheDir: context.globalStorageUri.fsPath,
      cacheKey,
    };
  }

  const report = await runScan({
    config,
    toolVersion: TOOL_VERSION,
    threatIntel,
  });

  await context.workspaceState.update(LAST_REPORT_KEY, report);
  await showReportHandler(context);
}

/**
 * Placeholder handler for `extCheckup.showReport` (implemented in phase 07).
 */
export async function showReportHandler(_context: vscode.ExtensionContext): Promise<void> {
  await vscode.window.showInformationMessage(
    'ExtCheckup: extCheckup.showReport is not implemented yet.',
  );
}

/**
 * Placeholder handler for `extCheckup.exportReport` (implemented in phase 07).
 */
export async function exportReportHandler(_context: vscode.ExtensionContext): Promise<void> {
  await vscode.window.showInformationMessage(
    'ExtCheckup: extCheckup.exportReport is not implemented yet.',
  );
}
