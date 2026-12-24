/**
 * Configuration model, defaults, and fail-closed validation for ExtCheckup.
 */

import type { ScanDiagnostic, Severity } from './types';

export interface ExtCheckupConfig {
  readonly roots: readonly string[];
  readonly threatIntelEnabled: boolean;
  readonly blocklistUrl: string;
  readonly metadataEnabled: boolean;
  readonly maxFileBytes: number;
  readonly maxFilesPerExtension: number;
  readonly maxTotalBytesPerExtension: number;
  readonly timeoutMs: number;
  readonly concurrency: number;
  readonly severityThreshold: Severity;
  readonly exportDirectory: string;
}

export const DEFAULT_CONFIG: ExtCheckupConfig = {
  roots: [],
  threatIntelEnabled: false,
  blocklistUrl: 'https://main.vscode-cdn.net/extensions/marketplace.json',
  metadataEnabled: false,
  maxFileBytes: 5_000_000,
  maxFilesPerExtension: 5_000,
  maxTotalBytesPerExtension: 100_000_000,
  timeoutMs: 20_000,
  concurrency: 2,
  severityThreshold: 'info',
  exportDirectory: '',
};

export interface ConfigResult {
  readonly config: ExtCheckupConfig;
  readonly diagnostics: readonly ScanDiagnostic[];
}

const VALID_SEVERITIES: ReadonlySet<string> = new Set<Severity>([
  'info',
  'low',
  'medium',
  'high',
  'critical',
]);

function warn(diagnostics: ScanDiagnostic[], key: string, detail: string): void {
  diagnostics.push({
    level: 'warn',
    message: `Invalid setting "${key}": ${detail}; using default.`,
  });
}

function readBoolean(
  raw: Record<string, unknown>,
  key: string,
  fallback: boolean,
  diagnostics: ScanDiagnostic[],
): boolean {
  if (!(key in raw) || raw[key] === undefined) {
    return fallback;
  }
  const value = raw[key];
  if (typeof value !== 'boolean') {
    warn(diagnostics, key, 'expected boolean');
    return fallback;
  }
  return value;
}

function readBoundedNumber(
  raw: Record<string, unknown>,
  key: string,
  fallback: number,
  options: { readonly min: number; readonly max?: number; readonly integer?: boolean },
  diagnostics: ScanDiagnostic[],
): number {
  if (!(key in raw) || raw[key] === undefined) {
    return fallback;
  }
  const value = raw[key];
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    warn(diagnostics, key, 'expected finite number');
    return fallback;
  }
  if (options.integer && !Number.isInteger(value)) {
    warn(diagnostics, key, 'expected integer');
    return fallback;
  }
  if (value < options.min) {
    warn(diagnostics, key, `must be >= ${options.min}`);
    return fallback;
  }
  if (options.max !== undefined && value > options.max) {
    warn(diagnostics, key, `must be <= ${options.max}`);
    return fallback;
  }
  return value;
}

function readStringArray(
  raw: Record<string, unknown>,
  key: string,
  fallback: readonly string[],
  diagnostics: ScanDiagnostic[],
): readonly string[] {
  if (!(key in raw) || raw[key] === undefined) {
    return fallback;
  }
  const value = raw[key];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    warn(diagnostics, key, 'expected array of strings');
    return fallback;
  }
  return [...value];
}

function readNonEmptyString(
  raw: Record<string, unknown>,
  key: string,
  fallback: string,
  diagnostics: ScanDiagnostic[],
): string {
  if (!(key in raw) || raw[key] === undefined) {
    return fallback;
  }
  const value = raw[key];
  if (typeof value !== 'string' || value.trim().length === 0) {
    warn(diagnostics, key, 'expected non-empty string');
    return fallback;
  }
  return value;
}

function readSeverity(
  raw: Record<string, unknown>,
  key: string,
  fallback: Severity,
  diagnostics: ScanDiagnostic[],
): Severity {
  if (!(key in raw) || raw[key] === undefined) {
    return fallback;
  }
  const value = raw[key];
  if (typeof value !== 'string' || !VALID_SEVERITIES.has(value)) {
    warn(diagnostics, key, 'expected one of info|low|medium|high|critical');
    return fallback;
  }
  return value as Severity;
}

function readExportDirectory(
  raw: Record<string, unknown>,
  key: string,
  fallback: string,
  diagnostics: ScanDiagnostic[],
): string {
  if (!(key in raw) || raw[key] === undefined) {
    return fallback;
  }
  const value = raw[key];
  // Empty string is a valid sentinel meaning the user's home directory (resolved in phase 07).
  if (typeof value !== 'string') {
    warn(diagnostics, key, 'expected string');
    return fallback;
  }
  return value;
}

/**
 * Validate and normalize raw `extCheckup.*` settings into an `ExtCheckupConfig`.
 *
 * Never throws on bad values; substitutes the documented default and records
 * a `warn` diagnostic naming the offending key.
 *
 * @param raw - Flat map keyed by full `extCheckup.*` setting id.
 * @returns Normalized config and any validation diagnostics.
 */
export function readConfig(raw: Record<string, unknown>): ConfigResult {
  const diagnostics: ScanDiagnostic[] = [];
  const config: ExtCheckupConfig = {
    roots: readStringArray(raw, 'extCheckup.roots', DEFAULT_CONFIG.roots, diagnostics),
    threatIntelEnabled: readBoolean(
      raw,
      'extCheckup.threatIntel.enabled',
      DEFAULT_CONFIG.threatIntelEnabled,
      diagnostics,
    ),
    blocklistUrl: readNonEmptyString(
      raw,
      'extCheckup.threatIntel.blocklistUrl',
      DEFAULT_CONFIG.blocklistUrl,
      diagnostics,
    ),
    metadataEnabled: readBoolean(
      raw,
      'extCheckup.threatIntel.metadataEnabled',
      DEFAULT_CONFIG.metadataEnabled,
      diagnostics,
    ),
    maxFileBytes: readBoundedNumber(
      raw,
      'extCheckup.scan.maxFileBytes',
      DEFAULT_CONFIG.maxFileBytes,
      { min: 1024, max: 50_000_000, integer: true },
      diagnostics,
    ),
    maxFilesPerExtension: readBoundedNumber(
      raw,
      'extCheckup.scan.maxFilesPerExtension',
      DEFAULT_CONFIG.maxFilesPerExtension,
      { min: 1, max: 100_000, integer: true },
      diagnostics,
    ),
    maxTotalBytesPerExtension: readBoundedNumber(
      raw,
      'extCheckup.scan.maxTotalBytesPerExtension',
      DEFAULT_CONFIG.maxTotalBytesPerExtension,
      { min: 1024, max: 1_000_000_000, integer: true },
      diagnostics,
    ),
    timeoutMs: readBoundedNumber(
      raw,
      'extCheckup.scan.timeoutMs',
      DEFAULT_CONFIG.timeoutMs,
      { min: 1000, max: 300_000, integer: true },
      diagnostics,
    ),
    concurrency: readBoundedNumber(
      raw,
      'extCheckup.scan.concurrency',
      DEFAULT_CONFIG.concurrency,
      { min: 1, max: 16, integer: true },
      diagnostics,
    ),
    severityThreshold: readSeverity(
      raw,
      'extCheckup.severityThreshold',
      DEFAULT_CONFIG.severityThreshold,
      diagnostics,
    ),
    exportDirectory: readExportDirectory(
      raw,
      'extCheckup.export.directory',
      DEFAULT_CONFIG.exportDirectory,
      diagnostics,
    ),
  };

  return { config, diagnostics };
}
