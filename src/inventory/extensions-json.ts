/**
 * Defensive parser for VS Code `extensions.json` state files (default and
 * per-profile). Distinguishes file-level failures (triggering directory-scan
 * fallback) from per-entry failures (skipping only the offending entry).
 */

import { isAbsolute, resolve } from 'node:path';
import type { ScanDiagnostic } from '../types';
import { MAX_STATE_FILE_BYTES, readContainedFile } from './manifest';

export interface StateFileEntry {
  readonly id: string;
  readonly version: string;
  readonly resolvedDir: string;
}

export type StateFileParseResult =
  | {
      readonly ok: true;
      readonly entries: readonly StateFileEntry[];
      readonly diagnostics: readonly ScanDiagnostic[];
    }
  | {
      readonly ok: false;
      readonly reason: 'missing' | 'unreadable' | 'malformed' | 'not-array';
      readonly diagnostics: readonly ScanDiagnostic[];
    };

const WINDOWS_DRIVE_URI_PATH_RE = /^\/([A-Za-z]):(\/|$)/;

/**
 * Convert a serialized VS Code `file` URI object's path to a native-style
 * filesystem path (Windows drive letters and UNC authorities).
 */
export function uriObjectToFsPath(record: Record<string, unknown>, rawPath: string): string {
  const isSerializedUri =
    record.scheme === 'file' ||
    typeof record.$mid === 'number' ||
    typeof record.authority === 'string';
  if (!isSerializedUri) {
    return rawPath;
  }
  const authority = typeof record.authority === 'string' ? record.authority : '';
  if (authority.length > 0 && rawPath.startsWith('/')) {
    return `//${authority}${rawPath}`;
  }
  const driveMatch = WINDOWS_DRIVE_URI_PATH_RE.exec(rawPath);
  if (driveMatch) {
    return rawPath.slice(1);
  }
  return rawPath;
}

function resolveEntryLocation(record: Record<string, unknown>, rootPath: string): string | null {
  // VS Code prefers entry-level relativeLocation over legacy absolute location.path.
  if (typeof record.relativeLocation === 'string' && record.relativeLocation.trim().length > 0) {
    return resolve(rootPath, record.relativeLocation.trim());
  }

  const location = record.location;
  if (typeof location === 'string') {
    const trimmed = location.trim();
    if (trimmed.length === 0) return null;
    return isAbsolute(trimmed) ? resolve(trimmed) : resolve(rootPath, trimmed);
  }
  if (typeof location !== 'object' || location === null) {
    return null;
  }
  const locObj = location as Record<string, unknown>;
  if (typeof locObj.path === 'string' && locObj.path.trim().length > 0) {
    const converted = uriObjectToFsPath(locObj, locObj.path.trim());
    return isAbsolute(converted) ? resolve(converted) : resolve(rootPath, converted);
  }
  if (typeof locObj.relativeLocation === 'string' && locObj.relativeLocation.trim().length > 0) {
    return resolve(rootPath, locObj.relativeLocation.trim());
  }
  return null;
}

/**
 * Read and parse an `extensions.json` state file.
 *
 * File-level errors return `{ ok: false, reason, diagnostics }`. A structurally
 * valid array returns `{ ok: true, entries, diagnostics }` even when individual
 * entries are invalid and skipped with `warn` diagnostics.
 *
 * @param filePath - Path to `extensions.json`.
 * @param rootRealPath - Realpath of the extensions root used to resolve relative locations.
 * @param expectedDirReal - Realpath of the directory that must contain `filePath` (defaults to `rootRealPath`).
 */
export async function parseExtensionsJson(
  filePath: string,
  rootRealPath: string,
  expectedDirReal: string = rootRealPath,
): Promise<StateFileParseResult> {
  const read = await readContainedFile(filePath, expectedDirReal, MAX_STATE_FILE_BYTES);
  if (!read.ok) {
    if (read.reason === 'missing') {
      return { ok: false, reason: 'missing', diagnostics: [] };
    }
    return {
      ok: false,
      reason: 'unreadable',
      diagnostics: [
        {
          level: 'warn',
          message: `Skipping extensions state file: ${read.message}`,
          path: filePath,
        },
      ],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(read.content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      reason: 'malformed',
      diagnostics: [
        {
          level: 'warn',
          message: `Malformed extensions state file JSON: ${message}`,
          path: filePath,
        },
      ],
    };
  }

  if (!Array.isArray(parsed)) {
    return {
      ok: false,
      reason: 'not-array',
      diagnostics: [
        {
          level: 'warn',
          message: 'Extensions state file top-level value is not an array.',
          path: filePath,
        },
      ],
    };
  }

  const entries: StateFileEntry[] = [];
  const diagnostics: ScanDiagnostic[] = [];

  for (let i = 0; i < parsed.length; i++) {
    const item: unknown = parsed[i];
    if (typeof item !== 'object' || item === null) {
      diagnostics.push({
        level: 'warn',
        message: `Skipping non-object entry #${i} in extensions state file.`,
        path: filePath,
      });
      continue;
    }

    const record = item as Record<string, unknown>;
    const identifier = record.identifier;
    const rawId =
      typeof identifier === 'object' && identifier !== null
        ? (identifier as Record<string, unknown>).id
        : undefined;
    const rawVersion = record.version;

    if (typeof rawId !== 'string' || rawId.trim().length === 0) {
      diagnostics.push({
        level: 'warn',
        message: `Skipping entry #${i} with missing identifier.id in extensions state file.`,
        path: filePath,
      });
      continue;
    }

    if (typeof rawVersion !== 'string' || rawVersion.trim().length === 0) {
      diagnostics.push({
        level: 'warn',
        message: `Skipping entry "${rawId}" with missing version in extensions state file.`,
        path: filePath,
      });
      continue;
    }

    const resolvedDir = resolveEntryLocation(record, rootRealPath);
    if (resolvedDir === null) {
      diagnostics.push({
        level: 'warn',
        message: `Skipping entry "${rawId}" with unusable location in extensions state file.`,
        path: filePath,
      });
      continue;
    }

    entries.push({
      id: rawId.trim(),
      version: rawVersion.trim(),
      resolvedDir,
    });
  }

  return { ok: true, entries, diagnostics };
}
