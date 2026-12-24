/**
 * Path containment enforcement, manifest reading/validation, and `main` entry
 * resolution for discovered extensions.
 */

import type { Stats } from 'node:fs';
import { readFile, realpath, stat } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import {
  type EditorFork,
  type ExtensionId,
  type ExtensionManifest,
  extensionKey,
  type InstalledExtension,
  type ScanDiagnostic,
} from '../types';

/**
 * Check whether `target` is equal to `root` or strictly inside `root`.
 *
 * Appends a path separator only when `root` does not already end with one, so
 * filesystem roots (`/`, Windows drive roots) accept their children while
 * sibling-prefix lookalikes (`/root-evil`) are rejected.
 */
export function isInside(root: string, target: string): boolean {
  if (target === root) {
    return true;
  }
  const prefix = root.endsWith(sep) ? root : `${root}${sep}`;
  return target.startsWith(prefix);
}

export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
export const MAX_STATE_FILE_BYTES = 16 * 1024 * 1024;

export type ContainedReadResult =
  | { readonly ok: true; readonly realPath: string; readonly content: string }
  | {
      readonly ok: false;
      readonly reason: 'missing' | 'outside' | 'not-file' | 'too-large' | 'unreadable';
      readonly message: string;
    };

/**
 * Resolve `filePath` via `realpath`, enforce containment under `expectedDirReal`,
 * confirm it is a regular file within `maxBytes`, and read it as UTF-8.
 *
 * SECURITY: prevents symlink traversal (CWE-59) and guards against non-regular
 * or oversized metadata files stalling or exhausting inventory memory.
 */
export async function readContainedFile(
  filePath: string,
  expectedDirReal: string,
  maxBytes: number,
): Promise<ContainedReadResult> {
  let fileReal: string;
  try {
    fileReal = await realpath(filePath);
  } catch (err) {
    if (isEnoent(err)) {
      return { ok: false, reason: 'missing', message: 'File does not exist.' };
    }
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, reason: 'unreadable', message };
  }

  if (!isInside(expectedDirReal, fileReal)) {
    return {
      ok: false,
      reason: 'outside',
      message: 'Path resolves outside its expected directory.',
    };
  }

  let fileStat: Stats;
  try {
    fileStat = await stat(fileReal);
  } catch (err) {
    if (isEnoent(err)) {
      return { ok: false, reason: 'missing', message: 'File does not exist.' };
    }
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, reason: 'unreadable', message };
  }

  if (!fileStat.isFile()) {
    return {
      ok: false,
      reason: 'not-file',
      message: 'Path is not a regular file.',
    };
  }

  if (fileStat.size > maxBytes) {
    return {
      ok: false,
      reason: 'too-large',
      message: `File size ${fileStat.size} bytes exceeds limit of ${maxBytes} bytes.`,
    };
  }

  try {
    const content = await readFile(fileReal, 'utf8');
    return { ok: true, realPath: fileReal, content };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { ok: false, reason: 'unreadable', message };
  }
}

function asNonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function asStringArray(
  value: unknown,
  fieldName: string,
  diagnostics: ScanDiagnostic[],
  manifestPath: string,
): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const items: string[] = [];
  let invalidCount = 0;
  for (const item of value) {
    if (typeof item === 'string') {
      items.push(item);
    } else {
      invalidCount++;
    }
  }
  if (invalidCount > 0) {
    diagnostics.push({
      level: 'warn',
      message: `Manifest field "${fieldName}" contained ${invalidCount} non-string element(s); ignoring invalid entries.`,
      path: manifestPath,
    });
  }
  return items;
}

function parseManifest(
  raw: unknown,
  diagnostics: ScanDiagnostic[],
  manifestPath: string,
): ExtensionManifest | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const name = asNonEmptyString(obj.name);
  const publisher = asNonEmptyString(obj.publisher);
  const version = asNonEmptyString(obj.version);
  if (!name || !publisher || !version) {
    return null;
  }

  const enginesRaw = obj.engines;
  const engines =
    typeof enginesRaw === 'object' && enginesRaw !== null && !Array.isArray(enginesRaw)
      ? {
          vscode:
            typeof (enginesRaw as Record<string, unknown>).vscode === 'string'
              ? ((enginesRaw as Record<string, unknown>).vscode as string)
              : undefined,
        }
      : undefined;

  let repository: string | { readonly url?: string } | undefined;
  if (typeof obj.repository === 'string') {
    repository = obj.repository;
  } else if (
    typeof obj.repository === 'object' &&
    obj.repository !== null &&
    !Array.isArray(obj.repository)
  ) {
    const repoUrl = (obj.repository as Record<string, unknown>).url;
    repository = typeof repoUrl === 'string' ? { url: repoUrl } : {};
  }

  return {
    name,
    publisher,
    version,
    displayName: typeof obj.displayName === 'string' ? obj.displayName : undefined,
    description: typeof obj.description === 'string' ? obj.description : undefined,
    engines,
    activationEvents: asStringArray(
      obj.activationEvents,
      'activationEvents',
      diagnostics,
      manifestPath,
    ),
    main: typeof obj.main === 'string' ? obj.main : undefined,
    extensionDependencies: asStringArray(
      obj.extensionDependencies,
      'extensionDependencies',
      diagnostics,
      manifestPath,
    ),
    extensionPack: asStringArray(obj.extensionPack, 'extensionPack', diagnostics, manifestPath),
    repository,
    license: typeof obj.license === 'string' ? obj.license : undefined,
  };
}

export interface LoadExtensionResult {
  readonly extension: InstalledExtension | null;
  readonly diagnostics: readonly ScanDiagnostic[];
}

function resolveNlsValue(value: string, nls: Readonly<Record<string, unknown>> | null): string {
  if (!nls || value.length < 3 || !value.startsWith('%') || !value.endsWith('%')) {
    return value;
  }
  const key = value.slice(1, -1);
  if (!Object.hasOwn(nls, key)) {
    return value;
  }
  const entry = nls[key];
  if (typeof entry === 'string' && entry.length > 0) {
    return entry;
  }
  if (
    entry !== null &&
    typeof entry === 'object' &&
    !Array.isArray(entry) &&
    typeof (entry as Record<string, unknown>).message === 'string' &&
    ((entry as Record<string, unknown>).message as string).length > 0
  ) {
    return (entry as Record<string, unknown>).message as string;
  }
  return value;
}

function isEnoent(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: string }).code === 'ENOENT'
  );
}

/**
 * Validate containment for a candidate extension directory and its
 * `package.json`, parse the manifest, and resolve `main`.
 *
 * SECURITY: enforces `realpath` containment for the extension directory under
 * `rootRealPath`, for `package.json` under `installDirReal`, and for `main`
 * under `installDirReal`.
 *
 * @param candidateDir - Candidate extension directory path.
 * @param rootRealPath - Realpath of the owning extensions root.
 * @param fork - Editor fork owning this root.
 */
export async function loadExtension(
  candidateDir: string,
  rootRealPath: string,
  fork: EditorFork,
): Promise<LoadExtensionResult> {
  const diagnostics: ScanDiagnostic[] = [];

  let installDirReal: string;
  try {
    installDirReal = await realpath(candidateDir);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'warn',
      message: `Skipping unreadable or missing extension directory: ${message}`,
      path: candidateDir,
    });
    return { extension: null, diagnostics };
  }

  if (!isInside(rootRealPath, installDirReal)) {
    diagnostics.push({
      level: 'warn',
      message: 'Skipping extension directory that resolves outside its extensions root.',
      path: candidateDir,
    });
    return { extension: null, diagnostics };
  }

  const manifestCandidate = join(installDirReal, 'package.json');
  const read = await readContainedFile(manifestCandidate, installDirReal, MAX_MANIFEST_BYTES);
  if (!read.ok) {
    const level = read.reason === 'missing' ? 'error' : 'warn';
    const message =
      read.reason === 'outside'
        ? 'Skipping extension whose package.json resolves outside its install directory.'
        : `Skipping extension with unusable package.json: ${read.message}`;
    diagnostics.push({ level, message, path: manifestCandidate });
    return { extension: null, diagnostics };
  }

  const manifestReal = read.realPath;
  let rawJson: unknown;
  try {
    rawJson = JSON.parse(read.content);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'error',
      message: `Skipping extension with invalid package.json: ${message}`,
      path: manifestReal,
    });
    return { extension: null, diagnostics };
  }

  const manifest = parseManifest(rawJson, diagnostics, manifestReal);
  if (!manifest) {
    diagnostics.push({
      level: 'error',
      message:
        'Skipping extension whose package.json lacks valid non-empty name, publisher, or version.',
      path: manifestReal,
    });
    return { extension: null, diagnostics };
  }

  let mainEntry: string | null = null;
  if (manifest.main && manifest.main.trim().length > 0) {
    const mainSpec = manifest.main.trim();
    const mainDirOnly = /[\\/]$/.test(mainSpec);
    const mainCandidate = resolve(installDirReal, mainSpec);
    if (!isInside(installDirReal, mainCandidate)) {
      diagnostics.push({
        level: 'warn',
        message: `Ignoring main entry "${manifest.main}" because it escapes the install directory.`,
        path: manifestReal,
      });
    } else {
      const IMPLICIT_EXTS = ['.js', '.json', '.node'] as const;
      const fileCandidates = mainDirOnly
        ? [mainCandidate]
        : [mainCandidate, ...IMPLICIT_EXTS.map((ext) => `${mainCandidate}${ext}`)];
      let sawDirectory: string | null = null;
      let sawEscaping = false;
      let sawUnreadable: string | null = null;
      let sawInvalidNestedPkg = false;
      let resolvedMain: string | null = null;

      // 1. Node resolves file candidates before directory candidates (unless trailing separator).
      for (const candidate of fileCandidates) {
        if (!isInside(installDirReal, candidate)) {
          sawEscaping = true;
          break;
        }
        try {
          const candidateReal = await realpath(candidate);
          if (!isInside(installDirReal, candidateReal)) {
            sawEscaping = true;
            break;
          }
          const candidateStat = await stat(candidateReal);
          if (candidateStat.isFile() && !mainDirOnly) {
            resolvedMain = candidateReal;
            break;
          }
          if (candidateStat.isDirectory() && candidate === mainCandidate) {
            sawDirectory = candidateReal;
            if (mainDirOnly) break;
          }
        } catch (err) {
          if (!isEnoent(err) && sawUnreadable === null) {
            sawUnreadable = err instanceof Error ? err.message : String(err);
          }
        }
      }

      // 2. Inspect directory only if no file candidate matched and nothing escaped.
      if (resolvedMain === null && !sawEscaping && sawDirectory !== null) {
        const dirCandidates: string[] = [];
        const dirPkgPath = join(sawDirectory, 'package.json');
        if (isInside(installDirReal, dirPkgPath)) {
          const pkgRead = await readContainedFile(dirPkgPath, installDirReal, MAX_MANIFEST_BYTES);
          if (pkgRead.ok) {
            let parsed: unknown;
            try {
              parsed = JSON.parse(pkgRead.content) as unknown;
            } catch (parseErr) {
              sawInvalidNestedPkg = true;
              sawUnreadable = parseErr instanceof Error ? parseErr.message : String(parseErr);
            }
            if (
              !sawInvalidNestedPkg &&
              parsed !== null &&
              typeof parsed === 'object' &&
              !Array.isArray(parsed) &&
              typeof (parsed as Record<string, unknown>).main === 'string'
            ) {
              const dirMain = ((parsed as Record<string, unknown>).main as string).trim();
              if (dirMain.length > 0) {
                const dirMainDirOnly = /[\\/]$/.test(dirMain);
                const dirMainBase = resolve(sawDirectory, dirMain);
                if (!isInside(installDirReal, dirMainBase)) {
                  sawEscaping = true;
                } else {
                  if (!dirMainDirOnly) {
                    dirCandidates.push(
                      dirMainBase,
                      ...IMPLICIT_EXTS.map((ext) => `${dirMainBase}${ext}`),
                    );
                  }
                  for (const ext of IMPLICIT_EXTS) {
                    dirCandidates.push(join(dirMainBase, `index${ext}`));
                  }
                }
              }
            }
          } else if (pkgRead.reason === 'outside') {
            sawEscaping = true;
          } else if (pkgRead.reason !== 'missing') {
            sawInvalidNestedPkg = true;
            sawUnreadable = pkgRead.message;
          }
        } else {
          sawEscaping = true;
        }

        if (!sawEscaping && !sawInvalidNestedPkg) {
          for (const ext of IMPLICIT_EXTS) {
            dirCandidates.push(join(sawDirectory, `index${ext}`));
          }

          for (const dirCandidate of dirCandidates) {
            if (!isInside(installDirReal, dirCandidate)) {
              sawEscaping = true;
              break;
            }
            try {
              const dirReal = await realpath(dirCandidate);
              if (!isInside(installDirReal, dirReal)) {
                sawEscaping = true;
                break;
              }
              const dirStat = await stat(dirReal);
              if (dirStat.isFile()) {
                resolvedMain = dirReal;
                break;
              }
            } catch (dirErr) {
              if (!isEnoent(dirErr) && sawUnreadable === null) {
                sawUnreadable = dirErr instanceof Error ? dirErr.message : String(dirErr);
              }
            }
          }
        }
      }

      if (resolvedMain !== null) {
        mainEntry = resolvedMain;
      } else if (sawEscaping) {
        diagnostics.push({
          level: 'warn',
          message: `Ignoring main entry "${manifest.main}" because it resolves outside the install directory.`,
          path: manifestReal,
        });
      } else if (sawInvalidNestedPkg && sawUnreadable !== null) {
        diagnostics.push({
          level: 'warn',
          message: `Ignoring invalid nested package.json for main entry "${manifest.main}": ${sawUnreadable}`,
          path: manifestReal,
        });
      } else if (sawDirectory !== null) {
        diagnostics.push({
          level: 'warn',
          message: `Ignoring main entry "${manifest.main}" because it is not a regular file.`,
          path: sawDirectory,
        });
      } else if (sawUnreadable !== null) {
        diagnostics.push({
          level: 'warn',
          message: `Ignoring unreadable main entry "${manifest.main}": ${sawUnreadable}`,
          path: manifestReal,
        });
      } else {
        diagnostics.push({
          level: 'warn',
          message: `Ignoring missing main entry "${manifest.main}".`,
          path: manifestReal,
        });
      }
    }
  }

  let nls: Record<string, unknown> | null = null;
  const rawDisplayName = manifest.displayName ?? manifest.name;
  const rawDescription = manifest.description ?? '';
  const needsNls =
    (rawDisplayName.startsWith('%') && rawDisplayName.endsWith('%')) ||
    (rawDescription.startsWith('%') && rawDescription.endsWith('%'));
  if (needsNls) {
    const nlsRead = await readContainedFile(
      join(installDirReal, 'package.nls.json'),
      installDirReal,
      MAX_MANIFEST_BYTES,
    );
    if (nlsRead.ok) {
      try {
        const parsed = JSON.parse(nlsRead.content) as unknown;
        if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
          nls = parsed as Record<string, unknown>;
        }
      } catch {
        // Leave placeholders unresolved if package.nls.json is malformed.
      }
    }
  }

  const id: ExtensionId = {
    publisher: manifest.publisher.toLowerCase(),
    name: manifest.name.toLowerCase(),
    version: manifest.version,
  };
  const installationKey = JSON.stringify([extensionKey(id), installDirReal]);

  const extension: InstalledExtension = {
    id,
    displayName: resolveNlsValue(rawDisplayName, nls),
    description: resolveNlsValue(rawDescription, nls),
    installDir: installDirReal,
    installationKey,
    manifestPath: manifestReal,
    mainEntry,
    manifest,
    fork,
    rootPath: rootRealPath,
  };

  return { extension, diagnostics };
}
