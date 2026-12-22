/**
 * Path containment enforcement, manifest reading/validation, and `main` entry
 * resolution for discovered extensions.
 */

import { readFile, realpath } from 'node:fs/promises';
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

function asNonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function asStringArray(value: unknown): readonly string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const items = value.filter((item): item is string => typeof item === 'string');
  return items;
}

function parseManifest(raw: unknown): ExtensionManifest | null {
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
    activationEvents: asStringArray(obj.activationEvents),
    main: typeof obj.main === 'string' ? obj.main : undefined,
    extensionDependencies: asStringArray(obj.extensionDependencies),
    extensionPack: asStringArray(obj.extensionPack),
    repository,
    license: typeof obj.license === 'string' ? obj.license : undefined,
  };
}

export interface LoadExtensionResult {
  readonly extension: InstalledExtension | null;
  readonly diagnostics: readonly ScanDiagnostic[];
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
  let manifestReal: string;
  try {
    manifestReal = await realpath(manifestCandidate);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: isEnoent(err) ? 'error' : 'warn',
      message: `Skipping extension with unreadable or missing package.json: ${message}`,
      path: manifestCandidate,
    });
    return { extension: null, diagnostics };
  }

  if (!isInside(installDirReal, manifestReal)) {
    diagnostics.push({
      level: 'warn',
      message: 'Skipping extension whose package.json resolves outside its install directory.',
      path: manifestCandidate,
    });
    return { extension: null, diagnostics };
  }

  let rawJson: unknown;
  try {
    const text = await readFile(manifestReal, 'utf8');
    rawJson = JSON.parse(text);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'error',
      message: `Skipping extension with invalid package.json: ${message}`,
      path: manifestReal,
    });
    return { extension: null, diagnostics };
  }

  const manifest = parseManifest(rawJson);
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
    const mainCandidate = resolve(installDirReal, manifest.main);
    if (!isInside(installDirReal, mainCandidate)) {
      diagnostics.push({
        level: 'warn',
        message: `Ignoring main entry "${manifest.main}" because it escapes the install directory.`,
        path: manifestReal,
      });
    } else {
      try {
        const mainReal = await realpath(mainCandidate);
        if (!isInside(installDirReal, mainReal)) {
          diagnostics.push({
            level: 'warn',
            message: `Ignoring main entry "${manifest.main}" because it resolves outside the install directory.`,
            path: manifestReal,
          });
        } else {
          mainEntry = mainReal;
        }
      } catch {
        mainEntry = null;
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
    displayName: manifest.displayName ?? manifest.name,
    description: manifest.description ?? '',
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
