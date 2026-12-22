/**
 * Cross-fork installed extension discovery and normalization.
 *
 * Read-only: never writes to extension directories and never executes or
 * imports any extension code.
 */

import type { Dirent } from 'node:fs';
import { readdir, readFile, realpath } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  type EditorFork,
  extensionKey,
  type InstalledExtension,
  type ScanDiagnostic,
  type ScannedRoot,
} from '../types';
import { parseExtensionsJson, type StateFileEntry } from './extensions-json';
import { loadExtension } from './manifest';
import { compareVersions, parseDirNameCandidates } from './package-info';
import { defaultRoots, profileStateDirs, type RootSpec } from './roots';

export interface DiscoverOptions {
  readonly extraRoots?: readonly RootSpec[];
  readonly homeDir?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly defaultRoots?: readonly RootSpec[];
}

export interface DiscoverResult {
  readonly extensions: readonly InstalledExtension[];
  readonly roots: readonly ScannedRoot[];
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

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

async function readObsoleteSet(
  rootRealPath: string,
  diagnostics: ScanDiagnostic[],
): Promise<ReadonlySet<string>> {
  const obsoletePath = join(rootRealPath, '.obsolete');
  let rawText: string;
  try {
    rawText = await readFile(obsoletePath, 'utf8');
  } catch (err) {
    if (!isEnoent(err)) {
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Could not read .obsolete file: ${message}`,
        path: obsoletePath,
      });
    }
    return new Set();
  }

  try {
    const parsed: unknown = JSON.parse(rawText);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      diagnostics.push({
        level: 'warn',
        message: 'Malformed .obsolete file (expected JSON object).',
        path: obsoletePath,
      });
      return new Set();
    }
    const result = new Set<string>();
    for (const [name, flag] of Object.entries(parsed as Record<string, unknown>)) {
      if (flag === true) {
        result.add(name);
      }
    }
    return result;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'warn',
      message: `Malformed .obsolete JSON: ${message}`,
      path: obsoletePath,
    });
    return new Set();
  }
}

async function listProfileStateFiles(
  profilesDir: string,
  diagnostics: ScanDiagnostic[],
): Promise<string[]> {
  let dirents: Dirent[];
  try {
    dirents = await readdir(profilesDir, { withFileTypes: true });
  } catch (err) {
    if (!isEnoent(err)) {
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Could not read profiles directory: ${message}`,
        path: profilesDir,
      });
    }
    return [];
  }

  const files: string[] = [];
  for (const dirent of dirents) {
    if (dirent.isDirectory()) {
      files.push(join(profilesDir, dirent.name, 'extensions.json'));
    }
  }
  files.sort(compareStrings);
  return files;
}

async function scanViaStateEntries(
  entries: readonly StateFileEntry[],
  rootRealPath: string,
  fork: EditorFork,
  diagnostics: ScanDiagnostic[],
): Promise<InstalledExtension[]> {
  const byKey = new Map<string, InstalledExtension>();
  for (const entry of entries) {
    const loaded = await loadExtension(entry.resolvedDir, rootRealPath, fork);
    diagnostics.push(...loaded.diagnostics);
    if (loaded.extension && !byKey.has(loaded.extension.installationKey)) {
      byKey.set(loaded.extension.installationKey, loaded.extension);
    }
  }
  return [...byKey.values()];
}

async function scanViaFallbackDirs(
  rootRealPath: string,
  fork: EditorFork,
  diagnostics: ScanDiagnostic[],
): Promise<InstalledExtension[]> {
  let dirents: Dirent[];
  try {
    dirents = await readdir(rootRealPath, { withFileTypes: true });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'warn',
      message: `Could not read extensions root: ${message}`,
      path: rootRealPath,
    });
    return [];
  }

  const obsolete = await readObsoleteSet(rootRealPath, diagnostics);
  const grouped = new Map<string, InstalledExtension[]>();

  for (const dirent of dirents) {
    if (!dirent.isDirectory() && !dirent.isSymbolicLink()) {
      continue;
    }
    const dirName = dirent.name;
    if (obsolete.has(dirName)) {
      diagnostics.push({
        level: 'info',
        message: `Skipping obsolete extension directory "${dirName}".`,
        path: join(rootRealPath, dirName),
      });
      continue;
    }

    const candidates = parseDirNameCandidates(dirName);
    if (candidates.length === 0) {
      diagnostics.push({
        level: 'info',
        message: `Skipping non-extension directory "${dirName}".`,
        path: join(rootRealPath, dirName),
      });
      continue;
    }

    const candidateDir = join(rootRealPath, dirName);
    const loaded = await loadExtension(candidateDir, rootRealPath, fork);
    diagnostics.push(...loaded.diagnostics);
    if (!loaded.extension) {
      continue;
    }

    const { id } = loaded.extension;
    const matchedSplit = candidates.some(
      (c) =>
        c.publisher.toLowerCase() === id.publisher &&
        c.name.toLowerCase() === id.name &&
        c.version === id.version,
    );
    if (!matchedSplit) {
      diagnostics.push({
        level: 'warn',
        message: `Directory name "${dirName}" disagrees with manifest ${id.publisher}.${id.name}@${id.version}; trusting manifest.`,
        path: candidateDir,
      });
    }

    const logicalId = `${id.publisher}.${id.name}`;
    const list = grouped.get(logicalId);
    if (list) {
      list.push(loaded.extension);
    } else {
      grouped.set(logicalId, [loaded.extension]);
    }
  }

  const kept: InstalledExtension[] = [];
  for (const [logicalId, versions] of grouped.entries()) {
    if (versions.length === 1) {
      const only = versions[0];
      if (only) kept.push(only);
      continue;
    }
    const sorted = [...versions].sort((a, b) => {
      const cmp = compareVersions(b.id.version, a.id.version);
      if (cmp !== 0) return cmp;
      return compareStrings(a.installationKey, b.installationKey);
    });
    const best = sorted[0];
    if (best) {
      kept.push(best);
      diagnostics.push({
        level: 'warn',
        message: `Multiple versions of "${logicalId}" found in fallback scan (${versions.map((v) => v.id.version).join(', ')}); keeping ${best.id.version}.`,
        path: rootRealPath,
      });
    }
  }

  return kept;
}

/**
 * Discover and normalize installed extensions across all probed editor roots.
 *
 * @param options - Optional root/home/env overrides for testing or custom roots.
 * @returns Deterministically sorted extensions, probed root summaries, and diagnostics.
 */
export async function discoverExtensions(options: DiscoverOptions = {}): Promise<DiscoverResult> {
  const homeDir = options.homeDir ?? homedir();
  const env = options.env ?? process.env;
  const baseRoots = options.defaultRoots ?? defaultRoots(homeDir, env);
  const extraRoots = options.extraRoots ?? [];
  const allRoots: readonly RootSpec[] = [...baseRoots, ...extraRoots];

  const profileDirsByFork = new Map<EditorFork, string[]>();
  for (const candidate of profileStateDirs(homeDir, env)) {
    const existing = profileDirsByFork.get(candidate.fork);
    if (existing) {
      existing.push(candidate.path);
    } else {
      profileDirsByFork.set(candidate.fork, [candidate.path]);
    }
  }

  const diagnostics: ScanDiagnostic[] = [];
  const scannedRoots: ScannedRoot[] = [];
  const seenRealRoots = new Set<string>();
  const allExtensions = new Map<string, InstalledExtension>();

  for (const spec of allRoots) {
    const absPath = resolve(spec.path);
    let rootReal: string;
    try {
      rootReal = await realpath(absPath);
    } catch (err) {
      if (isEnoent(err)) {
        scannedRoots.push({
          path: absPath,
          fork: spec.fork,
          exists: false,
          extensionCount: 0,
        });
      } else {
        const message = err instanceof Error ? err.message : String(err);
        diagnostics.push({
          level: 'warn',
          message: `Could not access extensions root: ${message}`,
          path: absPath,
        });
        scannedRoots.push({
          path: absPath,
          fork: spec.fork,
          exists: true,
          extensionCount: 0,
        });
      }
      continue;
    }

    if (seenRealRoots.has(rootReal)) {
      continue;
    }
    seenRealRoots.add(rootReal);

    const defaultEntries: StateFileEntry[] = [];
    const profileEntries: StateFileEntry[] = [];

    const defaultStateFile = join(rootReal, 'extensions.json');
    const defaultParsed = await parseExtensionsJson(defaultStateFile, rootReal);
    diagnostics.push(...defaultParsed.diagnostics);
    if (defaultParsed.ok) {
      defaultEntries.push(...defaultParsed.entries);
    }

    const profileDirs = spec.fork === 'custom' ? [] : (profileDirsByFork.get(spec.fork) ?? []);
    for (const profilesDir of profileDirs) {
      const profileFiles = await listProfileStateFiles(profilesDir, diagnostics);
      for (const profileFile of profileFiles) {
        const parsed = await parseExtensionsJson(profileFile, rootReal);
        diagnostics.push(...parsed.diagnostics);
        if (parsed.ok) {
          profileEntries.push(...parsed.entries);
        }
      }
    }

    const foundByKey = new Map<string, InstalledExtension>();
    if (defaultParsed.ok) {
      const fromState = await scanViaStateEntries(
        [...defaultEntries, ...profileEntries],
        rootReal,
        spec.fork,
        diagnostics,
      );
      for (const ext of fromState) {
        foundByKey.set(ext.installationKey, ext);
      }
    } else {
      // A valid profile file must not suppress directory fallback when default extensions.json fails.
      const fromFallback = await scanViaFallbackDirs(rootReal, spec.fork, diagnostics);
      for (const ext of fromFallback) {
        foundByKey.set(ext.installationKey, ext);
      }
      if (profileEntries.length > 0) {
        const fromProfiles = await scanViaStateEntries(
          profileEntries,
          rootReal,
          spec.fork,
          diagnostics,
        );
        for (const ext of fromProfiles) {
          if (!foundByKey.has(ext.installationKey)) {
            foundByKey.set(ext.installationKey, ext);
          }
        }
      }
    }
    const found = [...foundByKey.values()];

    for (const ext of found) {
      if (!allExtensions.has(ext.installationKey)) {
        allExtensions.set(ext.installationKey, ext);
      }
    }

    scannedRoots.push({
      path: rootReal,
      fork: spec.fork,
      exists: true,
      extensionCount: found.length,
    });
  }

  const extensions = [...allExtensions.values()].sort((a, b) => {
    const keyCmp = compareStrings(extensionKey(a.id), extensionKey(b.id));
    if (keyCmp !== 0) return keyCmp;
    return compareStrings(a.installationKey, b.installationKey);
  });

  return { extensions, roots: scannedRoots, diagnostics };
}
