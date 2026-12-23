/**
 * Cross-fork installed extension discovery and normalization.
 *
 * Read-only: never writes to extension directories and never executes or
 * imports any extension code.
 */

import type { Dirent } from 'node:fs';
import { readdir, realpath } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  type EditorFork,
  extensionKey,
  type InstalledExtension,
  type InventoryFailure,
  type ScanDiagnostic,
  type ScannedRoot,
  type UnindexedCandidate,
} from '../types';
import { parseExtensionsJson, type StateFileEntry } from './extensions-json';
import { loadExtension, MAX_STATE_FILE_BYTES, readContainedFile } from './manifest';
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
  readonly failures?: readonly InventoryFailure[];
  readonly unindexed?: readonly UnindexedCandidate[];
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
  const read = await readContainedFile(obsoletePath, rootRealPath, MAX_STATE_FILE_BYTES);
  if (!read.ok) {
    if (read.reason !== 'missing') {
      diagnostics.push({
        level: 'warn',
        message: `Skipping .obsolete file: ${read.message}`,
        path: obsoletePath,
      });
    }
    return new Set();
  }

  try {
    const parsed: unknown = JSON.parse(read.content);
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

interface ProfileStateCandidate {
  readonly filePath: string;
  readonly profileDirReal: string;
}

async function listProfileStateFiles(
  profilesDir: string,
  diagnostics: ScanDiagnostic[],
): Promise<ProfileStateCandidate[]> {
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

  const candidates: ProfileStateCandidate[] = [];
  for (const dirent of dirents) {
    if (!dirent.isDirectory()) {
      continue;
    }
    const profileDir = join(profilesDir, dirent.name);
    try {
      const profileDirReal = await realpath(profileDir);
      candidates.push({
        filePath: join(profileDirReal, 'extensions.json'),
        profileDirReal,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Could not resolve profile directory: ${message}`,
        path: profileDir,
      });
    }
  }
  candidates.sort((a, b) => compareStrings(a.filePath, b.filePath));
  return candidates;
}

async function scanViaStateEntries(
  entries: readonly StateFileEntry[],
  rootRealPath: string,
  fork: EditorFork,
  diagnostics: ScanDiagnostic[],
  failures: InventoryFailure[],
  seenFailurePaths: Set<string>,
): Promise<InstalledExtension[]> {
  const byKey = new Map<string, InstalledExtension>();
  for (const entry of entries) {
    const loaded = await loadExtension(entry.resolvedDir, rootRealPath, fork);
    diagnostics.push(...loaded.diagnostics);
    if (loaded.extension) {
      const ext = loaded.extension;
      const manifestId = `${ext.id.publisher}.${ext.id.name}`;
      if (entry.id.toLowerCase() !== manifestId || entry.version !== ext.id.version) {
        diagnostics.push({
          level: 'warn',
          message: `State file lists ${entry.id}@${entry.version} but manifest declares ${manifestId}@${ext.id.version}; trusting manifest.`,
          path: ext.manifestPath,
        });
      }
      if (!byKey.has(ext.installationKey)) {
        byKey.set(ext.installationKey, ext);
      }
    } else {
      const key = resolve(entry.resolvedDir);
      if (!seenFailurePaths.has(key)) {
        seenFailurePaths.add(key);
        failures.push({
          path: entry.resolvedDir,
          rootPath: rootRealPath,
          fork,
          reason: loaded.diagnostics.at(-1)?.message ?? 'Failed to load extension manifest.',
        });
      }
    }
  }
  return [...byKey.values()];
}

async function reconcileRootDirs(
  rootRealPath: string,
  fork: EditorFork,
  indexedDirs: ReadonlySet<string>,
  diagnostics: ScanDiagnostic[],
  unindexed: UnindexedCandidate[],
): Promise<void> {
  let dirents: Dirent[];
  try {
    dirents = await readdir(rootRealPath, { withFileTypes: true });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'warn',
      message: `Could not reconcile extensions root: ${message}`,
      path: rootRealPath,
    });
    return;
  }

  const obsolete = await readObsoleteSet(rootRealPath, diagnostics);
  for (const dirent of dirents) {
    if (!dirent.isDirectory() && !dirent.isSymbolicLink()) {
      continue;
    }
    const dirName = dirent.name;
    if (parseDirNameCandidates(dirName).length === 0) {
      continue;
    }
    const candidatePath = join(rootRealPath, dirName);
    let candidateReal = candidatePath;
    try {
      candidateReal = await realpath(candidatePath);
    } catch {
      // Keep raw candidate path for reporting unindexed/broken directory.
    }
    if (indexedDirs.has(candidateReal)) {
      continue;
    }
    unindexed.push({
      dirName,
      path: candidatePath,
      rootPath: rootRealPath,
      fork,
      reason: obsolete.has(dirName) ? 'obsolete' : 'unindexed',
    });
  }
}

async function scanViaFallbackDirs(
  rootRealPath: string,
  fork: EditorFork,
  diagnostics: ScanDiagnostic[],
  failures: InventoryFailure[],
  unindexed: UnindexedCandidate[],
  seenFailurePaths: Set<string>,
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
      const obsoletePath = join(rootRealPath, dirName);
      unindexed.push({
        dirName,
        path: obsoletePath,
        rootPath: rootRealPath,
        fork,
        reason: 'obsolete',
      });
      diagnostics.push({
        level: 'info',
        message: `Skipping obsolete extension directory "${dirName}".`,
        path: obsoletePath,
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
      const key = resolve(candidateDir);
      if (!seenFailurePaths.has(key)) {
        seenFailurePaths.add(key);
        failures.push({
          path: candidateDir,
          rootPath: rootRealPath,
          fork,
          reason: loaded.diagnostics.at(-1)?.message ?? 'Failed to load extension manifest.',
        });
      }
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
    const deduped = new Map<string, InstalledExtension>();
    for (const v of versions) {
      if (!deduped.has(v.installationKey)) {
        deduped.set(v.installationKey, v);
      }
    }
    const uniqueVersions = [...deduped.values()];
    if (uniqueVersions.length === 1) {
      const only = uniqueVersions[0];
      if (only) kept.push(only);
      continue;
    }
    const sorted = uniqueVersions.sort((a, b) => {
      const cmp = compareVersions(b.id.version, a.id.version);
      if (cmp !== 0) return cmp;
      return compareStrings(a.installationKey, b.installationKey);
    });
    const best = sorted[0];
    if (best) {
      kept.push(best);
      for (const excluded of sorted.slice(1)) {
        const dirName = excluded.installDir.split(/[\\/]/).at(-1) ?? excluded.installDir;
        const reason =
          compareVersions(excluded.id.version, best.id.version) === 0
            ? 'duplicate-version'
            : 'older-version';
        unindexed.push({
          dirName,
          path: excluded.installDir,
          rootPath: rootRealPath,
          fork,
          reason,
        });
      }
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
  const failures: InventoryFailure[] = [];
  const seenFailurePaths = new Set<string>();
  const unindexed: UnindexedCandidate[] = [];
  const scannedRoots: ScannedRoot[] = [];
  const groupedRoots = new Map<
    string,
    { readonly primaryFork: EditorFork; readonly forks: EditorFork[] }
  >();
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

    // Scan each physical root once (attributed to the first fork that named it),
    // but retain all forks pointing at it so profile state lists from every fork merge.
    const existing = groupedRoots.get(rootReal);
    if (existing) {
      if (!existing.forks.includes(spec.fork)) {
        existing.forks.push(spec.fork);
      }
      continue;
    }
    groupedRoots.set(rootReal, { primaryFork: spec.fork, forks: [spec.fork] });
  }

  for (const [rootReal, { primaryFork, forks }] of groupedRoots.entries()) {
    const defaultEntries: StateFileEntry[] = [];
    const profileEntries: StateFileEntry[] = [];

    const defaultStateFile = join(rootReal, 'extensions.json');
    const defaultParsed = await parseExtensionsJson(defaultStateFile, rootReal, rootReal);
    diagnostics.push(...defaultParsed.diagnostics);
    if (defaultParsed.ok) {
      defaultEntries.push(...defaultParsed.entries);
    }

    for (const fork of forks) {
      const profileDirs = fork === 'custom' ? [] : (profileDirsByFork.get(fork) ?? []);
      for (const profilesDir of profileDirs) {
        const profileCandidates = await listProfileStateFiles(profilesDir, diagnostics);
        for (const candidate of profileCandidates) {
          const parsed = await parseExtensionsJson(
            candidate.filePath,
            rootReal,
            candidate.profileDirReal,
          );
          diagnostics.push(...parsed.diagnostics);
          if (parsed.ok) {
            profileEntries.push(...parsed.entries);
          }
        }
      }
    }

    const foundByKey = new Map<string, InstalledExtension>();
    if (defaultParsed.ok) {
      const allStateEntries = [...defaultEntries, ...profileEntries];
      const fromState = await scanViaStateEntries(
        allStateEntries,
        rootReal,
        primaryFork,
        diagnostics,
        failures,
        seenFailurePaths,
      );
      for (const ext of fromState) {
        foundByKey.set(ext.installationKey, ext);
      }
      // Include every accepted state entry path (even malformed manifests) so
      // reconciliation does not double-report an inventory failure as unindexed.
      const indexedDirs = new Set<string>();
      for (const entry of allStateEntries) {
        try {
          indexedDirs.add(await realpath(entry.resolvedDir));
        } catch {
          indexedDirs.add(entry.resolvedDir);
        }
      }
      await reconcileRootDirs(rootReal, primaryFork, indexedDirs, diagnostics, unindexed);
    } else {
      // A valid profile file must not suppress directory fallback when default extensions.json fails.
      const fromFallback = await scanViaFallbackDirs(
        rootReal,
        primaryFork,
        diagnostics,
        failures,
        unindexed,
        seenFailurePaths,
      );
      for (const ext of fromFallback) {
        foundByKey.set(ext.installationKey, ext);
      }
      if (profileEntries.length > 0) {
        const fromProfiles = await scanViaStateEntries(
          profileEntries,
          rootReal,
          primaryFork,
          diagnostics,
          failures,
          seenFailurePaths,
        );
        const restoredDirs = new Set<string>();
        for (const ext of fromProfiles) {
          restoredDirs.add(ext.installDir);
          if (!foundByKey.has(ext.installationKey)) {
            foundByKey.set(ext.installationKey, ext);
          }
        }
        if (restoredDirs.size > 0) {
          for (let i = unindexed.length - 1; i >= 0; i--) {
            const cand = unindexed[i];
            if (!cand) continue;
            let candReal = cand.path;
            try {
              candReal = await realpath(cand.path);
            } catch {
              // Keep raw candidate path when canonical resolution fails.
            }
            if (restoredDirs.has(candReal)) {
              unindexed.splice(i, 1);
            }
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
      fork: primaryFork,
      exists: true,
      extensionCount: found.length,
    });
  }

  const extensions = [...allExtensions.values()].sort((a, b) => {
    const keyCmp = compareStrings(extensionKey(a.id), extensionKey(b.id));
    if (keyCmp !== 0) return keyCmp;
    return compareStrings(a.installationKey, b.installationKey);
  });

  return { extensions, roots: scannedRoots, diagnostics, failures, unindexed };
}
