/**
 * Static, read-only code scanner for installed VS Code extension bundles.
 *
 * Parses `.js`, `.mjs`, and `.cjs` files with acorn and falls back to
 * linear-time text rules when parsing fails or for non-JS `mainEntry` files.
 * Never executes, requires, or imports scanned code.
 */

import { createHash } from 'node:crypto';
import { constants as fsConstants, type Stats } from 'node:fs';
import { type FileHandle, open, readdir, realpath } from 'node:fs/promises';
import { extname, join, relative } from 'node:path';
import * as acorn from 'acorn';
import { isInside } from '../inventory/manifest';
import type { Finding, InstalledExtension, ScanDiagnostic } from '../types';
import { DeadlineExceeded, walkAst } from './ast-walk';
import { type CodeMatch, CodeMatchAggregator, runTextFallbackRules } from './rules-code';
import { detectInvisibleUnicode, type InvisibleUnicodeHit } from './unicode';

export const MAX_PARSE_CACHE_ENTRIES = 2_000;
export const MAX_CACHED_MATCHES_PER_FILE = 500;

export interface CachedFileMatch {
  readonly code: CodeMatch['code'];
  readonly line: number;
  readonly evidence?: string;
  readonly detailOverride?: string;
}

export interface CachedFileScan {
  readonly matches: readonly CachedFileMatch[];
  readonly parseFailed: boolean;
  readonly unicodeHit: InvisibleUnicodeHit | null;
}

export type FileParseCache = Map<string, CachedFileScan>;

const UNSUPPORTED_EXECUTABLE_EXTS: ReadonlySet<string> = new Set([
  '.wasm',
  '.node',
  '.dll',
  '.so',
  '.dylib',
  '.exe',
  '.sh',
  '.ps1',
  '.bat',
  '.cmd',
  '.html',
]);

export interface ScanOptions {
  readonly maxFileBytes: number;
  readonly maxFilesPerExtension: number;
  readonly maxTotalBytesPerExtension: number;
  readonly timeoutMs: number;
  readonly concurrency: number;
  readonly fileParseCache?: FileParseCache;
  readonly onPartial?: (snapshot: {
    readonly findings: readonly Finding[];
    readonly diagnostics: readonly ScanDiagnostic[];
    readonly stats: ScanStats;
  }) => void;
}

export interface ScanStats {
  readonly filesRead: number;
  readonly filesSkipped: number;
  readonly filesSkippedLowerBound: boolean;
  readonly bytesRead: number;
  readonly truncated: boolean;
  readonly timedOut: boolean;
}

export interface ScanResult {
  readonly findings: readonly Finding[];
  readonly diagnostics: readonly ScanDiagnostic[];
  readonly stats: ScanStats;
}

const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs']);
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: false });

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function isJsFile(filePath: string): boolean {
  return JS_EXTENSIONS.has(extname(filePath).toLowerCase());
}

function tryParseAcorn(source: string, filePath: string): unknown {
  const isCjs = extname(filePath).toLowerCase() === '.cjs';
  const primary = isCjs ? 'script' : 'module';
  const fallback = isCjs ? 'module' : 'script';
  try {
    return acorn.parse(source, {
      ecmaVersion: 'latest',
      sourceType: primary,
      locations: true,
      allowHashBang: true,
      allowReturnOutsideFunction: true,
    });
  } catch {
    return acorn.parse(source, {
      ecmaVersion: 'latest',
      sourceType: fallback,
      locations: true,
      allowHashBang: true,
      allowReturnOutsideFunction: true,
    });
  }
}

interface EnumeratedCandidates {
  readonly files: string[];
  readonly observedSkips: number;
  readonly skippedLowerBound: boolean;
  readonly truncated: boolean;
  readonly timedOut: boolean;
}

async function enumerateCandidates(
  ext: InstalledExtension,
  installDirReal: string,
  maxFiles: number,
  deadlineMs: number,
  diagnostics: ScanDiagnostic[],
): Promise<EnumeratedCandidates> {
  const files: string[] = [];
  const seen = new Set<string>();
  let observedSkips = 0;
  let unsupportedCount = 0;
  let skippedLowerBound = false;
  let truncated = false;
  let timedOut = false;

  if (ext.mainEntry !== null) {
    if (maxFiles > 0) {
      files.push(ext.mainEntry);
      seen.add(ext.mainEntry);
    } else {
      observedSkips++;
      skippedLowerBound = true;
      truncated = true;
    }
  }

  const worklist: { readonly path: string; readonly isDir: boolean }[] = [
    { path: installDirReal, isDir: true },
  ];

  // Unified DFS worklist pops the lexicographically smallest file or directory
  // next so candidate selection strictly follows global path order
  // (e.g. `a/index.js` is selected before `z.js` under maxFilesPerExtension).
  while (worklist.length > 0 && !skippedLowerBound) {
    if (performance.now() >= deadlineMs) {
      timedOut = true;
      truncated = true;
      diagnostics.push({
        level: 'warn',
        message: 'Scan timed out during file enumeration; returning partial findings.',
        path: installDirReal,
      });
      break;
    }
    const item = worklist.pop();
    if (!item) break;

    if (!item.isDir) {
      if (seen.has(item.path)) {
        continue;
      }
      if (files.length >= maxFiles) {
        observedSkips++;
        skippedLowerBound = true;
        truncated = true;
        diagnostics.push({
          level: 'warn',
          message: `Stopped enumerating files at maxFilesPerExtension (${maxFiles}).`,
          path: installDirReal,
        });
        break;
      }
      files.push(item.path);
      seen.add(item.path);
      continue;
    }

    if (files.length >= maxFiles) {
      skippedLowerBound = true;
      truncated = true;
      diagnostics.push({
        level: 'warn',
        message: `Stopped enumerating files at maxFilesPerExtension (${maxFiles}).`,
        path: installDirReal,
      });
      break;
    }

    const dirents = await readdir(item.path, { withFileTypes: true }).catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Could not read directory during scan: ${message}`,
        path: item.path,
      });
      return null;
    });
    if (!dirents) {
      continue;
    }

    dirents.sort((a, b) => compareStrings(a.name, b.name));

    // Push in reverse order so the lexicographically smallest entry pops next.
    for (let i = dirents.length - 1; i >= 0; i--) {
      const dirent = dirents[i];
      if (!dirent) continue;
      const fullPath = join(item.path, dirent.name);
      if (dirent.isDirectory()) {
        worklist.push({ path: fullPath, isDir: true });
      } else if ((dirent.isFile() || dirent.isSymbolicLink()) && isJsFile(dirent.name)) {
        worklist.push({ path: fullPath, isDir: false });
      } else if (
        dirent.isFile() &&
        !seen.has(fullPath) &&
        UNSUPPORTED_EXECUTABLE_EXTS.has(extname(dirent.name).toLowerCase())
      ) {
        unsupportedCount++;
      }
    }
  }

  if (unsupportedCount > 0) {
    diagnostics.push({
      level: 'info',
      message: `Extension contains ${unsupportedCount} unsupported non-JS artifact(s) (.wasm/.node/native/script/.html) that were not statically analyzed.`,
      path: installDirReal,
    });
  }

  return { files, observedSkips, skippedLowerBound, truncated, timedOut };
}

async function readHandleBounded(
  handle: FileHandle,
  limitBytes: number,
): Promise<{ readonly ok: true; readonly buffer: Buffer } | { readonly ok: false }> {
  const chunks: Buffer[] = [];
  let total = 0;
  const chunkSize = Math.min(64 * 1024, Math.max(1, limitBytes + 1));

  while (true) {
    const remaining = limitBytes + 1 - total;
    if (remaining <= 0) {
      return { ok: false };
    }
    const toRead = Math.min(chunkSize, remaining);
    const chunk = Buffer.allocUnsafe(toRead);
    const { bytesRead } = await handle.read(chunk, 0, toRead, null);
    if (bytesRead === 0) {
      break;
    }
    total += bytesRead;
    if (total > limitBytes) {
      return { ok: false };
    }
    chunks.push(bytesRead === toRead ? chunk : chunk.subarray(0, bytesRead));
  }

  return {
    ok: true,
    buffer: chunks.length === 1 && chunks[0] ? chunks[0] : Buffer.concat(chunks, total),
  };
}

/**
 * Scan one installed extension's JavaScript bundles without executing any code.
 *
 * @param ext - Normalized extension from inventory.
 * @param options - Resource and wall-clock caps plus optional `onPartial` hook.
 */
export async function scanExtension(
  ext: InstalledExtension,
  options: ScanOptions,
): Promise<ScanResult> {
  const diagnostics: ScanDiagnostic[] = [];
  const aggregator = new CodeMatchAggregator();
  let matchCount = 0;
  const recordMatch = (match: CodeMatch): void => {
    aggregator.add(match);
    matchCount++;
  };
  const deadlineMs = performance.now() + options.timeoutMs;

  let installDirReal: string;
  try {
    installDirReal = await realpath(ext.installDir);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    diagnostics.push({
      level: 'warn',
      message: `Could not resolve extension directory for scanning: ${message}`,
      path: ext.installDir,
    });
    return {
      findings: [],
      diagnostics,
      stats: {
        filesRead: 0,
        filesSkipped: 0,
        filesSkippedLowerBound: false,
        bytesRead: 0,
        truncated: false,
        timedOut: false,
      },
    };
  }

  const enumerated = await enumerateCandidates(
    ext,
    installDirReal,
    options.maxFilesPerExtension,
    deadlineMs,
    diagnostics,
  );
  if (ext.mainEntry !== null) {
    aggregator.setMainEntryRel(relative(installDirReal, ext.mainEntry).replaceAll('\\', '/'));
  }

  let filesRead = 0;
  let filesSkipped = enumerated.observedSkips;
  const filesSkippedLowerBound = enumerated.skippedLowerBound;
  let bytesRead = 0;
  let truncated = enumerated.truncated;
  let timedOut = enumerated.timedOut;

  const PARTIAL_INTERVAL_MS = 250;
  const PARTIAL_FILE_STRIDE = 25;
  let lastPartialMs = 0;
  let lastPartialProcessed = 0;
  let lastPartialMatches = 0;

  const emitPartial = (force = false): void => {
    if (!options.onPartial) return;
    const now = performance.now();
    const processed = filesRead + filesSkipped;
    const findingsChanged = matchCount !== lastPartialMatches;
    if (
      !force &&
      !timedOut &&
      !findingsChanged &&
      lastPartialMs > 0 &&
      now - lastPartialMs < PARTIAL_INTERVAL_MS &&
      processed - lastPartialProcessed < PARTIAL_FILE_STRIDE
    ) {
      return;
    }
    lastPartialMs = now;
    lastPartialProcessed = processed;
    lastPartialMatches = matchCount;
    options.onPartial({
      findings: aggregator.snapshot(),
      diagnostics: [...diagnostics],
      stats: {
        filesRead,
        filesSkipped,
        filesSkippedLowerBound,
        bytesRead,
        truncated,
        timedOut,
      },
    });
  };

  if (timedOut) {
    emitPartial(true);
  }

  for (let i = 0; !timedOut && i < enumerated.files.length; i++) {
    const candidate = enumerated.files[i];
    if (!candidate) continue;

    if (performance.now() >= deadlineMs) {
      timedOut = true;
      truncated = true;
      diagnostics.push({
        level: 'warn',
        message: `Scan timed out after ${options.timeoutMs} ms; returning partial findings.`,
        path: installDirReal,
      });
      emitPartial();
      break;
    }

    let fileReal: string;
    try {
      fileReal = await realpath(candidate);
    } catch (err) {
      filesSkipped++;
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Skipping unreadable file during scan: ${message}`,
        path: candidate,
      });
      emitPartial();
      continue;
    }

    if (!isInside(installDirReal, fileReal)) {
      filesSkipped++;
      diagnostics.push({
        level: 'warn',
        message: 'Skipping file that resolves outside the extension install directory.',
        path: candidate,
      });
      emitPartial();
      continue;
    }

    const relPath = relative(installDirReal, fileReal).replaceAll('\\', '/');
    const remainingBudget = options.maxTotalBytesPerExtension - bytesRead;
    const readLimit = Math.min(options.maxFileBytes, remainingBudget);

    let handle: FileHandle;
    try {
      // O_NOFOLLOW prevents following a final-component symlink swapped in after realpath().
      const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
      handle = await open(fileReal, flags);
    } catch (err) {
      filesSkipped++;
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Could not open file during scan: ${message}`,
        path: relPath,
      });
      emitPartial();
      continue;
    }

    let rawBuffer: Buffer;
    try {
      const fileStat: Stats = await handle.stat();
      if (!fileStat.isFile()) {
        filesSkipped++;
        diagnostics.push({
          level: 'warn',
          message: 'Skipping non-regular file during scan.',
          path: fileReal,
        });
        emitPartial();
        continue;
      }
      if (fileStat.size > options.maxFileBytes) {
        filesSkipped++;
        truncated = true;
        const hint =
          fileStat.size <= 50_000_000
            ? ' Increase "extCheckup.scan.maxFileBytes" to scan larger bundles.'
            : ' Exceeds maximum supported "extCheckup.scan.maxFileBytes" (50000000 bytes).';
        diagnostics.push({
          level: 'warn',
          message: `Skipping file larger than maxFileBytes (${options.maxFileBytes}): ${fileStat.size} bytes.${hint}`,
          path: relPath,
        });
        emitPartial();
        continue;
      }
      if (fileStat.size > remainingBudget) {
        const remaining = enumerated.files.length - i;
        filesSkipped += remaining;
        truncated = true;
        diagnostics.push({
          level: 'warn',
          message: `Stopped scanning at maxTotalBytesPerExtension (${options.maxTotalBytesPerExtension}); ${remaining} file(s) left unscanned.`,
          path: installDirReal,
        });
        break;
      }

      const bounded = await readHandleBounded(handle, readLimit);
      if (!bounded.ok) {
        filesSkipped++;
        truncated = true;
        diagnostics.push({
          level: 'warn',
          message: `Skipping file that grew past byte budget (${readLimit} bytes) during read.`,
          path: relPath,
        });
        emitPartial();
        continue;
      }
      rawBuffer = bounded.buffer;
    } catch (err) {
      filesSkipped++;
      const message = err instanceof Error ? err.message : String(err);
      diagnostics.push({
        level: 'warn',
        message: `Could not read file during scan: ${message}`,
        path: relPath,
      });
      emitPartial();
      continue;
    } finally {
      await handle.close();
    }

    filesRead++;
    bytesRead += rawBuffer.length;

    const extLower = extname(relPath).toLowerCase();
    const isJs = JS_EXTENSIONS.has(extLower);
    const cacheKey = options.fileParseCache
      ? `${isJs ? (extLower === '.cjs' ? 'c' : 'j') : 't'}:${createHash('sha256').update(rawBuffer).digest('hex')}`
      : null;

    if (cacheKey !== null && options.fileParseCache) {
      const cached = options.fileParseCache.get(cacheKey);
      if (cached !== undefined) {
        if (cached.unicodeHit) {
          recordMatch({
            code: 'INVISIBLE_UNICODE',
            file: relPath,
            line: cached.unicodeHit.line,
            detailOverride: cached.unicodeHit.summary,
          });
        }
        if (cached.parseFailed) {
          diagnostics.push({
            level: 'info',
            message: `acorn failed to parse "${relPath}"; ran text-fallback heuristics.`,
            path: relPath,
          });
        }
        for (const m of cached.matches) {
          recordMatch({
            code: m.code,
            file: relPath,
            line: m.line,
            ...(m.evidence !== undefined ? { evidence: m.evidence } : {}),
            ...(m.detailOverride !== undefined ? { detailOverride: m.detailOverride } : {}),
          });
        }
        emitPartial();
        continue;
      }
    }

    const text = UTF8_DECODER.decode(rawBuffer);

    if (text.trim().length === 0) {
      if (
        cacheKey !== null &&
        options.fileParseCache &&
        options.fileParseCache.size < MAX_PARSE_CACHE_ENTRIES
      ) {
        options.fileParseCache.set(cacheKey, {
          matches: [],
          parseFailed: false,
          unicodeHit: null,
        });
      }
      emitPartial();
      continue;
    }

    const unicodeHit = detectInvisibleUnicode(text, rawBuffer.length);
    if (unicodeHit) {
      recordMatch({
        code: 'INVISIBLE_UNICODE',
        file: relPath,
        line: unicodeHit.line,
        detailOverride: unicodeHit.summary,
      });
    }

    let collectedForCache: CachedFileMatch[] | null =
      cacheKey !== null &&
      options.fileParseCache &&
      options.fileParseCache.size < MAX_PARSE_CACHE_ENTRIES
        ? []
        : null;
    const record = (match: CodeMatch): void => {
      recordMatch(match);
      if (collectedForCache !== null) {
        if (collectedForCache.length >= MAX_CACHED_MATCHES_PER_FILE) {
          collectedForCache = null;
          return;
        }
        collectedForCache.push({
          code: match.code,
          line: match.line,
          ...(match.evidence !== undefined ? { evidence: match.evidence } : {}),
          ...(match.detailOverride !== undefined ? { detailOverride: match.detailOverride } : {}),
        });
      }
    };

    if (!isJs) {
      const hitFallbackDeadline = runTextFallbackRules(text, relPath, record, deadlineMs);
      if (hitFallbackDeadline) {
        timedOut = true;
        truncated = true;
        diagnostics.push({
          level: 'warn',
          message: `Scan timed out after ${options.timeoutMs} ms during text fallback; returning partial findings.`,
          path: relPath,
        });
        emitPartial();
        break;
      }
      if (cacheKey !== null && options.fileParseCache && collectedForCache !== null) {
        options.fileParseCache.set(cacheKey, {
          matches: collectedForCache,
          parseFailed: false,
          unicodeHit,
        });
      }
      emitPartial();
      continue;
    }

    if (performance.now() >= deadlineMs) {
      timedOut = true;
      truncated = true;
      diagnostics.push({
        level: 'warn',
        message: `Scan timed out after ${options.timeoutMs} ms; returning partial findings.`,
        path: installDirReal,
      });
      emitPartial();
      break;
    }

    let ast: unknown;
    let parsedOk = false;
    try {
      ast = tryParseAcorn(text, relPath);
      parsedOk = true;
    } catch {
      diagnostics.push({
        level: 'info',
        message: `acorn failed to parse "${relPath}"; ran text-fallback heuristics.`,
        path: relPath,
      });
      const hitFallbackDeadline = runTextFallbackRules(text, relPath, record, deadlineMs);
      if (hitFallbackDeadline) {
        timedOut = true;
        truncated = true;
        diagnostics.push({
          level: 'warn',
          message: `Scan timed out after ${options.timeoutMs} ms during text fallback; returning partial findings.`,
          path: relPath,
        });
        emitPartial();
        break;
      }
    }

    if (parsedOk) {
      let cachedLines: string[] | null = null;
      const getLineText = (lineNo: number): string => {
        if (cachedLines === null) {
          cachedLines = text.split(/\r\n|\r|\n|\u2028|\u2029/);
        }
        return cachedLines[lineNo - 1] ?? '';
      };
      try {
        walkAst(ast, relPath, deadlineMs, record, undefined, getLineText);
      } catch (err) {
        if (err instanceof DeadlineExceeded) {
          timedOut = true;
          truncated = true;
          diagnostics.push({
            level: 'warn',
            message: `Scan timed out after ${options.timeoutMs} ms during AST walk; returning partial findings.`,
            path: relPath,
          });
          emitPartial();
          break;
        }
        throw err;
      }
    }

    if (cacheKey !== null && options.fileParseCache && collectedForCache !== null) {
      options.fileParseCache.set(cacheKey, {
        matches: collectedForCache,
        parseFailed: !parsedOk,
        unicodeHit,
      });
    }

    emitPartial();
  }

  if (!timedOut && performance.now() >= deadlineMs) {
    timedOut = true;
    truncated = true;
    diagnostics.push({
      level: 'warn',
      message: `Scan timed out after ${options.timeoutMs} ms; returning partial findings.`,
      path: installDirReal,
    });
    emitPartial();
  }

  return {
    findings: aggregator.snapshot(),
    diagnostics,
    stats: {
      filesRead,
      filesSkipped,
      filesSkippedLowerBound,
      bytesRead,
      truncated,
      timedOut,
    },
  };
}
