/**
 * Release verification script (Spec 08 R19).
 *
 * Rebuilds a clean VSIX from `--ref` (default `HEAD`) and compares the
 * complete per-file SHA-256 manifest against `--vsix <path>`. Any differing,
 * missing, or extra file exits non-zero naming the first mismatch.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';

export interface ManifestMismatch {
  readonly kind: 'missing' | 'extra' | 'modified';
  readonly path: string;
}

/**
 * Walk `rootDir` recursively and compute a sorted map of relative path -> SHA-256 hex.
 */
export function hashDirectoryTree(rootDir: string): Map<string, string> {
  const hashes = new Map<string, string>();
  const walk = (dir: string): void => {
    const entries = readdirSync(dir).sort();
    for (const entry of entries) {
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        const rel = relative(rootDir, full).replaceAll('\\', '/');
        const digest = createHash('sha256').update(readFileSync(full)).digest('hex');
        hashes.set(rel, digest);
      }
    }
  };
  walk(rootDir);
  return new Map([...hashes.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)));
}

/**
 * Compare two complete per-file SHA-256 manifests with no allowlist.
 */
export function compareManifests(
  expected: ReadonlyMap<string, string>,
  actual: ReadonlyMap<string, string>,
): ManifestMismatch | null {
  const allPaths = [...new Set([...expected.keys(), ...actual.keys()])].sort();
  for (const filePath of allPaths) {
    const exp = expected.get(filePath);
    const act = actual.get(filePath);
    if (exp === undefined) {
      return { kind: 'extra', path: filePath };
    }
    if (act === undefined) {
      return { kind: 'missing', path: filePath };
    }
    if (exp !== act) {
      return { kind: 'modified', path: filePath };
    }
  }
  return null;
}

function parseArgs(argv: readonly string[]): { readonly vsix: string; readonly ref: string } {
  let vsix = '';
  let ref = 'HEAD';
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--vsix' && argv[i + 1]) {
      vsix = argv[i + 1] ?? '';
      i++;
    } else if (arg === '--ref' && argv[i + 1]) {
      ref = argv[i + 1] ?? 'HEAD';
      i++;
    }
  }
  if (!vsix) {
    throw new Error('Usage: npm run verify-release -- --vsix <path> [--ref <tag|ref>]');
  }
  return { vsix: resolve(vsix), ref };
}

function extractVsix(vsixPath: string, outDir: string): void {
  execFileSync('unzip', ['-q', vsixPath, '-d', outDir], { stdio: 'inherit' });
}

function main(): void {
  const { vsix, ref } = parseArgs(process.argv.slice(2));
  const work = mkdtempSync(join(tmpdir(), 'extcheckup-verify-'));
  const worktree = join(work, 'src');
  const expectedExtract = join(work, 'expected');
  const actualExtract = join(work, 'actual');

  try {
    execFileSync('git', ['worktree', 'add', '--detach', worktree, ref], { stdio: 'inherit' });
    execFileSync('npm', ['ci'], { cwd: worktree, stdio: 'inherit' });
    execFileSync('npm', ['run', 'build'], { cwd: worktree, stdio: 'inherit' });
    const rebuiltVsix = join(work, 'rebuilt.vsix');
    execFileSync(
      'npx',
      ['vsce', 'package', '--no-dependencies', '-o', rebuiltVsix],
      { cwd: worktree, stdio: 'inherit' },
    );

    extractVsix(rebuiltVsix, expectedExtract);
    extractVsix(vsix, actualExtract);

    const expectedHashes = hashDirectoryTree(expectedExtract);
    const actualHashes = hashDirectoryTree(actualExtract);
    const mismatch = compareManifests(expectedHashes, actualHashes);
    if (mismatch) {
      throw new Error(`Release verification failed (${mismatch.kind}): ${mismatch.path}`);
    }
    process.stdout.write(
      `Release verified: ${expectedHashes.size} file(s) match ${ref} exactly.\n`,
    );
  } finally {
    try {
      execFileSync('git', ['worktree', 'remove', '--force', worktree], { stdio: 'ignore' });
    } catch {
      // Best-effort worktree cleanup.
    }
    rmSync(work, { recursive: true, force: true });
  }
}

if (typeof require !== 'undefined' && require.main === module) {
  try {
    main();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`ERROR: ${message}\n`);
    process.exitCode = 1;
  }
}
