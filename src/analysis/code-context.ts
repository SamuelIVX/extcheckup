/**
 * Non-hiding path-role classifier for static code findings.
 *
 * Every finding is still emitted and displayed in reports; this tag lets
 * scoring and readers distinguish runtime code from bundled dependencies
 * and test/build scripts. Install-time scripts (`preinstall`/`postinstall`/
 * `install`) are always treated as `runtime` because they execute on install.
 */

import type { CodeContext } from '../types';

const INSTALL_SCRIPT_RE = /(?:^|\/)(?:pre|post)?install\.(?:c|m)?js$/i;
const TEST_OR_SCRIPT_FILE_RE = /\.(?:test|spec|bench)\.(?:c|m)?js$/i;
const TEST_OR_SCRIPT_DIRS: ReadonlySet<string> = new Set([
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  'scripts',
  'benchmark',
  'benchmarks',
  'examples',
]);
const DEPENDENCY_DIRS: ReadonlySet<string> = new Set(['node_modules', '.yarn-bootstrap']);

/**
 * Classify a normalized relative file path into its execution context.
 * When `mainEntryRel` matches `relPath`, the file is the extension's declared
 * runtime entrypoint and is always classified as `'runtime'`.
 */
export function classifyCodeContext(relPath: string, mainEntryRel?: string): CodeContext {
  const normalized = relPath.replaceAll('\\', '/');
  if (mainEntryRel !== undefined && normalized === mainEntryRel.replaceAll('\\', '/')) {
    return 'runtime';
  }
  if (INSTALL_SCRIPT_RE.test(normalized)) {
    return 'runtime';
  }
  const segments = normalized.toLowerCase().split('/');
  const fileName = segments[segments.length - 1] ?? '';
  if (TEST_OR_SCRIPT_FILE_RE.test(fileName)) {
    return 'test-or-script';
  }
  // Check directory segments (exclude filename).
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i];
    if (seg !== undefined && TEST_OR_SCRIPT_DIRS.has(seg)) {
      return 'test-or-script';
    }
  }
  for (let i = 0; i < segments.length - 1; i++) {
    const seg = segments[i];
    if (seg !== undefined && DEPENDENCY_DIRS.has(seg)) {
      return 'dependency';
    }
  }
  return 'runtime';
}

const CONTEXT_PRIORITY: Readonly<Record<CodeContext, number>> = {
  runtime: 3,
  dependency: 2,
  'test-or-script': 1,
};

/**
 * Return whichever context has higher execution relevance
 * (`runtime` > `dependency` > `test-or-script`).
 */
export function higherCodeContext(a: CodeContext, b: CodeContext): CodeContext {
  return CONTEXT_PRIORITY[a] >= CONTEXT_PRIORITY[b] ? a : b;
}
