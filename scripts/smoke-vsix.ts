/**
 * Packaged-VSIX isolated activation & worker-scan smoke test (EC-052, EC-071).
 *
 * Extracts the built `.vsix` into a clean temp directory with zero
 * `node_modules/`, loads `extension/dist/extension.js` with a minimal `vscode`
 * stub, verifies idempotent registration of all 4 commands, and executes a real
 * worker-thread scan against `fixtures/corpus/` using the extracted
 * `extension/dist/scanWorker.js`.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DEFAULT_CONFIG } from '../src/config';
import { runScanInWorker } from '../src/scanRunner';

const EXPECTED_COMMANDS = [
  'extCheckup.exportReport',
  'extCheckup.scan',
  'extCheckup.showLogs',
  'extCheckup.showReport',
] as const;

function parseVsixArg(argv: readonly string[]): string {
  const idx = argv.indexOf('--vsix');
  const raw = idx !== -1 ? argv[idx + 1] : undefined;
  if (!raw) {
    throw new Error('Usage: smoke-vsix --vsix <path-to.vsix>');
  }
  return resolve(raw);
}

async function main(): Promise<void> {
  const repoRoot = resolve(process.cwd());
  const vsixPath = parseVsixArg(process.argv.slice(2));
  const unzipDir = mkdtempSync(join(tmpdir(), 'extcheckup-smoke-'));

  try {
    execFileSync('unzip', ['-q', vsixPath, '-d', unzipDir]);
    const extRoot = join(unzipDir, 'extension');
    const extEntry = join(extRoot, 'dist', 'extension.js');
    const workerEntry = join(extRoot, 'dist', 'scanWorker.js');
    if (!existsSync(extEntry) || !existsSync(workerEntry)) {
      throw new Error('VSIX is missing dist/extension.js or dist/scanWorker.js.');
    }

    // Load the extracted bundle with zero repo node_modules fallback.
    const registered = new Map<string, (...args: unknown[]) => unknown>();
    const mod = require('node:module') as {
      _load: (request: string, parent: unknown, isMain: boolean) => unknown;
    };
    const origLoad = mod._load;
    mod._load = function (request: string, parent: unknown, isMain: boolean): unknown {
      if (request === 'vscode') {
        return {
          commands: {
            registerCommand(id: string, cb: (...args: unknown[]) => unknown) {
              if (registered.has(id)) {
                throw new Error(`Duplicate command registration for "${id}".`);
              }
              registered.set(id, cb);
              return { dispose: () => registered.delete(id) };
            },
          },
          window: {
            createOutputChannel: () => ({
              appendLine: () => undefined,
              show: () => undefined,
              dispose: () => undefined,
            }),
          },
          workspace: {
            getConfiguration: () => ({ get: () => undefined }),
          },
          env: {},
          Uri: {},
          ViewColumn: { Active: 1 },
          ProgressLocation: { Notification: 15 },
        };
      }
      return origLoad.call(this, request, parent, isMain);
    };

    try {
      const loaded = require(extEntry) as {
        activate: (ctx: { subscriptions: { dispose(): void }[] }) => void;
        deactivate?: () => void;
      };
      const ctx: { subscriptions: { dispose(): void }[] } = { subscriptions: [] };
      loaded.activate(ctx);
      // Confirm idempotent second activation.
      loaded.activate(ctx);

      const ids = [...registered.keys()].sort();
      if (JSON.stringify(ids) !== JSON.stringify(EXPECTED_COMMANDS)) {
        throw new Error(
          `Expected commands ${JSON.stringify(EXPECTED_COMMANDS)}, got ${JSON.stringify(ids)}.`,
        );
      }

      for (const sub of ctx.subscriptions) {
        sub.dispose();
      }
      loaded.deactivate?.();
    } finally {
      mod._load = origLoad;
    }

    // Run a real worker scan using the extracted VSIX worker bundle.
    const report = await runScanInWorker({
      workerPath: workerEntry,
      options: {
        config: DEFAULT_CONFIG,
        homeDir: '',
        env: {},
        extraRoots: [{ path: resolve(repoRoot, 'fixtures', 'corpus'), fork: 'custom' }],
        nowIso: '2026-12-22T00:00:00.000Z',
        toolVersion: 'smoke-test',
      },
    });

    if (report.discovered !== 3) {
      throw new Error(`Expected 3 corpus extensions, discovered ${report.discovered}.`);
    }
    if (report.coverage?.status !== 'complete') {
      throw new Error(`Expected complete coverage, got ${report.coverage?.status}.`);
    }
    if (report.activity.networkRequests.length !== 0) {
      throw new Error(
        `Expected zero network requests, saw ${report.activity.networkRequests.length}.`,
      );
    }

    process.stdout.write(
      `VSIX smoke test passed: activated (${EXPECTED_COMMANDS.length} commands), scanned ${report.discovered} corpus extension(s), coverage=${report.coverage.status}, networkRequests=0.\n`,
    );
  } finally {
    rmSync(unzipDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`ERROR: ${message}\n`);
  process.exitCode = 1;
});
