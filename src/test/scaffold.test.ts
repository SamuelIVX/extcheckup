/**
 * Contract tests for Spec 01: manifest surface, config validation, shared
 * identity key, extension activation, command stubs, and CI checks.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as vscode from 'vscode';
import { exportReportHandler, showReportHandler } from '../commands';
import { DEFAULT_CONFIG, readConfig } from '../config';
import { activate, deactivate } from '../extension';
import { extensionKey } from '../types';
import { TOOL_VERSION } from '../version';

const REPO_ROOT = resolve(import.meta.dirname, '..', '..');

interface ManifestShape {
  readonly version: string;
  readonly extensionKind?: readonly string[];
  readonly activationEvents?: readonly string[];
  readonly extensionDependencies?: readonly string[];
  readonly extensionPack?: readonly string[];
  readonly capabilities?: {
    readonly untrustedWorkspaces?: { readonly supported?: boolean };
    readonly virtualWorkspaces?: { readonly supported?: boolean };
  };
  readonly scripts?: Record<string, string>;
  readonly contributes?: {
    readonly commands?: readonly { readonly command: string }[];
    readonly configuration?: {
      readonly properties?: Record<string, { readonly scope?: string; readonly type?: string }>;
    };
  };
}

function loadManifest(): ManifestShape {
  return JSON.parse(readFileSync(resolve(REPO_ROOT, 'package.json'), 'utf8')) as ManifestShape;
}

function createMockContext(): vscode.ExtensionContext {
  const state = new Map<string, unknown>();
  const secrets = new Map<string, string>();
  return {
    subscriptions: [],
    globalStorageUri: { fsPath: '/tmp/extcheckup-test-storage' },
    workspaceState: {
      get: (key: string) => state.get(key),
      update: async (key: string, value: unknown) => {
        state.set(key, value);
      },
      keys: () => [...state.keys()],
    },
    secrets: {
      get: async (key: string) => secrets.get(key),
      store: async (key: string, value: string) => {
        secrets.set(key, value);
      },
      delete: async (key: string) => {
        secrets.delete(key);
      },
    },
  } as unknown as vscode.ExtensionContext;
}

describe('Spec 01 — package.json manifest', () => {
  it('manifestDeclaresExactlyTheThreeCommands', () => {
    const manifest = loadManifest();
    const commandIds = (manifest.contributes?.commands ?? []).map((cmd) => cmd.command).sort();
    expect(commandIds).toEqual([
      'extCheckup.exportReport',
      'extCheckup.scan',
      'extCheckup.showLogs',
      'extCheckup.showReport',
    ]);
  });

  it('manifestDeclaresNoActivationEvents', () => {
    const manifest = loadManifest();
    expect(manifest).not.toHaveProperty('activationEvents');
    expect(manifest).not.toHaveProperty('extensionDependencies');
    expect(manifest).not.toHaveProperty('extensionPack');
    expect(manifest.extensionKind).toEqual(['ui']);
  });

  it('manifestDeclaresUntrustedWorkspaceSupport', () => {
    const manifest = loadManifest();
    expect(manifest.capabilities?.untrustedWorkspaces?.supported).toBe(true);
    expect(manifest.capabilities?.virtualWorkspaces?.supported).toBe(true);
  });

  it('manifestConfigIsMachineScoped', () => {
    const manifest = loadManifest();
    const properties = manifest.contributes?.configuration?.properties ?? {};
    const keys = Object.keys(properties);
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) {
      expect(key.startsWith('extCheckup.')).toBe(true);
      expect(properties[key]?.scope).toBe('machine');
    }
    expect(properties['extCheckup.scan.maxFilesPerExtension']?.type).toBe('integer');
    expect(properties['extCheckup.scan.concurrency']?.type).toBe('integer');
  });

  it('toolVersionMatchesManifestVersion', () => {
    const manifest = loadManifest();
    expect(TOOL_VERSION).toBe(manifest.version);
    expect(manifest.scripts?.['vscode:prepublish']).toBe('npm run build');
  });
});

describe('Spec 01 — shared types', () => {
  it('extensionKeyProducesCollisionFreeTuple', () => {
    const a = extensionKey({ publisher: 'a.b', name: 'c', version: '1.0.0' });
    const b = extensionKey({ publisher: 'a', name: 'b.c', version: '1.0.0' });
    expect(a).toBe('["a.b","c","1.0.0"]');
    expect(b).toBe('["a","b.c","1.0.0"]');
    expect(a).not.toBe(b);
  });
});

describe('Spec 01 — readConfig', () => {
  it('readConfigEmptyReturnsDefaults', () => {
    const result = readConfig({});
    expect(result.config).toEqual(DEFAULT_CONFIG);
    expect(result.diagnostics).toEqual([]);
  });

  it('readConfigWrongTypeFallsBackWithDiagnostic', () => {
    const result = readConfig({
      'extCheckup.scan.timeoutMs': -5,
      'extCheckup.threatIntel.enabled': 'yes',
      'extCheckup.threatIntel.blocklistUrl': '',
      'extCheckup.roots': ['ok', 42],
      'extCheckup.scan.maxFileBytes': null,
      'extCheckup.export.directory': '',
    });

    expect(result.config.timeoutMs).toBe(DEFAULT_CONFIG.timeoutMs);
    expect(result.config.threatIntelEnabled).toBe(DEFAULT_CONFIG.threatIntelEnabled);
    expect(result.config.blocklistUrl).toBe(DEFAULT_CONFIG.blocklistUrl);
    expect(result.config.roots).toEqual(DEFAULT_CONFIG.roots);
    expect(result.config.maxFileBytes).toBe(DEFAULT_CONFIG.maxFileBytes);
    expect(result.config.exportDirectory).toBe('');

    expect(result.diagnostics).toHaveLength(5);
    for (const diagnostic of result.diagnostics) {
      expect(diagnostic.level).toBe('warn');
    }
    expect(result.diagnostics.some((d) => d.message.includes('extCheckup.scan.timeoutMs'))).toBe(
      true,
    );
    expect(result.diagnostics.some((d) => d.message.includes('extCheckup.export.directory'))).toBe(
      false,
    );
  });

  it('readConfigFallsBackOnBadConcurrencyAndSeverity', () => {
    for (const badConcurrency of [0, -1, 17, 2.5, Number.NaN]) {
      const result = readConfig({ 'extCheckup.scan.concurrency': badConcurrency });
      expect(result.config.concurrency).toBe(4);
      expect(result.diagnostics).toHaveLength(1);
      expect(result.diagnostics[0]?.level).toBe('warn');
      expect(result.diagnostics[0]?.message).toContain('extCheckup.scan.concurrency');
    }

    const badSeverity = readConfig({ 'extCheckup.severityThreshold': 'urgent' });
    expect(badSeverity.config.severityThreshold).toBe('info');
    expect(badSeverity.diagnostics).toHaveLength(1);
    expect(badSeverity.diagnostics[0]?.level).toBe('warn');
    expect(badSeverity.diagnostics[0]?.message).toContain('extCheckup.severityThreshold');
  });

  it('readConfigAcceptsValidOverrides', () => {
    const result = readConfig({
      'extCheckup.roots': ['/custom/extensions'],
      'extCheckup.threatIntel.enabled': true,
      'extCheckup.threatIntel.blocklistUrl': 'https://example.com/blocklist.json',
      'extCheckup.threatIntel.metadataEnabled': true,
      'extCheckup.scan.maxFileBytes': 2048,
      'extCheckup.scan.maxFilesPerExtension': 10,
      'extCheckup.scan.maxTotalBytesPerExtension': 4096,
      'extCheckup.scan.timeoutMs': 5000,
      'extCheckup.scan.concurrency': 8,
      'extCheckup.severityThreshold': 'high',
      'extCheckup.export.directory': '/tmp/reports',
    });

    expect(result.diagnostics).toEqual([]);
    expect(result.config).toEqual({
      roots: ['/custom/extensions'],
      threatIntelEnabled: true,
      blocklistUrl: 'https://example.com/blocklist.json',
      metadataEnabled: true,
      maxFileBytes: 2048,
      maxFilesPerExtension: 10,
      maxTotalBytesPerExtension: 4096,
      timeoutMs: 5000,
      concurrency: 8,
      severityThreshold: 'high',
      exportDirectory: '/tmp/reports',
    });
  });

  it('readConfigRejectsNonStringExportDirectory', () => {
    const result = readConfig({ 'extCheckup.export.directory': null });
    expect(result.config.exportDirectory).toBe('');
    expect(result.diagnostics).toHaveLength(1);
    expect(result.diagnostics[0]?.message).toContain('extCheckup.export.directory');
  });

  it('readConfigRejectsExcessiveUpperBounds', () => {
    const result = readConfig({
      'extCheckup.scan.maxFileBytes': 1e15,
      'extCheckup.scan.maxFilesPerExtension': 9_999_999,
      'extCheckup.scan.maxTotalBytesPerExtension': 1e15,
      'extCheckup.scan.timeoutMs': 9_999_999,
    });
    expect(result.config.maxFileBytes).toBe(DEFAULT_CONFIG.maxFileBytes);
    expect(result.config.maxFilesPerExtension).toBe(DEFAULT_CONFIG.maxFilesPerExtension);
    expect(result.config.maxTotalBytesPerExtension).toBe(DEFAULT_CONFIG.maxTotalBytesPerExtension);
    expect(result.config.timeoutMs).toBe(DEFAULT_CONFIG.timeoutMs);
    expect(result.diagnostics).toHaveLength(4);
  });
});

describe('Spec 01 — extension activation and stubs', () => {
  const contexts: vscode.ExtensionContext[] = [];

  afterEach(() => {
    while (contexts.length > 0) {
      const ctx = contexts.pop();
      if (!ctx) continue;
      for (const sub of ctx.subscriptions) {
        sub.dispose();
      }
    }
    deactivate();
  });

  it('activateRegistersThreeCommandsOnce', () => {
    const context = createMockContext();
    contexts.push(context);

    activate(context);
    expect(context.subscriptions).toHaveLength(5);
    expect(vscode.commands.registerCommand).toHaveBeenCalledTimes(4);

    const registeredIds = vi
      .mocked(vscode.commands.registerCommand)
      .mock.calls.map(([id]) => id)
      .sort();
    expect(registeredIds).toEqual([
      'extCheckup.exportReport',
      'extCheckup.scan',
      'extCheckup.showLogs',
      'extCheckup.showReport',
    ]);

    // Second activation in the same session is idempotent and does not throw.
    expect(() => activate(context)).not.toThrow();
    expect(context.subscriptions).toHaveLength(5);
    expect(vscode.commands.registerCommand).toHaveBeenCalledTimes(4);
  });

  it('stubHandlersResolveWithoutRejection', async () => {
    const context = createMockContext();
    await expect(showReportHandler(context)).resolves.toBeUndefined();
    await expect(exportReportHandler(context)).resolves.toBeUndefined();
    expect(vscode.window.showInformationMessage).toHaveBeenCalledTimes(2);
  });

  it('extensionModuleImportsNoFsOrNetwork', () => {
    const source = readFileSync(resolve(REPO_ROOT, 'src/extension.ts'), 'utf8');
    const forbidden = [
      'node:fs',
      'node:http',
      'node:https',
      'node:net',
      'node:child_process',
      "'fs'",
      '"fs"',
      "'http'",
      '"http"',
      "'https'",
      '"https"',
      'fetch(',
    ];
    for (const token of forbidden) {
      expect(source).not.toContain(token);
    }
  });
});

describe('Spec 01 — CI workflow', () => {
  it('ciWorkflowRunsAllFourChecks', () => {
    const workflow = readFileSync(resolve(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8');
    expect(workflow).toContain('npm run typecheck');
    expect(workflow).toContain('npm run lint');
    expect(workflow).toContain('npm test');
    expect(workflow).toContain('npm run build');
  });
});
