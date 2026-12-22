/**
 * Vitest setup registering a minimal in-memory mock for the ambient `vscode` module.
 */

import { vi } from 'vitest';

const registered = new Map<string, (...args: unknown[]) => unknown>();

vi.mock('vscode', () => ({
  commands: {
    registerCommand: vi.fn((id: string, callback: (...args: unknown[]) => unknown) => {
      if (registered.has(id)) {
        throw new Error(`command '${id}' already exists`);
      }
      registered.set(id, callback);
      return {
        dispose(): void {
          registered.delete(id);
        },
      };
    }),
  },
  window: {
    showInformationMessage: vi.fn(async () => undefined),
    showWarningMessage: vi.fn(async () => undefined),
    showErrorMessage: vi.fn(async () => undefined),
    showQuickPick: vi.fn(async () => undefined),
    showTextDocument: vi.fn(async () => undefined),
    createOutputChannel: vi.fn(() => ({
      appendLine: vi.fn(),
      show: vi.fn(),
      dispose: vi.fn(),
    })),
    withProgress: vi.fn(
      async (_options: unknown, task: (progress: unknown, token: unknown) => unknown) => {
        const progress = { report: vi.fn() };
        const token = {
          isCancellationRequested: false,
          onCancellationRequested: vi.fn(() => ({ dispose: vi.fn() })),
        };
        return task(progress, token);
      },
    ),
    createWebviewPanel: vi.fn(() => {
      const disposeHandlers: (() => void)[] = [];
      return {
        webview: {
          html: '',
          cspSource: 'vscode-webview://test',
          onDidReceiveMessage: vi.fn(() => ({ dispose: vi.fn() })),
        },
        reveal: vi.fn(),
        onDidDispose: vi.fn((cb: () => void) => {
          disposeHandlers.push(cb);
          return { dispose: vi.fn() };
        }),
        dispose: vi.fn(() => {
          for (const cb of disposeHandlers) cb();
        }),
      };
    }),
  },
  workspace: {
    getConfiguration: vi.fn(() => ({
      get: vi.fn(() => undefined),
    })),
  },
  env: {
    openExternal: vi.fn(async () => true),
  },
  Uri: {
    parse: vi.fn((raw: string) => ({ toString: () => raw })),
    file: vi.fn((fsPath: string) => ({ fsPath, toString: () => `file://${fsPath}` })),
  },
  ViewColumn: {
    Active: 1,
  },
  ProgressLocation: {
    Notification: 15,
    SourceControl: 1,
    Window: 10,
  },
}));
