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
  },
  workspace: {
    getConfiguration: vi.fn(() => ({
      get: vi.fn(() => undefined),
    })),
  },
}));
