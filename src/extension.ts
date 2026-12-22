/**
 * VS Code extension entry point for ExtCheckup.
 *
 * Performs no filesystem reads, no network I/O, and no automatic scan at
 * activation; only registers the three declared commands idempotently.
 */

import * as vscode from 'vscode';
import { exportReportHandler, scanHandler, showLogsHandler, showReportHandler } from './commands';
import { disposeLogs } from './log';

const registeredCommands = new Set<string>();
let logsDisposableRegistered = false;

const COMMAND_HANDLERS: readonly (readonly [
  string,
  (context: vscode.ExtensionContext) => Promise<void>,
])[] = [
  ['extCheckup.scan', scanHandler],
  ['extCheckup.showReport', showReportHandler],
  ['extCheckup.exportReport', exportReportHandler],
  ['extCheckup.showLogs', showLogsHandler],
];

/**
 * Activate ExtCheckup by registering commands onto `context.subscriptions`.
 *
 * Idempotent within a session: calling `activate` twice for an already
 * registered command does not throw or register a duplicate handler.
 *
 * @param context - VS Code extension context.
 */
export function activate(context: vscode.ExtensionContext): void {
  if (!logsDisposableRegistered) {
    logsDisposableRegistered = true;
    context.subscriptions.push({
      dispose(): void {
        logsDisposableRegistered = false;
        disposeLogs();
      },
    });
  }
  for (const [id, handler] of COMMAND_HANDLERS) {
    if (registeredCommands.has(id)) {
      continue;
    }
    const disposable = vscode.commands.registerCommand(id, () => handler(context));
    registeredCommands.add(id);
    context.subscriptions.push({
      dispose(): void {
        registeredCommands.delete(id);
        disposable.dispose();
      },
    });
  }
}

/**
 * Deactivate ExtCheckup. All command disposables are released by VS Code.
 */
export function deactivate(): void {
  // No background resources owned outside context.subscriptions.
}
