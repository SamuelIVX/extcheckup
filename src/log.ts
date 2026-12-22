/**
 * Extension OutputChannel logger.
 *
 * Logs operational messages only — never extension source contents, raw
 * evidence snippets, or secret values.
 */

import { homedir } from 'node:os';
import * as vscode from 'vscode';

let channel: vscode.OutputChannel | undefined;

function getChannel(): vscode.OutputChannel {
  if (!channel) {
    channel = vscode.window.createOutputChannel('ExtCheckup');
  }
  return channel;
}

function redactHome(message: string): string {
  const home = homedir();
  return home ? message.replaceAll(home, '~') : message;
}

/**
 * Append one timestamped operational log line to the ExtCheckup output channel.
 */
export function log(level: 'info' | 'warn' | 'error', message: string): void {
  const ts = new Date().toISOString();
  getChannel().appendLine(`[${ts}] [${level.toUpperCase()}] ${redactHome(message)}`);
}

/**
 * Reveal the ExtCheckup output channel.
 */
export function showLogs(): void {
  getChannel().show(true);
}

/**
 * Dispose the ExtCheckup output channel if it has been created.
 */
export function disposeLogs(): void {
  channel?.dispose();
  channel = undefined;
}
