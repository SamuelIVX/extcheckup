/**
 * Command handler stubs for ExtCheckup.
 *
 * Phase 01 freezes these signatures; phase 06 implements `scanHandler`, phase 07
 * implements `showReportHandler` and `exportReportHandler`, and phase 08 moves
 * `scanHandler` onto the worker runner.
 */

import * as vscode from 'vscode';

/**
 * Placeholder handler for `extCheckup.scan`.
 *
 * @param _context - VS Code extension context.
 */
export async function scanHandler(_context: vscode.ExtensionContext): Promise<void> {
  await vscode.window.showInformationMessage('ExtCheckup: extCheckup.scan is not implemented yet.');
}

/**
 * Placeholder handler for `extCheckup.showReport`.
 *
 * @param _context - VS Code extension context.
 */
export async function showReportHandler(_context: vscode.ExtensionContext): Promise<void> {
  await vscode.window.showInformationMessage(
    'ExtCheckup: extCheckup.showReport is not implemented yet.',
  );
}

/**
 * Placeholder handler for `extCheckup.exportReport`.
 *
 * @param _context - VS Code extension context.
 */
export async function exportReportHandler(_context: vscode.ExtensionContext): Promise<void> {
  await vscode.window.showInformationMessage(
    'ExtCheckup: extCheckup.exportReport is not implemented yet.',
  );
}
