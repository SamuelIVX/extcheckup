/**
 * Webview panel lifecycle and validated message handling for ExtCheckup reports.
 */

import { randomBytes } from 'node:crypto';
import * as vscode from 'vscode';
import { renderReportHtml } from '../report';
import { isValidHttpsUrl } from '../threat/http';
import type { ScanReport } from '../types';

let activePanel: vscode.WebviewPanel | undefined;
let activeOnExport: (() => Promise<void>) | undefined;

/**
 * Reset the cached panel reference (used by tests to isolate lifecycle checks).
 */
export function resetReportPanelForTests(): void {
  activePanel = undefined;
  activeOnExport = undefined;
}

/**
 * Validate and handle messages sent from the report webview.
 *
 * SECURITY: only `https:` URLs may be passed to `vscode.env.openExternal`.
 */
export async function handleWebviewMessage(
  message: unknown,
  onExport: () => Promise<void>,
): Promise<boolean> {
  if (typeof message !== 'object' || message === null) {
    return false;
  }
  const msg = message as { readonly type?: unknown; readonly url?: unknown };
  if (msg.type === 'export') {
    await onExport();
    return true;
  }
  if (msg.type === 'openExternal') {
    const url = typeof msg.url === 'string' ? msg.url.trim() : undefined;
    if (url === undefined || !isValidHttpsUrl(url)) {
      await vscode.window.showWarningMessage(
        'ExtCheckup refused to open a non-HTTPS reference link.',
      );
      return false;
    }
    await vscode.env.openExternal(vscode.Uri.parse(url));
    return true;
  }
  return false;
}

/**
 * Create the single ExtCheckup report webview panel, or reveal and refresh
 * the existing instance with a fresh per-render CSP nonce.
 */
export function showReportPanel(
  context: vscode.ExtensionContext,
  report: ScanReport,
  onExport: () => Promise<void>,
): vscode.WebviewPanel {
  const nonce = randomBytes(16).toString('base64');
  activeOnExport = onExport;

  if (activePanel) {
    activePanel.webview.html = renderReportHtml(report, {
      nonce,
      cspSource: activePanel.webview.cspSource,
    });
    activePanel.reveal(vscode.ViewColumn.Active);
    return activePanel;
  }

  const panel = vscode.window.createWebviewPanel(
    'extCheckup.report',
    'ExtCheckup Report',
    vscode.ViewColumn.Active,
    {
      enableScripts: true,
      localResourceRoots: [],
    },
  );

  panel.webview.html = renderReportHtml(report, {
    nonce,
    cspSource: panel.webview.cspSource,
  });

  panel.webview.onDidReceiveMessage(
    (msg: unknown) => {
      void handleWebviewMessage(msg, async () => {
        if (activeOnExport) {
          await activeOnExport();
        }
      });
    },
    undefined,
    context.subscriptions,
  );

  panel.onDidDispose(
    () => {
      if (activePanel === panel) {
        activePanel = undefined;
        activeOnExport = undefined;
      }
    },
    undefined,
    context.subscriptions,
  );

  activePanel = panel;
  return panel;
}
