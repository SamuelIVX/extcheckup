/**
 * Pure resolution of default extension roots and per-profile state-file
 * candidates across VS Code and supported forks.
 */

import { join, resolve } from 'node:path';
import type { EditorFork } from '../types';

export interface RootSpec {
  readonly path: string;
  readonly fork: EditorFork;
}

export interface ProfileStateFile {
  readonly path: string;
  readonly fork: EditorFork;
}

const HOME_RELATIVE_ROOTS: readonly (readonly [EditorFork, string])[] = [
  ['vscode', '.vscode/extensions'],
  ['vscode-insiders', '.vscode-insiders/extensions'],
  ['vscode-oss', '.vscode-oss/extensions'],
  ['cursor', '.cursor/extensions'],
  ['windsurf', '.windsurf/extensions'],
  ['windsurf', '.codeium/windsurf/extensions'],
  ['antigravity', '.antigravity-ide/extensions'],
  ['vscode-server', '.vscode-server/extensions'],
];

const APP_DATA_FORKS: readonly (readonly [EditorFork, string])[] = [
  ['vscode', 'Code'],
  ['vscode-insiders', 'Code - Insiders'],
  ['vscode-oss', 'VSCodium'],
  ['cursor', 'Cursor'],
  ['windsurf', 'Windsurf'],
  ['antigravity', 'Antigravity'],
];

/**
 * Compute default extension root directories for a home directory and env.
 *
 * @param homeDir - User home directory; empty string omits home-relative roots.
 * @param env - Environment map checked for `VSCODE_EXTENSIONS`.
 * @returns Ordered list of roots to probe.
 */
export function defaultRoots(homeDir: string, env: NodeJS.ProcessEnv): RootSpec[] {
  const roots: RootSpec[] = [];
  const trimmedHome = homeDir.trim();
  if (trimmedHome.length > 0) {
    const base = resolve(trimmedHome);
    for (const [fork, rel] of HOME_RELATIVE_ROOTS) {
      roots.push({ path: resolve(join(base, ...rel.split('/'))), fork });
    }
  }
  const envRoot = env.VSCODE_EXTENSIONS?.trim();
  if (envRoot && envRoot.length > 0) {
    roots.push({ path: resolve(envRoot), fork: 'custom' });
  }
  return roots;
}

/**
 * Compute `<userDataDir>/profiles` parent directory candidates per fork.
 *
 * Each returned entry's `path` points at the fork's `profiles` directory; callers
 * enumerate immediate child directories and read `extensions.json` inside each.
 *
 * @param homeDir - User home directory.
 * @param env - Environment map checked for `APPDATA` / `XDG_CONFIG_HOME`.
 * @param platform - Target OS platform (defaults to `process.platform`).
 * @returns Ordered list of profile directory candidates.
 */
export function profileStateDirs(
  homeDir: string,
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform = process.platform,
): ProfileStateFile[] {
  const trimmedHome = homeDir.trim();
  if (trimmedHome.length === 0) {
    return [];
  }
  const base = resolve(trimmedHome);
  const dirs: ProfileStateFile[] = [];

  for (const [fork, appName] of APP_DATA_FORKS) {
    let userDataDir: string;
    if (platform === 'darwin') {
      userDataDir = join(base, 'Library', 'Application Support', appName, 'User');
    } else if (platform === 'win32') {
      const appData = env.APPDATA?.trim() || join(base, 'AppData', 'Roaming');
      userDataDir = join(appData, appName, 'User');
    } else {
      const configHome = env.XDG_CONFIG_HOME?.trim() || join(base, '.config');
      userDataDir = join(configHome, appName, 'User');
    }
    dirs.push({ path: resolve(join(userDataDir, 'profiles')), fork });
  }

  dirs.push({
    path: resolve(join(base, '.vscode-server', 'data', 'User', 'profiles')),
    fork: 'vscode-server',
  });

  return dirs;
}
