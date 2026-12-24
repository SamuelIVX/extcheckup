/**
 * Contract tests for Spec 02: cross-fork extension discovery, state-file
 * parsing, path containment, semver ordering, and profile unioning.
 */

import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { extensionKey } from '../types';
import { uriObjectToFsPath } from './extensions-json';
import { discoverExtensions } from './index';
import { isInside, loadExtension } from './manifest';
import { compareVersions, parseDirNameCandidates } from './package-info';
import { defaultRoots, profileStateDirs } from './roots';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'extcheckup-inv-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeExt(
  root: string,
  dirName: string,
  manifest: Record<string, unknown>,
  extraFiles: Record<string, string> = {},
): string {
  const extDir = join(root, dirName);
  mkdirSync(extDir, { recursive: true });
  writeFileSync(join(extDir, 'package.json'), JSON.stringify(manifest), 'utf8');
  for (const [rel, content] of Object.entries(extraFiles)) {
    const full = join(extDir, rel);
    mkdirSync(resolve(full, '..'), { recursive: true });
    writeFileSync(full, content, 'utf8');
  }
  return extDir;
}

function profileBaseForPlatform(home: string, appName: string): string {
  if (process.platform === 'darwin') {
    return join(home, 'Library', 'Application Support', appName, 'User', 'profiles');
  }
  if (process.platform === 'win32') {
    return join(home, 'AppData', 'Roaming', appName, 'User', 'profiles');
  }
  return join(home, '.config', appName, 'User', 'profiles');
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (!dir) continue;
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup failures (e.g. restored chmod handled inline in tests).
    }
  }
});

describe('Spec 02 — roots & pure helpers', () => {
  it('defaultRootsHandlesEmptyHomeAndEnvOverride', () => {
    expect(defaultRoots('', {})).toEqual([]);
    const withEnv = defaultRoots('', { VSCODE_EXTENSIONS: '/custom/ext' });
    expect(withEnv).toEqual([{ path: resolve('/custom/ext'), fork: 'custom' }]);

    const withTrailingSep = defaultRoots('/tmp/fakehome/', {});
    expect(
      withTrailingSep.some(
        (r) => r.fork === 'vscode' && r.path.endsWith(join('.vscode', 'extensions')),
      ),
    ).toBe(true);
    expect(withTrailingSep.filter((r) => r.fork === 'windsurf')).toHaveLength(2);
  });

  it('profileStateDirsBuildsPlatformPaths', () => {
    const mac = profileStateDirs('/home/u', {}, 'darwin');
    expect(
      mac.some(
        (d) =>
          d.fork === 'vscode' &&
          d.path.includes(join('Library', 'Application Support', 'Code', 'User', 'profiles')),
      ),
    ).toBe(true);

    const linux = profileStateDirs('/home/u', { XDG_CONFIG_HOME: '/xdg' }, 'linux');
    expect(
      linux.some((d) => d.fork === 'cursor' && d.path === resolve('/xdg/Cursor/User/profiles')),
    ).toBe(true);

    const win = profileStateDirs('C:\\Users\\u', { APPDATA: '/appdata' }, 'win32');
    expect(win.some((d) => d.fork === 'vscode-oss' && d.path.includes('VSCodium'))).toBe(true);

    expect(profileStateDirs('', {}, 'linux')).toEqual([]);
  });

  it('filesystemRootContainmentAcceptsChildren', () => {
    const fsRoot = resolve(sep);
    const root = resolve(fsRoot, 'tmp', 'root');
    expect(isInside(fsRoot, join(fsRoot, 'child'))).toBe(true);
    expect(isInside(fsRoot, join(fsRoot, 'a', 'b'))).toBe(true);
    expect(isInside(root, root)).toBe(true);
    expect(isInside(root, join(root, 'ext'))).toBe(true);
    expect(isInside(root, `${root}-evil`)).toBe(false);
    expect(isInside(root, resolve(fsRoot, 'tmp', 'other'))).toBe(false);
  });

  it('prereleaseVersionOrderedBelowRelease', () => {
    expect(compareVersions('1.0.0-beta.1', '1.0.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0', '1.0.0-beta.1')).toBeGreaterThan(0);
    expect(compareVersions('1.0.0-alpha.1', '1.0.0-alpha.2')).toBeLessThan(0);
    expect(compareVersions('1.0.0-1', '1.0.0-alpha')).toBeLessThan(0);
    expect(compareVersions('2.0.0+local', '2.0.0')).toBe(0);
    expect(compareVersions('1.2.3', '1.10.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0', 'custom')).toBeGreaterThan(0);
    // Reject invalid semver (leading zero in core or numeric prerelease, empty prerelease id).
    expect(compareVersions('01.0.0', '1.0.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0-', '1.0.0')).toBeLessThan(0);
    expect(compareVersions('9.0.0-01', '1.0.0')).toBeLessThan(0);
    // Keep -0, -01a, and +01 valid SemVer.
    expect(compareVersions('1.0.0-0', '1.0.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0-01a', '1.0.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0+01', '1.0.0')).toBe(0);
    expect(compareVersions('1.0.0-0', 'custom')).toBeGreaterThan(0);
    // Preserve precision past Number.MAX_SAFE_INTEGER.
    expect(compareVersions('9007199254740992.0.0', '9007199254740993.0.0')).toBeLessThan(0);
    expect(compareVersions('1.0.0-9007199254740992', '1.0.0-9007199254740993')).toBeLessThan(0);
  });

  it('parseDirNameCandidatesFindsMultipleSplitsForNumericPrerelease', () => {
    const splits = parseDirNameCandidates('pub.demo-1.0.0-2.0.0');
    expect(splits).toContainEqual({ publisher: 'pub', name: 'demo', version: '1.0.0-2.0.0' });
    expect(splits).toContainEqual({ publisher: 'pub', name: 'demo-1.0.0', version: '2.0.0' });
    expect(parseDirNameCandidates('ms-vscode.cpptools-1.2.3')).toEqual([
      { publisher: 'ms-vscode', name: 'cpptools', version: '1.2.3' },
    ]);
    expect(parseDirNameCandidates('pub.demo-1.0.0garbage')).toEqual([]);
    expect(parseDirNameCandidates('no-dot-here-1.0.0')).toEqual([]);
  });
});

describe('Spec 02 — discoverExtensions', () => {
  it('discoversAcrossVscodeCursorAndOssRoots', async () => {
    const home = makeTempDir();
    const vscodeRoot = join(home, '.vscode', 'extensions');
    const cursorRoot = join(home, '.cursor', 'extensions');
    const ossRoot = join(home, '.vscode-oss', 'extensions');

    writeExt(vscodeRoot, 'pub.one-1.0.0', { publisher: 'pub', name: 'one', version: '1.0.0' });
    writeExt(cursorRoot, 'pub.two-2.0.0', { publisher: 'pub', name: 'two', version: '2.0.0' });
    writeExt(ossRoot, 'pub.three-3.0.0', { publisher: 'pub', name: 'three', version: '3.0.0' });

    const result = await discoverExtensions({ homeDir: home, env: {} });
    expect(result.extensions.map((e) => [e.fork, e.id.name])).toEqual([
      ['vscode', 'one'],
      ['vscode-oss', 'three'],
      ['cursor', 'two'],
    ]);
  });

  it('missingRootIsRecordedNotErrored', async () => {
    const home = makeTempDir();
    const result = await discoverExtensions({ homeDir: home, env: {} });
    expect(result.extensions).toEqual([]);
    expect(result.roots.every((r) => !r.exists && r.extensionCount === 0)).toBe(true);
    expect(result.diagnostics.filter((d) => d.level === 'error')).toEqual([]);
  });

  it('unreadableRootWarnsAndContinues', async () => {
    const home = makeTempDir();
    const badRoot = join(home, '.vscode', 'extensions');
    const goodRoot = join(home, '.cursor', 'extensions');
    mkdirSync(badRoot, { recursive: true });
    writeExt(goodRoot, 'pub.good-1.0.0', { publisher: 'pub', name: 'good', version: '1.0.0' });

    // chmod 000 cannot revoke read permission on Windows, and root bypasses it on POSIX.
    if (process.platform === 'win32' || process.getuid?.() === 0) {
      return;
    }

    chmodSync(badRoot, 0o000);
    try {
      const result = await discoverExtensions({ homeDir: home, env: {} });
      expect(result.extensions.map((e) => e.id.name)).toEqual(['good']);
      expect(
        result.diagnostics.some((d) => d.level === 'warn' && d.path?.includes('.vscode')),
      ).toBe(true);
    } finally {
      chmodSync(badRoot, 0o755);
    }
  });

  it('extensionsJsonIsAuthoritativeWhenPresent', async () => {
    const root = makeTempDir();
    const listedDir = writeExt(root, 'pub.listed-1.0.0', {
      publisher: 'pub',
      name: 'listed',
      version: '1.0.0',
    });
    writeExt(root, 'pub.extra-1.0.0', {
      publisher: 'pub',
      name: 'extra',
      version: '1.0.0',
    });

    writeFileSync(
      join(root, 'extensions.json'),
      JSON.stringify([
        {
          identifier: { id: 'pub.listed' },
          version: '1.0.0',
          location: { path: listedDir },
        },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['listed']);
  });

  it('stateFileLocationFormsResolved', async () => {
    const root = makeTempDir();
    const absDir = writeExt(root, 'pub.abs-1.0.0', {
      publisher: 'pub',
      name: 'abs',
      version: '1.0.0',
    });
    writeExt(root, 'pub.rel-1.0.0', {
      publisher: 'pub',
      name: 'rel',
      version: '1.0.0',
    });
    writeExt(root, 'pub.str-1.0.0', {
      publisher: 'pub',
      name: 'str',
      version: '1.0.0',
    });

    writeFileSync(
      join(root, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.abs' }, version: '1.0.0', location: { path: absDir } },
        {
          identifier: { id: 'pub.rel' },
          version: '1.0.0',
          location: { relativeLocation: 'pub.rel-1.0.0' },
        },
        { identifier: { id: 'pub.str' }, version: '1.0.0', location: 'pub.str-1.0.0' },
        { identifier: { id: 'pub.bad' }, version: '1.0.0', location: {} },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['abs', 'rel', 'str']);
    expect(
      result.diagnostics.some((d) => d.level === 'warn' && d.message.includes('pub.bad')),
    ).toBe(true);
  });

  it('entryLevelRelativeLocationOverridesStaleLocationPath', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.moved-1.0.0', {
      publisher: 'pub',
      name: 'moved',
      version: '1.0.0',
    });

    writeFileSync(
      join(root, 'extensions.json'),
      JSON.stringify([
        {
          identifier: { id: 'pub.moved' },
          version: '1.0.0',
          relativeLocation: 'pub.moved-1.0.0',
          location: { scheme: 'file', path: '/stale/nonexistent/pub.moved-1.0.0' },
        },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['moved']);
    expect(result.diagnostics.filter((d) => d.level === 'warn')).toEqual([]);
  });

  it('malformedDefaultStateStillFallsBackWhenProfileStateIsValid', async () => {
    const home = makeTempDir();
    const vscodeRoot = join(home, '.vscode', 'extensions');
    writeExt(vscodeRoot, 'pub.default-1.0.0', {
      publisher: 'pub',
      name: 'default',
      version: '1.0.0',
    });
    const profExt = writeExt(vscodeRoot, 'pub.profile-1.0.0', {
      publisher: 'pub',
      name: 'profile',
      version: '1.0.0',
    });

    writeFileSync(join(vscodeRoot, 'extensions.json'), '{not-valid-json', 'utf8');

    const profileA = join(profileBaseForPlatform(home, 'Code'), 'prof-a');
    mkdirSync(profileA, { recursive: true });
    writeFileSync(
      join(profileA, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.profile' }, version: '1.0.0', location: { path: profExt } },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({ homeDir: home, env: {} });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['default', 'profile']);
    expect(
      result.diagnostics.some((d) => d.level === 'warn' && d.path?.endsWith('extensions.json')),
    ).toBe(true);
  });

  it('stateFileEntryErrorDoesNotTriggerDirectoryFallback', async () => {
    const root = makeTempDir();
    const validDir = writeExt(root, 'pub.valid-1.0.0', {
      publisher: 'pub',
      name: 'valid',
      version: '1.0.0',
    });
    writeExt(root, 'pub.unlisted-1.0.0', {
      publisher: 'pub',
      name: 'unlisted',
      version: '1.0.0',
    });

    writeFileSync(
      join(root, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.broken' }, version: '1.0.0', location: null },
        { identifier: { id: 'pub.valid' }, version: '1.0.0', location: { path: validDir } },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['valid']);
    expect(
      result.diagnostics.some((d) => d.level === 'warn' && d.message.includes('pub.broken')),
    ).toBe(true);
  });

  it('numericPrereleaseDirNameDisambiguatedByManifest', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.demo-1.0.0-2.0.0', {
      publisher: 'pub',
      name: 'demo',
      version: '1.0.0-2.0.0',
    });

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions).toHaveLength(1);
    expect(result.extensions[0]?.id).toEqual({
      publisher: 'pub',
      name: 'demo',
      version: '1.0.0-2.0.0',
    });
    expect(result.diagnostics.filter((d) => d.level === 'warn')).toEqual([]);
  });

  it('fallsBackToDirectoryScanWithoutExtensionsJson', async () => {
    const root = makeTempDir();
    writeExt(
      root,
      'pub.alpha-1.2.3',
      {
        publisher: 'pub',
        name: 'alpha',
        version: '1.2.3',
        main: './index.js',
      },
      { 'index.js': '// noop' },
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions).toHaveLength(1);
    expect(result.extensions[0]?.mainEntry).toContain('index.js');
  });

  it('malformedManifestSkippedWithErrorDiagnostic', async () => {
    const root = makeTempDir();
    const badDir = join(root, 'pub.bad-1.0.0');
    mkdirSync(badDir, { recursive: true });
    writeFileSync(join(badDir, 'package.json'), '{ not json', 'utf8');

    writeExt(root, 'pub.badtype-1.0.0', {
      publisher: 42,
      name: 'badtype',
      version: '1.0.0',
    });
    writeExt(root, 'pub.ok-1.0.0', {
      publisher: 'pub',
      name: 'ok',
      version: '1.0.0',
    });

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['ok']);
    expect(result.diagnostics.filter((d) => d.level === 'error')).toHaveLength(2);
  });

  it('multipleVersionsKeepHighestInFallbackAndWarn', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.dup-1.0.0-beta.1', {
      publisher: 'pub',
      name: 'dup',
      version: '1.0.0-beta.1',
    });
    writeExt(root, 'pub.dup-1.0.0', {
      publisher: 'pub',
      name: 'dup',
      version: '1.0.0',
    });

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions).toHaveLength(1);
    expect(result.extensions[0]?.id.version).toBe('1.0.0');
    expect(
      result.diagnostics.some((d) => d.level === 'warn' && d.message.includes('pub.dup')),
    ).toBe(true);
  });

  it('profileStateKeepsMultipleVersionsAndProfileOnlyExtension', async () => {
    const home = makeTempDir();
    const vscodeRoot = join(home, '.vscode', 'extensions');
    const v1 = writeExt(vscodeRoot, 'pub.pin-1.0.0', {
      publisher: 'pub',
      name: 'pin',
      version: '1.0.0',
    });
    const v2 = writeExt(vscodeRoot, 'pub.pin-2.0.0', {
      publisher: 'pub',
      name: 'pin',
      version: '2.0.0',
    });
    const profileOnly = writeExt(vscodeRoot, 'pub.only-1.0.0', {
      publisher: 'pub',
      name: 'only',
      version: '1.0.0',
    });

    writeFileSync(
      join(vscodeRoot, 'extensions.json'),
      JSON.stringify([{ identifier: { id: 'pub.pin' }, version: '1.0.0', location: { path: v1 } }]),
      'utf8',
    );

    const profileA = join(profileBaseForPlatform(home, 'Code'), 'prof-a');
    mkdirSync(profileA, { recursive: true });
    writeFileSync(
      join(profileA, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.pin' }, version: '2.0.0', location: { path: v2 } },
        { identifier: { id: 'pub.only' }, version: '1.0.0', location: { path: profileOnly } },
      ]),
      'utf8',
    );

    const profileBad = join(profileBaseForPlatform(home, 'Code'), 'prof-bad');
    mkdirSync(profileBad, { recursive: true });
    writeFileSync(join(profileBad, 'extensions.json'), '{broken', 'utf8');

    const result = await discoverExtensions({ homeDir: home, env: {} });
    expect(result.extensions.map((e) => `${e.id.name}@${e.id.version}`)).toEqual([
      'only@1.0.0',
      'pin@1.0.0',
      'pin@2.0.0',
    ]);
    expect(result.diagnostics.some((d) => d.level === 'warn' && d.path?.includes('prof-bad'))).toBe(
      true,
    );
  });

  it('symlinkEscapingRootAndManifestAreSkipped', async () => {
    const root = makeTempDir();
    const outside = makeTempDir();
    const outsideExt = writeExt(outside, 'pub.outside-1.0.0', {
      publisher: 'pub',
      name: 'outside',
      version: '1.0.0',
    });
    symlinkSync(outsideExt, join(root, 'pub.outside-1.0.0'));

    const sibling = writeExt(root, 'pub.sibling-1.0.0', {
      publisher: 'pub',
      name: 'sibling',
      version: '1.0.0',
    });
    const borrowed = join(root, 'pub.borrowed-1.0.0');
    mkdirSync(borrowed, { recursive: true });
    symlinkSync(join(sibling, 'package.json'), join(borrowed, 'package.json'));

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['sibling']);
    expect(result.diagnostics.filter((d) => d.level === 'warn').length).toBeGreaterThanOrEqual(2);
  });

  it('mainPathTraversalYieldsNullEntry', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.evil-1.0.0', {
      publisher: 'pub',
      name: 'evil',
      version: '1.0.0',
      main: '../../evil.js',
    });

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions).toHaveLength(1);
    expect(result.extensions[0]?.mainEntry).toBeNull();
    expect(
      result.diagnostics.some((d) => d.level === 'warn' && d.message.includes('main entry')),
    ).toBe(true);
  });

  it('obsoleteDirSkippedInFallback', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.old-1.0.0', { publisher: 'pub', name: 'old', version: '1.0.0' });
    writeExt(root, 'pub.live-1.0.0', { publisher: 'pub', name: 'live', version: '1.0.0' });
    writeFileSync(join(root, '.obsolete'), JSON.stringify({ 'pub.old-1.0.0': true }), 'utf8');

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['live']);
    expect(
      result.diagnostics.some((d) => d.level === 'info' && d.message.includes('pub.old-1.0.0')),
    ).toBe(true);
  });

  it('sameExtensionInTwoForksKeptAndDuplicateRootScannedOnce', async () => {
    const home = makeTempDir();
    const vscodeRoot = join(home, '.vscode', 'extensions');
    const cursorRoot = join(home, '.cursor', 'extensions');
    writeExt(vscodeRoot, 'pub.shared-1.0.0', {
      publisher: 'pub',
      name: 'shared',
      version: '1.0.0',
    });
    writeExt(cursorRoot, 'pub.shared-1.0.0', {
      publisher: 'pub',
      name: 'shared',
      version: '1.0.0',
    });

    const aliasRoot = join(home, 'alias-vscode');
    symlinkSync(vscodeRoot, aliasRoot);

    const result = await discoverExtensions({
      homeDir: home,
      env: {},
      extraRoots: [{ path: aliasRoot, fork: 'custom' }],
    });

    expect(result.extensions).toHaveLength(2);
    const keys = result.extensions.map((e) => e.installationKey);
    expect(new Set(keys).size).toBe(2);
    expect(result.extensions.map((e) => e.fork).sort()).toEqual(['cursor', 'vscode']);

    const sorted = [...result.extensions].sort((a, b) => {
      const k1 = extensionKey(a.id);
      const k2 = extensionKey(b.id);
      if (k1 !== k2) return k1 < k2 ? -1 : 1;
      return a.installationKey < b.installationKey ? -1 : 1;
    });
    expect(result.extensions).toEqual(sorted);
  });

  it('extraRootTaggedCustom', async () => {
    const customRoot = makeTempDir();
    writeExt(customRoot, 'pub.custom-1.0.0', {
      publisher: 'pub',
      name: 'custom',
      version: '1.0.0',
    });

    const result = await discoverExtensions({
      homeDir: '',
      env: { VSCODE_EXTENSIONS: customRoot },
    });
    expect(result.extensions).toHaveLength(1);
    expect(result.extensions[0]?.fork).toBe('custom');
  });

  it('uriObjectToFsPathStripsSingleLeadingSlashForWindowsDrives', () => {
    expect(uriObjectToFsPath({ scheme: 'file' }, '/C:/Users/u/ext/pub.demo-1.0.0')).toBe(
      'C:/Users/u/ext/pub.demo-1.0.0',
    );
    expect(uriObjectToFsPath({ scheme: 'file', authority: 'server' }, '/share/ext')).toBe(
      '//server/share/ext',
    );
    expect(uriObjectToFsPath({}, '/Users/u/ext')).toBe('/Users/u/ext');
  });

  it('symlinkedMetadataFilesOutsideExpectedDirAreSkipped', async () => {
    const home = makeTempDir();
    const outside = makeTempDir();
    const outsideState = join(outside, 'extensions.json');
    const outsideObsolete = join(outside, '.obsolete');
    writeFileSync(outsideState, '[]', 'utf8');
    writeFileSync(outsideObsolete, '{}', 'utf8');

    const vscodeRoot = join(home, '.vscode', 'extensions');
    writeExt(vscodeRoot, 'pub.real-1.0.0', {
      publisher: 'pub',
      name: 'real',
      version: '1.0.0',
    });
    symlinkSync(outsideState, join(vscodeRoot, 'extensions.json'));

    const cursorRoot = join(home, '.cursor', 'extensions');
    writeExt(cursorRoot, 'pub.cur-1.0.0', {
      publisher: 'pub',
      name: 'cur',
      version: '1.0.0',
    });
    symlinkSync(outsideObsolete, join(cursorRoot, '.obsolete'));

    const result = await discoverExtensions({ homeDir: home, env: {} });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['cur', 'real']);
    const warnings = result.diagnostics.filter(
      (d) => d.level === 'warn' && d.message.includes('outside its expected directory'),
    );
    expect(warnings.length).toBeGreaterThanOrEqual(2);
  });

  it('stateFileIdentityMismatchEmitsWarnDiagnostic', async () => {
    const root = makeTempDir();
    const dir = writeExt(root, 'pub.actual-2.0.0', {
      publisher: 'pub',
      name: 'actual',
      version: '2.0.0',
    });

    writeFileSync(
      join(root, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.listed' }, version: '1.0.0', location: { path: dir } },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => `${e.id.name}@${e.id.version}`)).toEqual(['actual@2.0.0']);
    expect(
      result.diagnostics.some(
        (d) =>
          d.level === 'warn' &&
          d.message.includes('pub.listed@1.0.0') &&
          d.message.includes('pub.actual@2.0.0'),
      ),
    ).toBe(true);
  });

  it('sharedPhysicalRootAcrossTwoForksMergesBothProfileLists', async () => {
    const home = makeTempDir();
    const sharedRoot = join(home, '.vscode', 'extensions');
    const extA = writeExt(sharedRoot, 'pub.alpha-1.0.0', {
      publisher: 'pub',
      name: 'alpha',
      version: '1.0.0',
    });
    const extB = writeExt(sharedRoot, 'pub.beta-1.0.0', {
      publisher: 'pub',
      name: 'beta',
      version: '1.0.0',
    });

    // Cursor's extensions root symlinks to VS Code's physical root.
    const cursorParent = join(home, '.cursor');
    mkdirSync(cursorParent, { recursive: true });
    symlinkSync(sharedRoot, join(cursorParent, 'extensions'));

    // Valid default extensions.json lists only alpha.
    writeFileSync(
      join(sharedRoot, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.alpha' }, version: '1.0.0', location: { path: extA } },
      ]),
      'utf8',
    );

    // Cursor profile lists beta.
    const cursorProfile = join(profileBaseForPlatform(home, 'Cursor'), 'prof-c');
    mkdirSync(cursorProfile, { recursive: true });
    writeFileSync(
      join(cursorProfile, 'extensions.json'),
      JSON.stringify([
        { identifier: { id: 'pub.beta' }, version: '1.0.0', location: { path: extB } },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({ homeDir: home, env: {} });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['alpha', 'beta']);
    expect(result.roots.filter((r) => r.exists)).toHaveLength(1);
    expect(result.roots.find((r) => r.exists)?.fork).toBe('vscode');
  });

  it('nonRegularStateFileWarnsAndFallsBack', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.ok-1.0.0', {
      publisher: 'pub',
      name: 'ok',
      version: '1.0.0',
    });
    mkdirSync(join(root, 'extensions.json'));

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['ok']);
    expect(
      result.diagnostics.some(
        (d) => d.level === 'warn' && d.message.includes('not a regular file'),
      ),
    ).toBe(true);
  });

  it('malformedManifestRecordedInInventoryFailures', async () => {
    const root = makeTempDir();
    const broken = join(root, 'pub.broken-1.0.0');
    mkdirSync(broken, { recursive: true });
    writeFileSync(join(broken, 'package.json'), '{not valid json', 'utf8');

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions).toHaveLength(0);
    expect(result.failures).toHaveLength(1);
    expect(result.failures?.[0]?.path).toBe(realpathSync(broken));
  });

  it('reconcilesUnindexedDirsWhenDefaultExtensionsJsonIsValid', async () => {
    const root = makeTempDir();
    const indexedDir = writeExt(root, 'pub.indexed-1.0.0', {
      publisher: 'pub',
      name: 'indexed',
      version: '1.0.0',
    });
    writeExt(root, 'pub.extra-1.0.0', {
      publisher: 'pub',
      name: 'extra',
      version: '1.0.0',
    });
    writeFileSync(
      join(root, 'extensions.json'),
      JSON.stringify([
        {
          identifier: { id: 'pub.indexed' },
          version: '1.0.0',
          location: { scheme: 'file', path: indexedDir },
        },
      ]),
      'utf8',
    );

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.name)).toEqual(['indexed']);
    expect(result.unindexed?.map((u) => [u.dirName, u.reason])).toEqual([
      ['pub.extra-1.0.0', 'unindexed'],
    ]);
  });

  it('directoryMainEntryRejectedAndMixedManifestArrayWarned', async () => {
    const root = makeTempDir();
    const extDir = writeExt(root, 'pub.dirmain-1.0.0', {
      publisher: 'pub',
      name: 'dirmain',
      version: '1.0.0',
      main: './dist',
      extensionDependencies: ['pub.valid', 42],
    });
    mkdirSync(join(extDir, 'dist'), { recursive: true });

    const loaded = await loadExtension(extDir, realpathSync(root), 'custom');
    expect(loaded.extension).not.toBeNull();
    expect(loaded.extension?.mainEntry).toBeNull();
    expect(loaded.extension?.manifest.extensionDependencies).toEqual(['pub.valid']);
    expect(loaded.diagnostics.some((d) => d.message.includes('not a regular file'))).toBe(true);
    expect(loaded.diagnostics.some((d) => d.message.includes('non-string element'))).toBe(true);
  });

  it('fallbackRecordsExcludedOlderVersions', async () => {
    const root = makeTempDir();
    writeExt(root, 'pub.multi-1.0.0', { publisher: 'pub', name: 'multi', version: '1.0.0' });
    writeExt(root, 'pub.multi-2.0.0', { publisher: 'pub', name: 'multi', version: '2.0.0' });

    const result = await discoverExtensions({
      homeDir: '',
      env: {},
      defaultRoots: [{ path: root, fork: 'custom' }],
    });
    expect(result.extensions.map((e) => e.id.version)).toEqual(['2.0.0']);
    expect(result.unindexed?.map((u) => [u.dirName, u.reason])).toEqual([
      ['pub.multi-1.0.0', 'older-version'],
    ]);
  });

  it('extensionlessAndDirectoryIndexMainResolved', async () => {
    const root = makeTempDir();
    const extJsDir = writeExt(root, 'pub.extless-1.0.0', {
      publisher: 'pub',
      name: 'extless',
      version: '1.0.0',
      main: './out/extension',
    });
    mkdirSync(join(extJsDir, 'out'), { recursive: true });
    const extJsFile = join(extJsDir, 'out', 'extension.js');
    writeFileSync(extJsFile, 'module.exports = {};', 'utf8');

    const loadedExtless = await loadExtension(extJsDir, realpathSync(root), 'custom');
    expect(loadedExtless.extension?.mainEntry).toBe(realpathSync(extJsFile));
    expect(loadedExtless.diagnostics).toEqual([]);

    const dirIdxDir = writeExt(root, 'pub.diridx-1.0.0', {
      publisher: 'pub',
      name: 'diridx',
      version: '1.0.0',
      main: './dist',
    });
    mkdirSync(join(dirIdxDir, 'dist'), { recursive: true });
    const dirIdxFile = join(dirIdxDir, 'dist', 'index.js');
    writeFileSync(dirIdxFile, 'module.exports = {};', 'utf8');

    const loadedDirIdx = await loadExtension(dirIdxDir, realpathSync(root), 'custom');
    expect(loadedDirIdx.extension?.mainEntry).toBe(realpathSync(dirIdxFile));
    expect(loadedDirIdx.diagnostics).toEqual([]);
  });

  it('siblingFileAndDirPackageJsonOrderAndEscapeRejection', async () => {
    const root = makeTempDir();
    // 1. Sibling `dist.js` wins over `dist/index.js`.
    const siblingDir = writeExt(root, 'pub.sibling-1.0.0', {
      publisher: 'pub',
      name: 'sibling',
      version: '1.0.0',
      main: './dist',
    });
    mkdirSync(join(siblingDir, 'dist'), { recursive: true });
    writeFileSync(join(siblingDir, 'dist', 'index.js'), 'module.exports = {};', 'utf8');
    const siblingFile = join(siblingDir, 'dist.js');
    writeFileSync(siblingFile, 'module.exports = {};', 'utf8');

    const loadedSibling = await loadExtension(siblingDir, realpathSync(root), 'custom');
    expect(loadedSibling.extension?.mainEntry).toBe(realpathSync(siblingFile));

    // 2. `dist/package.json` `main` wins over `dist/index.js`.
    const pkgDir = writeExt(root, 'pub.dirpkg-1.0.0', {
      publisher: 'pub',
      name: 'dirpkg',
      version: '1.0.0',
      main: './dist',
    });
    mkdirSync(join(pkgDir, 'dist'), { recursive: true });
    writeFileSync(join(pkgDir, 'dist', 'index.js'), 'module.exports = {};', 'utf8');
    const pkgMainFile = join(pkgDir, 'dist', 'extension.js');
    writeFileSync(pkgMainFile, 'module.exports = {};', 'utf8');
    writeFileSync(
      join(pkgDir, 'dist', 'package.json'),
      JSON.stringify({ main: './extension.js' }),
      'utf8',
    );

    const loadedPkg = await loadExtension(pkgDir, realpathSync(root), 'custom');
    expect(loadedPkg.extension?.mainEntry).toBe(realpathSync(pkgMainFile));

    // 3. Escaping symlink stops resolution instead of falling back to `entry.js`.
    const outsideDir = makeTempDir();
    const outsideFile = join(outsideDir, 'evil.js');
    writeFileSync(outsideFile, 'module.exports = {};', 'utf8');
    const escDir = writeExt(root, 'pub.esc-1.0.0', {
      publisher: 'pub',
      name: 'esc',
      version: '1.0.0',
      main: './entry',
    });
    symlinkSync(outsideFile, join(escDir, 'entry'));
    writeFileSync(join(escDir, 'entry.js'), 'module.exports = {};', 'utf8');

    const loadedEsc = await loadExtension(escDir, realpathSync(root), 'custom');
    expect(loadedEsc.extension?.mainEntry).toBeNull();
    expect(loadedEsc.diagnostics.some((d) => d.message.includes('resolves outside'))).toBe(true);
  });

  it('resolvesDisplayNameAndDescriptionFromPackageNlsJson', async () => {
    const root = makeTempDir();
    const extDir = writeExt(root, 'pub.nls-1.0.0', {
      publisher: 'pub',
      name: 'nls',
      version: '1.0.0',
      displayName: '%ext.displayName%',
      description: '%ext.description%',
    });
    writeFileSync(
      join(extDir, 'package.nls.json'),
      JSON.stringify({
        'ext.displayName': 'Localized Name',
        'ext.description': { message: 'Localized Description', comment: ['desc'] },
      }),
      'utf8',
    );

    const loaded = await loadExtension(extDir, realpathSync(root), 'custom');
    expect(loaded.extension?.displayName).toBe('Localized Name');
    expect(loaded.extension?.description).toBe('Localized Description');
  });
});
