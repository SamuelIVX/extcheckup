/**
 * Contract tests for Spec 04: static AST/text-fallback code scanning,
 * invisible Unicode detection, evidence redaction, resource caps, deadlines,
 * symlink containment, and non-execution guarantees.
 */

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { extensionKey, type InstalledExtension } from '../types';
import { MAX_EVIDENCE_CHARS, sanitizeEvidence } from './evidence';
import { type FileParseCache, type ScanOptions, scanExtension } from './scanner';
import { detectInvisibleUnicode } from './unicode';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'extcheckup-scan-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

const DEFAULT_SCAN_OPTIONS: ScanOptions = {
  maxFileBytes: 5_000_000,
  maxFilesPerExtension: 5_000,
  maxTotalBytesPerExtension: 100_000_000,
  timeoutMs: 20_000,
  concurrency: 4,
};

function makeFixtureExt(files: Record<string, string>, mainRel?: string): InstalledExtension {
  const dir = makeTempDir();
  for (const [rel, content] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(resolve(full, '..'), { recursive: true });
    writeFileSync(full, content, 'utf8');
  }
  const id = { publisher: 'pub', name: 'fixture', version: '1.0.0' };
  return {
    id,
    displayName: 'fixture',
    description: '',
    installDir: dir,
    installationKey: JSON.stringify([extensionKey(id), dir]),
    manifestPath: join(dir, 'package.json'),
    mainEntry: mainRel ? join(dir, mainRel) : null,
    manifest: { publisher: id.publisher, name: id.name, version: id.version, main: mainRel },
    fork: 'custom',
    rootPath: dir,
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (!dir) continue;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('Spec 04 — unicode & evidence helpers', () => {
  it('invisibleUnicodeTagCharsFlagged', () => {
    const text = `const a = "${String.fromCodePoint(0xe0001)}";`;
    const hit = detectInvisibleUnicode(text);
    expect(hit).not.toBeNull();
    expect(hit?.summary).toContain('U+E0000-U+E007F');
    expect(hit?.summary).not.toContain(String.fromCodePoint(0xe0001));
  });

  it('variationSelectorRunFlagged', () => {
    const run4 = '\uFE00\uFE01\uFE02\uFE03';
    expect(detectInvisibleUnicode(`x = "${run4}";`)).not.toBeNull();
    const run3 = '\uFE00\uFE01\uFE02';
    expect(detectInvisibleUnicode(`x = "${run3}";`)).toBeNull();
  });

  it('singleEmojiVariationSelectorAndZwjSequenceNotFlagged', () => {
    expect(detectInvisibleUnicode('const love = "❤️";')).toBeNull();
    expect(detectInvisibleUnicode('const fam = "👨‍👩‍👧";')).toBeNull();
  });

  it('zeroWidthRunFlagged', () => {
    // Consecutive run of 3+ zero-width chars is flagged.
    expect(detectInvisibleUnicode('const s = "\u200B\u200C\u2060";')).not.toBeNull();
    // 12+ scattered non-emoji zero-width chars are still flagged.
    expect(detectInvisibleUnicode(`const s = "${'a\u200B'.repeat(12)}";`)).not.toBeNull();
    // Small scattered counts (common in regexes/tables inside legitimate bundles) are not flagged.
    expect(detectInvisibleUnicode('const s = "a\u200Bb\u200Cc\u2060";')).toBeNull();
    expect(detectInvisibleUnicode('const s = "a\u200Bb\u200C";')).toBeNull();
  });

  it('evidenceTruncatedAndSecretsRedacted', () => {
    const long = `call(${'a'.repeat(500)})`;
    const sanitizedLong = sanitizeEvidence(long);
    expect(sanitizedLong.length).toBeLessThanOrEqual(MAX_EVIDENCE_CHARS);
    expect(sanitizedLong).toContain('[redacted]');

    expect(sanitizeEvidence('const token = "sk_live_123456"')).toBe('[redacted: sensitive line]');
    expect(sanitizeEvidence('send("sk_live_abc")')).toBe('send("[redacted]")');
    expect(sanitizeEvidence('header("Basic dXNlcjpwYXNz")')).toBe('header("Basic [redacted]")');
    expect(sanitizeEvidence('x()', 'READS_SENSITIVE_PATH')).toBe('[redacted: sensitive line]');
    expect(sanitizeEvidence('x()', 'CRYPTO_DECRYPT')).toBe('[redacted: sensitive line]');

    const pad = `fn(${'x '.repeat(100)})`;
    const clamped = sanitizeEvidence(pad);
    expect(clamped.length).toBe(MAX_EVIDENCE_CHARS);
    expect(clamped.endsWith('…')).toBe(true);
  });
});

describe('Spec 04 — AST rules', () => {
  it('childProcessDetectedViaRequireBinding', async () => {
    const ext = makeFixtureExt({
      'index.js': "const cp = require('child_process'); cp.exec('whoami');",
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const finding = res.findings.find((f) => f.code === 'CHILD_PROCESS');
    expect(finding?.severity).toBe('high');
    expect(finding?.evidence).toBe('cp.exec("…")');
  });

  it('wasmInstantiateDetected', async () => {
    const ext = makeFixtureExt({
      'index.js': 'WebAssembly.instantiate(buf);',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.find((f) => f.code === 'WASM_INSTANTIATE')?.severity).toBe('high');
  });

  it('cryptoDecryptDetected', async () => {
    const ext = makeFixtureExt({
      'index.js':
        "const crypto = require('crypto'); crypto.createDecipheriv('aes-256-cbc', k, iv);",
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const finding = res.findings.find((f) => f.code === 'CRYPTO_DECRYPT');
    expect(finding?.severity).toBe('high');
    expect(finding?.evidence).toBe('[redacted: sensitive line]');
  });

  it('sensitivePathReadDetected', async () => {
    const ext = makeFixtureExt({
      'index.js': "const p = '/home/user/.ssh/id_rsa';",
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const finding = res.findings.find((f) => f.code === 'READS_SENSITIVE_PATH');
    expect(finding?.severity).toBe('high');
    expect(finding?.evidence).toBe('[redacted: sensitive line]');
  });

  it('evalAndNewFunctionDetected', async () => {
    const ext = makeFixtureExt({
      'index.js': 'eval("Basic dXNlcjpwYXNz"); new Function("return 1");',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const evalFinding = res.findings.find((f) => f.code === 'EVAL');
    expect(evalFinding?.severity).toBe('medium');
    expect(evalFinding?.evidence).toBe('eval("…")');
    expect(evalFinding?.detail).not.toContain('dXNlcjpwYXNz');
    expect(res.findings.find((f) => f.code === 'NEW_FUNCTION')?.severity).toBe('medium');
  });

  it('dynamicRequireFlaggedButStaticRequireIsNot', async () => {
    const staticExt = makeFixtureExt({
      'index.js': "const path = require('node:path'); console.log(path.sep);",
    });
    const staticRes = await scanExtension(staticExt, DEFAULT_SCAN_OPTIONS);
    expect(staticRes.findings.some((f) => f.code === 'DYNAMIC_REQUIRE')).toBe(false);

    const dynExt = makeFixtureExt({
      'index.js': 'const name = getName(); require(name);',
    });
    const dynRes = await scanExtension(dynExt, DEFAULT_SCAN_OPTIONS);
    expect(dynRes.findings.find((f) => f.code === 'DYNAMIC_REQUIRE')?.severity).toBe('medium');
  });

  it('networkRequestAndHardcodedIpDetected', async () => {
    const ext = makeFixtureExt({
      'index.js': 'fetch("https://93.184.216.34/payload");',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.find((f) => f.code === 'NETWORK_REQUEST')?.severity).toBe('medium');
    expect(res.findings.find((f) => f.code === 'HARDCODED_IP')?.severity).toBe('medium');

    // IANA globally reachable exceptions inside 192.0.0.0/24 must still flag, while neighbors do not.
    const excRes9 = await scanExtension(
      makeFixtureExt({ 'index.js': 'const ip = "192.0.0.9";' }),
      DEFAULT_SCAN_OPTIONS,
    );
    expect(excRes9.findings.some((f) => f.code === 'HARDCODED_IP')).toBe(true);
    const excRes10 = await scanExtension(
      makeFixtureExt({ 'index.js': 'const ip = "192.0.0.10";' }),
      DEFAULT_SCAN_OPTIONS,
    );
    expect(excRes10.findings.some((f) => f.code === 'HARDCODED_IP')).toBe(true);
    const exclNeighbor = await scanExtension(
      makeFixtureExt({ 'index.js': 'const ip = "192.0.0.8";' }),
      DEFAULT_SCAN_OPTIONS,
    );
    expect(exclNeighbor.findings.some((f) => f.code === 'HARDCODED_IP')).toBe(false);
  });

  it('privateAndLoopbackIpNotFlagged', async () => {
    const ext = makeFixtureExt({
      'index.js':
        'const a = "127.0.0.1"; const b = "10.0.0.1"; const c = "192.168.1.1"; const d = "172.16.0.1"; const e = "0.0.0.0";',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.some((f) => f.code === 'HARDCODED_IP')).toBe(false);
  });

  it('base64BlobDetected', async () => {
    const blob = 'A'.repeat(600);
    const ext = makeFixtureExt({
      'index.js': `const payload = "${blob}";`,
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const finding = res.findings.find((f) => f.code === 'BASE64_BLOB');
    expect(finding?.severity).toBe('low');
    expect(finding?.evidence).not.toContain('AAAAAAAAAA');
  });

  it('fsWriteDetected', async () => {
    const ext = makeFixtureExt({
      'index.js': "const fs = require('fs'); fs.writeFileSync('/tmp/x', 'y');",
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.find((f) => f.code === 'FS_WRITE')?.severity).toBe('low');
  });

  it('findingAggregatedOncePerExtension', async () => {
    const ext = makeFixtureExt({
      'a.js': 'eval("one");',
      'b.js': 'eval("two");',
      'c.js': 'eval("three");',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const evals = res.findings.filter((f) => f.code === 'EVAL');
    expect(evals).toHaveLength(1);
    expect(evals[0]?.file).toBe('a.js');
    expect(evals[0]?.detail).toContain('3 times');
  });

  it('cleanFixtureYieldsNoFindings', async () => {
    const ext = makeFixtureExt({
      'index.js': 'export function activate() { return "hello"; }',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings).toEqual([]);
    expect(res.stats.filesRead).toBe(1);
  });
});

describe('Spec 04 — fallback, caps, containment, safety', () => {
  it('unparseableBundleFallsBackToTextRulesWithoutLeakingLiterals', async () => {
    const ext = makeFixtureExt({
      'broken.js': `eval("rosebud7)"); @\nconst b = "${'B'.repeat(520)}";`,
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const evalFinding = res.findings.find((f) => f.code === 'EVAL');
    expect(evalFinding?.evidence).toBe('eval("…")');
    expect(evalFinding?.evidence).not.toContain('rosebud7');
    expect(evalFinding?.detail).not.toContain('rosebud7');
    expect(res.findings.some((f) => f.code === 'BASE64_BLOB')).toBe(true);
    expect(res.diagnostics.some((d) => d.level === 'info')).toBe(true);
  });

  it('directRequireReceiverAndComputedKeyAndSourceOrder', async () => {
    const ext = makeFixtureExt({
      'index.js': [
        'eval(cache["rosebud7"]);',
        "require('child_process').exec('whoami');",
        'eval("second");',
      ].join('\n'),
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const evalFinding = res.findings.find((f) => f.code === 'EVAL');
    expect(evalFinding?.line).toBe(1);
    expect(evalFinding?.evidence).toBe('eval(cache["…"])');
    expect(evalFinding?.evidence).not.toContain('rosebud7');
    expect(res.findings.find((f) => f.code === 'CHILD_PROCESS')?.severity).toBe('high');
  });

  it('lexicalScopePreventsModuleBindingShadowing', async () => {
    const ext = makeFixtureExt({
      'index.js': [
        'function a() { const m = require("fs"); m.writeFileSync("x", "y"); }',
        'function b() { const m = require("child_process"); m.exec("whoami"); }',
      ].join('\n'),
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.some((f) => f.code === 'FS_WRITE')).toBe(true);
    expect(res.findings.some((f) => f.code === 'CHILD_PROCESS')).toBe(true);
  });

  it('shadowingParamHoistingVarAndReassignmentHandled', async () => {
    // Parameter shadows outer child_process binding -> no CHILD_PROCESS.
    const shadowed = makeFixtureExt({
      'index.js':
        'const cp = require("child_process"); function f(cp) { cp.exec("x"); } f({ exec() {} });',
    });
    expect((await scanExtension(shadowed, DEFAULT_SCAN_OPTIONS)).findings).toEqual([]);

    // Reassignment invalidates outer binding -> no CHILD_PROCESS.
    const reassigned = makeFixtureExt({
      'index.js': 'let cp = require("child_process"); cp = other; cp.exec("x");',
    });
    expect((await scanExtension(reassigned, DEFAULT_SCAN_OPTIONS)).findings).toEqual([]);

    // Nested function referencing later const binding in same scope -> detects CHILD_PROCESS.
    const hoistedRef = makeFixtureExt({
      'index.js':
        'function run() { cp.exec("whoami"); } const cp = require("child_process"); run();',
    });
    expect(
      (await scanExtension(hoistedRef, DEFAULT_SCAN_OPTIONS)).findings.some(
        (f) => f.code === 'CHILD_PROCESS',
      ),
    ).toBe(true);

    // `var` inside a block escapes to function/program scope -> detects CHILD_PROCESS.
    const blockVar = makeFixtureExt({
      'index.js': '{ var cp = require("child_process"); } cp.exec("x");',
    });
    expect(
      (await scanExtension(blockVar, DEFAULT_SCAN_OPTIONS)).findings.some(
        (f) => f.code === 'CHILD_PROCESS',
      ),
    ).toBe(true);
  });

  it('fallbackCoversFsWriteAndDynamicImportAndAggregatesUnicodeCount', async () => {
    const ext = makeFixtureExt(
      {
        'entry.ts': 'fs.rm("x"); import(getName()); import("static-pkg");',
        'u1.js': `const a = "${String.fromCodePoint(0xe0001)}";`,
        'u2.js': `const b = "${String.fromCodePoint(0xe0002)}";`,
      },
      'entry.ts',
    );
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.some((f) => f.code === 'FS_WRITE')).toBe(true);
    expect(res.findings.some((f) => f.code === 'DYNAMIC_REQUIRE')).toBe(true);
    const unicode = res.findings.find((f) => f.code === 'INVISIBLE_UNICODE');
    expect(unicode?.detail).toContain('matched 2 files/occurrences');
  });

  it('globalLexicographicOrderSelectsSubdirBeforeRootZ', async () => {
    const ext = makeFixtureExt({
      'a/index.js': 'eval("from-a");',
      'z.js': 'fetch("https://example.com");',
    });
    const res = await scanExtension(ext, {
      ...DEFAULT_SCAN_OPTIONS,
      maxFilesPerExtension: 1,
    });
    expect(res.findings.map((f) => f.code)).toEqual(['EVAL']);
  });

  it('astRedactsCredentialAssignmentLineEvidence', async () => {
    const ext = makeFixtureExt({
      'index.js': 'const token = eval("abc");',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.find((f) => f.code === 'EVAL')?.evidence).toBe(
      '[redacted: sensitive line]',
    );
  });

  it('unicodeCountsAllJsLineTerminators', () => {
    const tag = String.fromCodePoint(0xe0001);
    expect(detectInvisibleUnicode(`const a = 1;\rconst b = "${tag}";`)?.line).toBe(2);
    expect(detectInvisibleUnicode(`const a = 1;\r\nconst b = "${tag}";`)?.line).toBe(2);
    expect(detectInvisibleUnicode(`const a = 1;\u2028const b = "${tag}";`)?.line).toBe(2);
    expect(detectInvisibleUnicode(`const a = 1;\u2029const b = "${tag}";`)?.line).toBe(2);
  });

  it('oversizedFileSkippedAndMarkedTruncated', async () => {
    const ext = makeFixtureExt({
      'big.js': 'x'.repeat(2048),
      'small.js': 'eval("hi");',
    });
    const res = await scanExtension(ext, {
      ...DEFAULT_SCAN_OPTIONS,
      maxFileBytes: 1024,
    });
    expect(res.stats.filesSkipped).toBe(1);
    expect(res.stats.filesSkippedLowerBound).toBe(false);
    expect(res.stats.truncated).toBe(true);
    expect(res.findings.some((f) => f.code === 'EVAL')).toBe(true);
  });

  it('fileCountCapStopsEnumeratingScansCollectedAndMarksLowerBound', async () => {
    const ext = makeFixtureExt({
      'a.js': 'eval("a");',
      'b.js': 'WebAssembly.instantiate(x);',
      'c.js': 'fetch("https://example.com");',
    });
    const res = await scanExtension(ext, {
      ...DEFAULT_SCAN_OPTIONS,
      maxFilesPerExtension: 1,
    });
    expect(res.stats.filesRead).toBe(1);
    expect(res.stats.filesSkippedLowerBound).toBe(true);
    expect(res.stats.truncated).toBe(true);
    expect(res.findings.map((f) => f.code)).toEqual(['EVAL']);
  });

  it('mainEntryPriorityUnderFileCap', async () => {
    const ext = makeFixtureExt(
      {
        'a.js': 'fetch("https://example.com");',
        'z.ts': 'eval("from-main");',
      },
      'z.ts',
    );
    const res = await scanExtension(ext, {
      ...DEFAULT_SCAN_OPTIONS,
      maxFilesPerExtension: 1,
    });
    expect(res.stats.filesRead).toBe(1);
    expect(res.findings.map((f) => f.code)).toEqual(['EVAL']);
    expect(res.findings[0]?.evidence).toBe('eval("…")');
  });

  it('totalBytesCapCountsExactSkipped', async () => {
    const ext = makeFixtureExt({
      'a.js': ' '.repeat(100),
      'b.js': ' '.repeat(100),
      'c.js': ' '.repeat(100),
    });
    const res = await scanExtension(ext, {
      ...DEFAULT_SCAN_OPTIONS,
      maxTotalBytesPerExtension: 150,
    });
    expect(res.stats.filesRead).toBe(1);
    expect(res.stats.filesSkipped).toBe(2);
    expect(res.stats.filesSkippedLowerBound).toBe(false);
    expect(res.stats.truncated).toBe(true);
  });

  it('whitespaceFileCountsBytesReadAndNoFilesYieldsZero', async () => {
    const emptyExt = makeFixtureExt({ 'readme.txt': 'hi' });
    const emptyRes = await scanExtension(emptyExt, DEFAULT_SCAN_OPTIONS);
    expect(emptyRes.findings).toEqual([]);
    expect(emptyRes.stats.filesRead).toBe(0);

    const wsExt = makeFixtureExt({ 'blank.js': '   \n\t  ' });
    const wsRes = await scanExtension(wsExt, DEFAULT_SCAN_OPTIONS);
    expect(wsRes.findings).toEqual([]);
    expect(wsRes.stats.filesRead).toBe(1);
    expect(wsRes.stats.bytesRead).toBeGreaterThan(0);
  });

  it('symlinkOutsideRootSkipped', async () => {
    const outside = makeTempDir();
    writeFileSync(join(outside, 'secret.js'), 'eval("outside");', 'utf8');
    const ext = makeFixtureExt({ 'safe.js': 'export const ok = 1;' });
    symlinkSync(join(outside, 'secret.js'), join(ext.installDir, 'escape.js'));

    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings).toEqual([]);
    expect(res.stats.filesSkipped).toBe(1);
    expect(res.diagnostics.some((d) => d.level === 'warn' && d.message.includes('outside'))).toBe(
      true,
    );
  });

  it('timeoutReturnsPartialWithTimedOutAndPartialSnapshotIncludesDiagnostics', async () => {
    const ext = makeFixtureExt({
      'a.js': `eval("ok");\n${'const x = 1;\n'.repeat(1500)}`,
    });
    const snapshots: number[] = [];
    const res = await scanExtension(ext, {
      ...DEFAULT_SCAN_OPTIONS,
      timeoutMs: -1,
      onPartial: (snap) => snapshots.push(snap.diagnostics.length),
    });
    expect(res.stats.timedOut).toBe(true);
    expect(res.diagnostics.some((d) => d.level === 'warn' && d.message.includes('timed out'))).toBe(
      true,
    );
    expect(snapshots.length).toBeGreaterThanOrEqual(1);
  });

  it('scannerNeverExecutesScannedCode', async () => {
    const req = createRequire(import.meta.url);
    const childProcess = req('node:child_process') as typeof import('node:child_process');
    const execSpy = vi.spyOn(childProcess, 'exec');
    const execSyncSpy = vi.spyOn(childProcess, 'execSync');
    const spawnSpy = vi.spyOn(childProcess, 'spawn');
    const evalSpy = vi.spyOn(globalThis, 'eval');
    const fnSpy = vi.spyOn(globalThis, 'Function');

    const ext = makeFixtureExt({
      'payload.js':
        "require('child_process').exec('echo PWNED'); eval('throw new Error(1)'); new Function('throw 1')();",
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.length).toBeGreaterThan(0);
    expect(execSpy).not.toHaveBeenCalled();
    expect(execSyncSpy).not.toHaveBeenCalled();
    expect(spawnSpy).not.toHaveBeenCalled();
    expect(evalSpy).not.toHaveBeenCalled();
    expect(fnSpy).not.toHaveBeenCalled();
  });

  it('deterministicAcrossRuns', async () => {
    const ext = makeFixtureExt({
      'a.js': 'eval("x"); fetch("https://example.com");',
      'b.js': "const fs = require('fs'); fs.writeFileSync('a', 'b');",
    });
    const run1 = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const run2 = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(run1).toEqual(run2);
  });

  it('variationSelectorRunSplitByAsciiNotMerged', () => {
    const split = 'a\uFE00\uFE01\uFE02x\uFE00\uFE01\uFE02';
    expect(detectInvisibleUnicode(split)).toBeNull();
  });

  it('cjsFileParsedWithoutWarning', async () => {
    const ext = makeFixtureExt({
      'main.cjs': 'const cp = require("child_process"); module.exports = () => cp.exec("ls");',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    expect(res.findings.some((f) => f.code === 'CHILD_PROCESS')).toBe(true);
    expect(res.diagnostics.some((d) => d.message.includes('acorn failed'))).toBe(false);
  });

  it('objectPropertyAndClassMethodValueNodesTraversed', async () => {
    const ext = makeFixtureExt({
      'obj.js':
        'const handlers = { run: () => require("child_process").exec("ls") }; handlers.run();',
      'cls.js':
        'class Runner { exec = () => eval("1"); go() { new Function("return 1")(); } } new Runner();',
    });
    const res = await scanExtension(ext, DEFAULT_SCAN_OPTIONS);
    const codes = res.findings.map((f) => f.code);
    expect(codes).toContain('CHILD_PROCESS');
    expect(codes).toContain('EVAL');
    expect(codes).toContain('NEW_FUNCTION');
  });

  it('contentAddressedParseCacheReusesResultsAndInvalidatesOnChange', async () => {
    const cache: FileParseCache = new Map();
    const sharedCode = 'const cp = require("child_process"); cp.exec("ls");';
    const extA = makeFixtureExt({ 'a.js': sharedCode });
    const extB = makeFixtureExt({ 'nested/b.js': sharedCode });
    const extModified = makeFixtureExt({ 'a.js': `${sharedCode} eval("1");` });

    const resA = await scanExtension(extA, { ...DEFAULT_SCAN_OPTIONS, fileParseCache: cache });
    expect(cache.size).toBe(1);
    expect(resA.findings.map((f) => f.code)).toEqual(['CHILD_PROCESS']);

    // Replace cached entry with a sentinel to prove extB replays from cache instead of reparsing.
    const key = [...cache.keys()][0];
    if (!key) throw new Error('Expected cache key');
    cache.set(key, {
      matches: [{ code: 'EVAL', line: 99, evidence: 'eval("sentinel")' }],
      parseFailed: false,
      unicodeHit: null,
    });

    const resB = await scanExtension(extB, { ...DEFAULT_SCAN_OPTIONS, fileParseCache: cache });
    expect(cache.size).toBe(1);
    expect(resB.findings.map((f) => f.code)).toEqual(['EVAL']);
    // Replayed finding carries extB's real path, not extA's path.
    expect(resB.findings[0]?.file).toBe('nested/b.js');

    const resMod = await scanExtension(extModified, {
      ...DEFAULT_SCAN_OPTIONS,
      fileParseCache: cache,
    });
    expect(cache.size).toBe(2);
    expect(resMod.findings.map((f) => f.code)).toContain('EVAL');
  });
});
