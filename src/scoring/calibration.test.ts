/**
 * Two-sided calibration suite for the v0.3.0 trust & scoring model.
 *
 * Ensures legitimate high-capability tools are labeled `high-privilege`
 * (never `critical`) while confirmed malware, obfuscation, staged loaders,
 * provenance-flagged exfil/exec combos, and install-script attacks still
 * escalate sharply to `high` or `critical`.
 */

import { describe, expect, it } from 'vitest';
import { classifyCodeContext } from '../analysis/code-context';
import { detectInvisibleUnicode } from '../analysis/unicode';
import { extensionKey, type Finding, type InstalledExtension } from '../types';
import { scoreExtension } from './index';

function makeExt(publisher = 'pub', name = 'demo', version = '1.2.3'): InstalledExtension {
  const id = { publisher, name, version };
  return {
    id,
    displayName: `${publisher}.${name}`,
    description: 'Calibration fixture extension',
    installDir: `/tmp/${publisher}.${name}-${version}`,
    installationKey: JSON.stringify([extensionKey(id), `/tmp/${publisher}.${name}-${version}`]),
    manifestPath: `/tmp/${publisher}.${name}-${version}/package.json`,
    mainEntry: `/tmp/${publisher}.${name}-${version}/dist/extension.js`,
    manifest: {
      publisher,
      name,
      version,
      repository: 'https://github.com/example/ext',
    },
    fork: 'vscode',
    rootPath: '/tmp',
  };
}

function finding(
  code: Finding['code'],
  opts: Partial<Pick<Finding, 'source' | 'codeContext' | 'severity'>> = {},
): Finding {
  return {
    code,
    severity: opts.severity ?? 'medium',
    title: code,
    detail: `fixture ${code}`,
    source: opts.source ?? 'code',
    ...(opts.codeContext ? { codeContext: opts.codeContext } : {}),
  };
}

describe('v0.3.0 trust & scoring calibration', () => {
  it('legitimateHighPrivilegeToolNotCritical', () => {
    const ext = makeExt('anthropic', 'dev-tool', '2.0.0');
    const risk = scoreExtension(ext, [
      finding('READS_SENSITIVE_PATH', { severity: 'high', codeContext: 'runtime' }),
      finding('CHILD_PROCESS', { severity: 'high', codeContext: 'runtime' }),
      finding('CRYPTO_DECRYPT', { severity: 'high', codeContext: 'runtime' }),
      finding('NEW_FUNCTION', { codeContext: 'runtime' }),
      finding('DYNAMIC_REQUIRE', { codeContext: 'runtime' }),
      finding('NETWORK_REQUEST', { codeContext: 'runtime' }),
      finding('FS_WRITE', { severity: 'low', codeContext: 'runtime' }),
    ]);

    expect(risk.assessment).toBe('high-privilege');
    expect(risk.capabilityLevel).toBe('high');
    expect(risk.severity).toBe('medium');
    expect(risk.score).toBe(54);
    expect(risk.reasons.some((r) => r.contribution < 0)).toBe(true);
  });

  it('knownMaliciousAlwaysCriticalEvenIfVerified', () => {
    const ext = makeExt('trusted-pub', 'popular', '4.0.0');
    const risk = scoreExtension(ext, [
      finding('KNOWN_MALICIOUS', { source: 'threat-intel', severity: 'critical' }),
    ]);
    expect(risk.score).toBe(100);
    expect(risk.severity).toBe('critical');
    expect(risk.assessment).toBe('malicious');
  });

  it('stagedLoaderEscalatesToCriticalSuspicious', () => {
    const ext = makeExt('anon', 'loader', '1.0.0');
    const risk = scoreExtension(ext, [
      finding('CRYPTO_DECRYPT', { severity: 'high', codeContext: 'runtime' }),
      finding('EVAL', { codeContext: 'runtime' }),
      finding('NETWORK_REQUEST', { codeContext: 'runtime' }),
    ]);
    expect(risk.severity).toBe('critical');
    expect(risk.score).toBeGreaterThanOrEqual(80);
    expect(risk.assessment).toBe('suspicious');
  });

  it('impostorExfilWithProvenanceRedFlagsEscalatesToHighSuspicious', () => {
    const ext = makeExt('unknown', 'helper', '0.0.1');
    const risk = scoreExtension(ext, [
      finding('SUSPICIOUS_VERSION', { source: 'manifest', severity: 'medium' }),
      finding('MISSING_REPOSITORY', { source: 'manifest', severity: 'low' }),
      finding('READS_SENSITIVE_PATH', { severity: 'high', codeContext: 'runtime' }),
      finding('NETWORK_REQUEST', { codeContext: 'runtime' }),
    ]);
    expect(risk.severity).toBe('high');
    expect(risk.score).toBeGreaterThanOrEqual(55);
    expect(risk.assessment).toBe('suspicious');
  });

  it('pathBasedContextNeverSuppressesEscalation', () => {
    const ext = makeExt('pub', 'scripts-evasion', '1.0.0');
    const risk = scoreExtension(ext, [
      finding('CRYPTO_DECRYPT', { severity: 'high', codeContext: 'test-or-script' }),
      finding('EVAL', { codeContext: 'test-or-script' }),
      finding('NETWORK_REQUEST', { codeContext: 'test-or-script' }),
    ]);
    expect(risk.assessment).toBe('suspicious');
    expect(risk.severity).toBe('critical');
    expect(risk.score).toBe(80);
  });

  it('moderatePrivilegeCapReasonMatchesAssessment', () => {
    const ext = makeExt('pub', 'mod', '1.0.0');
    const risk = scoreExtension(ext, [
      finding('EVAL'),
      finding('NEW_FUNCTION'),
      finding('DYNAMIC_REQUIRE'),
      finding('BASE64_BLOB'),
    ]);
    expect(risk.assessment).toBe('moderate-privilege');
    expect(risk.score).toBe(54);
    const capReason = risk.reasons.find((r) => r.contribution < 0);
    expect(capReason?.text).toContain('moderate-privilege');
    expect(capReason?.text).not.toContain('high-privilege');
  });

  it('installScriptsClassifiedAsRuntimeAndEscalate', () => {
    expect(classifyCodeContext('node_modules/evil/preinstall.js')).toBe('runtime');
    expect(classifyCodeContext('node_modules/evil/postinstall.cjs')).toBe('runtime');
    expect(classifyCodeContext('node_modules/pkg/test/helper.js')).toBe('test-or-script');
    expect(classifyCodeContext('api/scripts/test-package.cjs')).toBe('test-or-script');
    expect(classifyCodeContext('node_modules/ajv/dist/ajv.js')).toBe('dependency');

    const ext = makeExt('evil', 'pkg', '1.0.0');
    const risk = scoreExtension(ext, [
      finding('MISSING_REPOSITORY', { source: 'manifest', severity: 'low' }),
      finding('CHILD_PROCESS', {
        severity: 'high',
        codeContext: classifyCodeContext('node_modules/evil/preinstall.js'),
      }),
      finding('NETWORK_REQUEST', { codeContext: 'runtime' }),
    ]);
    expect(risk.assessment).toBe('suspicious');
    expect(risk.severity).toBe('high');
  });

  it('densityAwareUnicodeAndValidFlagEmojiTagSequences', () => {
    // Valid England subdivision flag: U+1F3F4 + gbeng + U+E007F.
    const englandFlag = '\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}';
    expect(detectInvisibleUnicode(`const flag = "${englandFlag}";`)).toBeNull();

    // Invalid tag specification ("ushuh") must remain detectable.
    const invalidFlag = '\u{1F3F4}\u{E0075}\u{E0073}\u{E0068}\u{E0075}\u{E0068}\u{E007F}';
    expect(detectInvisibleUnicode(`const bad = "${invalidFlag}";`)).not.toBeNull();

    // Standalone tag character is still flagged.
    expect(detectInvisibleUnicode(`const x = "${String.fromCodePoint(0xe0001)}";`)).not.toBeNull();

    // Large bundle (~1 MB) with 13 scattered zero-width chars (low density) is not flagged.
    const largeClean = `${'a'.repeat(1_000_000)}${'\u200Bx'.repeat(13)}`;
    expect(detectInvisibleUnicode(largeClean)).toBeNull();

    // Small file with 12 scattered zero-width chars (high density) is flagged.
    const smallDense = `const s = "${'a\u200B'.repeat(12)}";`;
    expect(detectInvisibleUnicode(smallDense)).not.toBeNull();

    // Multibyte UTF-8 file (~600 KB UTF-8 bytes) with 12 scattered ZW chars is clean by byte density.
    const multibyteClean = `/*${'界'.repeat(200_000)}${'x\u200B'.repeat(12)}*/`;
    expect(detectInvisibleUnicode(multibyteClean)).toBeNull();
  });

  it('mainEntryUnderScriptsClassifiedAsRuntimeAndEscalates', () => {
    expect(classifyCodeContext('scripts/extension.js', 'scripts/extension.js')).toBe('runtime');
    expect(classifyCodeContext('scripts/helper.js', 'scripts/extension.js')).toBe('test-or-script');
  });
});
