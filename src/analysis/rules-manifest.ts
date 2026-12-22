/**
 * Manifest risk-signal rules and deterministic finding sort order shared by
 * manifest and graph analysis.
 */

import type { Finding, InstalledExtension, Severity } from '../types';

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SUSPICIOUS_VERSION_RE = /^0\.0\.\d+$/;
const MAX_EVIDENCE_LENGTH = 120;

/**
 * Strip control characters and clamp evidence strings to the shared 120-char
 * `Finding.evidence` contract.
 */
export function sanitizeEvidence(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length && out.length < MAX_EVIDENCE_LENGTH; i++) {
    const code = raw.charCodeAt(i);
    out += code < 0x20 || code === 0x7f ? ' ' : raw[i];
  }
  return out;
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Sort findings deterministically by severity descending, then code ascending,
 * then detail ascending as a stable tie-breaker.
 */
export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) return rankDiff;
    const codeCmp = compareStrings(a.code, b.code);
    if (codeCmp !== 0) return codeCmp;
    return compareStrings(a.detail, b.detail);
  });
}

function hasRepositoryUrl(ext: InstalledExtension): boolean {
  const repo = ext.manifest.repository;
  if (typeof repo === 'string') {
    return repo.trim().length > 0;
  }
  if (typeof repo === 'object' && repo !== null) {
    return typeof repo.url === 'string' && repo.url.trim().length > 0;
  }
  return false;
}

/**
 * Evaluate all manifest-only rules for a single installed extension.
 */
export function evaluateManifestRules(ext: InstalledExtension): Finding[] {
  const findings: Finding[] = [];
  const { manifest } = ext;

  const events = manifest.activationEvents ?? [];
  const hasBroad = events.includes('*');
  const hasStartup = events.includes('onStartupFinished');

  if (hasBroad) {
    findings.push({
      code: 'ACTIVATION_BROAD',
      severity: 'medium',
      title: 'Broad activation event ("*")',
      detail: 'Extension declares activationEvents containing "*", activating on every session.',
      source: 'manifest',
      file: 'package.json',
      evidence: '*',
    });
  } else if (hasStartup) {
    findings.push({
      code: 'ACTIVATION_STARTUP',
      severity: 'low',
      title: 'Startup activation event',
      detail:
        'Extension declares activationEvents containing "onStartupFinished", running automatically after startup.',
      source: 'manifest',
      file: 'package.json',
      evidence: 'onStartupFinished',
    });
  }

  const pack = manifest.extensionPack ?? [];
  if (pack.length > 0) {
    findings.push({
      code: 'HAS_EXTENSION_PACK',
      severity: 'medium',
      title: 'Declares extensionPack entries',
      detail: `Extension declares ${pack.length} extensionPack entr${pack.length === 1 ? 'y' : 'ies'}, which can pull in additional extensions.`,
      source: 'manifest',
      file: 'package.json',
    });
  }

  const deps = manifest.extensionDependencies ?? [];
  if (deps.length > 0) {
    findings.push({
      code: 'HAS_EXTENSION_DEPENDENCIES',
      severity: 'medium',
      title: 'Declares extensionDependencies entries',
      detail: `Extension declares ${deps.length} extensionDependenc${deps.length === 1 ? 'y' : 'ies'}, which can pull in additional extensions.`,
      source: 'manifest',
      file: 'package.json',
    });
  }

  if (!hasRepositoryUrl(ext)) {
    findings.push({
      code: 'MISSING_REPOSITORY',
      severity: 'low',
      title: 'Missing repository URL',
      detail: 'Manifest omits a repository URL, making source provenance harder to verify.',
      source: 'manifest',
      file: 'package.json',
    });
  }

  if (SUSPICIOUS_VERSION_RE.test(manifest.version)) {
    findings.push({
      code: 'SUSPICIOUS_VERSION',
      severity: 'medium',
      title: 'Suspicious 0.0.x version',
      detail: `Extension version "${manifest.version}" matches 0.0.x, a common pattern in republished or placeholder extensions.`,
      source: 'manifest',
      file: 'package.json',
      evidence: sanitizeEvidence(manifest.version),
    });
  }

  const missingEngine =
    typeof manifest.engines?.vscode !== 'string' || manifest.engines.vscode.trim().length === 0;
  const brokenMain = typeof manifest.main === 'string' && ext.mainEntry === null;

  if (missingEngine || brokenMain) {
    const reasons: string[] = [];
    if (missingEngine) reasons.push('engines.vscode is missing or empty');
    if (brokenMain) reasons.push(`main entry "${manifest.main}" is missing or escapes installDir`);
    findings.push({
      code: 'MANIFEST_INVALID',
      severity: 'medium',
      title: 'Incomplete or invalid manifest metadata',
      detail: `Manifest issue: ${reasons.join('; ')}.`,
      source: 'manifest',
      file: 'package.json',
    });
  }

  return sortFindings(findings);
}
