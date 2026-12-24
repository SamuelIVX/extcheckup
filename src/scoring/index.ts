/**
 * Deterministic, explainable per-extension risk scoring (Spec 06 R1–R7).
 */

import { sortFindings } from '../analysis/rules-manifest';
import type {
  AssessmentLabel,
  CapabilityLevel,
  ExtensionRisk,
  Finding,
  FindingCode,
  InstalledExtension,
  RiskReason,
  Severity,
} from '../types';
import { evaluateEscalation } from './escalate';
import { CODE_REASONS } from './reasons';
import { CODE_WEIGHTS } from './weights';

const CAPABILITY_ONLY_MAX_SCORE = 54;

const HIGH_CAPABILITY_CODES: readonly FindingCode[] = [
  'CHILD_PROCESS',
  'READS_SENSITIVE_PATH',
  'CRYPTO_DECRYPT',
  'WASM_INSTANTIATE',
];

const MEDIUM_CAPABILITY_CODES: readonly FindingCode[] = [
  'EVAL',
  'NEW_FUNCTION',
  'DYNAMIC_REQUIRE',
  'NETWORK_REQUEST',
  'HARDCODED_IP',
  'BASE64_BLOB',
  'FS_WRITE',
];

function computeCapabilityLevel(codes: ReadonlySet<FindingCode>): CapabilityLevel {
  if (
    HIGH_CAPABILITY_CODES.some((c) => codes.has(c)) ||
    ((codes.has('EVAL') || codes.has('NEW_FUNCTION')) && codes.has('NETWORK_REQUEST'))
  ) {
    return 'high';
  }
  if (MEDIUM_CAPABILITY_CODES.some((c) => codes.has(c))) {
    return 'medium';
  }
  return 'low';
}

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Map a numeric score (0–100+) onto its severity bucket per Spec 06 R3.
 */
export function severityFromScore(score: number): Severity {
  if (score >= 80) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  if (score >= 10) return 'low';
  return 'info';
}

function weightForCode(code: FindingCode): number {
  const weights = CODE_WEIGHTS as Readonly<Record<string, number>>;
  const value = weights[code];
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function reasonTextForCode(code: FindingCode): string {
  const reasons = CODE_REASONS as Readonly<Record<string, string>>;
  return reasons[code] ?? `Reported finding code "${code}".`;
}

/**
 * Compute an explainable, deterministic `ExtensionRisk` from an extension and
 * its merged findings.
 *
 * Pure function: same `(ext, findings)` always yields identical output.
 */
export function scoreExtension(
  ext: InstalledExtension,
  findings: readonly Finding[],
): ExtensionRisk {
  const sortedFindings = sortFindings(findings);
  if (sortedFindings.length === 0) {
    return {
      extension: ext,
      score: 0,
      severity: 'info',
      assessment: 'low-risk',
      capabilityLevel: 'low',
      findings: [],
      reasons: [],
    };
  }

  const distinctCodes = new Set<FindingCode>();
  for (const finding of sortedFindings) {
    distinctCodes.add(finding.code);
  }

  const reasons: RiskReason[] = [];
  let raw = 0;
  for (const code of distinctCodes) {
    const contribution = weightForCode(code);
    raw += contribution;
    reasons.push({
      code,
      text: reasonTextForCode(code),
      contribution,
    });
  }

  const capabilityLevel = computeCapabilityLevel(distinctCodes);
  const escalation = evaluateEscalation(distinctCodes, raw, sortedFindings);
  let adjusted = escalation.adjusted;
  if (escalation.reason) {
    reasons.push(escalation.reason);
  }

  const knownMalicious = distinctCodes.has('KNOWN_MALICIOUS');
  if (knownMalicious) {
    adjusted = Math.max(adjusted, 100);
  }

  // Reserve `high` and `critical` for confirmed malicious or suspicious signals.
  if (!knownMalicious && escalation.assessment === null && adjusted > CAPABILITY_ONLY_MAX_SCORE) {
    const delta = CAPABILITY_ONLY_MAX_SCORE - adjusted;
    adjusted = CAPABILITY_ONLY_MAX_SCORE;
    reasons.push({
      code:
        sortedFindings.find((f) => f.source === 'code')?.code ??
        sortedFindings[0]?.code ??
        'NETWORK_REQUEST',
      text: `Capped at ${CAPABILITY_ONLY_MAX_SCORE} (medium / high-privilege): no qualifying non-test malicious, obfuscation, or suspicious provenance-combo signals triggered escalation.`,
      contribution: delta,
    });
  }

  const assessment: AssessmentLabel =
    escalation.assessment ??
    (capabilityLevel === 'high'
      ? 'high-privilege'
      : capabilityLevel === 'medium'
        ? 'moderate-privilege'
        : 'low-risk');

  const score = knownMalicious ? 100 : Math.min(100, Math.max(0, adjusted));
  const severity: Severity = knownMalicious ? 'critical' : severityFromScore(adjusted);

  reasons.sort((a, b) => {
    const diff = b.contribution - a.contribution;
    if (diff !== 0) return diff;
    return compareStrings(a.code, b.code);
  });

  return {
    extension: ext,
    score,
    severity,
    assessment,
    capabilityLevel,
    findings: sortedFindings,
    reasons,
  };
}
