/**
 * Deterministic, explainable per-extension risk scoring (Spec 06 R1–R7).
 */

import { sortFindings } from '../analysis/rules-manifest';
import type {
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

  const escalation = evaluateEscalation(distinctCodes, raw);
  let adjusted = escalation.adjusted;
  if (escalation.reason) {
    reasons.push(escalation.reason);
  }

  const knownMalicious = distinctCodes.has('KNOWN_MALICIOUS');
  if (knownMalicious) {
    adjusted = Math.max(adjusted, 100);
  }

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
    findings: sortedFindings,
    reasons,
  };
}
