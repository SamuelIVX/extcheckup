/**
 * Combination-based risk escalation floors (v0.3.0 two-axis trust model).
 *
 * Reserves `critical` (floor 80–100) and `high` (floor 55+) for confirmed
 * malicious verdicts, strong obfuscation/loader indicators, or high-risk
 * capability combinations paired with provenance red flags. Capability-only
 * matches inside `test-or-script` files do not trigger escalation.
 */

import type { AssessmentLabel, Finding, FindingCode, RiskReason } from '../types';

const PROVENANCE_RED_FLAGS: readonly FindingCode[] = [
  'SUSPICIOUS_VERSION',
  'MISSING_REPOSITORY',
  'PUBLISHER_UNVERIFIED',
  'LOW_INSTALL_COUNT',
];

interface EscalationRule {
  readonly members: readonly FindingCode[];
  readonly requiresProvenanceRedFlag?: boolean;
  readonly requiresNonTestCode?: boolean;
  readonly floor: number;
  readonly reasonCode: FindingCode;
  readonly assessment: Extract<AssessmentLabel, 'malicious' | 'suspicious'>;
  readonly text: string;
}

const ESCALATION_RULES: readonly EscalationRule[] = [
  {
    members: ['KNOWN_MALICIOUS'],
    floor: 100,
    reasonCode: 'KNOWN_MALICIOUS',
    assessment: 'malicious',
    text: 'Escalated to critical (floor 100): extension is listed as known malicious.',
  },
  {
    members: ['CRYPTO_DECRYPT', 'EVAL', 'NETWORK_REQUEST'],
    requiresNonTestCode: true,
    floor: 80,
    reasonCode: 'CRYPTO_DECRYPT',
    assessment: 'suspicious',
    text: 'Escalated to critical (floor 80): combines runtime decryption, eval(), and outbound networking (staged-loader shape).',
  },
  {
    members: ['INVISIBLE_UNICODE'],
    requiresNonTestCode: true,
    floor: 55,
    reasonCode: 'INVISIBLE_UNICODE',
    assessment: 'suspicious',
    text: 'Escalated to high (floor 55): suspicious invisible Unicode is a strong obfuscation indicator.',
  },
  {
    members: ['CRYPTO_DECRYPT', 'EVAL'],
    requiresNonTestCode: true,
    floor: 55,
    reasonCode: 'CRYPTO_DECRYPT',
    assessment: 'suspicious',
    text: 'Escalated to high (floor 55): combines runtime decryption with eval() (encrypted-loader shape).',
  },
  {
    members: ['READS_SENSITIVE_PATH', 'NETWORK_REQUEST'],
    requiresProvenanceRedFlag: true,
    requiresNonTestCode: true,
    floor: 55,
    reasonCode: 'READS_SENSITIVE_PATH',
    assessment: 'suspicious',
    text: 'Escalated to high (floor 55): credential-path access + outbound networking combined with provenance red flags.',
  },
  {
    members: ['CHILD_PROCESS', 'NETWORK_REQUEST'],
    requiresProvenanceRedFlag: true,
    requiresNonTestCode: true,
    floor: 55,
    reasonCode: 'CHILD_PROCESS',
    assessment: 'suspicious',
    text: 'Escalated to high (floor 55): process execution + outbound networking combined with provenance red flags.',
  },
];

export interface EscalationResult {
  readonly adjusted: number;
  readonly reason: RiskReason | null;
  readonly assessment: Extract<AssessmentLabel, 'malicious' | 'suspicious'> | null;
}

/**
 * Compute the highest applicable escalation floor for a set of findings.
 */
export function evaluateEscalation(
  codes: ReadonlySet<FindingCode>,
  rawScore: number,
  findings?: readonly Finding[],
): EscalationResult {
  const activeCodes = new Set<FindingCode>();
  if (findings) {
    for (const f of findings) {
      if (f.source === 'code' && f.codeContext === 'test-or-script') {
        continue;
      }
      activeCodes.add(f.code);
    }
  } else {
    for (const c of codes) activeCodes.add(c);
  }

  const hasProvenanceRedFlag = PROVENANCE_RED_FLAGS.some((flag) => codes.has(flag));

  let best: EscalationRule | null = null;
  for (const rule of ESCALATION_RULES) {
    const sourceSet = rule.requiresNonTestCode ? activeCodes : codes;
    if (!rule.members.every((member) => sourceSet.has(member))) {
      continue;
    }
    if (rule.requiresProvenanceRedFlag && !hasProvenanceRedFlag) {
      continue;
    }
    if (best === null || rule.floor > best.floor) {
      best = rule;
    }
  }

  if (!best) {
    return { adjusted: rawScore, reason: null, assessment: null };
  }

  const delta = Math.max(0, best.floor - rawScore);
  return {
    adjusted: Math.max(rawScore, best.floor),
    assessment: best.assessment,
    reason: {
      code: best.reasonCode,
      text: best.text,
      contribution: delta,
    },
  };
}
