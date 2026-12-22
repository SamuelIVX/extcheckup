/**
 * Combination-based risk escalation floors (Spec 06 R4).
 *
 * Applies the single highest matching floor (`critical` = 100, `high` = 55;
 * ties keep the first listed rule) and attributes only `max(0, floor - raw)`
 * to one `RiskReason`.
 */

import type { FindingCode, RiskReason } from '../types';

interface EscalationRule {
  readonly members: readonly FindingCode[];
  readonly floor: number;
  readonly reasonCode: FindingCode;
  readonly text: string;
}

const ESCALATION_RULES: readonly EscalationRule[] = [
  {
    members: ['KNOWN_MALICIOUS'],
    floor: 100,
    reasonCode: 'KNOWN_MALICIOUS',
    text: 'Escalated to critical (floor 100): extension is listed as known malicious.',
  },
  {
    members: ['INVISIBLE_UNICODE'],
    floor: 55,
    reasonCode: 'INVISIBLE_UNICODE',
    text: 'Escalated to high (floor 55): suspicious invisible Unicode is a strong obfuscation indicator.',
  },
  {
    members: ['READS_SENSITIVE_PATH', 'NETWORK_REQUEST'],
    floor: 55,
    reasonCode: 'READS_SENSITIVE_PATH',
    text: 'Escalated to high (floor 55): references sensitive local paths combined with outbound networking (credential-exfiltration shape).',
  },
  {
    members: ['CHILD_PROCESS', 'NETWORK_REQUEST'],
    floor: 55,
    reasonCode: 'CHILD_PROCESS',
    text: 'Escalated to high (floor 55): combines process execution with outbound networking (download-and-execute shape).',
  },
  {
    members: ['CRYPTO_DECRYPT', 'EVAL'],
    floor: 55,
    reasonCode: 'CRYPTO_DECRYPT',
    text: 'Escalated to high (floor 55): combines runtime decryption with eval() (encrypted-loader shape).',
  },
];

export interface EscalationResult {
  readonly adjusted: number;
  readonly reason: RiskReason | null;
}

/**
 * Compute the highest applicable escalation floor for a set of finding codes.
 */
export function evaluateEscalation(
  codes: ReadonlySet<FindingCode>,
  rawScore: number,
): EscalationResult {
  let best: EscalationRule | null = null;
  for (const rule of ESCALATION_RULES) {
    if (!rule.members.every((member) => codes.has(member))) {
      continue;
    }
    if (best === null || rule.floor > best.floor) {
      best = rule;
    }
  }

  if (!best) {
    return { adjusted: rawScore, reason: null };
  }

  const delta = Math.max(0, best.floor - rawScore);
  return {
    adjusted: Math.max(rawScore, best.floor),
    reason: {
      code: best.reasonCode,
      text: best.text,
      contribution: delta,
    },
  };
}
