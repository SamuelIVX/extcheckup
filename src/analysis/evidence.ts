/**
 * SECURITY: Evidence sanitization and secret redaction for static code findings.
 *
 * Ensures raw string/template/regex literal contents and credentials never leak
 * into `Finding.evidence` or `Finding.detail`.
 */

import type { FindingCode } from '../types';

export const MAX_EVIDENCE_CHARS = 120;

const SENSITIVE_RULE_CODES: ReadonlySet<FindingCode> = new Set<FindingCode>([
  'READS_SENSITIVE_PATH',
  'CRYPTO_DECRYPT',
]);

const CREDENTIAL_ASSIGNMENT_RE =
  /\b(?:password|secret|token|api[_-]?key|authorization)\s*(?::|=|["'`])/i;

const KNOWN_SECRET_PREFIX_RE =
  /\b(?:sk_live_|sk_test_|rk_|ghp_|gho_|ghs_|ghu_|github_pat_|glpat-|xox[baprs]-|AKIA|AIza|npm_|eyJ)[A-Za-z0-9+/_=-]*/g;

const BASIC_AUTH_RE = /\bBasic\s+[A-Za-z0-9+/=]+/gi;
const HIGH_ENTROPY_BASE64_RE = /[A-Za-z0-9+/_-]{20,}={0,2}/g;
const HIGH_ENTROPY_HEX_RE = /[0-9a-f]{20,}/gi;

const QUOTED_DOUBLE_RE = /"(?:\\.|[^"\\])*"/g;
const QUOTED_SINGLE_RE = /'(?:\\.|[^'\\])*'/g;
const TEMPLATE_LITERAL_RE = /`(?:\\.|[^`\\])*`/g;

function stripControlChars(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    out += code < 0x20 || code === 0x7f ? ' ' : input[i];
  }
  return out;
}

/**
 * Replace string and template literal contents with `…` so arbitrary literal
 * text from scanned code never reaches evidence or detail strings.
 */
export function maskLiteralContents(snippet: string): string {
  return snippet
    .replace(QUOTED_DOUBLE_RE, '"…"')
    .replace(QUOTED_SINGLE_RE, "'…'")
    .replace(TEMPLATE_LITERAL_RE, '`…`');
}

/**
 * Return `true` when `line` matches a credential-assignment pattern whose
 * evidence must be redacted entirely.
 */
export function isCredentialAssignmentLine(line: string): boolean {
  return CREDENTIAL_ASSIGNMENT_RE.test(line);
}

/**
 * SECURITY: Sanitize an evidence snippet for safe display and storage.
 *
 * Redacts credential-assignment lines and sensitive-path/crypto rules entirely,
 * masks known secret prefixes and high-entropy runs, strips C0 control
 * characters, collapses whitespace, and truncates to at most 120 characters.
 *
 * @param raw - Structural snippet to sanitize.
 * @param code - Optional owning finding code (forces full redaction for sensitive rules).
 * @param lineContext - Optional raw source line checked for credential assignments.
 */
export function sanitizeEvidence(raw: string, code?: FindingCode, lineContext?: string): string {
  if (code && SENSITIVE_RULE_CODES.has(code)) {
    return '[redacted: sensitive line]';
  }
  if (
    isCredentialAssignmentLine(raw) ||
    (lineContext !== undefined && isCredentialAssignmentLine(lineContext))
  ) {
    return '[redacted: sensitive line]';
  }

  const redacted = raw
    .replace(BASIC_AUTH_RE, 'Basic [redacted]')
    .replace(KNOWN_SECRET_PREFIX_RE, '[redacted]')
    .replace(HIGH_ENTROPY_BASE64_RE, '[redacted]')
    .replace(HIGH_ENTROPY_HEX_RE, '[redacted]');

  const collapsed = stripControlChars(redacted).replace(/\s+/g, ' ').trim();
  if (collapsed.length <= MAX_EVIDENCE_CHARS) {
    return collapsed;
  }
  return `${collapsed.slice(0, MAX_EVIDENCE_CHARS - 1)}…`;
}
