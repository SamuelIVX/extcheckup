/**
 * Shared static code rule metadata, predicate helpers, text-fallback matcher,
 * and per-extension finding aggregation for Spec 04.
 */

import type { CodeContext, Finding, FindingCode, Severity } from '../types';
import { classifyCodeContext, higherCodeContext } from './code-context';
import { isCredentialAssignmentLine, sanitizeEvidence } from './evidence';
import { sortFindings } from './rules-manifest';

export const CODE_RULE_META: Readonly<
  Partial<Record<FindingCode, { readonly severity: Severity; readonly title: string }>>
> = {
  CHILD_PROCESS: { severity: 'high', title: 'Spawns external processes (child_process)' },
  WASM_INSTANTIATE: { severity: 'high', title: 'Instantiates WebAssembly module' },
  CRYPTO_DECRYPT: { severity: 'high', title: 'Performs runtime decryption (crypto)' },
  READS_SENSITIVE_PATH: { severity: 'high', title: 'References sensitive local credential path' },
  INVISIBLE_UNICODE: { severity: 'high', title: 'Contains suspicious invisible Unicode' },
  EVAL: { severity: 'medium', title: 'Executes dynamic code via eval()' },
  NEW_FUNCTION: { severity: 'medium', title: 'Constructs dynamic code via Function()' },
  DYNAMIC_REQUIRE: { severity: 'medium', title: 'Uses dynamic require() or import()' },
  NETWORK_REQUEST: { severity: 'medium', title: 'Makes outbound network requests' },
  HARDCODED_IP: { severity: 'medium', title: 'Contains hardcoded public IPv4 address' },
  BASE64_BLOB: { severity: 'low', title: 'Contains large base64-encoded blob' },
  FS_WRITE: { severity: 'low', title: 'Writes or modifies filesystem entries' },
};

export const CHILD_PROCESS_METHODS: ReadonlySet<string> = new Set([
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
  'fork',
]);

export const FS_WRITE_METHODS: ReadonlySet<string> = new Set([
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'createWriteStream',
  'rm',
  'rmSync',
  'unlink',
  'unlinkSync',
  'rename',
  'renameSync',
  'copyFile',
  'copyFileSync',
  'chmod',
  'chmodSync',
  'mkdir',
  'mkdirSync',
  'rmdir',
  'rmdirSync',
]);

export const WASM_METHODS: ReadonlySet<string> = new Set([
  'instantiate',
  'instantiateStreaming',
  'compile',
  'compileStreaming',
]);

export const CRYPTO_DECRYPT_METHODS: ReadonlySet<string> = new Set([
  'createDecipheriv',
  'createDecipher',
]);

export const HTTP_NETWORK_METHODS: ReadonlySet<string> = new Set(['request', 'get']);
export const SOCKET_CONNECT_METHODS: ReadonlySet<string> = new Set(['connect']);

const SENSITIVE_PATH_TOKENS: readonly string[] = [
  '.ssh',
  '.aws',
  '.npmrc',
  '.netrc',
  '.git-credentials',
  'keychain',
  'id_rsa',
  'authorized_keys',
  'login data',
  'cookies',
  '.docker/config.json',
  '.kube/config',
  'wallet',
];

const IPV4_RE = /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g;
const BASE64_CHARS_RE = /^[A-Za-z0-9+/=\s]+$/;

/**
 * Return `true` if `value` references a sensitive local credential/key path.
 */
export function matchesSensitivePath(value: string): boolean {
  const lower = value.toLowerCase();
  return SENSITIVE_PATH_TOKENS.some((token) => lower.includes(token));
}

function isSpecialUseIpv4(a: number, b: number, c: number, d: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8 ("this host")
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && c === 0) {
    // IANA marks 192.0.0.9 (PCP anycast) and 192.0.0.10 (TURN anycast) as globally reachable.
    return d !== 9 && d !== 10;
  }
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast (224/4), reserved & broadcast (240/4)
  return false;
}

/**
 * Return `true` if `value` contains a valid globally routable (non-special-use) IPv4 literal.
 */
export function containsPublicIpv4(value: string): boolean {
  IPV4_RE.lastIndex = 0;
  let match: RegExpExecArray | null = IPV4_RE.exec(value);
  while (match !== null) {
    const a = Number(match[1]);
    const b = Number(match[2]);
    const c = Number(match[3]);
    const d = Number(match[4]);
    if (a <= 255 && b <= 255 && c <= 255 && d <= 255 && !isSpecialUseIpv4(a, b, c, d)) {
      return true;
    }
    match = IPV4_RE.exec(value);
  }
  return false;
}

/**
 * Return `true` if `value` looks like a base64 blob of at least 512 encoded chars.
 */
export function isBase64Blob(value: string): boolean {
  if (value.length < 512) return false;
  if (!BASE64_CHARS_RE.test(value)) return false;
  const compactLength = value.replace(/\s+/g, '').length;
  return compactLength >= 512;
}

export interface CodeMatch {
  readonly code: FindingCode;
  readonly file: string;
  readonly line: number;
  readonly evidence?: string;
  readonly detailOverride?: string;
}

interface TextFallbackRule {
  readonly code: FindingCode;
  readonly pattern: RegExp;
  readonly structural: string | ((match: string) => string | undefined);
}

const TEXT_FALLBACK_RULES: readonly TextFallbackRule[] = [
  {
    code: 'CHILD_PROCESS',
    pattern: /\bchild_process\b|\b(?:execSync|spawnSync|execFileSync|execFile)\s*\(/g,
    structural: (m) => (m.includes('(') ? `${m}…)` : 'child_process'),
  },
  {
    code: 'WASM_INSTANTIATE',
    pattern: /\bWebAssembly\.(?:instantiate|instantiateStreaming|compile|compileStreaming)\s*\(/g,
    structural: (m) => `${m}…)`,
  },
  {
    code: 'CRYPTO_DECRYPT',
    pattern: /\b(?:createDecipheriv|createDecipher)\s*\(|\bcrypto\.subtle\.decrypt\s*\(/g,
    structural: '[redacted: sensitive line]',
  },
  {
    code: 'EVAL',
    pattern: /\beval\s*\(/g,
    structural: 'eval("…")',
  },
  {
    code: 'NEW_FUNCTION',
    pattern: /\b(?:new\s+)?Function\s*\(/g,
    structural: (m) => `${m}…)`,
  },
  {
    code: 'NETWORK_REQUEST',
    pattern:
      /\b(?:fetch|WebSocket)\s*\(|\b(?:https?|net|tls)\.(?:request|get|connect)\s*\(|\bdgram\b/g,
    structural: (m) => (m.includes('(') ? `${m}…)` : 'dgram'),
  },
  {
    code: 'FS_WRITE',
    pattern: new RegExp(`\\b(?:${[...FS_WRITE_METHODS].join('|')})\\s*\\(`, 'g'),
    structural: (m) => `${m}…)`,
  },
  {
    code: 'DYNAMIC_REQUIRE',
    pattern: /\b(?:require|import)\s*\(\s*[^"'`)\s]/g,
    structural: (m) => (m.startsWith('import') ? 'import(…)' : 'require(…)'),
  },
];

const BASE64_TEXT_RE = /["'`]([A-Za-z0-9+/=]{512,})["'`]/g;
const SENSITIVE_TEXT_RE = /["'`]([^"'`\n]{1,200})["'`]/g;

/**
 * Linear-time text-fallback matcher used when acorn cannot parse a file or for
 * non-JS `mainEntry` files. Renders structural evidence only (never raw literals).
 *
 * @returns `true` if `deadlineMs` was reached before finishing all lines.
 */
export function runTextFallbackRules(
  text: string,
  relPath: string,
  record: (match: CodeMatch) => void,
  deadlineMs?: number,
): boolean {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (deadlineMs !== undefined && i % 256 === 0 && performance.now() >= deadlineMs) {
      return true;
    }
    const lineText = lines[i] ?? '';
    const lineNo = i + 1;
    // Compute credential-assignment status once per line to avoid O(N^2) rescanning.
    const sensitiveLine = isCredentialAssignmentLine(lineText);

    for (const rule of TEXT_FALLBACK_RULES) {
      rule.pattern.lastIndex = 0;
      let m: RegExpExecArray | null = rule.pattern.exec(lineText);
      while (m !== null) {
        let evidence: string | undefined;
        if (sensitiveLine) {
          evidence = '[redacted: sensitive line]';
        } else {
          const raw =
            typeof rule.structural === 'function' ? rule.structural(m[0]) : rule.structural;
          evidence = raw !== undefined ? sanitizeEvidence(raw, rule.code) : undefined;
        }
        record({
          code: rule.code,
          file: relPath,
          line: lineNo,
          evidence,
        });
        m = rule.pattern.exec(lineText);
      }
    }

    BASE64_TEXT_RE.lastIndex = 0;
    let b64: RegExpExecArray | null = BASE64_TEXT_RE.exec(lineText);
    while (b64 !== null) {
      record({
        code: 'BASE64_BLOB',
        file: relPath,
        line: lineNo,
        evidence: sensitiveLine ? '[redacted: sensitive line]' : '"[redacted]"',
      });
      b64 = BASE64_TEXT_RE.exec(lineText);
    }

    SENSITIVE_TEXT_RE.lastIndex = 0;
    let lit: RegExpExecArray | null = SENSITIVE_TEXT_RE.exec(lineText);
    while (lit !== null) {
      const inner = lit[1] ?? '';
      if (matchesSensitivePath(inner)) {
        record({
          code: 'READS_SENSITIVE_PATH',
          file: relPath,
          line: lineNo,
          evidence: '[redacted: sensitive line]',
        });
      }
      if (containsPublicIpv4(inner)) {
        record({
          code: 'HARDCODED_IP',
          file: relPath,
          line: lineNo,
          evidence: sensitiveLine ? '[redacted: sensitive line]' : '"…"',
        });
      }
      lit = SENSITIVE_TEXT_RE.exec(lineText);
    }
  }
  return false;
}

interface AggregatedEntry {
  readonly code: FindingCode;
  readonly firstFile: string;
  readonly firstLine: number;
  readonly firstEvidence?: string;
  readonly firstDetailOverride?: string;
  context: CodeContext;
  count: number;
}

/**
 * Incremental per-extension aggregator turning raw code matches into one
 * `Finding` per `FindingCode` while preserving the first occurrence's location
 * and tracking the highest-priority `codeContext` (`runtime` > `dependency` > `test-or-script`).
 * Keeps `add()` $O(1)$ and `snapshot()` $O(\text{unique codes}) \le 12$.
 */
export class CodeMatchAggregator {
  private readonly byCode = new Map<FindingCode, AggregatedEntry>();
  private mainEntryRel: string | undefined;

  constructor(mainEntryRel?: string) {
    this.mainEntryRel = mainEntryRel;
  }

  setMainEntryRel(mainEntryRel: string | undefined): void {
    this.mainEntryRel = mainEntryRel;
  }

  add(match: CodeMatch): void {
    const matchContext = classifyCodeContext(match.file, this.mainEntryRel);
    const existing = this.byCode.get(match.code);
    if (existing) {
      existing.count++;
      existing.context = higherCodeContext(existing.context, matchContext);
    } else {
      this.byCode.set(match.code, {
        code: match.code,
        firstFile: match.file,
        firstLine: match.line,
        firstEvidence: match.evidence,
        firstDetailOverride: match.detailOverride,
        context: matchContext,
        count: 1,
      });
    }
  }

  snapshot(): Finding[] {
    const findings: Finding[] = [];
    for (const entry of this.byCode.values()) {
      const meta = CODE_RULE_META[entry.code];
      if (!meta) continue;
      const countSuffix = entry.count === 1 ? '' : ` (matched ${entry.count} files/occurrences)`;
      const detail =
        entry.firstDetailOverride !== undefined
          ? `${entry.firstDetailOverride}${countSuffix}`
          : `Matched ${entry.code} ${entry.count} time${entry.count === 1 ? '' : 's'} (first seen at ${entry.firstFile}:${entry.firstLine}).`;
      findings.push({
        code: entry.code,
        severity: meta.severity,
        title: meta.title,
        detail,
        source: 'code',
        file: entry.firstFile,
        line: entry.firstLine,
        codeContext: entry.context,
        ...(entry.firstEvidence !== undefined ? { evidence: entry.firstEvidence } : {}),
      });
    }
    return sortFindings(findings);
  }
}

/**
 * Aggregate raw per-occurrence code matches into one `Finding` per
 * `FindingCode` per extension, preserving the first occurrence's location.
 */
export function aggregateCodeMatches(matches: readonly CodeMatch[]): Finding[] {
  const aggregator = new CodeMatchAggregator();
  for (const match of matches) {
    aggregator.add(match);
  }
  return aggregator.snapshot();
}
