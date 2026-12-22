/**
 * SECURITY: Output-escaping helpers for HTML, Markdown, and embedded JSON.
 *
 * Every dynamic value in a `ScanReport` originates from audited extensions and
 * must be treated as untrusted input.
 */

export const MAX_DISPLAY_EVIDENCE_CHARS = 200;

const HTML_ESCAPES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

const MARKDOWN_META_RE = /[\\`*_{}[\]()#+\-.!<>|]/g;

/**
 * Escape HTML special characters (`&`, `<`, `>`, `"`, `'`).
 */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => HTML_ESCAPES[ch] ?? ch);
}

/**
 * Reversibly encode control characters and escape Markdown/HTML metacharacters
 * so untrusted values cannot break out of headings, bullets, or table cells,
 * inject links/images, or collapse distinct inputs together.
 */
export function escapeMarkdown(value: string): string {
  let out = '';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x0d) {
      out += '\\r';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x09) {
      out += '\\t';
    } else if (
      code < 0x20 ||
      code === 0x7f ||
      code === 0x85 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else if (code === 0x5c) {
      out += '\\\\';
    } else if (code === 0x26) {
      out += '&amp;';
    } else {
      const ch = value[i] ?? '';
      MARKDOWN_META_RE.lastIndex = 0;
      out += MARKDOWN_META_RE.test(ch) ? `\\${ch}` : ch;
    }
  }
  return out;
}

/**
 * Serialize a value as JSON safe for embedding inside an HTML `<script>` tag
 * by escaping `<`, `>`, and `&`.
 */
export function safeJsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('&', '\\u0026');
}

/**
 * Truncate display evidence to at most `maxChars` characters.
 */
export function truncateEvidence(
  value: string,
  maxChars: number = MAX_DISPLAY_EVIDENCE_CHARS,
): string {
  if (value.length <= maxChars) return value;
  return `${value.slice(0, maxChars - 1)}…`;
}
