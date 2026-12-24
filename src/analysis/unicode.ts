/**
 * Invisible Unicode detection per Spec 04 R13.
 *
 * Flags tag characters (`U+E0000–U+E007F`) outside valid Unicode subdivision
 * flag emoji sequences (`U+1F3F4` + 1–7 tag letters/digits + `U+E007F`), runs
 * of >= 4 variation selectors (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`), and either
 * consecutive runs of >= 3 zero-width characters or >= 12 scattered non-emoji
 * zero-width characters at density >= 5 per 100 KB (`U+200B`, `U+200C`,
 * `U+2060`, `U+FEFF`, or `U+200D` outside emoji ZWJ sequences). Reports
 * codepoint ranges and counts only — never raw characters.
 */

const EMOJI_CAPABLE_RE = /\p{Extended_Pictographic}|\p{Emoji_Presentation}/u;

export interface InvisibleUnicodeHit {
  readonly line: number;
  readonly summary: string;
}

function isTagChar(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

const VALID_RGI_SUBDIVISION_FLAGS: ReadonlySet<string> = new Set([
  'gbeng', // England
  'gbsct', // Scotland
  'gbwls', // Wales
]);

function isFlagTagSpecChar(cp: number): boolean {
  return (cp >= 0xe0061 && cp <= 0xe007a) || (cp >= 0xe0030 && cp <= 0xe0039);
}

/**
 * If `startIdx` points at `U+1F3F4` (WAVING BLACK FLAG) starting one of the
 * Unicode TR51 RGI subdivision flag sequences (`gbeng`, `gbsct`, `gbwls`)
 * terminated by `U+E007F`, return the index immediately after `U+E007F`;
 * otherwise return `-1` so all invalid/arbitrary tag sequences remain flagged.
 */
function skipValidFlagTagSequence(text: string, startIdx: number): number {
  let idx = startIdx + 2; // U+1F3F4 is a surrogate pair (2 UTF-16 code units)
  let spec = '';
  while (idx < text.length && spec.length < 7) {
    const cp = text.codePointAt(idx);
    if (cp === undefined || !isFlagTagSpecChar(cp)) break;
    spec += String.fromCharCode(cp - 0xe0000);
    idx += cp > 0xffff ? 2 : 1;
  }
  if (
    VALID_RGI_SUBDIVISION_FLAGS.has(spec) &&
    idx < text.length &&
    text.codePointAt(idx) === 0xe007f
  ) {
    return idx + 2; // U+E007F is a surrogate pair
  }
  return -1;
}

function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

function isZeroWidthAlways(cp: number): boolean {
  return cp === 0x200b || cp === 0x200c || cp === 0x2060 || cp === 0xfeff;
}

function isEmojiCapable(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return EMOJI_CAPABLE_RE.test(String.fromCodePoint(cp));
}

function isEmojiZwjStreaming(
  prev2: number | undefined,
  prev1: number | undefined,
  next: number | undefined,
): boolean {
  // Allow an emoji variation selector (U+FE0F) between the preceding emoji and ZWJ.
  const preceding = prev1 === 0xfe0f ? prev2 : prev1;
  const prevEmoji = isEmojiCapable(preceding);
  const nextEmoji = next === 0xfe0f || isEmojiCapable(next);
  return prevEmoji && nextEmoji;
}

/**
 * Scan decoded source text for suspicious invisible Unicode sequences using
 * constant extra memory (streaming single-pass with a 2-codepoint lookbehind).
 *
 * @param text - UTF-8 decoded file contents.
 * @param byteLength - Optional UTF-8 byte length (avoids recounting when caller has raw buffer).
 * @returns Finding summary with first offending line, or `null` if clean.
 */
export function detectInvisibleUnicode(
  text: string,
  byteLength?: number,
): InvisibleUnicodeHit | null {
  let line = 1;
  let prev2: number | undefined;
  let prev1: number | undefined;

  let tagCount = 0;
  let firstTagLine = 0;

  let currentVsRun = 0;
  let maxVsRun = 0;
  let vsRunStartLine = 0;
  let firstFlaggedVsLine = 0;

  let zwCount = 0;
  let firstZwLine = 0;
  let currentZwRun = 0;
  let maxZwRun = 0;
  let zwRunStartLine = 0;
  let firstFlaggedZwRunLine = 0;

  for (let i = 0; i < text.length; ) {
    // Fast path for ASCII: no ASCII codepoint is a tag char, VS, zero-width, or emoji.
    const ch = text.charCodeAt(i);
    if (ch < 0x80) {
      currentVsRun = 0;
      currentZwRun = 0;
      if (ch === 0x0d) {
        line++;
        i += text.charCodeAt(i + 1) === 0x0a ? 2 : 1;
      } else if (ch === 0x0a) {
        line++;
        i++;
      } else {
        i++;
      }
      prev2 = prev1;
      prev1 = ch;
      continue;
    }

    const cp = text.codePointAt(i);
    if (cp === undefined) break;

    if (cp === 0x1f3f4) {
      const afterFlag = skipValidFlagTagSequence(text, i);
      if (afterFlag !== -1) {
        currentVsRun = 0;
        currentZwRun = 0;
        prev2 = prev1;
        prev1 = 0xe007f;
        i = afterFlag;
        continue;
      }
    }

    const step = cp > 0xffff ? 2 : 1;
    const curLine = line;
    const nextIdx = cp === 0x0d && text.codePointAt(i + 1) === 0x0a ? i + 2 : i + step;
    const nextCp = nextIdx < text.length ? text.codePointAt(nextIdx) : undefined;

    if (isTagChar(cp)) {
      if (tagCount === 0) firstTagLine = curLine;
      tagCount++;
    }

    if (isVariationSelector(cp)) {
      if (currentVsRun === 0) vsRunStartLine = curLine;
      currentVsRun++;
      if (currentVsRun >= 4 && firstFlaggedVsLine === 0) {
        firstFlaggedVsLine = vsRunStartLine;
      }
      if (currentVsRun > maxVsRun) {
        maxVsRun = currentVsRun;
      }
    } else {
      currentVsRun = 0;
    }

    if (isZeroWidthAlways(cp) || (cp === 0x200d && !isEmojiZwjStreaming(prev2, prev1, nextCp))) {
      if (zwCount === 0) firstZwLine = curLine;
      zwCount++;
      if (currentZwRun === 0) zwRunStartLine = curLine;
      currentZwRun++;
      if (currentZwRun >= 3 && firstFlaggedZwRunLine === 0) {
        firstFlaggedZwRunLine = zwRunStartLine;
      }
      if (currentZwRun > maxZwRun) {
        maxZwRun = currentZwRun;
      }
    } else {
      currentZwRun = 0;
    }

    if (cp === 0x0d || cp === 0x0a || cp === 0x2028 || cp === 0x2029) {
      line++;
    }

    prev2 = prev1;
    prev1 = cp;
    i = nextIdx;
  }

  const parts: string[] = [];
  let firstLine = Number.POSITIVE_INFINITY;

  if (tagCount > 0) {
    parts.push(`tag characters U+E0000-U+E007F (${tagCount})`);
    firstLine = Math.min(firstLine, firstTagLine);
  }
  if (maxVsRun >= 4) {
    parts.push(`variation selector run U+FE00-U+FE0F/U+E0100-U+E01EF (max run ${maxVsRun})`);
    firstLine = Math.min(firstLine, firstFlaggedVsLine);
  }
  const effectiveBytes = byteLength ?? Buffer.byteLength(text, 'utf8');
  const zwDensityPer100Kb = zwCount / Math.max(1, effectiveBytes / 100_000);
  if (maxZwRun >= 3) {
    parts.push(
      `zero-width character run U+200B/200C/200D/2060/FEFF (max run ${maxZwRun}, total ${zwCount})`,
    );
    firstLine = Math.min(firstLine, firstFlaggedZwRunLine);
  } else if (zwCount >= 12 && zwDensityPer100Kb >= 5) {
    parts.push(`zero-width characters U+200B/200C/200D/2060/FEFF (${zwCount})`);
    firstLine = Math.min(firstLine, firstZwLine);
  }

  if (parts.length === 0) {
    return null;
  }

  return {
    line: Number.isFinite(firstLine) ? firstLine : 1,
    summary: `Detected suspicious invisible Unicode: ${parts.join('; ')}.`,
  };
}
