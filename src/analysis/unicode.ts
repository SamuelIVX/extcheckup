/**
 * Invisible Unicode detection per Spec 04 R13.
 *
 * Flags tag characters (`U+E0000–U+E007F`), runs of >= 4 variation selectors
 * (`U+FE00–U+FE0F`, `U+E0100–U+E01EF`), and >= 3 zero-width characters
 * (`U+200B`, `U+200C`, `U+2060`, `U+FEFF`, or `U+200D` outside emoji ZWJ
 * sequences). Reports codepoint ranges and counts only — never raw characters.
 */

const EMOJI_CAPABLE_RE = /\p{Extended_Pictographic}|\p{Emoji_Presentation}/u;

export interface InvisibleUnicodeHit {
  readonly line: number;
  readonly summary: string;
}

function isTagChar(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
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

function isEmojiZwj(codePoints: readonly number[], index: number): boolean {
  let prevIdx = index - 1;
  // Allow an emoji variation selector (U+FE0F) between the preceding emoji and ZWJ.
  if (prevIdx >= 0 && codePoints[prevIdx] === 0xfe0f) {
    prevIdx--;
  }
  const prev = prevIdx >= 0 ? codePoints[prevIdx] : undefined;
  const next = index + 1 < codePoints.length ? codePoints[index + 1] : undefined;
  const prevEmoji = isEmojiCapable(prev);
  const nextEmoji = next === 0xfe0f || isEmojiCapable(next);
  return prevEmoji && nextEmoji;
}

/**
 * Scan decoded source text for suspicious invisible Unicode sequences.
 *
 * @param text - UTF-8 decoded file contents.
 * @returns Finding summary with first offending line, or `null` if clean.
 */
export function detectInvisibleUnicode(text: string): InvisibleUnicodeHit | null {
  const codePoints: number[] = [];
  const lineByIndex: number[] = [];
  let line = 1;

  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    if (cp === undefined) break;
    codePoints.push(cp);
    lineByIndex.push(line);
    if (cp === 0x0d) {
      line++;
      // Treat CRLF as a single line break.
      if (text.codePointAt(i + 1) === 0x0a) {
        i += 2;
        continue;
      }
    } else if (cp === 0x0a || cp === 0x2028 || cp === 0x2029) {
      line++;
    }
    i += cp > 0xffff ? 2 : 1;
  }

  let tagCount = 0;
  let firstTagLine = 0;

  let currentVsRun = 0;
  let maxVsRun = 0;
  let vsRunStartLine = 0;
  let firstFlaggedVsLine = 0;

  let zwCount = 0;
  let firstZwLine = 0;

  for (let i = 0; i < codePoints.length; i++) {
    const cp = codePoints[i];
    if (cp === undefined) continue;
    const curLine = lineByIndex[i] ?? 1;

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

    if (isZeroWidthAlways(cp)) {
      if (zwCount === 0) firstZwLine = curLine;
      zwCount++;
    } else if (cp === 0x200d && !isEmojiZwj(codePoints, i)) {
      if (zwCount === 0) firstZwLine = curLine;
      zwCount++;
    }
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
  if (zwCount >= 3) {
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
