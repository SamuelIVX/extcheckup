/**
 * Directory-name candidate parsing and semver-aware version comparison for
 * fallback extension discovery.
 */

export interface ParsedDirName {
  readonly publisher: string;
  readonly name: string;
  readonly version: string;
}

const SINGLE_SPLIT_RE = /^(?<publisher>[^.]+)\.(?<name>.+)-(?<version>\d+\.\d+\.\d+(?:[-+].*)?)$/;
const SEMVER_SUFFIX_RE = /^(\d+\.\d+\.\d+(?:[-+].*)?)$/;

/**
 * Return every valid `(publisher, name, version)` split of an extension folder
 * name anchored on `major.minor.patch` through the end of the directory name.
 *
 * Numeric prereleases such as `pub.demo-1.0.0-2.0.0` yield multiple candidate
 * splits so callers can disambiguate against the extension's manifest before
 * emitting a disagreement warning. Trailing non-semver suffixes are rejected.
 *
 * @param dirName - Immediate subdirectory name under an extensions root.
 * @returns Candidate parses (empty if the folder does not match the pattern).
 */
export function parseDirNameCandidates(dirName: string): ParsedDirName[] {
  const dotIdx = dirName.indexOf('.');
  if (dotIdx <= 0) {
    return [];
  }
  const publisher = dirName.slice(0, dotIdx);
  const rest = dirName.slice(dotIdx + 1);
  if (rest.length === 0) {
    return [];
  }

  const candidates: ParsedDirName[] = [];
  const seen = new Set<string>();

  for (let i = 1; i < rest.length; i++) {
    if (rest[i] !== '-') continue;
    const suffix = rest.slice(i + 1);
    const match = SEMVER_SUFFIX_RE.exec(suffix);
    if (!match) continue;
    const version = match[1];
    const name = rest.slice(0, i);
    if (name.length > 0 && version !== undefined) {
      const key = `${name}\0${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        candidates.push({ publisher, name, version });
      }
    }
  }

  if (candidates.length === 0) {
    const single = SINGLE_SPLIT_RE.exec(dirName);
    if (single?.groups) {
      const { publisher: p, name: n, version: v } = single.groups;
      if (p && n && v) {
        candidates.push({ publisher: p, name: n, version: v });
      }
    }
  }

  return candidates;
}

interface ParsedSemver {
  readonly major: bigint;
  readonly minor: bigint;
  readonly patch: bigint;
  readonly prerelease: readonly string[];
}

const SEMVER_PARSE_RE =
  /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const NUMERIC_ID_RE = /^\d+$/;

function parseSemver(version: string): ParsedSemver | null {
  const match = SEMVER_PARSE_RE.exec(version.trim());
  if (!match) {
    return null;
  }
  const majorRaw = match[1];
  const minorRaw = match[2];
  const patchRaw = match[3];
  if (majorRaw === undefined || minorRaw === undefined || patchRaw === undefined) {
    return null;
  }
  const pre = match[4];
  return {
    major: BigInt(majorRaw),
    minor: BigInt(minorRaw),
    patch: BigInt(patchRaw),
    prerelease: pre ? pre.split('.') : [],
  };
}

function compareBigInt(a: bigint, b: bigint): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function comparePrerelease(a: readonly string[], b: readonly string[]): number {
  // No prerelease has higher precedence than any prerelease.
  if (a.length === 0 && b.length === 0) return 0;
  if (a.length === 0) return 1;
  if (b.length === 0) return -1;

  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const left = a[i] ?? '';
    const right = b[i] ?? '';
    if (left === right) continue;
    const leftNum = NUMERIC_ID_RE.test(left);
    const rightNum = NUMERIC_ID_RE.test(right);
    if (leftNum && rightNum) {
      return compareBigInt(BigInt(left), BigInt(right));
    }
    if (leftNum !== rightNum) {
      // Numeric identifiers have lower precedence than non-numeric identifiers.
      return leftNum ? -1 : 1;
    }
    return left < right ? -1 : 1;
  }
  if (a.length === b.length) return 0;
  return a.length < b.length ? -1 : 1;
}

/**
 * Compare two version strings using semver-aware precedence.
 *
 * Prerelease versions sort below the corresponding release; build metadata is
 * ignored. Non-semver strings (including leading zeros or empty prerelease
 * identifiers) fall back to plain lexicographical comparison, and valid semver
 * sorts above non-semver.
 *
 * @returns Negative if `a < b`, zero if equal precedence, positive if `a > b`.
 */
export function compareVersions(a: string, b: string): number {
  if (a === b) return 0;
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (pa && pb) {
    const majorCmp = compareBigInt(pa.major, pb.major);
    if (majorCmp !== 0) return majorCmp;
    const minorCmp = compareBigInt(pa.minor, pb.minor);
    if (minorCmp !== 0) return minorCmp;
    const patchCmp = compareBigInt(pa.patch, pb.patch);
    if (patchCmp !== 0) return patchCmp;
    return comparePrerelease(pa.prerelease, pb.prerelease);
  }
  if (pa) return 1;
  if (pb) return -1;
  return a < b ? -1 : 1;
}
