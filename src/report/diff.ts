/**
 * Pure report diff helper comparing two `ScanReport` snapshots so users can
 * immediately spot newly installed extensions, removed extensions, and updated
 * extensions that gained new capabilities or risk signals.
 */

import type { ExtensionRisk, FindingCode, ReportDiff, ReportDiffEntry, ScanReport } from '../types';

function logicalKey(risk: ExtensionRisk): string {
  const { id, fork, rootPath } = risk.extension;
  return JSON.stringify([fork, rootPath, id.publisher, id.name]);
}

function displayId(risk: ExtensionRisk): string {
  const { id } = risk.extension;
  return `${id.publisher}.${id.name}`;
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function codeSet(risk: ExtensionRisk): Set<FindingCode> {
  const set = new Set<FindingCode>();
  for (const f of risk.findings) {
    set.add(f.code);
  }
  return set;
}

/**
 * Compute deterministic changes between `previous` and `current` scan reports.
 * Extensions are matched by `(fork, publisher, name)` so version bumps appear
 * under `changed` rather than as separate remove + add entries.
 */
export function diffReports(previous: ScanReport, current: ScanReport): ReportDiff {
  const prevByKey = new Map<string, ExtensionRisk>();
  for (const risk of previous.extensions) {
    prevByKey.set(logicalKey(risk), risk);
  }

  const currByKey = new Map<string, ExtensionRisk>();
  for (const risk of current.extensions) {
    currByKey.set(logicalKey(risk), risk);
  }

  const added: ReportDiffEntry[] = [];
  const changed: ReportDiffEntry[] = [];
  const removed: string[] = [];

  for (const [key, curr] of currByKey.entries()) {
    const prev = prevByKey.get(key);
    const currCodes = codeSet(curr);
    if (!prev) {
      added.push({
        id: displayId(curr),
        fork: curr.extension.fork,
        version: curr.extension.id.version,
        score: curr.score,
        severity: curr.severity,
        ...(curr.assessment !== undefined ? { assessment: curr.assessment } : {}),
        newFindingCodes: [...currCodes].sort(compareStrings),
      });
      continue;
    }

    const prevCodes = codeSet(prev);
    const newFindingCodes = [...currCodes].filter((c) => !prevCodes.has(c)).sort(compareStrings);
    const removedFindingCodes = [...prevCodes]
      .filter((c) => !currCodes.has(c))
      .sort(compareStrings);
    const versionChanged = prev.extension.id.version !== curr.extension.id.version;
    const scoreChanged = prev.score !== curr.score;
    const severityChanged = prev.severity !== curr.severity;
    const assessmentChanged = prev.assessment !== undefined && prev.assessment !== curr.assessment;

    if (
      versionChanged ||
      scoreChanged ||
      severityChanged ||
      assessmentChanged ||
      newFindingCodes.length > 0 ||
      removedFindingCodes.length > 0
    ) {
      changed.push({
        id: displayId(curr),
        fork: curr.extension.fork,
        previousVersion: prev.extension.id.version,
        version: curr.extension.id.version,
        previousScore: prev.score,
        score: curr.score,
        previousSeverity: prev.severity,
        severity: curr.severity,
        ...(prev.assessment !== undefined ? { previousAssessment: prev.assessment } : {}),
        ...(curr.assessment !== undefined ? { assessment: curr.assessment } : {}),
        newFindingCodes,
        ...(removedFindingCodes.length > 0 ? { removedFindingCodes } : {}),
      });
    }
  }

  for (const [key, prev] of prevByKey.entries()) {
    if (!currByKey.has(key)) {
      removed.push(`${displayId(prev)}@${prev.extension.id.version} (${prev.extension.fork})`);
    }
  }

  added.sort((a, b) => compareStrings(a.id, b.id) || compareStrings(a.fork, b.fork));
  changed.sort((a, b) => compareStrings(a.id, b.id) || compareStrings(a.fork, b.fork));
  removed.sort(compareStrings);

  return {
    previousGeneratedAt: previous.generatedAt,
    added,
    removed,
    changed,
  };
}
