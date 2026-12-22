/**
 * Pure manifest-level risk analysis for an `InstalledExtension`.
 */

import type { Finding, InstalledExtension } from '../types';
import { evaluateManifestRules } from './rules-manifest';

/**
 * Analyze an extension's parsed manifest without filesystem or network I/O.
 *
 * @param ext - Normalized extension from discovery.
 * @returns Deterministically sorted manifest findings.
 */
export function analyzeManifest(ext: InstalledExtension): Finding[] {
  return evaluateManifestRules(ext);
}
