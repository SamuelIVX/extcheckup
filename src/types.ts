/**
 * Canonical cross-phase data contracts for ExtCheckup.
 *
 * Single source of truth for phases 02–08. After phase 02, changes must be
 * additive only (new optional fields or new FindingCode members).
 */

/** Identity of one installed extension. */
export interface ExtensionId {
  readonly publisher: string; // lowercased
  readonly name: string; // lowercased
  readonly version: string; // verbatim manifest version
}

/**
 * Build the unambiguous, collision-free map key for an extension identity.
 *
 * @param id - Normalized extension identity.
 * @returns JSON tuple string `[publisher, name, version]`.
 */
export function extensionKey(id: ExtensionId): string {
  return JSON.stringify([id.publisher, id.name, id.version]);
}

export type EditorFork =
  | 'vscode'
  | 'vscode-insiders'
  | 'vscode-oss'
  | 'cursor'
  | 'windsurf'
  | 'antigravity'
  | 'vscode-server'
  | 'custom';

export interface ExtensionManifest {
  readonly name: string;
  readonly publisher: string;
  readonly version: string;
  readonly displayName?: string;
  readonly description?: string;
  readonly engines?: { readonly vscode?: string };
  readonly activationEvents?: readonly string[];
  readonly main?: string;
  readonly extensionDependencies?: readonly string[];
  readonly extensionPack?: readonly string[];
  readonly repository?: string | { readonly url?: string };
  readonly license?: string;
}

export interface InstalledExtension {
  readonly id: ExtensionId;
  readonly displayName: string;
  readonly description: string;
  readonly installDir: string; // absolute, realpath'd
  readonly installationKey: string; // JSON.stringify([extensionKey(id), installDir])
  readonly manifestPath: string; // <installDir>/package.json
  readonly mainEntry: string | null;
  readonly manifest: ExtensionManifest;
  readonly fork: EditorFork;
  readonly rootPath: string; // realpath of discovered root (dependency-resolution scope)
}

export interface ScannedRoot {
  readonly path: string; // existing root: realpath; missing root: absolute probe path
  readonly fork: EditorFork;
  readonly exists: boolean;
  readonly extensionCount: number;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type CodeContext = 'runtime' | 'dependency' | 'test-or-script';

export type AssessmentLabel =
  'malicious' | 'suspicious' | 'high-privilege' | 'moderate-privilege' | 'low-risk';

export type CapabilityLevel = 'high' | 'medium' | 'low';

export type FindingCode =
  // manifest (03)
  | 'ACTIVATION_BROAD'
  | 'ACTIVATION_STARTUP'
  | 'HAS_EXTENSION_PACK'
  | 'HAS_EXTENSION_DEPENDENCIES'
  | 'MISSING_REPOSITORY'
  | 'SUSPICIOUS_VERSION'
  | 'MANIFEST_INVALID'
  // graph (03)
  | 'TRANSITIVE_DEPENDENCY'
  | 'MISSING_DEPENDENCY'
  | 'DEPENDENCY_CYCLE'
  // code (04)
  | 'CHILD_PROCESS'
  | 'FS_WRITE'
  | 'NETWORK_REQUEST'
  | 'EVAL'
  | 'NEW_FUNCTION'
  | 'WASM_INSTANTIATE'
  | 'BASE64_BLOB'
  | 'CRYPTO_DECRYPT'
  | 'INVISIBLE_UNICODE'
  | 'DYNAMIC_REQUIRE'
  | 'HARDCODED_IP'
  | 'READS_SENSITIVE_PATH'
  // threat intel + metadata (05)
  | 'KNOWN_MALICIOUS'
  | 'THREAT_INTEL_UNKNOWN'
  | 'STALE_EXTENSION'
  | 'PUBLISHER_UNVERIFIED'
  | 'LOW_INSTALL_COUNT';

export interface Finding {
  readonly code: FindingCode;
  readonly severity: Severity;
  readonly title: string; // plain-English one-liner
  readonly detail: string; // why, with evidence
  readonly source: 'manifest' | 'graph' | 'code' | 'threat-intel';
  readonly file?: string; // path relative to installDir
  readonly line?: number;
  readonly codeContext?: CodeContext;
  readonly evidence?: string; // sanitized, <= 120 chars, secrets masked
  readonly reference?: string; // https URL only
}

export interface DependencyEdge {
  readonly from: string; // installationKey
  readonly to: string; // installationKey, or raw id when unresolved
  readonly kind: 'dependency' | 'pack';
  readonly resolved: boolean;
}

export interface DependencyGraph {
  readonly nodes: ReadonlyMap<string, InstalledExtension>; // keyed by installationKey
  readonly edges: readonly DependencyEdge[];
}

export interface ThreatMatch {
  readonly extension: ExtensionId;
  readonly verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  readonly source: string;
  readonly reference?: string; // https URL only
  readonly fetchedAt: string; // ISO
}

export interface MarketplaceMetadata {
  readonly extension: ExtensionId;
  readonly publisherVerified: boolean | null;
  readonly lastUpdated: string | null; // ISO date
  readonly installCount: number | null;
  readonly averageRating: number | null;
}

export interface RiskReason {
  readonly code: FindingCode;
  readonly text: string;
  readonly contribution: number; // points added to score
}

export type ScanCoverageStatus = 'complete' | 'partial' | 'failed' | 'not-started';

export interface ScanCoverage {
  readonly status: ScanCoverageStatus;
  readonly reason?: string;
}

export interface ScanCoverageSummary {
  readonly status: 'complete' | 'partial' | 'failed';
  readonly complete: number;
  readonly partial: number;
  readonly failed: number;
  readonly notStarted: number;
  readonly timedOut: number;
}

export interface ExtensionRisk {
  readonly extension: InstalledExtension;
  readonly score: number; // 0..100
  readonly severity: Severity;
  readonly assessment?: AssessmentLabel;
  readonly capabilityLevel?: CapabilityLevel;
  readonly findings: readonly Finding[];
  readonly reasons: readonly RiskReason[];
  readonly coverage?: ScanCoverage;
}

export interface ScanDiagnostic {
  readonly level: 'info' | 'warn' | 'error';
  readonly message: string;
  readonly path?: string;
}

export interface NetworkRequest {
  readonly url: string; // https only
  readonly purpose: 'blocklist' | 'threat-feed' | 'metadata';
  readonly ok: boolean;
  readonly status?: number;
}

export interface ScanActivity {
  readonly filesRead: number;
  readonly filesSkipped: number;
  readonly filesSkippedLowerBound: boolean;
  readonly bytesRead: number;
  readonly networkRequests: readonly NetworkRequest[];
  readonly filesWritten: readonly string[];
  readonly threatIntelRequested: boolean;
  readonly metadataRequested: boolean;
}

export interface InventoryFailure {
  readonly path: string;
  readonly rootPath: string;
  readonly fork: EditorFork;
  readonly reason: string;
}

export interface UnindexedCandidate {
  readonly dirName: string;
  readonly path: string;
  readonly rootPath: string;
  readonly fork: EditorFork;
  readonly reason: 'unindexed' | 'obsolete' | 'older-version' | 'duplicate-version';
}

export interface ReportDiffEntry {
  readonly id: string; // publisher.name
  readonly fork: EditorFork;
  readonly previousVersion?: string;
  readonly version: string;
  readonly previousScore?: number;
  readonly score: number;
  readonly previousSeverity?: Severity;
  readonly severity: Severity;
  readonly previousAssessment?: AssessmentLabel;
  readonly assessment?: AssessmentLabel;
  readonly newFindingCodes: readonly FindingCode[];
  readonly removedFindingCodes?: readonly FindingCode[];
}

export interface ReportDiff {
  readonly previousGeneratedAt: string;
  readonly added: readonly ReportDiffEntry[];
  readonly removed: readonly string[]; // "publisher.name@version (fork)"
  readonly changed: readonly ReportDiffEntry[];
}

export interface ScanReport {
  readonly schemaVersion?: 1;
  readonly generatedAt: string; // ISO
  readonly toolVersion: string;
  readonly roots: readonly ScannedRoot[];
  readonly discovered: number;
  readonly extensions: readonly ExtensionRisk[];
  readonly summary: { readonly total: number } & Record<Severity, number>;
  readonly activity: ScanActivity;
  readonly diagnostics: readonly ScanDiagnostic[];
  readonly coverage?: ScanCoverageSummary;
  readonly inventoryFailures?: readonly InventoryFailure[];
  readonly unindexedCandidates?: readonly UnindexedCandidate[];
  readonly diff?: ReportDiff;
}
