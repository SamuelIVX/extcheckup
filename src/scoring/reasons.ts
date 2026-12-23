/**
 * Plain-English explanations for every `FindingCode` used in `RiskReason.text`.
 */

import type { FindingCode } from '../types';

export const CODE_REASONS: Readonly<Record<FindingCode, string>> = {
  KNOWN_MALICIOUS: 'Matched a known malicious extension entry on a threat-intelligence feed.',
  THREAT_INTEL_UNKNOWN:
    'Threat-intelligence lookup did not return a confirmed verdict for this extension.',
  INVISIBLE_UNICODE:
    'Contains suspicious invisible Unicode characters commonly used to hide payloads.',
  READS_SENSITIVE_PATH: 'References sensitive local credential, key, or browser-storage paths.',
  CHILD_PROCESS:
    'Runs external programs via child_process — a capability used to execute shell commands.',
  WASM_INSTANTIATE:
    'Instantiates or compiles WebAssembly code, which can obscure native-speed logic.',
  CRYPTO_DECRYPT:
    'Performs runtime decryption, a pattern used by staged loaders to unpack hidden payloads.',
  MANIFEST_INVALID:
    'Manifest is missing engines.vscode or declares a main entry that could not be resolved.',
  EVAL: 'Evaluates dynamic code at runtime via eval().',
  NEW_FUNCTION: 'Constructs dynamic code at runtime via Function().',
  DYNAMIC_REQUIRE: 'Loads modules dynamically via a non-literal require() or import() expression.',
  TRANSITIVE_DEPENDENCY:
    'Referenced by another extension’s extensionDependencies or extensionPack (does not prove install order).',
  BASE64_BLOB: 'Contains a large base64-encoded blob that may conceal an embedded payload.',
  HARDCODED_IP: 'Contains a hardcoded public IPv4 address.',
  PUBLISHER_UNVERIFIED: 'Marketplace publisher is not marked as domain-verified.',
  SUSPICIOUS_VERSION:
    'Uses a 0.0.x version number, a common pattern in republished or placeholder extensions.',
  HAS_EXTENSION_PACK:
    'Declares an extensionPack that pulls in additional extensions automatically.',
  HAS_EXTENSION_DEPENDENCIES: 'Declares extensionDependencies that pull in additional extensions.',
  NETWORK_REQUEST: 'Makes outbound network requests or opens network sockets.',
  MISSING_DEPENDENCY:
    'Declares a required extension dependency that is not installed in the same root.',
  STALE_EXTENSION: 'Marketplace listing has not been updated in more than 18 months.',
  FS_WRITE: 'Writes, modifies, or deletes files on disk.',
  LOW_INSTALL_COUNT: 'Marketplace listing reports fewer than 1,000 installs.',
  ACTIVATION_BROAD: 'Activates on every editor session via activationEvents: ["*"].',
  DEPENDENCY_CYCLE: 'Participates in a circular dependency between installed extensions.',
  MISSING_REPOSITORY: 'Manifest omits a repository URL, reducing source provenance visibility.',
  ACTIVATION_STARTUP: 'Activates automatically on startup via onStartupFinished.',
};
