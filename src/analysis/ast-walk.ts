/**
 * Iterative, deadline-bounded AST walker for acorn ESTree output.
 *
 * Tracks `require()` and `import` module bindings so aliased calls such as
 * `const cp = require('child_process'); cp.exec(...)` are detected. Renders
 * structural evidence only — literal contents are replaced with `…`.
 */

import { sanitizeEvidence } from './evidence';
import {
  CHILD_PROCESS_METHODS,
  type CodeMatch,
  CRYPTO_DECRYPT_METHODS,
  containsPublicIpv4,
  FS_WRITE_METHODS,
  HTTP_NETWORK_METHODS,
  isBase64Blob,
  matchesSensitivePath,
  SOCKET_CONNECT_METHODS,
  WASM_METHODS,
} from './rules-code';

export class DeadlineExceeded extends Error {
  constructor() {
    super('Scan deadline exceeded');
    this.name = 'DeadlineExceeded';
  }
}

interface AstNode {
  readonly type: string;
  readonly loc?: { readonly start: { readonly line: number } };
  readonly [key: string]: unknown;
}

const DEADLINE_CHECK_INTERVAL = 1_000;
const MAX_FORMAT_DEPTH = 12;

const SCOPE_NODE_TYPES = new Set([
  'Program',
  'BlockStatement',
  'FunctionDeclaration',
  'FunctionExpression',
  'ArrowFunctionExpression',
  'ForStatement',
  'ForInStatement',
  'ForOfStatement',
  'CatchClause',
]);

const TRACKED_MODULES = new Set([
  'child_process',
  'fs',
  'fs/promises',
  'crypto',
  'http',
  'https',
  'net',
  'tls',
  'dgram',
]);

function normalizeModuleName(raw: string): string {
  return raw.startsWith('node:') ? raw.slice(5) : raw;
}

function isAstNode(value: unknown): value is AstNode {
  return typeof value === 'object' && value !== null && typeof (value as AstNode).type === 'string';
}

function getLine(node: AstNode): number {
  const line = node.loc?.start.line;
  return typeof line === 'number' && line >= 1 ? line : 1;
}

function staticStringValue(node: unknown): string | null {
  if (!isAstNode(node)) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return node.value;
  }
  return null;
}

function propertyName(memberNode: AstNode): string | null {
  const prop = memberNode.property;
  if (!isAstNode(prop)) return null;
  if (memberNode.computed) {
    return staticStringValue(prop);
  }
  if (prop.type === 'Identifier' && typeof prop.name === 'string') {
    return prop.name;
  }
  return null;
}

function formatStructuralNode(node: unknown, depth = 0): string {
  if (depth >= MAX_FORMAT_DEPTH || !isAstNode(node)) return '…';
  if (node.type === 'Literal') {
    if (typeof node.value === 'string') return '"…"';
    if (node.regex !== undefined) return '/…/';
    if (typeof node.value === 'number' || typeof node.value === 'boolean') {
      return String(node.value);
    }
    return '…';
  }
  if (node.type === 'TemplateLiteral') return '`…`';
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name;
  if (node.type === 'MemberExpression') {
    const obj = formatStructuralNode(node.object, depth + 1);
    if (node.computed && staticStringValue(node.property) !== null) {
      return `${obj}["…"]`;
    }
    const prop = propertyName(node);
    return prop ? `${obj}.${prop}` : `${obj}[…]`;
  }
  if (node.type === 'CallExpression' || node.type === 'NewExpression') {
    const prefix = node.type === 'NewExpression' ? 'new ' : '';
    const callee = formatStructuralNode(node.callee, depth + 1);
    const args = Array.isArray(node.arguments) ? node.arguments : [];
    if (args.length === 0) return `${prefix}${callee}()`;
    const rendered = args.slice(0, 3).map((a) => formatStructuralNode(a, depth + 1));
    if (args.length > 3) rendered.push('…');
    return `${prefix}${callee}(${rendered.join(', ')})`;
  }
  return '…';
}

interface BindingMaps {
  readonly namespaces: Map<string, string>;
  readonly named: Map<string, { readonly module: string; readonly exported: string }>;
}

function recordRequireBindings(id: unknown, moduleName: string, bindings: BindingMaps): void {
  if (!isAstNode(id)) return;
  if (id.type === 'Identifier' && typeof id.name === 'string') {
    bindings.namespaces.set(id.name, moduleName);
    return;
  }
  if (id.type === 'ObjectPattern' && Array.isArray(id.properties)) {
    for (const prop of id.properties) {
      if (!isAstNode(prop) || prop.type !== 'Property') continue;
      const key = prop.key;
      const value = prop.value;
      const exported =
        isAstNode(key) && key.type === 'Identifier' && typeof key.name === 'string'
          ? key.name
          : staticStringValue(key);
      if (
        exported &&
        isAstNode(value) &&
        value.type === 'Identifier' &&
        typeof value.name === 'string'
      ) {
        bindings.named.set(value.name, { module: moduleName, exported });
      }
    }
  }
}

function extractRequireModule(init: unknown): string | null {
  if (!isAstNode(init) || init.type !== 'CallExpression') return null;
  const callee = init.callee;
  if (!isAstNode(callee) || callee.type !== 'Identifier' || callee.name !== 'require') {
    return null;
  }
  const args = Array.isArray(init.arguments) ? init.arguments : [];
  if (args.length < 1) return null;
  const mod = staticStringValue(args[0]);
  if (!mod) return null;
  const normalized = normalizeModuleName(mod);
  return TRACKED_MODULES.has(normalized) ? normalized : null;
}

function lookupNamespace(scopes: readonly BindingMaps[], name: string): string | undefined {
  for (let i = scopes.length - 1; i >= 0; i--) {
    const found = scopes[i]?.namespaces.get(name);
    if (found !== undefined) return found;
  }
  return undefined;
}

function lookupNamed(
  scopes: readonly BindingMaps[],
  name: string,
): { readonly module: string; readonly exported: string } | undefined {
  for (let i = scopes.length - 1; i >= 0; i--) {
    const found = scopes[i]?.named.get(name);
    if (found !== undefined) return found;
  }
  return undefined;
}

function collectDirectChildNodes(node: AstNode): AstNode[] {
  const children: AstNode[] = [];
  for (const value of Object.values(node)) {
    if (isAstNode(value)) {
      children.push(value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (isAstNode(item)) children.push(item);
      }
    }
  }
  return children;
}

/**
 * Walk a parsed acorn AST in source order with lexical binding scopes and
 * structural evidence. Checks `deadlineMs` every 1,000 visited nodes and
 * throws `DeadlineExceeded` when the monotonic clock reaches the deadline.
 */
export function walkAst(
  program: unknown,
  relPath: string,
  deadlineMs: number,
  record: (match: CodeMatch) => void,
): void {
  if (!isAstNode(program)) return;

  type StackEntry =
    { readonly kind: 'enter'; readonly node: AstNode } | { readonly kind: 'exitScope' };

  const scopes: BindingMaps[] = [{ namespaces: new Map(), named: new Map() }];
  const stack: StackEntry[] = [{ kind: 'enter', node: program }];
  const visited = new WeakSet<object>();
  let nodesVisited = 0;

  while (stack.length > 0) {
    if (nodesVisited % DEADLINE_CHECK_INTERVAL === 0 && performance.now() >= deadlineMs) {
      throw new DeadlineExceeded();
    }
    const entry = stack.pop();
    if (!entry) break;
    if (entry.kind === 'exitScope') {
      scopes.pop();
      continue;
    }

    const { node } = entry;
    if (visited.has(node)) continue;
    visited.add(node);
    nodesVisited++;

    const currentScope = scopes[scopes.length - 1];
    if (currentScope) {
      if (node.type === 'ImportDeclaration') {
        const source = staticStringValue(node.source);
        if (source) {
          const mod = normalizeModuleName(source);
          if (TRACKED_MODULES.has(mod) && Array.isArray(node.specifiers)) {
            for (const spec of node.specifiers) {
              if (!isAstNode(spec)) continue;
              const local = spec.local;
              if (
                !isAstNode(local) ||
                local.type !== 'Identifier' ||
                typeof local.name !== 'string'
              ) {
                continue;
              }
              if (
                spec.type === 'ImportDefaultSpecifier' ||
                spec.type === 'ImportNamespaceSpecifier'
              ) {
                currentScope.namespaces.set(local.name, mod);
              } else if (spec.type === 'ImportSpecifier') {
                const imported = spec.imported;
                const exported =
                  isAstNode(imported) &&
                  imported.type === 'Identifier' &&
                  typeof imported.name === 'string'
                    ? imported.name
                    : staticStringValue(imported);
                if (exported) {
                  currentScope.named.set(local.name, { module: mod, exported });
                }
              }
            }
          }
        }
      } else if (node.type === 'VariableDeclarator') {
        const mod = extractRequireModule(node.init);
        if (mod) {
          recordRequireBindings(node.id, mod, currentScope);
        }
      }
    }

    const line = getLine(node);

    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      const callee = node.callee;
      const args = Array.isArray(node.arguments) ? node.arguments : [];
      const structural = sanitizeEvidence(formatStructuralNode(node));

      if (isAstNode(callee) && callee.type === 'Identifier' && typeof callee.name === 'string') {
        const name = callee.name;
        if (name === 'eval') {
          record({ code: 'EVAL', file: relPath, line, evidence: structural });
        } else if (name === 'Function') {
          record({ code: 'NEW_FUNCTION', file: relPath, line, evidence: structural });
        } else if (name === 'require' && args.length > 0 && staticStringValue(args[0]) === null) {
          record({ code: 'DYNAMIC_REQUIRE', file: relPath, line, evidence: 'require(…)' });
        } else if (name === 'fetch' || name === 'WebSocket') {
          record({ code: 'NETWORK_REQUEST', file: relPath, line, evidence: structural });
        }

        const namedBinding = lookupNamed(scopes, name);
        if (namedBinding) {
          if (
            namedBinding.module === 'child_process' &&
            CHILD_PROCESS_METHODS.has(namedBinding.exported)
          ) {
            record({ code: 'CHILD_PROCESS', file: relPath, line, evidence: structural });
          } else if (
            (namedBinding.module === 'fs' || namedBinding.module === 'fs/promises') &&
            FS_WRITE_METHODS.has(namedBinding.exported)
          ) {
            record({ code: 'FS_WRITE', file: relPath, line, evidence: structural });
          } else if (
            namedBinding.module === 'crypto' &&
            CRYPTO_DECRYPT_METHODS.has(namedBinding.exported)
          ) {
            record({
              code: 'CRYPTO_DECRYPT',
              file: relPath,
              line,
              evidence: '[redacted: sensitive line]',
            });
          } else if (
            (namedBinding.module === 'http' || namedBinding.module === 'https') &&
            HTTP_NETWORK_METHODS.has(namedBinding.exported)
          ) {
            record({ code: 'NETWORK_REQUEST', file: relPath, line, evidence: structural });
          } else if (
            (namedBinding.module === 'net' || namedBinding.module === 'tls') &&
            SOCKET_CONNECT_METHODS.has(namedBinding.exported)
          ) {
            record({ code: 'NETWORK_REQUEST', file: relPath, line, evidence: structural });
          }
        }
      } else if (isAstNode(callee) && callee.type === 'MemberExpression') {
        const prop = propertyName(callee);
        const obj = callee.object;
        const objName =
          isAstNode(obj) && obj.type === 'Identifier' && typeof obj.name === 'string'
            ? obj.name
            : null;
        const mod = objName ? lookupNamespace(scopes, objName) : extractRequireModule(obj);

        if (objName === 'WebAssembly' && prop && WASM_METHODS.has(prop)) {
          record({ code: 'WASM_INSTANTIATE', file: relPath, line, evidence: structural });
        } else if (
          objName === 'Buffer' &&
          prop === 'from' &&
          args.length >= 2 &&
          staticStringValue(args[1])?.toLowerCase() === 'base64'
        ) {
          const payload = staticStringValue(args[0]);
          if (payload && payload.length >= 128) {
            record({ code: 'BASE64_BLOB', file: relPath, line, evidence: 'Buffer.from("…", "…")' });
          }
        } else if (mod === 'child_process' && prop && CHILD_PROCESS_METHODS.has(prop)) {
          record({ code: 'CHILD_PROCESS', file: relPath, line, evidence: structural });
        } else if ((mod === 'fs' || mod === 'fs/promises') && prop && FS_WRITE_METHODS.has(prop)) {
          record({ code: 'FS_WRITE', file: relPath, line, evidence: structural });
        } else if (
          (mod === 'crypto' || objName === 'crypto') &&
          prop &&
          CRYPTO_DECRYPT_METHODS.has(prop)
        ) {
          record({
            code: 'CRYPTO_DECRYPT',
            file: relPath,
            line,
            evidence: '[redacted: sensitive line]',
          });
        } else if (
          isAstNode(obj) &&
          obj.type === 'MemberExpression' &&
          propertyName(obj) === 'subtle' &&
          prop === 'decrypt'
        ) {
          record({
            code: 'CRYPTO_DECRYPT',
            file: relPath,
            line,
            evidence: '[redacted: sensitive line]',
          });
        } else if (
          ((mod === 'http' || mod === 'https' || objName === 'http' || objName === 'https') &&
            prop &&
            HTTP_NETWORK_METHODS.has(prop)) ||
          ((mod === 'net' || mod === 'tls' || objName === 'net' || objName === 'tls') &&
            prop &&
            SOCKET_CONNECT_METHODS.has(prop)) ||
          mod === 'dgram'
        ) {
          record({ code: 'NETWORK_REQUEST', file: relPath, line, evidence: structural });
        }
      }
    } else if (node.type === 'ImportExpression') {
      if (staticStringValue(node.source) === null) {
        record({
          code: 'DYNAMIC_REQUIRE',
          file: relPath,
          line,
          evidence: 'import(…)',
        });
      }
    } else if (node.type === 'Literal' && typeof node.value === 'string') {
      const value = node.value;
      if (matchesSensitivePath(value)) {
        record({
          code: 'READS_SENSITIVE_PATH',
          file: relPath,
          line,
          evidence: '[redacted: sensitive line]',
        });
      }
      if (containsPublicIpv4(value)) {
        record({
          code: 'HARDCODED_IP',
          file: relPath,
          line,
          evidence: '"…"',
        });
      }
      if (isBase64Blob(value)) {
        record({
          code: 'BASE64_BLOB',
          file: relPath,
          line,
          evidence: '"[redacted]"',
        });
      }
    }

    const entersScope = SCOPE_NODE_TYPES.has(node.type);
    if (entersScope) {
      scopes.push({ namespaces: new Map(), named: new Map() });
      stack.push({ kind: 'exitScope' });
    }

    // Push children in reverse source order so the LIFO stack visits earlier nodes first.
    const children = collectDirectChildNodes(node);
    for (let i = children.length - 1; i >= 0; i--) {
      const child = children[i];
      if (child) {
        stack.push({ kind: 'enter', node: child });
      }
    }
  }
}
