/**
 * Iterative, deadline-bounded AST walker for acorn ESTree output.
 *
 * Tracks lexical binding scopes (including hoisting, `var` function scoping,
 * parameter/local shadowing, and reassignment invalidation) so aliased calls
 * like `const cp = require('child_process'); cp.exec(...)` are resolved
 * accurately. Renders structural evidence only and redacts credential lines.
 */

import { isCredentialAssignmentLine, sanitizeEvidence } from './evidence';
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

const FUNCTION_SCOPE_TYPES = new Set([
  'Program',
  'FunctionDeclaration',
  'FunctionExpression',
  'ArrowFunctionExpression',
]);

const BLOCK_SCOPE_TYPES = new Set([
  'BlockStatement',
  'ForStatement',
  'ForInStatement',
  'ForOfStatement',
  'CatchClause',
]);

const BRANCH_NODE_TYPES = new Set([
  'IfStatement',
  'ConditionalExpression',
  'SwitchStatement',
  'LogicalExpression',
  'TryStatement',
  'ForStatement',
  'ForInStatement',
  'ForOfStatement',
  'WhileStatement',
  'DoWhileStatement',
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

type Binding =
  | { readonly kind: 'namespace'; readonly module: string }
  | { readonly kind: 'named'; readonly module: string; readonly exported: string }
  | { readonly kind: 'shadow' };

interface ScopeFrame {
  readonly isFunctionScope: boolean;
  readonly bindings: Map<string, Binding>;
}

function targetVarScope(scopes: readonly ScopeFrame[]): ScopeFrame | undefined {
  for (let i = scopes.length - 1; i >= 0; i--) {
    const frame = scopes[i];
    if (frame?.isFunctionScope) return frame;
  }
  return scopes[0];
}

function lookupBinding(scopes: readonly ScopeFrame[], name: string): Binding | undefined {
  for (let i = scopes.length - 1; i >= 0; i--) {
    const found = scopes[i]?.bindings.get(name);
    if (found !== undefined) return found;
  }
  return undefined;
}

function findOwningScope(scopes: readonly ScopeFrame[], name: string): ScopeFrame | undefined {
  for (let i = scopes.length - 1; i >= 0; i--) {
    const frame = scopes[i];
    if (frame?.bindings.has(name)) return frame;
  }
  return undefined;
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

function collectPatternNames(pattern: unknown, out: string[]): void {
  if (!isAstNode(pattern)) return;
  if (pattern.type === 'Identifier' && typeof pattern.name === 'string') {
    out.push(pattern.name);
    return;
  }
  if (pattern.type === 'AssignmentPattern') {
    collectPatternNames(pattern.left, out);
    return;
  }
  if (pattern.type === 'RestElement') {
    collectPatternNames(pattern.argument, out);
    return;
  }
  if (pattern.type === 'ArrayPattern' && Array.isArray(pattern.elements)) {
    for (const el of pattern.elements) {
      collectPatternNames(el, out);
    }
    return;
  }
  if (pattern.type === 'ObjectPattern' && Array.isArray(pattern.properties)) {
    for (const prop of pattern.properties) {
      if (!isAstNode(prop)) continue;
      if (prop.type === 'RestElement') {
        collectPatternNames(prop.argument, out);
      } else if (prop.type === 'Property') {
        collectPatternNames(prop.value, out);
      }
    }
  }
}

function bindRequirePattern(id: unknown, moduleName: string, scope: ScopeFrame): void {
  if (!isAstNode(id)) return;
  if (id.type === 'Identifier' && typeof id.name === 'string') {
    scope.bindings.set(id.name, { kind: 'namespace', module: moduleName });
    return;
  }
  if (id.type === 'ObjectPattern' && Array.isArray(id.properties)) {
    for (const prop of id.properties) {
      if (!isAstNode(prop)) continue;
      if (prop.type === 'RestElement') {
        const names: string[] = [];
        collectPatternNames(prop.argument, names);
        for (const n of names) scope.bindings.set(n, { kind: 'shadow' });
        continue;
      }
      if (prop.type !== 'Property') continue;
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
        scope.bindings.set(value.name, { kind: 'named', module: moduleName, exported });
      } else {
        const names: string[] = [];
        collectPatternNames(value, names);
        for (const n of names) scope.bindings.set(n, { kind: 'shadow' });
      }
    }
    return;
  }
  const names: string[] = [];
  collectPatternNames(id, names);
  for (const n of names) scope.bindings.set(n, { kind: 'shadow' });
}

function bindShadowPattern(id: unknown, scope: ScopeFrame): void {
  const names: string[] = [];
  collectPatternNames(id, names);
  for (const n of names) {
    scope.bindings.set(n, { kind: 'shadow' });
  }
}

function registerVariableDeclaration(
  decl: AstNode,
  lexicalScope: ScopeFrame,
  scopes: readonly ScopeFrame[],
): void {
  const kind = decl.kind;
  const target = kind === 'var' ? (targetVarScope(scopes) ?? lexicalScope) : lexicalScope;
  if (!Array.isArray(decl.declarations)) return;
  for (const item of decl.declarations) {
    if (!isAstNode(item) || item.type !== 'VariableDeclarator') continue;
    const mod = extractRequireModule(item.init);
    if (mod) {
      bindRequirePattern(item.id, mod, target);
    } else {
      bindShadowPattern(item.id, target);
    }
  }
}

function registerImportDeclaration(decl: AstNode, scope: ScopeFrame): void {
  if (!Array.isArray(decl.specifiers)) return;
  const source = staticStringValue(decl.source);
  const mod = source ? normalizeModuleName(source) : null;
  const isTracked = mod !== null && TRACKED_MODULES.has(mod);

  for (const spec of decl.specifiers) {
    if (!isAstNode(spec)) continue;
    const local = spec.local;
    if (!isAstNode(local) || local.type !== 'Identifier' || typeof local.name !== 'string') {
      continue;
    }
    if (!isTracked || mod === null) {
      scope.bindings.set(local.name, { kind: 'shadow' });
      continue;
    }
    if (spec.type === 'ImportDefaultSpecifier' || spec.type === 'ImportNamespaceSpecifier') {
      scope.bindings.set(local.name, { kind: 'namespace', module: mod });
    } else if (spec.type === 'ImportSpecifier') {
      const imported = spec.imported;
      const exported =
        isAstNode(imported) && imported.type === 'Identifier' && typeof imported.name === 'string'
          ? imported.name
          : staticStringValue(imported);
      if (exported) {
        scope.bindings.set(local.name, { kind: 'named', module: mod, exported });
      } else {
        scope.bindings.set(local.name, { kind: 'shadow' });
      }
    }
  }
}

/**
 * Pre-collect hoisted imports, direct declarations, function parameters, and
 * `var` bindings (placed into the enclosing function/program scope) before
 * analyzing nested function bodies.
 */
function precollectScopeBindings(
  scopeNode: AstNode,
  lexicalScope: ScopeFrame,
  scopes: readonly ScopeFrame[],
): void {
  if (
    scopeNode.type === 'FunctionDeclaration' ||
    scopeNode.type === 'FunctionExpression' ||
    scopeNode.type === 'ArrowFunctionExpression'
  ) {
    if (
      isAstNode(scopeNode.id) &&
      scopeNode.id.type === 'Identifier' &&
      typeof scopeNode.id.name === 'string'
    ) {
      lexicalScope.bindings.set(scopeNode.id.name, { kind: 'shadow' });
    }
    if (Array.isArray(scopeNode.params)) {
      for (const param of scopeNode.params) {
        bindShadowPattern(param, lexicalScope);
      }
    }
  } else if (scopeNode.type === 'CatchClause' && isAstNode(scopeNode.param)) {
    bindShadowPattern(scopeNode.param, lexicalScope);
  } else if (
    (scopeNode.type === 'ForStatement' ||
      scopeNode.type === 'ForInStatement' ||
      scopeNode.type === 'ForOfStatement') &&
    isAstNode(scopeNode.init ?? scopeNode.left)
  ) {
    const header = scopeNode.init ?? scopeNode.left;
    if (isAstNode(header) && header.type === 'VariableDeclaration') {
      registerVariableDeclaration(header, lexicalScope, scopes);
    }
  }

  const bodyList = Array.isArray(scopeNode.body) ? scopeNode.body : null;
  if (bodyList) {
    for (const stmt of bodyList) {
      if (!isAstNode(stmt)) continue;
      if (stmt.type === 'ImportDeclaration') {
        registerImportDeclaration(stmt, lexicalScope);
      } else if (stmt.type === 'VariableDeclaration') {
        registerVariableDeclaration(stmt, lexicalScope, scopes);
      } else if (stmt.type === 'FunctionDeclaration' || stmt.type === 'ClassDeclaration') {
        if (
          isAstNode(stmt.id) &&
          stmt.id.type === 'Identifier' &&
          typeof stmt.id.name === 'string'
        ) {
          lexicalScope.bindings.set(stmt.id.name, { kind: 'shadow' });
        }
      }
    }
  }

  // Hoist `var` declarations from nested blocks inside this function/program scope.
  if (lexicalScope.isFunctionScope) {
    const scanStack: AstNode[] = [];
    const direct = collectDirectChildNodes(scopeNode);
    for (const child of direct) {
      if (
        child.type !== 'FunctionDeclaration' &&
        child.type !== 'FunctionExpression' &&
        child.type !== 'ArrowFunctionExpression'
      ) {
        scanStack.push(child);
      }
    }
    const seen = new WeakSet<object>();
    while (scanStack.length > 0) {
      const node = scanStack.pop();
      if (!node || seen.has(node)) continue;
      seen.add(node);
      if (node.type === 'VariableDeclaration' && node.kind === 'var') {
        registerVariableDeclaration(node, lexicalScope, scopes);
      }
      if (
        node.type === 'FunctionDeclaration' ||
        node.type === 'FunctionExpression' ||
        node.type === 'ArrowFunctionExpression'
      ) {
        continue;
      }
      for (const child of collectDirectChildNodes(node)) {
        scanStack.push(child);
      }
    }
  }
}

const NON_CHILD_KEYS: ReadonlySet<string> = new Set([
  'type',
  'loc',
  'start',
  'end',
  'range',
  'raw',
  'name',
  'operator',
  'kind',
  'method',
  'shorthand',
  'computed',
  'static',
  'async',
  'generator',
  'optional',
  'prefix',
  'sourceType',
  'directive',
  'regex',
]);

function collectDirectChildNodes(node: AstNode): AstNode[] {
  const children: AstNode[] = [];
  for (const key in node) {
    if (NON_CHILD_KEYS.has(key)) continue;
    const value = node[key];
    if (isAstNode(value)) {
      children.push(value);
    } else if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        const item = value[i];
        if (isAstNode(item)) children.push(item);
      }
    }
  }
  return children;
}

/**
 * Walk a parsed acorn AST in source order with lexical binding scopes,
 * hoisting, shadowing, reassignment invalidation, and structural evidence.
 * Checks `deadlineMs` every 1,000 visited nodes and throws `DeadlineExceeded`
 * when the monotonic clock reaches the deadline.
 */
export function walkAst(
  program: unknown,
  relPath: string,
  deadlineMs: number,
  record: (match: CodeMatch) => void,
  sourceLines?: readonly string[],
  getLineText?: (lineNo: number) => string,
): void {
  if (!isAstNode(program)) return;

  type StackEntry =
    | { readonly kind: 'enter'; readonly node: AstNode; readonly branchDepth: number }
    | { readonly kind: 'exitScope' };

  const sensitiveLineCache = new Map<number, boolean>();
  const isLineSensitive = (lineNo: number): boolean => {
    if (!sourceLines && !getLineText) return false;
    const cached = sensitiveLineCache.get(lineNo);
    if (cached !== undefined) return cached;
    const lineText = getLineText ? getLineText(lineNo) : (sourceLines?.[lineNo - 1] ?? '');
    const sensitive = isCredentialAssignmentLine(lineText);
    sensitiveLineCache.set(lineNo, sensitive);
    return sensitive;
  };

  const scopes: ScopeFrame[] = [];
  const stack: StackEntry[] = [{ kind: 'enter', node: program, branchDepth: 0 }];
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

    const { node, branchDepth } = entry;
    if (visited.has(node)) continue;
    visited.add(node);
    nodesVisited++;

    const isFnScope = FUNCTION_SCOPE_TYPES.has(node.type);
    const isBlockScope = BLOCK_SCOPE_TYPES.has(node.type);
    if (isFnScope || isBlockScope) {
      const frame: ScopeFrame = { isFunctionScope: isFnScope, bindings: new Map() };
      scopes.push(frame);
      stack.push({ kind: 'exitScope' });
      precollectScopeBindings(node, frame, scopes);
    }

    const line = getLine(node);

    // Invalidate tracked module aliases on unconditional reassignment (`=`).
    if (
      node.type === 'AssignmentExpression' &&
      node.operator === '=' &&
      branchDepth === 0 &&
      isAstNode(node.left) &&
      node.left.type === 'Identifier' &&
      typeof node.left.name === 'string'
    ) {
      const owner = findOwningScope(scopes, node.left.name);
      if (owner) {
        const reassignedMod = extractRequireModule(node.right);
        owner.bindings.set(
          node.left.name,
          reassignedMod ? { kind: 'namespace', module: reassignedMod } : { kind: 'shadow' },
        );
      }
    }

    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      const callee = node.callee;
      const args = Array.isArray(node.arguments) ? node.arguments : [];
      const structural = isLineSensitive(line)
        ? '[redacted: sensitive line]'
        : sanitizeEvidence(formatStructuralNode(node));

      if (isAstNode(callee) && callee.type === 'Identifier' && typeof callee.name === 'string') {
        const name = callee.name;
        if (name === 'eval') {
          record({ code: 'EVAL', file: relPath, line, evidence: structural });
        } else if (name === 'Function') {
          record({ code: 'NEW_FUNCTION', file: relPath, line, evidence: structural });
        } else if (name === 'require' && args.length > 0 && staticStringValue(args[0]) === null) {
          record({
            code: 'DYNAMIC_REQUIRE',
            file: relPath,
            line,
            evidence: isLineSensitive(line) ? '[redacted: sensitive line]' : 'require(…)',
          });
        } else if (name === 'fetch' || name === 'WebSocket') {
          record({ code: 'NETWORK_REQUEST', file: relPath, line, evidence: structural });
        }

        const binding = lookupBinding(scopes, name);
        if (binding?.kind === 'named') {
          if (binding.module === 'child_process' && CHILD_PROCESS_METHODS.has(binding.exported)) {
            record({ code: 'CHILD_PROCESS', file: relPath, line, evidence: structural });
          } else if (
            (binding.module === 'fs' || binding.module === 'fs/promises') &&
            FS_WRITE_METHODS.has(binding.exported)
          ) {
            record({ code: 'FS_WRITE', file: relPath, line, evidence: structural });
          } else if (binding.module === 'crypto' && CRYPTO_DECRYPT_METHODS.has(binding.exported)) {
            record({
              code: 'CRYPTO_DECRYPT',
              file: relPath,
              line,
              evidence: '[redacted: sensitive line]',
            });
          } else if (
            (binding.module === 'http' || binding.module === 'https') &&
            HTTP_NETWORK_METHODS.has(binding.exported)
          ) {
            record({ code: 'NETWORK_REQUEST', file: relPath, line, evidence: structural });
          } else if (
            (binding.module === 'net' || binding.module === 'tls') &&
            SOCKET_CONNECT_METHODS.has(binding.exported)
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
        let mod: string | null | undefined;
        if (objName) {
          const binding = lookupBinding(scopes, objName);
          mod = binding?.kind === 'namespace' ? binding.module : undefined;
        } else {
          mod = extractRequireModule(obj);
        }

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
            record({
              code: 'BASE64_BLOB',
              file: relPath,
              line,
              evidence: isLineSensitive(line)
                ? '[redacted: sensitive line]'
                : 'Buffer.from("…", "…")',
            });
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
          evidence: isLineSensitive(line) ? '[redacted: sensitive line]' : 'import(…)',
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
          evidence: isLineSensitive(line) ? '[redacted: sensitive line]' : '"…"',
        });
      }
      if (isBase64Blob(value)) {
        record({
          code: 'BASE64_BLOB',
          file: relPath,
          line,
          evidence: isLineSensitive(line) ? '[redacted: sensitive line]' : '"[redacted]"',
        });
      }
    }

    const nextBranchDepth = BRANCH_NODE_TYPES.has(node.type) ? branchDepth + 1 : branchDepth;
    const children = collectDirectChildNodes(node);
    // Push children in reverse source order so the LIFO stack visits earlier nodes first.
    for (let i = children.length - 1; i >= 0; i--) {
      const child = children[i];
      if (child) {
        stack.push({ kind: 'enter', node: child, branchDepth: nextBranchDepth });
      }
    }
  }
}
