/**
 * Polyglot Python / Rust / TypeScript Symbolic Transpiler, Cross-Language Equivalence Prover,
 * and Repository Crux Scanner (`packages/crux-engine/src/polyglot-repo-scanner.mjs`).
 *
 * Zero external npm dependencies — deterministic lexers & recursive-descent AST compilers for:
 *   1. Python (`.py`): `def f(a: int, b: int) -> int:`, `if / elif / else:`, `and / or / not`,
 *      `True / False`, `min / max / abs`, conditional `a if c else b`, chained comparisons,
 *      and Euclidean floor division `a // b` -> `Math.floor(a / b)` (rejecting ambiguous Python
 *      float division `a / b` with `AMBIGUOUS_PYTHON_FLOAT_DIVISION`).
 *   2. Rust (`.rs`): `pub fn f(a: i64, b: i64) -> i64 { ... }`, `let` / `let mut` (with shadowing),
 *      statement & expression `if / else if / else`, explicit `return` + implicit tail return
 *      expressions, `.min(...)` / `.max(...)` / `.abs()` / `.clamp(...)`, and truncating integer
 *      division `a / b` -> `Math.trunc(a / b)`.
 *   3. Cross-Language Dual-SMT Equivalence (`proveCrossLanguageEquivalence`): Compiles Python,
 *      Rust, and/or TypeScript implementations into `Z3` + `cvc5` to either prove
 *      `PROVEN_POLYGLOT_EQUIVALENT_DUAL_SMT` or extract a minimal concrete divergence witness
 *      (such as negative-dividend `Python //` floor vs `Rust /` truncating division!).
 *   4. Polyglot Repository Crux Discovery (`scanPolyglotRepo`): Walks `.ts`, `.js`, `.py`, and `.rs`
 *      sources across microservice repositories and surfaces silent policy assumptions via
 *      `startCruxSession`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';
import { UnsupportedCandidateSyntaxError, parseCandidateFunction } from './candidate-compiler.mjs';
import { startCruxSession } from './law-crystallizer.mjs';
import {
  CRUX_SEVERITY,
  prepareCandidates,
  proveEquivalenceOrFindMinimalWitness,
} from './smt-crux-solver.mjs';
import { compileStructuredTsCandidate } from './structured-ts-compiler.mjs';
import { extractExportedFunctionsFromTs } from './ts-repo-scanner.mjs';

export const POLYGLOT_EQUIVALENT_VERDICT = 'PROVEN_POLYGLOT_EQUIVALENT_DUAL_SMT';
export const POLYGLOT_DIVERGENCE_VERDICT = 'POLYGLOT_DIVERGENCE_WITNESSED_DUAL_SMT';

const normalizeNegZero = (v) => (v === 0 ? 0 : v);

function toSnakeCase(str) {
  return String(str)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase();
}

function toCamelCase(str) {
  return String(str).replace(/_([a-z0-9])/g, (_, ch) => ch.toUpperCase());
}

// ============================================================================
// Shared Target TypeScript Emitter Helpers
// ============================================================================

/**
 * Emits a TypeScript expression compatible with BOTH `parseCandidateFunction` and
 * `compileStructuredTsCandidate`. Carefully avoids wrapping the top-level `lhs / rhs`
 * argument of `Math.floor(...)` / `Math.trunc(...)` in extra outer parentheses so both
 * compilers recognize the rounded-division AST idiom.
 */
function emitTsExpr(node, boolVars = new Set()) {
  switch (node.kind) {
    case 'Num':
      return node.value < 0n ? `(-${(-node.value).toString()})` : node.value.toString();
    case 'Bool':
      return node.value ? 'true' : 'false';
    case 'Str':
      return JSON.stringify(node.value);
    case 'Var':
      return node.name;
    case 'Unary': {
      const inner = emitTsOperand(node.arg, 70, boolVars);
      if (node.op === '-') return `-${inner}`;
      if (node.op === '!') return `!${inner}`;
      throw new UnsupportedCandidateSyntaxError(`Unsupported unary operator "${node.op}"`);
    }
    case 'Builtin': {
      const argsStr = node.args.map((a) => emitTsExpr(a, boolVars)).join(', ');
      return `${node.callee}(${argsStr})`;
    }
    case 'RoundedDiv': {
      // `Math.floor(lhs / rhs)` or `Math.trunc(lhs / rhs)` — NO outer parens around `/`!
      const lhsStr = emitDivLhs(node.left, boolVars);
      const rhsStr = emitDivRhs(node.right, boolVars);
      const fn = node.mode === 'floor' ? 'Math.floor' : node.mode === 'ceil' ? 'Math.ceil' : 'Math.trunc';
      return `${fn}(${lhsStr} / ${rhsStr})`;
    }
    case 'Binary': {
      const prec = node.op === '*' || node.op === '%' ? 60 : 50;
      const lhs = emitTsOperand(node.left, prec, boolVars);
      const rhs = emitTsOperand(node.right, prec + 1, boolVars);
      return `${lhs} ${node.op} ${rhs}`;
    }
    case 'Compare': {
      // Avoid `boolParam === true` / `boolParam === false` mismatch when VM passes 0/1 numbers
      if ((node.op === '===' || node.op === '!==') && isBoolTypedExpr(node.left, boolVars) && node.right.kind === 'Bool') {
        const wantTrue = (node.op === '===' && node.right.value) || (node.op === '!==' && !node.right.value);
        const inner = emitTsOperand(node.left, 70, boolVars);
        return wantTrue ? (node.left.kind === 'Var' ? `!!${inner}` : inner) : `!${inner}`;
      }
      if ((node.op === '===' || node.op === '!==') && node.left.kind === 'Bool' && isBoolTypedExpr(node.right, boolVars)) {
        const wantTrue = (node.op === '===' && node.left.value) || (node.op === '!==' && !node.left.value);
        const inner = emitTsOperand(node.right, 70, boolVars);
        return wantTrue ? (node.right.kind === 'Var' ? `!!${inner}` : inner) : `!${inner}`;
      }
      const lhs = emitTsOperand(node.left, 40, boolVars);
      const rhs = emitTsOperand(node.right, 41, boolVars);
      return `${lhs} ${node.op} ${rhs}`;
    }
    case 'Logical': {
      const prec = node.op === '&&' ? 30 : 20;
      const lhs = emitTsOperand(node.left, prec, boolVars);
      const rhs = emitTsOperand(node.right, prec + 1, boolVars);
      return `${lhs} ${node.op} ${rhs}`;
    }
    case 'Ternary': {
      const c = emitTsOperand(node.cond, 15, boolVars);
      const t = emitTsOperand(node.consequent, 10, boolVars);
      const f = emitTsOperand(node.alternate, 10, boolVars);
      return `${c} ? ${t} : ${f}`;
    }
    default:
      throw new UnsupportedCandidateSyntaxError(`Unsupported expression node "${node.kind}"`);
  }
}

function exprPrecedence(node) {
  switch (node.kind) {
    case 'Num':
      return node.value < 0n ? 70 : 100;
    case 'Bool':
    case 'Str':
    case 'Var':
    case 'Builtin':
    case 'RoundedDiv':
      return 100;
    case 'Unary':
      return 70;
    case 'Binary':
      return node.op === '*' || node.op === '%' ? 60 : 50;
    case 'Compare':
      return 40;
    case 'Logical':
      return node.op === '&&' ? 30 : 20;
    case 'Ternary':
      return 10;
    default:
      return 0;
  }
}

function emitTsOperand(node, minPrec, boolVars) {
  const s = emitTsExpr(node, boolVars);
  return exprPrecedence(node) < minPrec ? `(${s})` : s;
}

function emitDivLhs(node, boolVars) {
  const s = emitTsExpr(node, boolVars);
  // In JS `parseMul`, `l` before `/` can be primary, builtin, unary, or `*`/`%`,
  // while `+`, `-`, comparisons, logical, ternary, or negative literal need `(...)`.
  if (
    node.kind === 'Var' ||
    node.kind === 'Builtin' ||
    node.kind === 'RoundedDiv' ||
    (node.kind === 'Num' && node.value >= 0n)
  ) {
    return s;
  }
  return `(${s})`;
}

function emitDivRhs(node, boolVars) {
  const s = emitTsExpr(node, boolVars);
  // Right-hand side of `/` in `parseMul` calls `parseUnary()`, so ONLY primary/atomic nodes
  // can stay unparenthesized (`a / (b * c)` MUST have parens around `b * c`!).
  if (
    node.kind === 'Var' ||
    node.kind === 'Builtin' ||
    node.kind === 'RoundedDiv' ||
    (node.kind === 'Num' && node.value >= 0n)
  ) {
    return s;
  }
  return `(${s})`;
}

function isBoolTypedExpr(node, boolVars) {
  if (!node) return false;
  if (node.kind === 'Bool' || node.kind === 'Compare' || node.kind === 'Logical') return true;
  if (node.kind === 'Unary' && node.op === '!') return true;
  if (node.kind === 'Var') return boolVars.has(node.name);
  if (node.kind === 'Ternary') {
    return isBoolTypedExpr(node.consequent, boolVars) && isBoolTypedExpr(node.alternate, boolVars);
  }
  return false;
}

function emitTsStmts(stmts, indent, declaredInScope, boolVars) {
  const lines = [];
  for (const st of stmts) {
    if (st.kind === 'Pass') continue;
    if (st.kind === 'Let') {
      if (isBoolTypedExpr(st.expr, boolVars)) boolVars.add(st.name);
      if (declaredInScope.has(st.name)) {
        lines.push(`${indent}${st.name} = ${emitTsExpr(st.expr, boolVars)};`);
      } else {
        declaredInScope.add(st.name);
        lines.push(`${indent}let ${st.name} = ${emitTsExpr(st.expr, boolVars)};`);
      }
      continue;
    }
    if (st.kind === 'LetDeclOnly') {
      if (!declaredInScope.has(st.name)) {
        declaredInScope.add(st.name);
        if (st.tsType === 'boolean') boolVars.add(st.name);
        const initLit = st.tsType === 'boolean' ? 'false' : st.tsType === 'string' ? '""' : '0';
        lines.push(`${indent}let ${st.name} = ${initLit};`);
      }
      continue;
    }
    if (st.kind === 'Assign') {
      if (isBoolTypedExpr(st.expr, boolVars)) boolVars.add(st.name);
      if (declaredInScope.has(st.name)) {
        lines.push(`${indent}${st.name} = ${emitTsExpr(st.expr, boolVars)};`);
      } else {
        declaredInScope.add(st.name);
        lines.push(`${indent}let ${st.name} = ${emitTsExpr(st.expr, boolVars)};`);
      }
      continue;
    }
    if (st.kind === 'Return') {
      lines.push(`${indent}return ${emitTsExpr(st.expr, boolVars)};`);
      continue;
    }
    if (st.kind === 'If') {
      lines.push(...emitTsIfChain(st, indent, declaredInScope, boolVars, true));
      continue;
    }
    throw new UnsupportedCandidateSyntaxError(`Unsupported statement kind "${st.kind}"`);
  }
  return lines;
}

function emitTsIfChain(ifNode, indent, declaredInScope, boolVars, isFirst) {
  const lines = [];
  const prefix = isFirst ? `${indent}if` : ` else if`;
  const condStr = emitTsExpr(ifNode.cond, boolVars);
  const thenScope = new Set(declaredInScope);
  const thenLines = emitTsStmts(ifNode.thenBranch, `${indent}  `, thenScope, boolVars);

  lines.push(`${prefix} (${condStr}) {`);
  lines.push(...thenLines);

  if (ifNode.elseBranch && ifNode.elseBranch.length > 0) {
    if (ifNode.elseBranch.length === 1 && ifNode.elseBranch[0].kind === 'If') {
      const nested = emitTsIfChain(ifNode.elseBranch[0], indent, declaredInScope, boolVars, false);
      lines.push(`${indent}}${nested[0]}`);
      lines.push(...nested.slice(1));
      return lines;
    }
    const elseScope = new Set(declaredInScope);
    const elseLines = emitTsStmts(ifNode.elseBranch, `${indent}  `, elseScope, boolVars);
    lines.push(`${indent}} else {`);
    lines.push(...elseLines);
    lines.push(`${indent}}`);
  } else {
    lines.push(`${indent}}`);
  }
  return lines;
}

// ============================================================================
// 1. Deterministic Python -> Typed TypeScript Transpiler
// ============================================================================

const PY_KEYWORDS = new Set([
  'def',
  'return',
  'if',
  'elif',
  'else',
  'and',
  'or',
  'not',
  'True',
  'False',
  'None',
  'pass',
  'for',
  'while',
  'in',
  'is',
  'lambda',
  'try',
  'except',
  'raise',
  'with',
  'yield',
  'await',
  'async',
  'class',
]);

function mapPythonTypeToTs(rawPyType) {
  const t = String(rawPyType || '').trim();
  if (!t || t === 'int') return 'number';
  if (t === 'bool') return 'boolean';
  if (t === 'str') return 'string';
  if (t === 'float') {
    throw new UnsupportedCandidateSyntaxError(
      'Python "float" annotation is disallowed; represent currency/rates in exact integer minor units or basis points.',
      'UNSUPPORTED_PYTHON_FLOAT_TYPE',
    );
  }
  const litMatch = t.match(/^(?:typing\.)?Literal\s*\[([\s\S]+)\]$/);
  if (litMatch) {
    const parts = [];
    const re = /['"]([^'"]*)['"]/g;
    let m;
    while ((m = re.exec(litMatch[1])) !== null) {
      parts.push(JSON.stringify(m[1]));
    }
    if (parts.length > 0) return parts.join(' | ');
  }
  throw new UnsupportedCandidateSyntaxError(
    `Unsupported Python type annotation "${t}"`,
    'UNSUPPORTED_PYTHON_TYPE',
  );
}

function tokenizePython(pySource) {
  const normalized = String(pySource || '').replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  const tokens = [];
  const indentStack = [0];
  let parenDepth = 0;

  const threeOps = new Set(['//=']);
  const twoOps = new Set(['//', '==', '!=', '<=', '>=', '->', '+=', '-=', '*=', '/=', '**']);
  const onePunct = new Set(['(', ')', '[', ']', '{', '}', ',', ':', ';', '+', '-', '*', '/', '%', '<', '>', '=', '@', '.']);

  let lineIdx = 0;
  while (lineIdx < lines.length) {
    const line = lines[lineIdx];
    let col = 0;

    if (parenDepth === 0) {
      let indentCols = 0;
      while (col < line.length && (line[col] === ' ' || line[col] === '\t')) {
        indentCols += line[col] === '\t' ? 4 : 1;
        col++;
      }
      // Blank or comment-only line
      if (col >= line.length || line[col] === '#') {
        lineIdx++;
        continue;
      }

      const prevIndent = indentStack[indentStack.length - 1];
      if (indentCols > prevIndent) {
        indentStack.push(indentCols);
        tokens.push({ type: 'INDENT', value: '', line: lineIdx + 1 });
      } else if (indentCols < prevIndent) {
        while (indentStack.length > 1 && indentStack[indentStack.length - 1] > indentCols) {
          indentStack.pop();
          tokens.push({ type: 'DEDENT', value: '', line: lineIdx + 1 });
        }
        if (indentStack[indentStack.length - 1] !== indentCols) {
          throw new UnsupportedCandidateSyntaxError(
            `Inconsistent Python indentation on line ${lineIdx + 1}`,
            'UNSUPPORTED_PYTHON_SYNTAX',
          );
        }
      }
    }

    while (col < line.length) {
      const ch = line[col];
      if (ch === ' ' || ch === '\t') {
        col++;
        continue;
      }
      if (ch === '#') {
        break; // Rest of line is comment
      }
      // Triple-quoted strings (docstrings or multiline strings)
      const triple = line.slice(col, col + 3);
      if (triple === '"""' || triple === "'''") {
        col += 3;
        let strVal = '';
        let closed = false;
        while (lineIdx < lines.length) {
          const curLine = lines[lineIdx];
          const endIdx = curLine.indexOf(triple, col);
          if (endIdx !== -1) {
            strVal += curLine.slice(col, endIdx);
            col = endIdx + 3;
            closed = true;
            break;
          }
          strVal += curLine.slice(col) + '\n';
          lineIdx++;
          col = 0;
        }
        if (!closed) {
          throw new UnsupportedCandidateSyntaxError(
            'Unterminated Python triple-quoted string',
            'UNSUPPORTED_PYTHON_SYNTAX',
          );
        }
        tokens.push({ type: 'str', value: strVal, line: lineIdx + 1 });
        continue;
      }
      if (ch === '"' || ch === "'") {
        const quote = ch;
        col++;
        let s = '';
        while (col < line.length && line[col] !== quote) {
          if (line[col] === '\\' && col + 1 < line.length) {
            col++;
            s += line[col++];
          } else {
            s += line[col++];
          }
        }
        if (line[col] !== quote) {
          throw new UnsupportedCandidateSyntaxError(
            `Unterminated Python string literal on line ${lineIdx + 1}`,
            'UNSUPPORTED_PYTHON_SYNTAX',
          );
        }
        col++;
        tokens.push({ type: 'str', value: s, line: lineIdx + 1 });
        continue;
      }

      const tri = line.slice(col, col + 3);
      if (threeOps.has(tri)) {
        tokens.push({ type: 'op', value: tri, line: lineIdx + 1 });
        col += 3;
        continue;
      }
      const bi = line.slice(col, col + 2);
      if (twoOps.has(bi)) {
        tokens.push({ type: 'op', value: bi, line: lineIdx + 1 });
        col += 2;
        continue;
      }

      if (ch >= '0' && ch <= '9') {
        let raw = '';
        while (col < line.length && ((line[col] >= '0' && line[col] <= '9') || line[col] === '_')) {
          if (line[col] !== '_') raw += line[col];
          col++;
        }
        if (line[col] === '.') {
          throw new UnsupportedCandidateSyntaxError(
            `Python floating-point literal near line ${lineIdx + 1} is disallowed; use integer minor units / basis points.`,
            'NON_INTEGER_FLOAT_LITERAL',
          );
        }
        tokens.push({ type: 'num', value: BigInt(raw), line: lineIdx + 1 });
        continue;
      }

      if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_') {
        let id = '';
        while (
          col < line.length &&
          ((line[col] >= 'a' && line[col] <= 'z') ||
            (line[col] >= 'A' && line[col] <= 'Z') ||
            (line[col] >= '0' && line[col] <= '9') ||
            line[col] === '_')
        ) {
          id += line[col++];
        }
        tokens.push({
          type: PY_KEYWORDS.has(id) ? 'kw' : 'id',
          value: id,
          line: lineIdx + 1,
        });
        continue;
      }

      if (onePunct.has(ch)) {
        if (ch === '(' || ch === '[' || ch === '{') parenDepth++;
        else if (ch === ')' || ch === ']' || ch === '}') parenDepth = Math.max(0, parenDepth - 1);
        tokens.push({ type: 'punct', value: ch, line: lineIdx + 1 });
        col++;
        continue;
      }

      throw new UnsupportedCandidateSyntaxError(
        `Unexpected character "${ch}" in Python source on line ${lineIdx + 1}`,
        'UNSUPPORTED_PYTHON_SYNTAX',
      );
    }

    if (parenDepth === 0 && tokens.length > 0 && tokens[tokens.length - 1].type !== 'NEWLINE') {
      tokens.push({ type: 'NEWLINE', value: '\n', line: lineIdx + 1 });
    }
    lineIdx++;
  }

  if (tokens.length > 0 && tokens[tokens.length - 1].type !== 'NEWLINE') {
    tokens.push({ type: 'NEWLINE', value: '\n', line: lines.length });
  }
  while (indentStack.length > 1) {
    indentStack.pop();
    tokens.push({ type: 'DEDENT', value: '', line: lines.length });
  }
  tokens.push({ type: 'EOF', value: '', line: lines.length });
  return tokens;
}

/**
 * Deterministically translates a loop-free Python scalar/typed function into typed TypeScript
 * compatible with `parseCandidateFunction` and `compileStructuredTsCandidate`.
 *
 * - `a // b` -> `Math.floor(a / b)` (Euclidean negative-infinity floor)
 * - `a / b`  -> rejected fail-closed with `AMBIGUOUS_PYTHON_FLOAT_DIVISION`
 */
export function transpilePythonFunctionToTs(pySource) {
  const tokens = tokenizePython(pySource);
  let pos = 0;

  const peek = () => tokens[pos];
  const next = () => tokens[pos++];
  const skipNewlines = () => {
    while (peek().type === 'NEWLINE') pos++;
  };
  const matchVal = (v) => {
    if (peek().value === v) {
      pos++;
      return true;
    }
    return false;
  };
  const expectVal = (v) => {
    const t = next();
    if (t.value !== v) {
      throw new UnsupportedCandidateSyntaxError(
        `Expected "${v}" in Python function, got "${t.value || t.type}" on line ${t.line}`,
        'UNSUPPORTED_PYTHON_SYNTAX',
      );
    }
    return t;
  };

  skipNewlines();
  // Skip optional `@decorator` lines before `def`
  while (peek().value === '@') {
    while (peek().type !== 'NEWLINE' && peek().type !== 'EOF') next();
    skipNewlines();
  }

  if (peek().value !== 'def') {
    throw new UnsupportedCandidateSyntaxError(
      `Expected Python "def" function header, found "${peek().value || peek().type}"`,
      'UNSUPPORTED_PYTHON_SYNTAX',
    );
  }
  next(); // consume `def`
  const nameTok = next();
  if (nameTok.type !== 'id') {
    throw new UnsupportedCandidateSyntaxError('Python function requires a valid identifier name.');
  }
  const fnName = nameTok.value;
  expectVal('(');

  const params = [];
  if (!matchVal(')')) {
    do {
      if (peek().value === ')') break;
      const pTok = next();
      if (pTok.type !== 'id') {
        throw new UnsupportedCandidateSyntaxError(`Invalid Python parameter "${pTok.value}"`);
      }
      let tsType = 'number';
      if (matchVal(':')) {
        tsType = mapPythonTypeToTs(readPythonTypeExpr());
      }
      params.push({ name: pTok.value, tsType });
    } while (matchVal(','));
    expectVal(')');
  }

  let explicitReturnTsType = null;
  if (matchVal('->')) {
    explicitReturnTsType = mapPythonTypeToTs(readPythonTypeExpr());
  }
  expectVal(':');

  function readPythonTypeExpr() {
    let out = '';
    let bracketDepth = 0;
    while (peek().type !== 'EOF') {
      const t = peek();
      if (bracketDepth === 0 && (t.value === ',' || t.value === ')' || t.value === ':' || t.value === '=')) {
        break;
      }
      if (t.value === '[') bracketDepth++;
      else if (t.value === ']') bracketDepth = Math.max(0, bracketDepth - 1);
      next();
      out += t.type === 'str' ? JSON.stringify(t.value) : t.value;
    }
    return out.trim();
  }

  function parseSuite() {
    if (peek().type === 'NEWLINE') {
      next();
      const ind = next();
      if (ind.type !== 'INDENT') {
        throw new UnsupportedCandidateSyntaxError(
          `Expected indented suite in Python function "${fnName}" on line ${ind.line}`,
          'UNSUPPORTED_PYTHON_SYNTAX',
        );
      }
      const stmts = [];
      skipNewlines();
      while (peek().type !== 'DEDENT' && peek().type !== 'EOF') {
        const st = parsePyStmt();
        if (st) stmts.push(st);
        skipNewlines();
      }
      if (peek().type === 'DEDENT') next();
      return stmts;
    }
    // Single-line suite after `:`, e.g. `if x < 0: return 0`
    const st = parsePySimpleStmt();
    if (peek().type === 'NEWLINE') next();
    return st ? [st] : [];
  }

  function parsePyStmt() {
    const t = peek();
    if (t.value === 'for' || t.value === 'while') {
      throw new UnsupportedCandidateSyntaxError(
        `Python "${t.value}" loop on line ${t.line} is unsupported; loop-free symbolic functions required.`,
        'UNSUPPORTED_LOOP_CONSTRUCT',
      );
    }
    if (t.value === 'if') {
      return parsePyIfChain();
    }
    const st = parsePySimpleStmt();
    if (peek().type === 'NEWLINE') next();
    return st;
  }

  function parsePyIfChain() {
    next(); // consume `if` or `elif`
    const cond = parsePyExpr();
    expectVal(':');
    const thenBranch = parseSuite();
    skipNewlines();

    let elseBranch = [];
    if (peek().value === 'elif') {
      elseBranch = [parsePyIfChain()];
    } else if (matchVal('else')) {
      expectVal(':');
      elseBranch = parseSuite();
    }
    return { kind: 'If', cond, thenBranch, elseBranch };
  }

  function parsePySimpleStmt() {
    const t = peek();
    // Ignore standalone string docstring statements (`"""..."""`)
    if (t.type === 'str' && (tokens[pos + 1]?.type === 'NEWLINE' || tokens[pos + 1]?.value === ';')) {
      next();
      matchVal(';');
      return { kind: 'Pass' };
    }
    if (t.value === 'pass') {
      next();
      matchVal(';');
      return { kind: 'Pass' };
    }
    if (t.value === 'return') {
      next();
      const expr = parsePyExpr();
      matchVal(';');
      return { kind: 'Return', expr };
    }
    if (t.type === 'id') {
      const idName = next().value;
      if (matchVal(':')) {
        mapPythonTypeToTs(readPythonTypeExpr());
        expectVal('=');
        const expr = parsePyExpr();
        matchVal(';');
        return { kind: 'Assign', name: idName, expr };
      }
      if (matchVal('=')) {
        const expr = parsePyExpr();
        matchVal(';');
        return { kind: 'Assign', name: idName, expr };
      }
      if (peek().value === '/=') {
        throw new UnsupportedCandidateSyntaxError(
          `Ambiguous Python "/=" float division (AMBIGUOUS_PYTHON_FLOAT_DIVISION) on line ${peek().line}; use "//=" floor division.`,
          'AMBIGUOUS_PYTHON_FLOAT_DIVISION',
        );
      }
      if (['+=', '-=', '*=', '//='].includes(peek().value)) {
        const augOp = next().value;
        const rhs = parsePyExpr();
        matchVal(';');
        const lhsVar = { kind: 'Var', name: idName };
        const combined =
          augOp === '//='
            ? { kind: 'RoundedDiv', mode: 'floor', left: lhsVar, right: rhs }
            : { kind: 'Binary', op: augOp[0], left: lhsVar, right: rhs };
        return { kind: 'Assign', name: idName, expr: combined };
      }
      throw new UnsupportedCandidateSyntaxError(
        `Unsupported Python statement starting with "${idName}" on line ${t.line}`,
        'UNSUPPORTED_PYTHON_SYNTAX',
      );
    }
    throw new UnsupportedCandidateSyntaxError(
      `Unsupported Python syntax "${t.value || t.type}" on line ${t.line}`,
      'UNSUPPORTED_PYTHON_SYNTAX',
    );
  }

  function parsePyExpr() {
    const body = parsePyOr();
    if (matchVal('if')) {
      const cond = parsePyOr();
      expectVal('else');
      const alternate = parsePyExpr();
      return { kind: 'Ternary', cond, consequent: body, alternate };
    }
    return body;
  }

  function parsePyOr() {
    let left = parsePyAnd();
    while (matchVal('or')) {
      left = { kind: 'Logical', op: '||', left, right: parsePyAnd() };
    }
    return left;
  }

  function parsePyAnd() {
    let left = parsePyNot();
    while (matchVal('and')) {
      left = { kind: 'Logical', op: '&&', left, right: parsePyNot() };
    }
    return left;
  }

  function parsePyNot() {
    if (matchVal('not')) {
      return { kind: 'Unary', op: '!', arg: parsePyNot() };
    }
    return parsePyComparison();
  }

  function parsePyComparison() {
    const first = parsePyAdd();
    const cmpOps = new Set(['==', '!=', '<', '<=', '>', '>=']);
    if (!cmpOps.has(peek().value)) return first;

    const operands = [first];
    const ops = [];
    while (cmpOps.has(peek().value)) {
      const rawOp = next().value;
      ops.push(rawOp === '==' ? '===' : rawOp === '!=' ? '!==' : rawOp);
      operands.push(parsePyAdd());
    }

    let acc = { kind: 'Compare', op: ops[0], left: operands[0], right: operands[1] };
    for (let i = 1; i < ops.length; i++) {
      const nextCmp = { kind: 'Compare', op: ops[i], left: operands[i], right: operands[i + 1] };
      acc = { kind: 'Logical', op: '&&', left: acc, right: nextCmp };
    }
    return acc;
  }

  function parsePyAdd() {
    let left = parsePyMul();
    while (peek().value === '+' || peek().value === '-') {
      const op = next().value;
      left = { kind: 'Binary', op, left, right: parsePyMul() };
    }
    return left;
  }

  function parsePyMul() {
    let left = parsePyUnary();
    while (['*', '//', '/', '%', '**'].includes(peek().value)) {
      const opTok = next();
      if (opTok.value === '/') {
        throw new UnsupportedCandidateSyntaxError(
          `Ambiguous Python "/" float division (AMBIGUOUS_PYTHON_FLOAT_DIVISION) on line ${opTok.line}; use "//" integer floor division.`,
          'AMBIGUOUS_PYTHON_FLOAT_DIVISION',
        );
      }
      if (opTok.value === '**') {
        throw new UnsupportedCandidateSyntaxError(
          `Python "**" exponentiation on line ${opTok.line} is unsupported in linear/polynomial SMT verification.`,
          'UNSUPPORTED_PYTHON_SYNTAX',
        );
      }
      const right = parsePyUnary();
      if (opTok.value === '//') {
        left = { kind: 'RoundedDiv', mode: 'floor', left, right };
      } else {
        left = { kind: 'Binary', op: opTok.value, left, right };
      }
    }
    return left;
  }

  function parsePyUnary() {
    if (matchVal('-')) return { kind: 'Unary', op: '-', arg: parsePyUnary() };
    if (matchVal('+')) return parsePyUnary();
    return parsePyPrimary();
  }

  function parsePyPrimary() {
    const t = peek();
    if (matchVal('(')) {
      const inner = parsePyExpr();
      expectVal(')');
      return inner;
    }
    if (t.type === 'num') {
      next();
      return { kind: 'Num', value: t.value };
    }
    if (t.type === 'str') {
      next();
      return { kind: 'Str', value: t.value };
    }
    if (t.value === 'True' || t.value === 'False') {
      next();
      return { kind: 'Bool', value: t.value === 'True' };
    }
    if (t.type === 'id') {
      const id = next().value;
      if (matchVal('(')) {
        const args = [];
        if (!matchVal(')')) {
          do {
            if (peek().value === ')') break;
            args.push(parsePyExpr());
          } while (matchVal(','));
          expectVal(')');
        }
        if (id === 'min' && args.length >= 2) {
          return { kind: 'Builtin', callee: 'Math.min', args };
        }
        if (id === 'max' && args.length >= 2) {
          return { kind: 'Builtin', callee: 'Math.max', args };
        }
        if (id === 'abs' && args.length === 1) {
          return { kind: 'Builtin', callee: 'Math.abs', args };
        }
        throw new UnsupportedCandidateSyntaxError(
          `Unsupported Python call "${id}(...)" on line ${t.line}`,
          'UNINLINED_HELPER_CALL',
        );
      }
      return { kind: 'Var', name: id };
    }
    throw new UnsupportedCandidateSyntaxError(
      `Unexpected Python token "${t.value || t.type}" on line ${t.line}`,
      'UNSUPPORTED_PYTHON_SYNTAX',
    );
  }

  const bodyStmts = parseSuite();

  // Hoist Python variables first assigned inside `if`/`elif`/`else` branches so JS block scoping
  // never hides a variable referenced after the conditional.
  const paramSet = new Set(params.map((p) => p.name));
  const boolVars = new Set(params.filter((p) => p.tsType === 'boolean').map((p) => p.name));
  const topLevelDeclared = new Set(paramSet);
  for (const st of bodyStmts) {
    if (st.kind === 'Assign') {
      topLevelDeclared.add(st.name);
      if (isBoolTypedExpr(st.expr, boolVars)) boolVars.add(st.name);
    }
  }

  const hoistedMap = new Map();
  function scanBranchAssignments(stmts) {
    for (const st of stmts) {
      if (st.kind === 'Assign' && !topLevelDeclared.has(st.name) && !hoistedMap.has(st.name)) {
        const tsType = isBoolTypedExpr(st.expr, boolVars)
          ? 'boolean'
          : st.expr.kind === 'Str'
            ? 'string'
            : 'number';
        hoistedMap.set(st.name, tsType);
      } else if (st.kind === 'If') {
        scanBranchAssignments(st.thenBranch);
        scanBranchAssignments(st.elseBranch);
      }
    }
  }
  for (const st of bodyStmts) {
    if (st.kind === 'If') {
      scanBranchAssignments(st.thenBranch);
      scanBranchAssignments(st.elseBranch);
    }
  }

  const hoistDecls = [...hoistedMap.entries()].map(([name, tsType]) => ({
    kind: 'LetDeclOnly',
    name,
    tsType,
  }));
  const allStmts = [...hoistDecls, ...bodyStmts];

  const returnTsType = explicitReturnTsType || inferReturnTsType(allStmts, boolVars);
  const paramHeader = params.map((p) => `${p.name}: ${p.tsType}`).join(', ');
  const bodyLines = emitTsStmts(allStmts, '  ', new Set(paramSet), boolVars);

  const tsOut = [
    `export function ${fnName}(${paramHeader}): ${returnTsType} {`,
    ...bodyLines,
    `}`,
  ].join('\n');

  // Self-check compatibility with structured TS compiler (and scalar candidate compiler when scalar)
  compileStructuredTsCandidate(tsOut);
  if (
    (returnTsType === 'number' || returnTsType === 'boolean') &&
    params.every((p) => p.tsType === 'number' || p.tsType === 'boolean')
  ) {
    parseCandidateFunction(tsOut);
  }

  return tsOut;
}

function inferReturnTsType(stmts, boolVars) {
  for (const st of stmts) {
    if (st.kind === 'Return') {
      if (isBoolTypedExpr(st.expr, boolVars)) return 'boolean';
      if (st.expr.kind === 'Str') return 'string';
      return 'number';
    }
    if (st.kind === 'If') {
      const fromThen = inferReturnTsType(st.thenBranch, boolVars);
      if (fromThen) return fromThen;
      const fromElse = inferReturnTsType(st.elseBranch, boolVars);
      if (fromElse) return fromElse;
    }
  }
  return 'number';
}

// ============================================================================
// 2. Deterministic Rust -> Typed TypeScript Transpiler
// ============================================================================

const RS_KEYWORDS = new Set([
  'pub',
  'fn',
  'const',
  'let',
  'mut',
  'if',
  'else',
  'return',
  'true',
  'false',
  'as',
  'for',
  'while',
  'loop',
  'match',
]);

const RS_INT_TYPES = new Set([
  'i8',
  'i16',
  'i32',
  'i64',
  'i128',
  'isize',
  'u8',
  'u16',
  'u32',
  'u64',
  'u128',
  'usize',
]);

function mapRustTypeToTs(rawRsType) {
  const t = String(rawRsType || '').trim();
  if (!t || RS_INT_TYPES.has(t)) return 'number';
  if (t === 'bool') return 'boolean';
  if (t === 'String' || t === '&str' || /^&'[A-Za-z0-9_]+\s+str$/.test(t)) return 'string';
  if (t === 'f32' || t === 'f64') {
    throw new UnsupportedCandidateSyntaxError(
      `Rust floating-point type "${t}" is disallowed; represent currency/rates in exact integer minor units / basis points.`,
      'UNSUPPORTED_RUST_FLOAT_TYPE',
    );
  }
  throw new UnsupportedCandidateSyntaxError(
    `Unsupported Rust type "${t}"`,
    'UNSUPPORTED_RUST_TYPE',
  );
}

function tokenizeRust(rsSource) {
  const src = String(rsSource || '');
  const tokens = [];
  let i = 0;
  const n = src.length;

  const twoOps = new Set(['->', '::', '<=', '>=', '==', '!=', '&&', '||', '+=', '-=', '*=', '/=', '%=']);
  const onePunct = new Set(['(', ')', '{', '}', '[', ']', ',', ';', ':', '.', '+', '-', '*', '/', '%', '<', '>', '!', '=', '&']);

  while (i < n) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }
    // Line comments
    if (ch === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    // Nested block comments `/* ... */`
    if (ch === '/' && src[i + 1] === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (src[i] === '/' && src[i + 1] === '*') {
          depth++;
          i += 2;
        } else if (src[i] === '*' && src[i + 1] === '/') {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      continue;
    }
    // Skip Rust attributes `#[inline]`, `#[allow(...)]`
    if (ch === '#' && (src[i + 1] === '[' || (src[i + 1] === '!' && src[i + 2] === '['))) {
      i += src[i + 1] === '!' ? 3 : 2;
      let bDepth = 1;
      while (i < n && bDepth > 0) {
        if (src[i] === '[') bDepth++;
        else if (src[i] === ']') bDepth--;
        i++;
      }
      continue;
    }
    // String literal
    if (ch === '"') {
      i++;
      let s = '';
      while (i < n && src[i] !== '"') {
        if (src[i] === '\\' && i + 1 < n) {
          i++;
          s += src[i++];
        } else {
          s += src[i++];
        }
      }
      i++;
      tokens.push({ type: 'str', value: s, pos: i });
      continue;
    }

    const bi = src.slice(i, i + 2);
    if (twoOps.has(bi)) {
      tokens.push({ type: 'op', value: bi, pos: i });
      i += 2;
      continue;
    }

    if (ch >= '0' && ch <= '9') {
      let raw = '';
      while (i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] === '_')) {
        if (src[i] !== '_') raw += src[i];
        i++;
      }
      // Disallow `1.5` float literals, while allowing method calls on literals like `10.max(0)`!
      if (src[i] === '.' && src[i + 1] >= '0' && src[i + 1] <= '9') {
        throw new UnsupportedCandidateSyntaxError(
          `Rust floating-point literal near offset ${i} is disallowed; use exact integer units.`,
          'NON_INTEGER_FLOAT_LITERAL',
        );
      }
      // Optional integer/float suffix (`10_000_i64`, `0u64`, `1f64`)
      if ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z')) {
        let suffix = '';
        while (
          i < n &&
          ((src[i] >= 'a' && src[i] <= 'z') ||
            (src[i] >= 'A' && src[i] <= 'Z') ||
            (src[i] >= '0' && src[i] <= '9') ||
            src[i] === '_')
        ) {
          if (src[i] !== '_') suffix += src[i];
          i++;
        }
        if (suffix === 'f32' || suffix === 'f64') {
          throw new UnsupportedCandidateSyntaxError(
            `Rust float literal suffix "${suffix}" is disallowed.`,
            'NON_INTEGER_FLOAT_LITERAL',
          );
        }
        if (!RS_INT_TYPES.has(suffix)) {
          throw new UnsupportedCandidateSyntaxError(
            `Unknown numeric suffix "${suffix}" in Rust literal`,
            'UNSUPPORTED_RUST_SYNTAX',
          );
        }
      }
      tokens.push({ type: 'num', value: BigInt(raw), pos: i });
      continue;
    }

    // Lifetime token `'static` inside `&'static str`
    if (ch === "'" && ((src[i + 1] >= 'a' && src[i + 1] <= 'z') || src[i + 1] === '_')) {
      let lt = "'";
      i++;
      while (
        i < n &&
        ((src[i] >= 'a' && src[i] <= 'z') ||
          (src[i] >= 'A' && src[i] <= 'Z') ||
          (src[i] >= '0' && src[i] <= '9') ||
          src[i] === '_')
      ) {
        lt += src[i++];
      }
      tokens.push({ type: 'lifetime', value: lt, pos: i });
      continue;
    }

    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_') {
      const start = i;
      let id = '';
      while (
        i < n &&
        ((src[i] >= 'a' && src[i] <= 'z') ||
          (src[i] >= 'A' && src[i] <= 'Z') ||
          (src[i] >= '0' && src[i] <= '9') ||
          src[i] === '_')
      ) {
        id += src[i++];
      }
      tokens.push({ type: RS_KEYWORDS.has(id) ? 'kw' : 'id', value: id, pos: start });
      continue;
    }

    if (onePunct.has(ch)) {
      tokens.push({ type: 'punct', value: ch, pos: i });
      i++;
      continue;
    }

    throw new UnsupportedCandidateSyntaxError(
      `Unexpected character "${ch}" in Rust source at offset ${i}`,
      'UNSUPPORTED_RUST_SYNTAX',
    );
  }

  tokens.push({ type: 'EOF', value: '', pos: n });
  return tokens;
}

/**
 * Deterministically translates a loop-free Rust scalar function into typed TypeScript
 * compatible with `parseCandidateFunction` and `compileStructuredTsCandidate`.
 *
 * - `a / b` -> `Math.trunc(a / b)` (Rust signed truncating integer division toward zero!)
 * - Supports `pub fn`, `let` / `let mut` (with shadowing), statement & expression
 *   `if / else if / else`, explicit `return ...;`, implicit tail return expressions,
 *   and `.min(...)` / `.max(...)` / `.abs()` / `.clamp(...)`.
 */
export function transpileRustFunctionToTs(rsSource) {
  const tokens = tokenizeRust(rsSource);
  let pos = 0;

  const peek = () => tokens[pos];
  const next = () => tokens[pos++];
  const matchVal = (v) => {
    if (peek().value === v) {
      pos++;
      return true;
    }
    return false;
  };
  const expectVal = (v) => {
    const t = next();
    if (t.value !== v) {
      throw new UnsupportedCandidateSyntaxError(
        `Expected "${v}" in Rust function, got "${t.value || t.type}" at offset ${t.pos}`,
        'UNSUPPORTED_RUST_SYNTAX',
      );
    }
    return t;
  };

  // Optional `pub` / `pub(crate)` / `const`
  if (matchVal('pub')) {
    if (matchVal('(')) {
      while (peek().type !== 'EOF' && peek().value !== ')') next();
      expectVal(')');
    }
  }
  matchVal('const');
  expectVal('fn');

  const nameTok = next();
  if (nameTok.type !== 'id') {
    throw new UnsupportedCandidateSyntaxError('Rust function requires an identifier name.');
  }
  const fnName = nameTok.value;
  expectVal('(');

  const params = [];
  if (!matchVal(')')) {
    do {
      if (peek().value === ')') break;
      matchVal('mut');
      const pTok = next();
      if (pTok.type !== 'id') {
        throw new UnsupportedCandidateSyntaxError(`Invalid Rust parameter "${pTok.value}"`);
      }
      expectVal(':');
      const tsType = mapRustTypeToTs(readRustType());
      params.push({ name: pTok.value, tsType });
    } while (matchVal(','));
    expectVal(')');
  }

  let returnTsType = 'number';
  if (matchVal('->')) {
    returnTsType = mapRustTypeToTs(readRustType());
  }

  function readRustType() {
    let parts = [];
    if (matchVal('&')) {
      let ref = '&';
      if (peek().type === 'lifetime') {
        ref += `${next().value} `;
      }
      parts.push(ref + next().value);
      return parts.join('');
    }
    const base = next();
    return base.value;
  }

  /**
   * Parses a `{ ... }` Rust block into `{ stmts, tailExpr }`.
   */
  function parseRustRawBlock() {
    expectVal('{');
    const items = [];
    let tailExpr = null;

    while (peek().type !== 'EOF' && peek().value !== '}') {
      if (matchVal(';')) continue;
      const t = peek();

      if (t.value === 'for' || t.value === 'while' || t.value === 'loop') {
        throw new UnsupportedCandidateSyntaxError(
          `Rust "${t.value}" loop at offset ${t.pos} is unsupported; loop-free functions required.`,
          'UNSUPPORTED_LOOP_CONSTRUCT',
        );
      }
      if (t.value === 'match') {
        throw new UnsupportedCandidateSyntaxError(
          `Rust "match" at offset ${t.pos} is unsupported; use if / else if / else.`,
          'UNSUPPORTED_RUST_SYNTAX',
        );
      }

      if (t.value === 'let') {
        next();
        matchVal('mut');
        const idTok = next();
        let declTsType = 'number';
        if (matchVal(':')) {
          declTsType = mapRustTypeToTs(readRustType());
        }
        if (matchVal('=')) {
          const rhs = parseRustExpr();
          expectVal(';');
          items.push({ kind: 'Let', name: idTok.value, expr: rhs });
        } else {
          expectVal(';');
          items.push({ kind: 'LetDeclOnly', name: idTok.value, tsType: declTsType });
        }
        continue;
      }

      if (t.value === 'return') {
        next();
        const expr = parseRustExpr();
        matchVal(';');
        items.push({ kind: 'Return', expr });
        continue;
      }

      if (t.value === 'if') {
        const rawIf = parseRustRawIf();
        const hadTrailingSemi = matchVal(';');
        if (!hadTrailingSemi && peek().value === '}') {
          tailExpr = rawIf;
        } else {
          items.push(lowerRustRawIfToStmt(rawIf, false));
        }
        continue;
      }

      // Assignment `ident = ...;` or `ident += ...;` or expression / tail expression
      if (
        t.type === 'id' &&
        ['=', '+=', '-=', '*=', '/=', '%='].includes(tokens[pos + 1]?.value)
      ) {
        const idName = next().value;
        const op = next().value;
        const rhs = parseRustExpr();
        expectVal(';');
        if (op === '=') {
          items.push({ kind: 'Assign', name: idName, expr: rhs });
        } else if (op === '/=') {
          items.push({
            kind: 'Assign',
            name: idName,
            expr: { kind: 'RoundedDiv', mode: 'trunc', left: { kind: 'Var', name: idName }, right: rhs },
          });
        } else {
          items.push({
            kind: 'Assign',
            name: idName,
            expr: { kind: 'Binary', op: op[0], left: { kind: 'Var', name: idName }, right: rhs },
          });
        }
        continue;
      }

      const expr = parseRustExpr();
      if (matchVal(';')) {
        // Pure expression statement discarded unless it's a nested block/if
        continue;
      }
      if (peek().value === '}') {
        tailExpr = expr;
        break;
      }
      throw new UnsupportedCandidateSyntaxError(
        `Expected ";" or "}" after Rust expression near "${peek().value}" at offset ${peek().pos}`,
        'UNSUPPORTED_RUST_SYNTAX',
      );
    }

    expectVal('}');
    return { items, tailExpr };
  }

  function parseRustRawIf() {
    expectVal('if');
    const cond = parseRustExpr();
    const thenBlock = parseRustRawBlock();
    let elseNode = null;
    if (matchVal('else')) {
      if (peek().value === 'if') {
        elseNode = { kind: 'ElseIf', ifNode: parseRustRawIf() };
      } else {
        elseNode = { kind: 'ElseBlock', block: parseRustRawBlock() };
      }
    }
    return { kind: 'RawIf', cond, thenBlock, elseNode };
  }

  function lowerRustRawBlockToStmts(rawBlock, isTailReturn) {
    const out = [...rawBlock.items];
    if (rawBlock.tailExpr) {
      if (rawBlock.tailExpr.kind === 'RawIf') {
        out.push(lowerRustRawIfToStmt(rawBlock.tailExpr, isTailReturn));
      } else if (rawBlock.tailExpr.kind === 'BlockExpr') {
        out.push(...lowerRustRawBlockToStmts(rawBlock.tailExpr.block, isTailReturn));
      } else if (isTailReturn) {
        out.push({ kind: 'Return', expr: rawBlock.tailExpr });
      }
    }
    return out;
  }

  function lowerRustRawIfToStmt(rawIf, isTailReturn) {
    const thenBranch = lowerRustRawBlockToStmts(rawIf.thenBlock, isTailReturn);
    let elseBranch = [];
    if (rawIf.elseNode) {
      if (rawIf.elseNode.kind === 'ElseIf') {
        elseBranch = [lowerRustRawIfToStmt(rawIf.elseNode.ifNode, isTailReturn)];
      } else {
        elseBranch = lowerRustRawBlockToStmts(rawIf.elseNode.block, isTailReturn);
      }
    }
    return { kind: 'If', cond: rawIf.cond, thenBranch, elseBranch };
  }

  function inlineRawBlockToExpr(rawBlock) {
    const subst = new Map();
    for (const st of rawBlock.items) {
      if (st.kind === 'Let' || st.kind === 'Assign') {
        subst.set(st.name, substituteVarsInExpr(st.expr, subst));
      } else {
        throw new UnsupportedCandidateSyntaxError(
          `Complex statement "${st.kind}" inside Rust value-expression block is unsupported.`,
          'UNSUPPORTED_RUST_SYNTAX',
        );
      }
    }
    if (!rawBlock.tailExpr) {
      throw new UnsupportedCandidateSyntaxError(
        'Rust expression block is missing a tail value expression.',
        'UNSUPPORTED_RUST_SYNTAX',
      );
    }
    const resolvedTail =
      rawBlock.tailExpr.kind === 'RawIf'
        ? inlineRawIfToTernary(rawBlock.tailExpr)
        : rawBlock.tailExpr.kind === 'BlockExpr'
          ? inlineRawBlockToExpr(rawBlock.tailExpr.block)
          : rawBlock.tailExpr;
    return substituteVarsInExpr(resolvedTail, subst);
  }

  function inlineRawIfToTernary(rawIf) {
    if (!rawIf.elseNode) {
      throw new UnsupportedCandidateSyntaxError(
        'Rust `if` used as value expression must have an `else` branch.',
        'UNSUPPORTED_RUST_SYNTAX',
      );
    }
    const consequent = inlineRawBlockToExpr(rawIf.thenBlock);
    const alternate =
      rawIf.elseNode.kind === 'ElseIf'
        ? inlineRawIfToTernary(rawIf.elseNode.ifNode)
        : inlineRawBlockToExpr(rawIf.elseNode.block);
    return { kind: 'Ternary', cond: rawIf.cond, consequent, alternate };
  }

  function substituteVarsInExpr(expr, subst) {
    if (!expr || subst.size === 0) return expr;
    switch (expr.kind) {
      case 'Var':
        return subst.get(expr.name) || expr;
      case 'Unary':
        return { ...expr, arg: substituteVarsInExpr(expr.arg, subst) };
      case 'Binary':
      case 'Compare':
      case 'Logical':
      case 'RoundedDiv':
        return {
          ...expr,
          left: substituteVarsInExpr(expr.left, subst),
          right: substituteVarsInExpr(expr.right, subst),
        };
      case 'Ternary':
        return {
          ...expr,
          cond: substituteVarsInExpr(expr.cond, subst),
          consequent: substituteVarsInExpr(expr.consequent, subst),
          alternate: substituteVarsInExpr(expr.alternate, subst),
        };
      case 'Builtin':
        return { ...expr, args: expr.args.map((a) => substituteVarsInExpr(a, subst)) };
      default:
        return expr;
    }
  }

  function parseRustExpr() {
    return parseRustOr();
  }

  function parseRustOr() {
    let left = parseRustAnd();
    while (matchVal('||')) {
      left = { kind: 'Logical', op: '||', left, right: parseRustAnd() };
    }
    return left;
  }

  function parseRustAnd() {
    let left = parseRustEq();
    while (matchVal('&&')) {
      left = { kind: 'Logical', op: '&&', left, right: parseRustEq() };
    }
    return left;
  }

  function parseRustEq() {
    let left = parseRustCmp();
    while (peek().value === '==' || peek().value === '!=') {
      const op = next().value;
      left = {
        kind: 'Compare',
        op: op === '==' ? '===' : '!==',
        left,
        right: parseRustCmp(),
      };
    }
    return left;
  }

  function parseRustCmp() {
    let left = parseRustAdd();
    while (['<', '<=', '>', '>='].includes(peek().value)) {
      const op = next().value;
      left = { kind: 'Compare', op, left, right: parseRustAdd() };
    }
    return left;
  }

  function parseRustAdd() {
    let left = parseRustMul();
    while (peek().value === '+' || peek().value === '-') {
      const op = next().value;
      left = { kind: 'Binary', op, left, right: parseRustMul() };
    }
    return left;
  }

  function parseRustMul() {
    let left = parseRustCast();
    while (['*', '/', '%'].includes(peek().value)) {
      const op = next().value;
      const right = parseRustCast();
      if (op === '/') {
        // Rust integer division truncates toward zero!
        left = { kind: 'RoundedDiv', mode: 'trunc', left, right };
      } else {
        left = { kind: 'Binary', op, left, right };
      }
    }
    return left;
  }

  function parseRustCast() {
    const expr = parseRustUnary();
    while (matchVal('as')) {
      const targetTs = mapRustTypeToTs(readRustType());
      if (targetTs !== 'number') {
        throw new UnsupportedCandidateSyntaxError(
          `Unsupported Rust "as" cast to "${targetTs}"`,
          'UNSUPPORTED_RUST_SYNTAX',
        );
      }
    }
    return expr;
  }

  function parseRustUnary() {
    if (matchVal('-')) return { kind: 'Unary', op: '-', arg: parseRustUnary() };
    if (matchVal('!')) return { kind: 'Unary', op: '!', arg: parseRustUnary() };
    return parseRustPostfix();
  }

  function parseRustPostfix() {
    let recv = parseRustPrimary();
    while (matchVal('.')) {
      const methodTok = next();
      expectVal('(');
      const args = [];
      if (!matchVal(')')) {
        do {
          if (peek().value === ')') break;
          args.push(parseRustExpr());
        } while (matchVal(','));
        expectVal(')');
      }
      if (methodTok.value === 'min' && args.length === 1) {
        recv = { kind: 'Builtin', callee: 'Math.min', args: [recv, args[0]] };
      } else if (methodTok.value === 'max' && args.length === 1) {
        recv = { kind: 'Builtin', callee: 'Math.max', args: [recv, args[0]] };
      } else if (methodTok.value === 'abs' && args.length === 0) {
        recv = { kind: 'Builtin', callee: 'Math.abs', args: [recv] };
      } else if (methodTok.value === 'clamp' && args.length === 2) {
        recv = {
          kind: 'Builtin',
          callee: 'Math.min',
          args: [{ kind: 'Builtin', callee: 'Math.max', args: [recv, args[0]] }, args[1]],
        };
      } else {
        throw new UnsupportedCandidateSyntaxError(
          `Unsupported Rust method ".${methodTok.value}(...)" at offset ${methodTok.pos}`,
          'UNSUPPORTED_RUST_SYNTAX',
        );
      }
    }
    return recv;
  }

  function parseRustPrimary() {
    const t = peek();
    if (matchVal('(')) {
      const inner = parseRustExpr();
      expectVal(')');
      return inner;
    }
    if (t.value === 'if') {
      return inlineRawIfToTernary(parseRustRawIf());
    }
    if (t.value === '{') {
      return inlineRawBlockToExpr(parseRustRawBlock());
    }
    if (t.type === 'num') {
      next();
      return { kind: 'Num', value: t.value };
    }
    if (t.type === 'str') {
      next();
      return { kind: 'Str', value: t.value };
    }
    if (t.value === 'true' || t.value === 'false') {
      next();
      return { kind: 'Bool', value: t.value === 'true' };
    }
    if (t.type === 'id') {
      let fullPath = next().value;
      while (matchVal('::')) {
        fullPath += `::${next().value}`;
      }
      if (matchVal('(')) {
        const args = [];
        if (!matchVal(')')) {
          do {
            if (peek().value === ')') break;
            args.push(parseRustExpr());
          } while (matchVal(','));
          expectVal(')');
        }
        const leafFn = fullPath.split('::').pop();
        if (
          (fullPath.includes('::') || leafFn === 'min' || leafFn === 'max') &&
          leafFn === 'min' &&
          args.length === 2
        ) {
          return { kind: 'Builtin', callee: 'Math.min', args };
        }
        if (
          (fullPath.includes('::') || leafFn === 'min' || leafFn === 'max') &&
          leafFn === 'max' &&
          args.length === 2
        ) {
          return { kind: 'Builtin', callee: 'Math.max', args };
        }
        if (fullPath.includes('::') && leafFn === 'abs' && args.length === 1) {
          return { kind: 'Builtin', callee: 'Math.abs', args };
        }
        throw new UnsupportedCandidateSyntaxError(
          `Unsupported Rust function call "${fullPath}(...)"`,
          'UNINLINED_HELPER_CALL',
        );
      }
      return { kind: 'Var', name: fullPath };
    }
    throw new UnsupportedCandidateSyntaxError(
      `Unexpected Rust token "${t.value || t.type}" at offset ${t.pos}`,
      'UNSUPPORTED_RUST_SYNTAX',
    );
  }

  const rootBlock = parseRustRawBlock();
  const bodyStmts = lowerRustRawBlockToStmts(rootBlock, true);

  const paramSet = new Set(params.map((p) => p.name));
  const boolVars = new Set(params.filter((p) => p.tsType === 'boolean').map((p) => p.name));
  const paramHeader = params.map((p) => `${p.name}: ${p.tsType}`).join(', ');
  const bodyLines = emitTsStmts(bodyStmts, '  ', new Set(paramSet), boolVars);

  const tsOut = [
    `export function ${fnName}(${paramHeader}): ${returnTsType} {`,
    ...bodyLines,
    `}`,
  ].join('\n');

  compileStructuredTsCandidate(tsOut);
  if (
    (returnTsType === 'number' || returnTsType === 'boolean') &&
    params.every((p) => p.tsType === 'number' || p.tsType === 'boolean')
  ) {
    parseCandidateFunction(tsOut);
  }

  return tsOut;
}

// ============================================================================
// 3. Cross-Language Dual-SMT Equivalence Prover (Python <-> Rust <-> TypeScript)
// ============================================================================

function normalizePolyglotSafetySpec(canonicalParams, safetySpec = {}) {
  const rawBounds = { ...(safetySpec.intBounds || {}), ...(safetySpec.inputBounds || {}) };
  const mappedBounds = {};

  for (const p of canonicalParams) {
    const snake = toSnakeCase(p);
    const camel = toCamelCase(p);
    const matched = rawBounds[p] || rawBounds[snake] || rawBounds[camel];
    if (matched) {
      mappedBounds[p] = matched;
    }
  }

  return {
    ...safetySpec,
    inputBounds: mappedBounds,
  };
}

/**
 * Compiles Python, Rust, and/or TypeScript implementations of the same contract into Dual-SMT
 * (`Z3` + `cvc5`) and either proves `PROVEN_POLYGLOT_EQUIVALENT_DUAL_SMT` across all modeled
 * inputs or returns the minimal concrete input witness where Python, Rust, and TypeScript diverge!
 */
export async function proveCrossLanguageEquivalence({
  pyCode = null,
  rsCode = null,
  tsCode = null,
  safetySpec = {},
  timeoutMs = 3500,
} = {}) {
  const t0 = performance.now();
  const rawEntries = [];
  const transpiledTs = {};

  if (pyCode) {
    const pyAsTs = transpilePythonFunctionToTs(pyCode);
    transpiledTs.python = pyAsTs;
    rawEntries.push({
      id: 'impl-python',
      language: 'python',
      label: 'Python (.py)',
      code: pyAsTs,
    });
  }
  if (rsCode) {
    const rsAsTs = transpileRustFunctionToTs(rsCode);
    transpiledTs.rust = rsAsTs;
    rawEntries.push({
      id: 'impl-rust',
      language: 'rust',
      label: 'Rust (.rs)',
      code: rsAsTs,
    });
  }
  if (tsCode) {
    const cleanTs = normalizeTsBooleansForScalarVm(String(tsCode).trim());
    transpiledTs.typescript = cleanTs;
    rawEntries.push({
      id: 'impl-typescript',
      language: 'typescript',
      label: 'TypeScript (.ts)',
      code: cleanTs,
    });
  }

  if (rawEntries.length < 2) {
    throw new Error(
      'proveCrossLanguageEquivalence requires at least two implementations among { pyCode, rsCode, tsCode }.',
    );
  }

  const { canonicalParams, candidates } = prepareCandidates(rawEntries);
  const alignedSafetySpec = normalizePolyglotSafetySpec(canonicalParams, safetySpec);
  const languages = rawEntries.map((e) => e.language);
  const pairwiseProofs = [];

  for (let i = 0; i < candidates.length; i++) {
    for (let j = i + 1; j < candidates.length; j++) {
      const langA = rawEntries[i].language;
      const langB = rawEntries[j].language;
      const check = await proveEquivalenceOrFindMinimalWitness(
        candidates[i],
        candidates[j],
        canonicalParams,
        alignedSafetySpec,
        { timeoutMs },
      );

      if (!check.equivalent) {
        const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
        let witness = null;
        if (check.witness) {
          const outputs = {};
          candidates.forEach((cand, idx) => {
            outputs[rawEntries[idx].language] = normalizeNegZero(
              cand.evaluate(check.witness.inputs),
            );
          });
          witness = {
            inputs: check.witness.inputs,
            outputs,
            divergingLanguages: [langA, langB],
            outputA: normalizeNegZero(check.witness.outputA),
            outputB: normalizeNegZero(check.witness.outputB),
            legibilityScore: check.witness.legibilityScore,
          };
        }
        return {
          ok: false,
          equivalent: false,
          verdict: POLYGLOT_DIVERGENCE_VERDICT,
          tier: check.witness ? POLYGLOT_DIVERGENCE_VERDICT : check.tier,
          solverAgreement: check.solverAgreement,
          languages,
          params: canonicalParams,
          transpiledTs,
          witness,
          disagreementWitness: witness,
          counterexample: witness,
          smt2Sha256: check.smt2Sha256,
          elapsedMs,
        };
      }

      pairwiseProofs.push({
        pair: [langA, langB],
        tier: check.tier,
        solverAgreement: check.solverAgreement,
        smt2Sha256: check.smt2Sha256,
        elapsedMs: check.elapsedMs,
      });
    }
  }

  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    ok: true,
    equivalent: true,
    verdict: POLYGLOT_EQUIVALENT_VERDICT,
    tier: POLYGLOT_EQUIVALENT_VERDICT,
    solverAgreement: pairwiseProofs.every((p) => p.solverAgreement),
    languages,
    params: canonicalParams,
    transpiledTs,
    pairwiseProofs,
    smt2Sha256: pairwiseProofs[0]?.smt2Sha256 || null,
    witness: null,
    disagreementWitness: null,
    counterexample: null,
    elapsedMs,
  };
}

function normalizeTsBooleansForScalarVm(tsSource) {
  // Rewrite `boolParam === true` -> `!!boolParam` and `boolParam === false` -> `!boolParam`
  // so TypeScript `: boolean` parameters behave identically in `candidate-compiler`'s numeric VM.
  const boolParams = [];
  const paramRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*boolean\b/g;
  let m;
  while ((m = paramRe.exec(tsSource)) !== null) {
    boolParams.push(m[1]);
  }
  let out = tsSource;
  for (const bp of boolParams) {
    out = out
      .replace(new RegExp(`\\b${bp}\\s*===?\\s*true\\b`, 'g'), `(!!${bp})`)
      .replace(new RegExp(`\\b${bp}\\s*!==?\\s*false\\b`, 'g'), `(!!${bp})`)
      .replace(new RegExp(`\\b${bp}\\s*===?\\s*false\\b`, 'g'), `(!${bp})`)
      .replace(new RegExp(`\\b${bp}\\s*!==?\\s*true\\b`, 'g'), `(!${bp})`);
  }
  return out;
}

// ============================================================================
// 4. Polyglot Repository Extraction & Crux Scanner (.py, .rs, .ts, .js)
// ============================================================================

/**
 * Extracts top-level Python `def <name>(...):` function blocks from a `.py` file.
 */
export function extractFunctionsFromPython(fileSource) {
  const lines = String(fileSource || '').replace(/\r\n?/g, '\n').split('\n');
  const extracted = [];
  let i = 0;

  while (i < lines.length) {
    const startIdx = i;
    while (i < lines.length && /^@[A-Za-z_][A-Za-z0-9_.]*/.test(lines[i])) {
      i++;
    }
    const defMatch = lines[i]?.match(/^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (!defMatch) {
      i = startIdx + 1;
      continue;
    }

    const fnName = defMatch[1];
    // Track open parens across multi-line `def ...(\n ... \n):` header
    let parenDepth = 0;
    let j = i;
    for (; j < lines.length; j++) {
      const ln = lines[j];
      for (let k = 0; k < ln.length; k++) {
        if (ln[k] === '#') break;
        if (ln[k] === '(' || ln[k] === '[' || ln[k] === '{') parenDepth++;
        else if (ln[k] === ')' || ln[k] === ']' || ln[k] === '}') parenDepth = Math.max(0, parenDepth - 1);
      }
      if (parenDepth === 0 && /:\s*(?:#.*)?$/.test(ln)) {
        j++;
        break;
      }
    }

    // Consume all indented, blank, or comment lines belonging to this top-level `def`
    let inTriple = null;
    for (; j < lines.length; j++) {
      const ln = lines[j];
      if (inTriple) {
        if (ln.includes(inTriple)) inTriple = null;
        continue;
      }
      if (/^\s*$/.test(ln) || /^\s*#/.test(ln)) continue;
      if (/^[ \t]+/.test(ln)) {
        const triMatch = ln.match(/("""|''')/g);
        if (triMatch && triMatch.length % 2 === 1) {
          inTriple = triMatch[0];
        }
        continue;
      }
      break;
    }

    const code = lines.slice(startIdx, j).join('\n').trim();
    if (!fnName.startsWith('_')) {
      extracted.push({ fnName, code });
    }
    i = j;
  }

  return extracted;
}

/**
 * Extracts top-level `pub fn` (and fallback top-level `fn`) blocks from a `.rs` file
 * using comment- and string-aware brace balancing.
 */
export function extractFunctionsFromRust(fileSource) {
  const src = String(fileSource || '');
  const extracted = [];
  const fnRe = /(?:^|\n)[ \t]*(?:#\[[^\]]*\]\s*)*(pub(?:\s*\([^)]*\))?\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  let m;

  while ((m = fnRe.exec(src)) !== null) {
    const isPub = Boolean(m[1]);
    const fnName = m[2];
    if (!isPub && fnName === 'main') continue;

    // Locate the header start right at `pub` or `fn`
    const matchText = m[0];
    const fnKeywordOffset = matchText.search(/\b(?:pub|const|fn)\b/);
    const startIdx = m.index + fnKeywordOffset;

    // Find opening `{` of function body
    let i = m.index + matchText.length;
    while (i < src.length && src[i] !== '{' && src[i] !== ';') {
      i++;
    }
    if (src[i] !== '{') continue;

    let depth = 0;
    let endIdx = -1;
    while (i < src.length) {
      const ch = src[i];
      if (ch === '/' && src[i + 1] === '/') {
        while (i < src.length && src[i] !== '\n') i++;
        continue;
      }
      if (ch === '/' && src[i + 1] === '*') {
        i += 2;
        while (i + 1 < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++;
        i += 2;
        continue;
      }
      if (ch === '"') {
        i++;
        while (i < src.length && src[i] !== '"') {
          if (src[i] === '\\') i += 2;
          else i++;
        }
        i++;
        continue;
      }
      if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        if (depth === 0) {
          endIdx = i + 1;
          break;
        }
      }
      i++;
    }

    if (endIdx !== -1) {
      extracted.push({
        fnName,
        isPub,
        code: src.slice(startIdx, endIdx).trim(),
      });
    }
  }

  const pubFns = extracted.filter((f) => f.isPub);
  return pubFns.length > 0 ? pubFns : extracted;
}

/**
 * Recursively collects `.ts`, `.js`, `.mjs`, `.py`, and `.rs` files in `repoDir`.
 */
export function collectPolyglotSourceFiles(repoDir) {
  const root = resolve(repoDir);
  const out = [];
  const skipDirs = new Set([
    'node_modules',
    '.git',
    'dist',
    'build',
    '.next',
    'coverage',
    'target',
    '__pycache__',
    '.venv',
    'venv',
    '.pytest_cache',
  ]);

  function walk(dir) {
    for (const entry of readdirSync(dir)) {
      if (skipDirs.has(entry)) continue;
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
        continue;
      }
      if (
        entry.endsWith('.d.ts') ||
        entry.includes('.test.') ||
        entry.includes('.spec.') ||
        entry.startsWith('test_') ||
        entry.endsWith('_test.py') ||
        entry.endsWith('_test.rs') ||
        entry === '__init__.py' ||
        entry === 'build.rs'
      ) {
        continue;
      }
      if (
        entry.endsWith('.ts') ||
        entry.endsWith('.js') ||
        entry.endsWith('.mjs') ||
        entry.endsWith('.py') ||
        entry.endsWith('.rs')
      ) {
        out.push(full);
      }
    }
  }

  if (existsSync(root)) walk(root);
  return out.sort();
}

/**
 * Synthesizes AST-driven Counterfactual Policy Challengers for any transpiled/native TS function
 * across Python (`.py`), Rust (`.rs`), and TypeScript/JavaScript (`.ts`/`.js`).
 */
export function synthesizeCounterfactualChallengersForPolyglotFunction(
  fnName,
  rawTsCode,
  { relFilePath = '', language = 'typescript' } = {},
) {
  const cleanCode = normalizeTsBooleansForScalarVm(String(rawTsCode || '').trim());
  const parsed = parseCandidateFunction(cleanCode);
  const params = parsed.params;
  const seenCodes = new Set([cleanCode]);

  const isBooleanReturn = /\)\s*:\s*boolean\b/.test(cleanCode);
  const boolParamNames = new Set();
  const bpRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*boolean\b/g;
  let bpm;
  while ((bpm = bpRe.exec(cleanCode)) !== null) {
    boolParamNames.add(bpm[1]);
  }

  const candidates = [
    {
      id: 'observed-current-code',
      label: `Current ${language} repo code (${relFilePath || fnName}) [OBSERVED — UNAPPROVED]`,
      rationale: `Observed ${language} behavior currently implemented in repository source.`,
      origin: 'observed-repo-code',
      code: cleanCode,
    },
  ];

  function tryPushChallenger(id, label, rationale, mutatedCode) {
    const trimmed = mutatedCode.trim();
    if (seenCodes.has(trimmed)) return false;
    try {
      parseCandidateFunction(trimmed);
      seenCodes.add(trimmed);
      candidates.push({
        id,
        label,
        rationale,
        origin: 'synthesized',
        code: trimmed,
      });
      return true;
    } catch {
      return false;
    }
  }

  let questionTitle = `Verify behavioral boundaries in ${fnName}(${params.join(', ')})`;
  let domainSeverityHint = CRUX_SEVERITY.HIGH;

  const hasDivision = /Math\.(floor|trunc|ceil)\s*\(/.test(cleanCode);
  const inputBounds = {};
  const validBounds = {};

  for (const p of params) {
    const pLow = p.toLowerCase();
    const isBoolLike =
      boolParamNames.has(p) ||
      pLow.startsWith('is') ||
      pLow.startsWith('has') ||
      pLow.startsWith('can') ||
      pLow.includes('flag') ||
      pLow.includes('mfa') ||
      pLow.includes('vip') ||
      pLow.includes('active') ||
      pLow.includes('suspend') ||
      pLow.includes('cancel');
    const isSignedDelta =
      pLow.includes('delta') ||
      pLow.includes('adjust') ||
      pLow.includes('pnl') ||
      pLow.includes('offset') ||
      pLow.includes('net') ||
      pLow.includes('signed') ||
      pLow.includes('reversal');
    const usedAsDivisor = new RegExp(`/\\s*\\(?\\s*\\b${p}\\b`).test(cleanCode);
    const hasZeroGuard = new RegExp(`\\b${p}\\b\\s*(?:<=|===|==|<)\\s*(?:0|1)\\b`).test(cleanCode);

    if (isBoolLike) {
      inputBounds[p] = { min: 0, max: 1 };
      validBounds[p] = { min: 0, max: 1 };
    } else if (usedAsDivisor && !hasZeroGuard) {
      inputBounds[p] = { min: 1, max: 10_000 };
      validBounds[p] = { min: 1, max: 10_000 };
    } else if (pLow.includes('bps') || pLow.includes('rate')) {
      inputBounds[p] = { min: 0, max: 10_000 };
      validBounds[p] = { min: 0, max: 10_000 };
    } else if (pLow.includes('day') || pLow.includes('period')) {
      inputBounds[p] = { min: 0, max: 365 };
      validBounds[p] = { min: 0, max: 365 };
    } else if (pLow.includes('hour')) {
      inputBounds[p] = { min: 0, max: 8760 };
      validBounds[p] = { min: 0, max: 8760 };
    } else if (isSignedDelta || (hasDivision && language === 'rust')) {
      inputBounds[p] = { min: -100_000, max: 100_000 };
      validBounds[p] = { min: -100_000, max: 100_000 };
    } else {
      inputBounds[p] = { min: 0, max: 1_000_000 };
      validBounds[p] = { min: 0, max: 1_000_000 };
    }
  }

  let safetySpec = {
    archetype: isBooleanReturn ? 'boolean-authorization' : 'custom-only',
    requireInvalidSentinel: false,
    inputBounds,
    validBounds,
    customAxioms: [],
  };

  // 1. Unclamped subtraction `a - b` -> zero-floor clamp vs fail-closed -1 rejection
  const subMatch = cleanCode.match(/return\s+([A-Za-z0-9_]+)\s*-\s*([A-Za-z0-9_]+)\s*;/);
  if (subMatch && !isBooleanReturn) {
    const [, lhs, rhs] = subMatch;
    domainSeverityHint = CRUX_SEVERITY.CRITICAL;
    questionTitle =
      lhs.toLowerCase().includes('invoice') || rhs.toLowerCase().includes('discount')
        ? 'Can discounts exceed the invoice total?'
        : `Can ${rhs} exceed ${lhs} in ${fnName} (negative balance vs zero-floor vs rejection)?`;

    tryPushChallenger(
      'clamp-at-zero-floor',
      `Floor at 0 when ${rhs} > ${lhs} (never produce negative balance)`,
      `Clamps Math.max(0, ${lhs} - ${rhs}) at zero.`,
      cleanCode.replace(subMatch[0], `return Math.max(0, ${lhs} - ${rhs});`),
    );
    tryPushChallenger(
      'reject-excess-deduction',
      `Reject (-1) when ${rhs} > ${lhs}`,
      `Fails closed with -1 when ${rhs} exceeds ${lhs}.`,
      cleanCode.replace(subMatch[0], `if (${rhs} > ${lhs}) { return -1; }\n  return ${lhs} - ${rhs};`),
    );
  }

  // 2. Privilege vs Account Suspension Precedence (`admin` + `suspend`)
  if (
    params.some((p) => p.toLowerCase().includes('admin')) &&
    params.some((p) => p.toLowerCase().includes('suspend'))
  ) {
    const adminParam = params.find((p) => p.toLowerCase().includes('admin'));
    const suspParam = params.find((p) => p.toLowerCase().includes('suspend'));
    const extraParam = params.find((p) => p !== adminParam && p !== suspParam);
    domainSeverityHint = CRUX_SEVERITY.CRITICAL;
    questionTitle = `Should suspended administrators retain access in ${fnName}?`;
    safetySpec = {
      archetype: 'boolean-authorization',
      requireInvalidSentinel: false,
      inputBounds,
      validBounds,
    };

    const suspCond = boolParamNames.has(suspParam) ? `!!${suspParam}` : `${suspParam} === 1`;
    const admCond = boolParamNames.has(adminParam) ? `!!${adminParam}` : `${adminParam} === 1`;
    const denyLit = isBooleanReturn ? 'false' : '0';
    const allowLit = isBooleanReturn ? 'true' : '1';
    const fallbackExpr = extraParam
      ? boolParamNames.has(extraParam)
        ? `!!${extraParam}`
        : isBooleanReturn
          ? `${extraParam} === 1`
          : `${extraParam} === 1 ? 1 : 0`
      : denyLit;
    const retType = isBooleanReturn ? ': boolean' : ': number';

    const typedParams = params
      .map((p) => `${p}: ${boolParamNames.has(p) ? 'boolean' : 'number'}`)
      .join(', ');

    const denySuspFirst = `export function ${fnName}(${typedParams})${retType} {
  if (${suspCond}) {
    return ${denyLit};
  }
  if (${admCond}) {
    return ${allowLit};
  }
  return ${fallbackExpr};
}`;
    tryPushChallenger(
      'suspension-overrides-admin',
      'Suspension strictly revokes ALL access (including administrators)',
      'Security-first precedence: account suspension blocks privileged admin actions.',
      denySuspFirst,
    );
  }

  // 3. Division & Rounding Semantics (`Math.floor` <-> `Math.ceil` <-> `Math.trunc`)
  const divRe = /\bMath\.(floor|trunc|ceil)\b/g;
  let dm;
  let divIdx = 0;
  while ((dm = divRe.exec(cleanCode)) !== null) {
    divIdx++;
    const curMode = dm[1];
    if (curMode === 'floor') {
      if (questionTitle.startsWith('Verify behavioral boundaries')) {
        questionTitle = `How should fractional integer division round in ${fnName}?`;
      }
      tryPushChallenger(
        `rounding-ceil-${divIdx}`,
        'Round fractional remainders UP (Math.ceil instead of floor)',
        'Rounds sub-unit fee/share remainders upward rather than flooring.',
        cleanCode.slice(0, dm.index) + 'Math.ceil' + cleanCode.slice(dm.index + dm[0].length),
      );
      tryPushChallenger(
        `rounding-trunc-${divIdx}`,
        'Truncate toward zero (Rust "/" semantics instead of Python "//" floor)',
        'Truncates negative dividends toward zero rather than toward -infinity.',
        cleanCode.slice(0, dm.index) + 'Math.trunc' + cleanCode.slice(dm.index + dm[0].length),
      );
    } else if (curMode === 'trunc') {
      if (questionTitle.startsWith('Verify behavioral boundaries')) {
        questionTitle = `Should ${fnName} truncate toward zero (Rust "/") or floor (Python "//") / ceil?`;
      }
      tryPushChallenger(
        `rounding-floor-${divIdx}`,
        'Euclidean floor toward -infinity (Python "//" semantics instead of Rust "/" trunc)',
        'Floors negative dividends toward -infinity rather than truncating toward zero.',
        cleanCode.slice(0, dm.index) + 'Math.floor' + cleanCode.slice(dm.index + dm[0].length),
      );
      tryPushChallenger(
        `rounding-ceil-${divIdx}`,
        'Round fractional remainders UP (Math.ceil)',
        'Rounds positive fractional remainders upward.',
        cleanCode.slice(0, dm.index) + 'Math.ceil' + cleanCode.slice(dm.index + dm[0].length),
      );
    } else if (curMode === 'ceil') {
      tryPushChallenger(
        `rounding-floor-${divIdx}`,
        'Round fractional remainders DOWN (Math.floor instead of ceil)',
        'Floors fractional remainders.',
        cleanCode.slice(0, dm.index) + 'Math.floor' + cleanCode.slice(dm.index + dm[0].length),
      );
    }
  }

  // 4. Relational Boundary Inclusivity (`<` <-> `<=`, `>` <-> `>=`) across ALL sites in body
  const bodyBraceIdx = cleanCode.indexOf('{');
  if (bodyBraceIdx !== -1) {
    const relRe = /(===|!==|==|!=|<=|>=|<|>)/g;
    relRe.lastIndex = bodyBraceIdx;
    let rm;
    let rIdx = 0;
    while ((rm = relRe.exec(cleanCode)) !== null) {
      const op = rm[1];
      let flipped = null;
      let label = '';
      if (op === '<') {
        flipped = '<=';
        label = 'Inclusive upper boundary (<= instead of <)';
      } else if (op === '<=') {
        flipped = '<';
        label = 'Strict exclusive boundary (< instead of <=)';
      } else if (op === '>') {
        flipped = '>=';
        label = 'Inclusive lower boundary (>= instead of >)';
      } else if (op === '>=') {
        flipped = '>';
        label = 'Strict greater-than boundary (> instead of >=)';
      }
      if (flipped) {
        rIdx++;
        const mutated =
          cleanCode.slice(0, rm.index) + flipped + cleanCode.slice(rm.index + op.length);
        tryPushChallenger(
          `boundary-flip-${rIdx}`,
          label,
          `Tests exact boundary policy "${op}" vs "${flipped}".`,
          mutated,
        );
      }
    }

    // 5. Compound guard strictness (`&&` <-> `||`)
    const logicRe = /(&&|\|\|)/g;
    logicRe.lastIndex = bodyBraceIdx;
    let lm;
    let lIdx = 0;
    while ((lm = logicRe.exec(cleanCode)) !== null) {
      lIdx++;
      const op = lm[1];
      const flipped = op === '&&' ? '||' : '&&';
      const mutated =
        cleanCode.slice(0, lm.index) + flipped + cleanCode.slice(lm.index + op.length);
      tryPushChallenger(
        `compound-guard-${lIdx}`,
        op === '&&'
          ? 'Allow EITHER condition (||) instead of requiring BOTH (&&)'
          : 'Require BOTH conditions (&&) instead of EITHER (||)',
        `Tests compound policy guard "${op}" vs "${flipped}".`,
        mutated,
      );
    }
  }

  return {
    fnName,
    language,
    relFilePath,
    questionTitle,
    domainSeverityHint,
    safetySpec,
    candidates,
    unmodeledDimensions: [
      `Automatically transpiled & extracted from ${language} source (${relFilePath || fnName}); external I/O, persistence, and unmodeled parameters remain outside this pure slice.`,
    ],
  };
}

/**
 * Walks `.ts`, `.js`, `.py`, and `.rs` files in a polyglot microservice repository,
 * transpiling Python and Rust functions into symbolic form and surfacing silent behavioral
 * cruxes across all three languages via `startCruxSession`!
 */
export async function scanPolyglotRepo(
  repoDir,
  { startSessionFn = startCruxSession, timeoutMs = 3500 } = {},
) {
  const root = resolve(repoDir);
  const files = collectPolyglotSourceFiles(root);
  const items = [];
  const languageBreakdown = {
    python: 0,
    rust: 0,
    typescript: 0,
    javascript: 0,
  };

  for (const absFile of files) {
    const relPath = relative(root, absFile);
    const ext = extname(absFile).toLowerCase();
    const content = readFileSync(absFile, 'utf8');

    let language = 'typescript';
    let extractedFns = [];

    if (ext === '.py') {
      language = 'python';
      languageBreakdown.python++;
      const pyFns = extractFunctionsFromPython(content);
      for (const fn of pyFns) {
        try {
          const tsCode = transpilePythonFunctionToTs(fn.code);
          extractedFns.push({ fnName: fn.fnName, sourceCode: fn.code, tsCode });
        } catch {
          // Skip unsupported helper / non-scalar IO functions cleanly
        }
      }
    } else if (ext === '.rs') {
      language = 'rust';
      languageBreakdown.rust++;
      const rsFns = extractFunctionsFromRust(content);
      for (const fn of rsFns) {
        try {
          const tsCode = transpileRustFunctionToTs(fn.code);
          extractedFns.push({ fnName: fn.fnName, sourceCode: fn.code, tsCode });
        } catch {
          // Skip unsupported Rust functions cleanly
        }
      }
    } else {
      language = ext === '.ts' ? 'typescript' : 'javascript';
      languageBreakdown[language]++;
      const tsFns = extractExportedFunctionsFromTs(content);
      extractedFns = tsFns.map((fn) => ({
        fnName: fn.fnName,
        sourceCode: fn.code,
        tsCode: fn.code,
      }));
    }

    for (const fn of extractedFns) {
      let spec;
      try {
        spec = synthesizeCounterfactualChallengersForPolyglotFunction(fn.fnName, fn.tsCode, {
          relFilePath: relPath,
          language,
        });
      } catch {
        continue;
      }
      if (spec.candidates.length < 2) continue;

      if (typeof startSessionFn === 'function') {
        const session = await startSessionFn({
          intent: spec.questionTitle,
          domainName: `Polyglot_${fn.fnName}`,
          behaviorName: fn.fnName,
          exportFnName: fn.fnName,
          domainSeverityHint: spec.domainSeverityHint,
          unmodeledDimensions: spec.unmodeledDimensions,
          safetySpec: spec.safetySpec,
          candidates: spec.candidates,
          timeoutMs,
        });
        const snap = session.getStateSnapshot();
        if (snap.cruxes.length > 0) {
          items.push({
            itemId: `${relPath}::${fn.fnName}`,
            filePath: relPath,
            language,
            fnName: fn.fnName,
            questionTitle: spec.questionTitle,
            sourceCode: fn.sourceCode,
            observedCode: fn.tsCode,
            transpiledTsCode: fn.tsCode,
            epistemicNotice:
              'Existing repository behavior is recorded as OBSERVED_UNAPPROVED evidence, never auto-graduated to normative law.',
            session,
            snapshot: snap,
          });
        }
      } else {
        items.push({
          itemId: `${relPath}::${fn.fnName}`,
          filePath: relPath,
          language,
          fnName: fn.fnName,
          questionTitle: spec.questionTitle,
          sourceCode: fn.sourceCode,
          observedCode: fn.tsCode,
          transpiledTsCode: fn.tsCode,
          spec,
        });
      }
    }
  }

  items.sort((a, b) => {
    const pA = a.snapshot?.topCrux?.priorityScore ?? 0;
    const pB = b.snapshot?.topCrux?.priorityScore ?? 0;
    return pB - pA;
  });

  const languagesDetected = Object.entries(languageBreakdown)
    .filter(([, count]) => count > 0)
    .map(([lang]) => lang);

  return {
    repoRoot: root,
    scannedFilesCount: files.length,
    languagesDetected,
    languageBreakdown,
    unresolvedModuleCount: items.length,
    items,
  };
}
