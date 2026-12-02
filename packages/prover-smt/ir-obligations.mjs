/**
 * Implementation-Level ProgramIR -> SMT-LIB 2.6 Verification Condition Compiler
 * (`packages/prover-smt/ir-obligations.mjs`).
 *
 * Establishes that executable implementations (`implementation { ... }` / `ProgramIR`)
 * actually satisfy independently authored normative contracts (`domain { ... }`),
 * rather than merely proving that declarative contracts are internally consistent:
 *
 *   1. Enforces a strict 1-to-1 bijection between normative `domain` behaviors and
 *      exported `ProgramIR` functions (`export fn`), with exact parameter signature matching.
 *   2. Fails closed (`IMPLEMENTATION_PROOF_UNSUPPORTED`) on unbounded loops (`WhileStmt`),
 *      recursion, external effects (`PerformExpr`), module mutable state, heap/composite objects,
 *      unbound exported functions, unbound result fields, or vacuous contracts that never constrain `result`.
 *   3. Symbolically executes the decidable scalar `i64` / `Bool` `ProgramIR` AST with:
 *        - Short-circuit path-condition tracking (`if/else`, `&&`, `||`, `?:`, `let mut`)
 *        - Exact WebAssembly `i64.div_s` / JS `BigInt` truncation-toward-zero division & remainder
 *        - Reachable division-by-zero & `I64_MIN / -1` trap-freedom obligations
 *        - Reachable signed 64-bit (`[-2^63, 2^63 - 1]`) arithmetic overflow-freedom obligations
 *        - Path-exhaustiveness (`every reachable path under preconditions returns`)
 *        - Precondition non-vacuity (`preconditions /\ i64_bounds` must be satisfiable, never contradictory)
 *        - Full normative postcondition & output-entity/domain invariant conformance against `retExpr`
 *   4. Computes deterministic compiler/prover code identity and cryptographic evidence bindings.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SMTLIB_I64_MAX,
  SMTLIB_I64_MIN,
  createSmtTranslationContext,
  smtInt,
  translateIslExprToSmt,
} from './smtlib.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

let cachedCompilerIdentity = null;

/**
 * Computes a deterministic cryptographic identity over the compiler, IR, and SMT prover modules.
 */
export function getProverCompilerIdentity() {
  if (cachedCompilerIdentity) return cachedCompilerIdentity;
  const filesToHash = [
    ['core/index.mjs', resolve(HERE, '../core/index.mjs')],
    ['core/graph.mjs', resolve(HERE, '../core/graph.mjs')],
    ['kernel/ir.mjs', resolve(HERE, '../kernel/ir.mjs')],
    ['codegen-wasm/index.mjs', resolve(HERE, '../codegen-wasm/index.mjs')],
    ['prover-smt/smtlib.mjs', resolve(HERE, './smtlib.mjs')],
    ['prover-smt/solvers.mjs', resolve(HERE, './solvers.mjs')],
    ['prover-smt/ir-obligations.mjs', resolve(HERE, './ir-obligations.mjs')],
  ];
  const componentDigests = {};
  for (const [label, absPath] of filesToHash) {
    componentDigests[label] = sha256Hex(readFileSync(absPath));
  }
  const fingerprint = sha256Hex(JSON.stringify(componentDigests));
  cachedCompilerIdentity = Object.freeze({
    id: `islx-prover-smt/2.0.0+${fingerprint.slice(0, 16)}`,
    version: '2.0.0',
    fingerprintSha256: fingerprint,
    components: Object.freeze(componentDigests),
  });
  return cachedCompilerIdentity;
}

function sanitizeSym(name) {
  const cleaned = String(name || 'v').replace(/[^A-Za-z0-9_]/g, '_');
  return /^[0-9]/.test(cleaned) ? `v_${cleaned}` : cleaned;
}

export function canonicalBehaviorFnKey(name) {
  return String(name || '')
    .replace(/[^A-Za-z0-9]/g, '')
    .toLowerCase();
}

function smtAnd(a, b) {
  if (a === 'false' || b === 'false') return 'false';
  if (a === 'true') return b;
  if (b === 'true') return a;
  if (a === b) return a;
  return `(and ${a} ${b})`;
}

function smtOr(a, b) {
  if (a === 'true' || b === 'true') return 'true';
  if (a === 'false') return b;
  if (b === 'false') return a;
  if (a === b) return a;
  return `(or ${a} ${b})`;
}

function smtNot(a) {
  if (a === 'true') return 'false';
  if (a === 'false') return 'true';
  return `(not ${a})`;
}

function smtImplies(a, b) {
  if (a === 'false' || b === 'true') return 'true';
  if (a === 'true') return b;
  return `(=> ${a} ${b})`;
}

function smtIte(cond, thenExpr, elseExpr) {
  if (cond === 'true') return thenExpr;
  if (cond === 'false') return elseExpr;
  if (thenExpr === elseExpr) return thenExpr;
  return `(ite ${cond} ${thenExpr} ${elseExpr})`;
}

function parseTopIte(expr) {
  const s = String(expr || '').trim();
  if (!s.startsWith('(ite ') || !s.endsWith(')')) return null;
  const parts = splitTopLevelSexprList(s.slice(5, -1).trim());
  if (parts.length !== 3) return null;
  return { cond: parts[0], thenBranch: parts[1], elseBranch: parts[2] };
}

function smtLinearAddSub(op, lExpr, rExpr) {
  if (op === '+' && rExpr === '0') return lExpr;
  if (op === '+' && lExpr === '0') return rExpr;
  if (op === '-' && rExpr === '0') return lExpr;
  const rIte = parseTopIte(rExpr);
  if (rIte) {
    return smtIte(
      rIte.cond,
      smtLinearAddSub(op, lExpr, rIte.thenBranch),
      smtLinearAddSub(op, lExpr, rIte.elseBranch),
    );
  }
  const lIte = parseTopIte(lExpr);
  if (lIte) {
    return smtIte(
      lIte.cond,
      smtLinearAddSub(op, lIte.thenBranch, rExpr),
      smtLinearAddSub(op, lIte.elseBranch, rExpr),
    );
  }
  return `(${op} ${lExpr} ${rExpr})`;
}

function collectIteLeaves(expr, guard = 'true', out = []) {
  const top = parseTopIte(expr);
  if (top) {
    collectIteLeaves(top.thenBranch, smtAnd(guard, top.cond), out);
    collectIteLeaves(top.elseBranch, smtAnd(guard, smtNot(top.cond)), out);
    return out;
  }
  out.push({ guard, leafExpr: expr });
  return out;
}

function substituteSmtSymbol(smtExpr, symMap) {
  let res = smtExpr;
  for (const [sym, repl] of symMap.entries()) {
    const escaped = sym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    res = res.replace(new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, 'g'), repl);
  }
  return res;
}

/**
 * Signed integer division truncating toward zero (matches WebAssembly `i64.div_s` and JS `BigInt` `/`).
 * Expressed via SMT-LIB 2.6 Euclidean `(div x y)` and `(mod x y)` (`0 <= mod(x,y) < |y|`) so
 * non-negative dividends collapse directly to `(div x y)` for fast QF_NIA congruence in Z3 and cvc5!
 */
export function smtTruncDiv(x, y) {
  if (/^[1-9]\d*$/.test(y)) {
    return `(ite (>= ${x} 0) (div ${x} ${y}) (- (div (- ${x}) ${y})))`;
  }
  return `(ite (>= ${x} 0) (ite (> ${y} 0) (div ${x} ${y}) (- (div ${x} (- ${y})))) (ite (> ${y} 0) (- (div (- ${x}) ${y})) (div (- ${x}) (- ${y}))))`;
}

/**
 * Signed integer remainder matching truncation-toward-zero (`x - truncDiv(x, y) * y`, Wasm `i64.rem_s`).
 */
export function smtTruncRem(x, y) {
  return `(- ${x} (* ${smtTruncDiv(x, y)} ${y}))`;
}

function smtInI64Bounds(intExpr) {
  return `(and (>= ${intExpr} ${smtInt(SMTLIB_I64_MIN)}) (<= ${intExpr} ${smtInt(SMTLIB_I64_MAX)}))`;
}

function toIntVal(val) {
  if (val.sort === 'Int') return val;
  return { sort: 'Int', expr: `(ite ${val.expr} 1 0)` };
}

function toBoolVal(val) {
  if (val.sort === 'Bool') return val;
  return { sort: 'Bool', expr: `(not (= ${val.expr} 0))` };
}

function extractNonNegativeSmtAtoms(smtBoolExpr, outSet = new Set()) {
  const s = String(smtBoolExpr || '').trim();
  if (!s || s === 'true' || s === 'false') return outSet;
  // Match simple bounds: `(>= x 0)`, `(> x 0)`, `(not (< x 0))`, `(not (<= x 0))`
  let m = s.match(/^\(>=\s+([A-Za-z_][A-Za-z0-9_]*)\s+(\d+)\)$/);
  if (m) {
    outSet.add(m[1]);
    return outSet;
  }
  m = s.match(/^\(>\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:\d+|\(-\s*0\))\)$/);
  if (m) {
    outSet.add(m[1]);
    return outSet;
  }
  m = s.match(/^\(not\s+\((?:<|<=)\s+([A-Za-z_][A-Za-z0-9_]*)\s+0\)\)$/);
  if (m) {
    outSet.add(m[1]);
    return outSet;
  }
  // De Morgan: `(not (or A B))` => `(not A)` and `(not B)`
  if (s.startsWith('(not (or ') && s.endsWith('))')) {
    const inner = s.slice('(not (or '.length, -2).trim();
    for (const part of splitTopLevelSexprList(inner)) {
      extractNonNegativeSmtAtoms(`(not ${part})`, outSet);
    }
    return outSet;
  }
  if (s.startsWith('(and ') && s.endsWith(')')) {
    const inner = s.slice('(and '.length, -1).trim();
    for (const part of splitTopLevelSexprList(inner)) {
      extractNonNegativeSmtAtoms(part, outSet);
    }
  }
  return outSet;
}

function splitTopLevelSexprList(str) {
  const items = [];
  let depth = 0;
  let start = -1;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === '(') {
      if (depth === 0) start = i;
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth === 0 && start >= 0) {
        items.push(str.slice(start, i + 1));
        start = -1;
      }
    } else if (depth === 0 && !/\s/.test(ch)) {
      let j = i;
      while (j < str.length && !/\s/.test(str[j]) && str[j] !== '(' && str[j] !== ')') j += 1;
      items.push(str.slice(i, j));
      i = j - 1;
    }
  }
  return items;
}

function isProvablyNonNegativeSmtInt(smtIntExpr, nonNegSyms) {
  const s = String(smtIntExpr || '').trim();
  if (/^\d+$/.test(s)) return true;
  if (nonNegSyms.has(s)) return true;
  if (s.startsWith('(ite ') && s.endsWith(')')) {
    const parts = splitTopLevelSexprList(s.slice(5, -1).trim());
    return parts.length === 3 && parts.slice(1).every((branch) => isProvablyNonNegativeSmtInt(branch, nonNegSyms));
  }
  if ((s.startsWith('(+ ') || s.startsWith('(* ')) && s.endsWith(')')) {
    const parts = splitTopLevelSexprList(s.slice(3, -1).trim());
    return parts.length > 0 && parts.every((p) => isProvablyNonNegativeSmtInt(p, nonNegSyms));
  }
  return false;
}

function flattenIslAndClauses(ast) {
  if (!ast || typeof ast !== 'object') return [];
  if ((ast.kind === 'BinaryExpr' || ast.kind === 'LogicalExpr') && (ast.operator === 'and' || ast.operator === '&&')) {
    return [...flattenIslAndClauses(ast.left), ...flattenIslAndClauses(ast.right)];
  }
  return [ast];
}

function isNumericConstantIrExpr(expr) {
  if (!expr || typeof expr !== 'object') return false;
  if (expr.kind === 'Literal' && (expr.literalType === 'number' || expr.literalType === 'bigint')) {
    return true;
  }
  if (expr.kind === 'UnaryExpr' && expr.op === '-') {
    return isNumericConstantIrExpr(expr.argument);
  }
  return false;
}

function buildSmtScript({ id, domain, behavior, title, description, logic, declarations, assumptions, goal, checkSatisfiable = false }) {
  const lines = [
    `; ISLX Implementation-Level SMT-LIB 2.6 Obligation: ${id}`,
    `; Domain: ${domain}${behavior ? ` :: ${behavior}` : ''}`,
    `; Title: ${title}`,
    `(set-logic ${logic})`,
    '(set-option :produce-models true)',
    '',
  ];
  for (const decl of declarations) {
    lines.push(`(declare-const ${decl.name} ${decl.sort})`);
  }
  lines.push('');
  for (const a of assumptions) {
    if (a.comment) lines.push(`; ${a.comment}`);
    lines.push(`(assert ${a.expr})`);
  }
  lines.push('');
  if (checkSatisfiable) {
    lines.push('; Precondition non-vacuity probe: SAT required so preconditions are non-contradictory');
    lines.push(`(assert ${goal})`);
  } else {
    lines.push(`; Negation of implementation obligation (${title}) — UNSAT proves ∀ inputs`);
    lines.push(`(assert (not ${goal}))`);
  }
  lines.push('(check-sat)');
  lines.push('(get-model)');
  const smt2 = `${lines.join('\n')}\n`;
  return {
    id,
    domain,
    behavior,
    title,
    description,
    logic,
    obligationKind: checkSatisfiable ? 'precondition-non-vacuity' : 'implementation-conformance',
    expectSat: checkSatisfiable,
    smt2,
    smt2Sha256: sha256Hex(smt2),
  };
}

function collectEntityTypeInfo(canonicalGraph) {
  const intFields = new Set(['value']);
  const boolFields = new Set();
  const stringFields = new Set();
  const entityTypes = {};

  for (const entity of canonicalGraph?.semantic?.entities || []) {
    const fields = {};
    for (const f of entity.fields || []) {
      const t = String(f.type || '').replace(/\?$/, '');
      fields[f.name] = t;
      if (t === 'Int' || t === 'Decimal' || t === 'Float') intFields.add(f.name);
      else if (t === 'Boolean' || t === 'Bool') boolFields.add(f.name);
      else if (t === 'String') stringFields.add(f.name);
    }
    entityTypes[entity.name] = fields;
  }

  for (const beh of canonicalGraph?.semantic?.behaviors || []) {
    for (const f of beh.inputs || beh.input || []) {
      const t = String(f.type || '').replace(/\?$/, '');
      if (t === 'Int' || t === 'Decimal' || t === 'Float') intFields.add(f.name);
      else if (t === 'Boolean' || t === 'Bool') boolFields.add(f.name);
      else if (t === 'String') stringFields.add(f.name);
    }
  }

  return { entityTypes, intFields, boolFields, stringFields };
}

/**
 * Symbolically evaluates a loop-free, recursion-free `ProgramIR` function into an exact
 * SMT-LIB 2.6 return expression and path-guarded runtime safety side-obligations.
 */
function symbolicallyEvaluateIrFunction(fnDecl, argMap, fnTable, callStack, state) {
  if (callStack.has(fnDecl.name)) {
    return {
      ok: false,
      code: 'RECURSION_UNSUPPORTED',
      reason: `Recursive call to '${fnDecl.name}' is outside the decidable loop/recursion-free SMT subset.`,
    };
  }
  const nextStack = new Set(callStack);
  nextStack.add(fnDecl.name);

  function evalExpr(expr, env, guardPc) {
    if (!expr || typeof expr !== 'object') {
      return { ok: false, code: 'INVALID_IR_EXPR', reason: 'Malformed IR expression node.' };
    }

    switch (expr.kind) {
      case 'Literal': {
        if (expr.literalType === 'bigint' || expr.literalType === 'number') {
          const rawStr = typeof expr.value === 'bigint' ? expr.value.toString(10) : String(expr.value);
          if (!/^-?\d+$/.test(rawStr)) {
            return {
              ok: false,
              code: 'NON_INTEGER_LITERAL_UNSUPPORTED',
              reason: `Non-integer numeric literal '${rawStr}' in '${fnDecl.name}' is unsupported in exact i64 SMT proof.`,
            };
          }
          const bi = BigInt(rawStr);
          if (bi < BigInt(SMTLIB_I64_MIN) || bi > BigInt(SMTLIB_I64_MAX)) {
            return {
              ok: false,
              code: 'LITERAL_OUT_OF_I64_RANGE',
              reason: `Integer literal '${rawStr}' overflows signed 64-bit i64 range.`,
            };
          }
          return { ok: true, value: { sort: 'Int', expr: smtInt(bi) } };
        }
        if (expr.literalType === 'boolean') {
          return { ok: true, value: { sort: 'Bool', expr: expr.value ? 'true' : 'false' } };
        }
        return {
          ok: false,
          code: 'NON_SCALAR_LITERAL_UNSUPPORTED',
          reason: `Literal type '${expr.literalType}' in '${fnDecl.name}' is outside scalar i64/Bool SMT subset.`,
        };
      }

      case 'Identifier': {
        if (expr.name === 'true') return { ok: true, value: { sort: 'Bool', expr: 'true' } };
        if (expr.name === 'false') return { ok: true, value: { sort: 'Bool', expr: 'false' } };
        if (!env.has(expr.name)) {
          return {
            ok: false,
            code: 'UNBOUND_IR_IDENTIFIER',
            reason: `Identifier '${expr.name}' in '${fnDecl.name}' is unbound or references unsupported module state.`,
          };
        }
        return { ok: true, value: env.get(expr.name) };
      }

      case 'UnaryExpr': {
        const inner = evalExpr(expr.argument, env, guardPc);
        if (!inner.ok) return inner;
        if (expr.op === '!' || expr.op === 'not') {
          const b = toBoolVal(inner.value);
          return { ok: true, value: { sort: 'Bool', expr: smtNot(b.expr) } };
        }
        if (expr.op === '-') {
          const x = toIntVal(inner.value);
          const negExpr = `(- ${x.expr})`;
          state.sideChecks.push({
            kind: 'i64_bounds',
            guard: guardPc,
            goal: smtInI64Bounds(negExpr),
            title: `${fnDecl.name}: unary negation i64 overflow safety`,
          });
          return { ok: true, value: { sort: 'Int', expr: negExpr } };
        }
        if (expr.op === '+') {
          return { ok: true, value: toIntVal(inner.value) };
        }
        return {
          ok: false,
          code: 'UNSUPPORTED_UNARY_OP',
          reason: `Unary operator '${expr.op}' in '${fnDecl.name}' is outside decidable SMT subset.`,
        };
      }

      case 'BinaryExpr': {
        const op = expr.op;
        if (op === '&&' || op === 'and') {
          const l = evalExpr(expr.left, env, guardPc);
          if (!l.ok) return l;
          const lb = toBoolVal(l.value);
          const r = evalExpr(expr.right, env, smtAnd(guardPc, lb.expr));
          if (!r.ok) return r;
          const rb = toBoolVal(r.value);
          return { ok: true, value: { sort: 'Bool', expr: smtAnd(lb.expr, rb.expr) } };
        }
        if (op === '||' || op === 'or') {
          const l = evalExpr(expr.left, env, guardPc);
          if (!l.ok) return l;
          const lb = toBoolVal(l.value);
          const r = evalExpr(expr.right, env, smtAnd(guardPc, smtNot(lb.expr)));
          if (!r.ok) return r;
          const rb = toBoolVal(r.value);
          return { ok: true, value: { sort: 'Bool', expr: smtOr(lb.expr, rb.expr) } };
        }

        const l = evalExpr(expr.left, env, guardPc);
        if (!l.ok) return l;
        const r = evalExpr(expr.right, env, guardPc);
        if (!r.ok) return r;

        if (op === '+' || op === '-' || op === '*') {
          const li = toIntVal(l.value);
          const ri = toIntVal(r.value);
          if (op === '*' && !isNumericConstantIrExpr(expr.left) && !isNumericConstantIrExpr(expr.right)) {
            state.usesNonLinear = true;
          }
          const raw = `(${op} ${li.expr} ${ri.expr})`;
          state.sideChecks.push({
            kind: 'i64_bounds',
            guard: guardPc,
            goal: smtInI64Bounds(raw),
            title: `${fnDecl.name}: binary '${op}' signed 64-bit i64 overflow safety`,
          });
          const normExpr = op === '+' || op === '-' ? smtLinearAddSub(op, li.expr, ri.expr) : raw;
          return { ok: true, value: { sort: 'Int', expr: normExpr } };
        }

        if (op === '/' || op === '%') {
          const li = toIntVal(l.value);
          const ri = toIntVal(r.value);
          if (!isNumericConstantIrExpr(expr.right)) {
            state.usesNonLinear = true;
          }
          state.sideChecks.push({
            kind: 'div_safety',
            guard: guardPc,
            goal: `(and (not (= ${ri.expr} 0)) (not (and (= ${li.expr} ${smtInt(SMTLIB_I64_MIN)}) (= ${ri.expr} (- 1)))))`,
            title: `${fnDecl.name}: '${op}' non-zero divisor and i64_min/-1 trap safety`,
          });
          const nonNegSyms = extractNonNegativeSmtAtoms(guardPc, new Set(state.preNonNegSyms || []));
          const dividendKnownNonNeg = isProvablyNonNegativeSmtInt(li.expr, nonNegSyms);
          const divisorPosConst = /^[1-9]\d*$/.test(ri.expr);
          const divExpr =
            dividendKnownNonNeg && divisorPosConst ? `(div ${li.expr} ${ri.expr})` : smtTruncDiv(li.expr, ri.expr);
          const remExpr =
            dividendKnownNonNeg && divisorPosConst ? `(mod ${li.expr} ${ri.expr})` : smtTruncRem(li.expr, ri.expr);
          const resExpr = op === '/' ? divExpr : remExpr;
          return { ok: true, value: { sort: 'Int', expr: resExpr } };
        }

        if (op === '<' || op === '<=' || op === '>' || op === '>=') {
          const li = toIntVal(l.value);
          const ri = toIntVal(r.value);
          if ((op === '<' || op === '>=') && ri.expr === '0') {
            const bounds = extractNonNegativeSmtAtoms(guardPc, new Set(state.preNonNegSyms || []));
            if (isProvablyNonNegativeSmtInt(li.expr, bounds)) {
              return { ok: true, value: { sort: 'Bool', expr: op === '<' ? 'false' : 'true' } };
            }
          }
          return { ok: true, value: { sort: 'Bool', expr: `(${op} ${li.expr} ${ri.expr})` } };
        }

        if (op === '===' || op === '==' || op === '!==' || op === '!=') {
          let eqExpr;
          if (l.value.sort === 'Bool' && r.value.sort === 'Bool') {
            eqExpr = `(= ${l.value.expr} ${r.value.expr})`;
          } else {
            const li = toIntVal(l.value);
            const ri = toIntVal(r.value);
            eqExpr = `(= ${li.expr} ${ri.expr})`;
          }
          const isNeg = op === '!==' || op === '!=';
          return { ok: true, value: { sort: 'Bool', expr: isNeg ? smtNot(eqExpr) : eqExpr } };
        }

        return {
          ok: false,
          code: 'UNSUPPORTED_BINARY_OP',
          reason: `Binary operator '${op}' in '${fnDecl.name}' (e.g. bitwise) is outside QF_LIA/QF_NIA SMT subset.`,
        };
      }

      case 'ConditionalExpr': {
        const condRes = evalExpr(expr.test, env, guardPc);
        if (!condRes.ok) return condRes;
        const cb = toBoolVal(condRes.value);
        const tRes = evalExpr(expr.consequent, env, smtAnd(guardPc, cb.expr));
        if (!tRes.ok) return tRes;
        const eRes = evalExpr(expr.alternate, env, smtAnd(guardPc, smtNot(cb.expr)));
        if (!eRes.ok) return eRes;
        if (tRes.value.sort === 'Bool' && eRes.value.sort === 'Bool') {
          return { ok: true, value: { sort: 'Bool', expr: smtIte(cb.expr, tRes.value.expr, eRes.value.expr) } };
        }
        const ti = toIntVal(tRes.value);
        const ei = toIntVal(eRes.value);
        return { ok: true, value: { sort: 'Int', expr: smtIte(cb.expr, ti.expr, ei.expr) } };
      }

      case 'CallExpr': {
        const evalArgs = [];
        for (const a of expr.args || []) {
          const ar = evalExpr(a, env, guardPc);
          if (!ar.ok) return ar;
          evalArgs.push(ar.value);
        }
        const callee = expr.callee;
        if ((callee === 'i64' || callee === 'to_int') && evalArgs.length === 1) {
          return { ok: true, value: toIntVal(evalArgs[0]) };
        }
        if (callee === 'abs' && evalArgs.length === 1) {
          const x = toIntVal(evalArgs[0]);
          state.sideChecks.push({
            kind: 'i64_bounds',
            guard: guardPc,
            goal: `(not (= ${x.expr} ${smtInt(SMTLIB_I64_MIN)}))`,
            title: `${fnDecl.name}: abs(x) i64_min overflow safety`,
          });
          return { ok: true, value: { sort: 'Int', expr: `(ite (< ${x.expr} 0) (- ${x.expr}) ${x.expr})` } };
        }
        if ((callee === 'min' || callee === '__min_i64') && evalArgs.length === 2) {
          const a = toIntVal(evalArgs[0]);
          const b = toIntVal(evalArgs[1]);
          return { ok: true, value: { sort: 'Int', expr: `(ite (< ${a.expr} ${b.expr}) ${a.expr} ${b.expr})` } };
        }
        if ((callee === 'max' || callee === '__max_i64') && evalArgs.length === 2) {
          const a = toIntVal(evalArgs[0]);
          const b = toIntVal(evalArgs[1]);
          return { ok: true, value: { sort: 'Int', expr: `(ite (> ${a.expr} ${b.expr}) ${a.expr} ${b.expr})` } };
        }

        const targetFn = fnTable.get(callee);
        if (!targetFn) {
          return {
            ok: false,
            code: 'UNSUPPORTED_CALLEE',
            reason: `Call to '${callee}' in '${fnDecl.name}' cannot be symbolically proven (external or memory intrinsic).`,
          };
        }
        if ((targetFn.params || []).length !== evalArgs.length) {
          return {
            ok: false,
            code: 'CALLEE_ARITY_MISMATCH',
            reason: `Call to '${callee}' passed ${evalArgs.length} args, expected ${targetFn.params.length}.`,
          };
        }
        const subArgMap = new Map();
        for (let i = 0; i < targetFn.params.length; i += 1) {
          subArgMap.set(targetFn.params[i], evalArgs[i]);
        }
        const subState = { usesNonLinear: false, sideChecks: [], preNonNegSyms: extractNonNegativeSmtAtoms(guardPc, new Set(state.preNonNegSyms || [])) };
        const subEval = symbolicallyEvaluateIrFunction(targetFn, subArgMap, fnTable, nextStack, subState);
        if (!subEval.ok) return subEval;
        if (subState.usesNonLinear) state.usesNonLinear = true;
        for (const sc of subState.sideChecks) {
          state.sideChecks.push({
            ...sc,
            guard: smtAnd(guardPc, sc.guard),
          });
        }
        if (subEval.unreturnedPc !== 'false') {
          state.sideChecks.push({
            kind: 'exhaustiveness',
            guard: guardPc,
            goal: smtNot(subEval.unreturnedPc),
            title: `${fnDecl.name} -> ${callee}: helper return exhaustiveness`,
          });
        }
        return { ok: true, value: subEval.returnValue };
      }

      case 'PerformExpr':
        return {
          ok: false,
          code: 'EFFECT_PERFORM_UNSUPPORTED',
          reason: `Algebraic effect 'perform ${expr.effect}' in '${fnDecl.name}' requires external world assumptions outside pure SMT proof.`,
        };

      case 'ObjectExpr':
      case 'ArrayExpr':
      case 'MemberExpr':
      case 'IndexExpr':
        return {
          ok: false,
          code: 'COMPOSITE_VALUE_UNSUPPORTED',
          reason: `Composite/heap expression '${expr.kind}' in '${fnDecl.name}' is outside scalar i64/Bool SMT subset.`,
        };

      default:
        return {
          ok: false,
          code: 'UNKNOWN_IR_EXPR',
          reason: `Unsupported IR expression '${expr.kind}' in '${fnDecl.name}'.`,
        };
    }
  }

  function evalStmts(stmts, initialEnv, initialPc) {
    let activePc = initialPc;
    const env = new Map(initialEnv);
    const returns = [];

    for (const stmt of stmts || []) {
      if (activePc === 'false') break;

      switch (stmt.kind) {
        case 'LetStmt': {
          const initRes = evalExpr(stmt.init, env, activePc);
          if (!initRes.ok) return initRes;
          env.set(stmt.name, initRes.value);
          break;
        }

        case 'AssignStmt': {
          if (!stmt.target || stmt.target.kind !== 'Identifier' || !env.has(stmt.target.name)) {
            return {
              ok: false,
              code: 'UNSUPPORTED_ASSIGNMENT_TARGET',
              reason: `Assignment in '${fnDecl.name}' mutates non-local or composite state.`,
            };
          }
          const valRes = evalExpr(stmt.value, env, activePc);
          if (!valRes.ok) return valRes;
          env.set(stmt.target.name, valRes.value);
          break;
        }

        case 'ReturnStmt': {
          const retRes = evalExpr(stmt.argument, env, activePc);
          if (!retRes.ok) return retRes;
          returns.push({ guard: activePc, value: retRes.value });
          activePc = 'false';
          break;
        }

        case 'IfStmt': {
          const condRes = evalExpr(stmt.test, env, activePc);
          if (!condRes.ok) return condRes;
          const cb = toBoolVal(condRes.value);
          const pcThen = smtAnd(activePc, cb.expr);
          const pcElse = smtAnd(activePc, smtNot(cb.expr));

          const thenRes = evalStmts(stmt.consequent || [], env, pcThen);
          if (!thenRes.ok) return thenRes;

          const elseRes = stmt.alternate
            ? evalStmts(stmt.alternate, env, pcElse)
            : { ok: true, activePc: pcElse, env: new Map(env), returns: [] };
          if (!elseRes.ok) return elseRes;

          returns.push(...thenRes.returns, ...elseRes.returns);
          activePc = smtOr(thenRes.activePc, elseRes.activePc);

          for (const k of env.keys()) {
            const tv = thenRes.env.get(k);
            const ev = elseRes.env.get(k);
            if (thenRes.activePc === 'false') {
              env.set(k, ev);
            } else if (elseRes.activePc === 'false') {
              env.set(k, tv);
            } else if (tv.sort === 'Bool' && ev.sort === 'Bool') {
              env.set(k, { sort: 'Bool', expr: smtIte(cb.expr, tv.expr, ev.expr) });
            } else {
              env.set(k, { sort: 'Int', expr: smtIte(cb.expr, toIntVal(tv).expr, toIntVal(ev).expr) });
            }
          }
          break;
        }

        case 'WhileStmt':
          return {
            ok: false,
            code: 'UNBOUNDED_LOOP_UNSUPPORTED',
            reason: `Loop ('while') in '${fnDecl.name}' lacks inductive loop invariants; implementation proof is unsupported.`,
          };

        case 'ExprStmt': {
          const exprRes = evalExpr(stmt.expression, env, activePc);
          if (!exprRes.ok) return exprRes;
          break;
        }

        default:
          return {
            ok: false,
            code: 'UNKNOWN_IR_STMT',
            reason: `Unsupported IR statement '${stmt.kind}' in '${fnDecl.name}'.`,
          };
      }
    }

    return { ok: true, activePc, env, returns };
  }

  const bodyRes = evalStmts(fnDecl.body || [], argMap, 'true');
  if (!bodyRes.ok) return bodyRes;
  if (bodyRes.returns.length === 0) {
    return {
      ok: false,
      code: 'NO_RETURN_STATEMENT',
      reason: `Function '${fnDecl.name}' has no reachable return statement.`,
    };
  }

  const allBool = bodyRes.returns.every((r) => r.value.sort === 'Bool');
  let foldedExpr = allBool
    ? bodyRes.returns[bodyRes.returns.length - 1].value.expr
    : toIntVal(bodyRes.returns[bodyRes.returns.length - 1].value).expr;

  for (let i = bodyRes.returns.length - 2; i >= 0; i -= 1) {
    const r = bodyRes.returns[i];
    const vExpr = allBool ? r.value.expr : toIntVal(r.value).expr;
    foldedExpr = smtIte(r.guard, vExpr, foldedExpr);
  }

  return {
    ok: true,
    returnValue: { sort: allBool ? 'Bool' : 'Int', expr: foldedExpr },
    unreturnedPc: bodyRes.activePc,
  };
}

/**
 * Compiles implementation-to-contract SMT-LIB 2.6 proof obligations from `canonicalGraph.semantic.executableIr`
 * and the declarative `canonicalGraph` contracts. Fails closed whenever implementation proof is unsupported.
 */
export function compileExecutableIrObligations(canonicalGraph, { selfContractedFunctions = [] } = {}) {
  const programIr = canonicalGraph?.semantic?.executableIr || null;
  if (!programIr || typeof programIr !== 'object' || programIr.kind !== 'Program') {
    return {
      hasImplementation: false,
      supported: false,
      status: 'NO_IMPLEMENTATION_PRESENT',
      obligations: [],
      provenFunctions: [],
      unsupportedReasons: [],
    };
  }

  const domain = String(canonicalGraph?.semantic?.domain || programIr.domain || 'Unknown');
  const unsupportedReasons = [];

  if (Array.isArray(programIr.imports) && programIr.imports.length > 0 && programIr.linked !== true) {
    unsupportedReasons.push({
      code: 'UNLINKED_CAPABILITY_IMPORTS',
      message: `ProgramIR in domain '${domain}' contains unlinked capability imports.`,
    });
  }

  if (Array.isArray(programIr.stateDecls) && programIr.stateDecls.length > 0) {
    unsupportedReasons.push({
      code: 'MUTABLE_MODULE_STATE_UNSUPPORTED',
      message: `ProgramIR in domain '${domain}' declares mutable module state (${programIr.stateDecls.map((s) => s.name).join(', ')}); stateful transition invariants require inductive state-machine synthesis.`,
    });
  }

  const allFns = Array.isArray(programIr.functions) ? programIr.functions : [];
  const fnTable = new Map(allFns.map((f) => [f.name, f]));
  const exportedFns = allFns.filter((f) => f.exported);

  if (exportedFns.length === 0) {
    unsupportedReasons.push({
      code: 'NO_EXPORTED_FUNCTIONS',
      message: `ProgramIR in domain '${domain}' exports 0 functions.`,
    });
  }

  const behaviors = Array.isArray(canonicalGraph?.semantic?.behaviors) ? canonicalGraph.semantic.behaviors : [];
  const behaviorByKey = new Map();
  for (const beh of behaviors) {
    const key = canonicalBehaviorFnKey(beh.name);
    if (behaviorByKey.has(key)) {
      unsupportedReasons.push({
        code: 'AMBIGUOUS_BEHAVIOR_BINDING',
        message: `Multiple normative behaviors normalize to '${key}' in domain '${domain}'.`,
      });
    }
    behaviorByKey.set(key, beh);
  }

  // Exported functions verified against their own requires/ensures (function-body VCs) need no
  // behavior binding; their body obligations are proven by the caller and ANDed into the verdict.
  const selfContractedSet = new Set(selfContractedFunctions);
  const selfContracted = [];
  const exportedByKey = new Map();
  for (const fn of exportedFns) {
    const key = canonicalBehaviorFnKey(fn.name);
    exportedByKey.set(key, fn);
    if (!behaviorByKey.has(key) && selfContractedSet.has(fn.name)) {
      selfContracted.push(fn.name);
    } else if (!behaviorByKey.has(key)) {
      unsupportedReasons.push({
        code: 'UNBOUND_EXPORTED_FUNCTION',
        functionName: fn.name,
        message: `Exported implementation function '${fn.name}' has no matching normative behavior contract in domain '${domain}'.`,
      });
    }
  }

  for (const beh of behaviors) {
    const key = canonicalBehaviorFnKey(beh.name);
    if (!exportedByKey.has(key)) {
      unsupportedReasons.push({
        code: 'UNIMPLEMENTED_NORMATIVE_BEHAVIOR',
        behaviorName: beh.name,
        message: `Normative behavior '${beh.name}' in domain '${domain}' has no matching exported function in implementation.`,
      });
    }
  }

  if (unsupportedReasons.length > 0) {
    return {
      hasImplementation: true,
      supported: false,
      status: 'IMPLEMENTATION_PROOF_UNSUPPORTED',
      obligations: [],
      provenFunctions: [],
      selfContractedFunctions: selfContracted,
      unsupportedReasons,
    };
  }

  const contracts = Array.isArray(canonicalGraph?.normative?.contracts)
    ? canonicalGraph.normative.contracts.filter((c) => c.ast && c.kind !== 'decision-policy')
    : [];
  const typeInfo = collectEntityTypeInfo(canonicalGraph);
  const entitiesByName = new Map((canonicalGraph?.semantic?.entities || []).map((e) => [e.name, e]));

  const obligations = [];
  const provenFunctions = [];

  for (const fn of exportedFns.filter((f) => !selfContracted.includes(f.name))) {
    const beh = behaviorByKey.get(canonicalBehaviorFnKey(fn.name));
    const behName = beh.name;
    const behInputs = Array.isArray(beh.inputs) ? beh.inputs : Array.isArray(beh.input) ? beh.input : [];

    if (behInputs.length !== fn.params.length) {
      unsupportedReasons.push({
        code: 'SIGNATURE_ARITY_MISMATCH',
        functionName: fn.name,
        behaviorName: behName,
        message: `Function '${fn.name}' takes ${fn.params.length} params (${fn.params.join(', ')}), but behavior '${behName}' declares ${behInputs.length} inputs (${behInputs.map((i) => i.name).join(', ')}).`,
      });
      continue;
    }

    for (let i = 0; i < fn.params.length; i += 1) {
      if (fn.params[i] !== behInputs[i].name) {
        unsupportedReasons.push({
          code: 'SIGNATURE_PARAM_NAME_MISMATCH',
          functionName: fn.name,
          behaviorName: behName,
          message: `Parameter #${i + 1} of '${fn.name}' is '${fn.params[i]}', but behavior '${behName}' input #${i + 1} is '${behInputs[i].name}'.`,
        });
      }
      const inType = String(behInputs[i].type || '').replace(/\?$/, '');
      if (!['Int', 'Boolean', 'Bool'].includes(inType)) {
        unsupportedReasons.push({
          code: 'NON_SCALAR_CONTRACT_INPUT',
          functionName: fn.name,
          behaviorName: behName,
          message: `Input '${behInputs[i].name}' of '${behName}' has non-scalar type '${behInputs[i].type}'.`,
        });
      }
    }
    if (unsupportedReasons.length > 0) continue;

    const baseDecls = new Map();
    const argMap = new Map();
    const inputBoundExprs = [];

    for (let i = 0; i < fn.params.length; i += 1) {
      const pName = fn.params[i];
      const inType = String(behInputs[i].type || '').replace(/\?$/, '');
      const sym = sanitizeSym(`input_${pName}`);
      if (inType === 'Boolean' || inType === 'Bool') {
        baseDecls.set(sym, 'Bool');
        argMap.set(pName, { sort: 'Bool', expr: sym });
      } else {
        baseDecls.set(sym, 'Int');
        argMap.set(pName, { sort: 'Int', expr: sym });
        inputBoundExprs.push(smtInI64Bounds(sym));
      }
    }

    const evalState = { usesNonLinear: false, sideChecks: [] };
    const symOut = symbolicallyEvaluateIrFunction(fn, argMap, fnTable, new Set(), evalState);
    if (!symOut.ok) {
      unsupportedReasons.push({
        code: symOut.code,
        functionName: fn.name,
        behaviorName: behName,
        message: symOut.reason,
      });
      continue;
    }

    const preClauses = contracts.filter((c) => c.behavior === behName && c.kind === 'precondition');
    const postClauses = contracts.filter((c) => c.behavior === behName && c.kind === 'postcondition');
    const behInvs = contracts.filter((c) => c.behavior === behName && c.kind === 'behavior-invariant');

    const preCtx = createSmtTranslationContext(typeInfo);
    for (const [k, s] of baseDecls.entries()) preCtx.declare(k, s);

    const preExprs = [];
    let preFailed = false;
    for (const pre of preClauses) {
      const t = translateIslExprToSmt(pre.ast, preCtx, { useOld: true, expectedSort: 'Bool' });
      if (!t.ok || t.sort !== 'Bool') {
        unsupportedReasons.push({
          code: 'UNTRANSLATABLE_PRECONDITION',
          behaviorName: behName,
          message: `Precondition '${pre.expression}' could not be lowered to Bool SMT-LIB 2.6.`,
        });
        preFailed = true;
        break;
      }
      preExprs.push({ id: pre.id, expression: pre.expression, expr: t.expr });
    }
    if (preFailed) continue;

    const ungroundedPreVars = [...preCtx.vars.keys()].filter((v) => !baseDecls.has(v));
    if (ungroundedPreVars.length > 0) {
      unsupportedReasons.push({
        code: 'UNGROUNDED_PRECONDITION_STATE_VARS',
        behaviorName: behName,
        functionName: fn.name,
        message: `Preconditions of '${behName}' reference state variables (${ungroundedPreVars.join(', ')}) not passed as parameters to '${fn.name}'.`,
      });
      continue;
    }

    const baseLogic = evalState.usesNonLinear || preCtx.usesNonLinear ? 'QF_NIA' : 'QF_LIA';
    const combinedPreAndBounds = [...inputBoundExprs, ...preExprs.map((p) => p.expr)];
    const preConjExpr =
      combinedPreAndBounds.length === 0
        ? 'true'
        : combinedPreAndBounds.length === 1
          ? combinedPreAndBounds[0]
          : `(and ${combinedPreAndBounds.join(' ')})`;

    const baseDeclarationsList = [...baseDecls.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, sort]) => ({ name, sort }));

    obligations.push(
      buildSmtScript({
        id: `impl.${sanitizeSym(fn.name)}.preconditions_non_vacuous`,
        domain,
        behavior: behName,
        title: `${fn.name}: preconditions and i64 input bounds are jointly satisfiable`,
        description: `Prevents vacuous formal proofs caused by contradictory preconditions on '${behName}'.`,
        logic: baseLogic,
        declarations: baseDeclarationsList,
        assumptions: [],
        goal: preConjExpr,
        checkSatisfiable: true,
      }),
    );

    const commonAssumptions = [
      ...inputBoundExprs.map((expr) => ({ comment: 'WebAssembly signed 64-bit i64 parameter bound', expr })),
      ...preExprs.map((p) => ({ comment: `Precondition ${p.id}: ${p.expression}`, expr: p.expr })),
    ];

    if (symOut.unreturnedPc !== 'false') {
      obligations.push(
        buildSmtScript({
          id: `impl.${sanitizeSym(fn.name)}.return_exhaustiveness`,
          domain,
          behavior: behName,
          title: `${fn.name}: all reachable paths return a value`,
          description: `Proves no control-flow path in '${fn.name}' falls through without an explicit return under preconditions.`,
          logic: baseLogic,
          declarations: baseDeclarationsList,
          assumptions: commonAssumptions,
          goal: smtNot(symOut.unreturnedPc),
        }),
      );
    }

    for (let idx = 0; idx < evalState.sideChecks.length; idx += 1) {
      const sc = evalState.sideChecks[idx];
      obligations.push(
        buildSmtScript({
          id: `impl.${sanitizeSym(fn.name)}.${sc.kind}_${idx + 1}`,
          domain,
          behavior: behName,
          title: sc.title,
          description: `Runtime safety obligation (${sc.kind}) extracted directly from ProgramIR of '${fn.name}'.`,
          logic: baseLogic,
          declarations: baseDeclarationsList,
          assumptions: commonAssumptions,
          goal: smtImplies(sc.guard, sc.goal),
        }),
      );
    }

    const retSort = symOut.returnValue.sort;
    const allowedResultVars = new Set(['result_value', 'result_value_1', 'result_value_0', 'result_1', 'result_0']);
    const extraEntityInvClauses = [];

    const outObj = beh.outputs || beh.output || {};
    const outTypeName = String(outObj.success || outObj.type || '').trim();
    if (outTypeName && entitiesByName.has(outTypeName)) {
      const outEnt = entitiesByName.get(outTypeName);
      const entFields = Array.isArray(outEnt.fields) ? outEnt.fields : [];
      if (entFields.length !== 1) {
        unsupportedReasons.push({
          code: 'MULTI_FIELD_OUTPUT_ENTITY_ON_SCALAR_FN',
          functionName: fn.name,
          behaviorName: behName,
          message: `Scalar function '${fn.name}' cannot bind multi-field output entity '${outTypeName}' (${entFields.map((f) => f.name).join(', ')}); declare a single-field scalar output entity.`,
        });
        continue;
      }
      const singleField = entFields[0].name;
      allowedResultVars.add(sanitizeSym(`result_${singleField}`));
      allowedResultVars.add(sanitizeSym(`result_${singleField}_1`));
      allowedResultVars.add(sanitizeSym(`result_${singleField}_0`));

      const entInvs = contracts.filter((c) => c.kind === 'entity-invariant' && c.entity === outTypeName);
      for (const inv of entInvs) {
        extraEntityInvClauses.push({
          id: `entity_inv_${sanitizeSym(inv.id)}`,
          expression: `${outTypeName}.${inv.expression}`,
          ast: inv.ast,
          selfPrefix: 'result',
        });
      }
    }

    const allPostGoals = [];
    for (const c of postClauses) {
      const subAsts = flattenIslAndClauses(c.ast);
      subAsts.forEach((subAst, subIdx) => {
        allPostGoals.push({
          id: subAsts.length > 1 ? `${c.id}_part_${subIdx + 1}` : c.id,
          expression: c.expression,
          ast: subAst,
          selfPrefix: null,
        });
      });
    }
    for (const c of behInvs) {
      allPostGoals.push({ id: c.id, expression: c.expression, ast: c.ast, selfPrefix: null });
    }
    allPostGoals.push(...extraEntityInvClauses);

    if (allPostGoals.length === 0) {
      unsupportedReasons.push({
        code: 'MISSING_POSTCONDITIONS',
        functionName: fn.name,
        behaviorName: behName,
        message: `Behavior '${behName}' declares 0 postconditions or output invariants constraining '${fn.name}'.`,
      });
      continue;
    }

    let constrainedResultAtLeastOnce = false;

    for (let gIdx = 0; gIdx < allPostGoals.length; gIdx += 1) {
      const g = allPostGoals[gIdx];
      const goalCtx = createSmtTranslationContext(typeInfo);
      for (const [k, s] of baseDecls.entries()) goalCtx.declare(k, s);

      const goalT = translateIslExprToSmt(g.ast, goalCtx, {
        useOld: false,
        selfPrefix: g.selfPrefix,
        expectedSort: 'Bool',
      });
      if (!goalT.ok || goalT.sort !== 'Bool') {
        unsupportedReasons.push({
          code: 'UNTRANSLATABLE_POSTCONDITION',
          functionName: fn.name,
          behaviorName: behName,
          message: `Postcondition '${g.expression}' in '${behName}' could not be lowered to Bool SMT-LIB 2.6.`,
        });
        break;
      }

      const usedResultVars = [];
      let hasUngroundedVar = false;
      for (const [vName] of goalCtx.vars.entries()) {
        if (baseDecls.has(vName)) continue;
        if (allowedResultVars.has(vName)) {
          usedResultVars.push(vName);
          continue;
        }
        unsupportedReasons.push({
          code: 'UNGROUNDED_POSTCONDITION_VARIABLE',
          functionName: fn.name,
          behaviorName: behName,
          variable: vName,
          message: `Postcondition '${g.expression}' in '${behName}' references ungrounded variable '${vName}' not produced by '${fn.name}'.`,
        });
        hasUngroundedVar = true;
        break;
      }
      if (hasUngroundedVar) break;

      if (usedResultVars.length > 0) {
        constrainedResultAtLeastOnce = true;
      }

      const goalDecls = new Map(baseDecls);
      let effectiveGoalExpr = goalT.expr;
      if (usedResultVars.length > 0) {
        const boundExpr =
          (goalCtx.vars.get(usedResultVars[0]) || retSort) === 'Bool'
            ? toBoolVal(symOut.returnValue).expr
            : toIntVal(symOut.returnValue).expr;
        const leaves = collectIteLeaves(boundExpr);
        const branchGoals = leaves.map(({ guard, leafExpr }) => {
          const symMap = new Map(usedResultVars.map((rv) => [rv, leafExpr]));
          return smtImplies(guard, substituteSmtSymbol(goalT.expr, symMap));
        });
        effectiveGoalExpr = branchGoals.length === 1 ? branchGoals[0] : `(and ${branchGoals.join(' ')})`;
      }

      const logic = evalState.usesNonLinear || preCtx.usesNonLinear || goalCtx.usesNonLinear ? 'QF_NIA' : 'QF_LIA';
      const declList = [...goalDecls.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([name, sort]) => ({ name, sort }));

      obligations.push(
        buildSmtScript({
          id: `impl.${sanitizeSym(fn.name)}.post_${sanitizeSym(g.id || `g_${gIdx + 1}`)}`,
          domain,
          behavior: behName,
          title: `${fn.name} satisfies ${behName}: ${g.expression}`,
          description: `Proves actual ProgramIR implementation of '${fn.name}' satisfies normative requirement '${g.expression}'.`,
          logic,
          declarations: declList,
          assumptions: commonAssumptions,
          goal: effectiveGoalExpr,
        }),
      );
    }

    if (unsupportedReasons.length > 0) continue;

    if (!constrainedResultAtLeastOnce) {
      unsupportedReasons.push({
        code: 'VACUOUS_CONTRACT_NO_RESULT_CONSTRAINT',
        functionName: fn.name,
        behaviorName: behName,
        message: `Postconditions of '${behName}' never reference the return value ('result') of '${fn.name}'.`,
      });
      continue;
    }

    provenFunctions.push({
      functionName: fn.name,
      behaviorName: behName,
      params: [...fn.params],
      returnSort: symOut.returnValue.sort,
    });
  }

  if (unsupportedReasons.length > 0) {
    return {
      hasImplementation: true,
      supported: false,
      status: 'IMPLEMENTATION_PROOF_UNSUPPORTED',
      obligations: [],
      provenFunctions: [],
      unsupportedReasons,
    };
  }

  return {
    hasImplementation: true,
    supported: true,
    status: 'IMPLEMENTATION_OBLIGATIONS_COMPILED',
    obligations,
    provenFunctions,
    selfContractedFunctions: selfContracted,
    unsupportedReasons: [],
  };
}

/**
 * Cryptographically binds verification evidence to exact contract, executable IR,
 * compiler identity, and emitted artifact hashes, while explicitly separating
 * formal correctness, translation equivalence, and behavioral testing.
 */
export function buildBoundVerificationEvidence({
  contractSource = '',
  canonicalGraph,
  smtReport,
  emittedArtifacts = {},
  translationEquivalence = null,
  behavioralTesting = null,
} = {}) {
  const compilerIdentity = getProverCompilerIdentity();
  const contractSha256 = sha256Hex(String(contractSource || ''));
  const contractsHash = canonicalGraph?.normative?.contractsHash || null;
  const graphHash = canonicalGraph?.graphHash || null;
  const executableIrHash = canonicalGraph?.semantic?.executableIrHash || null;

  const artifactHashes = {
    wasmSha256: emittedArtifacts.wasmBytes ? sha256Hex(Buffer.from(emittedArtifacts.wasmBytes)) : null,
    esmSha256: typeof emittedArtifacts.esmSource === 'string' ? sha256Hex(emittedArtifacts.esmSource) : null,
    pythonSha256: typeof emittedArtifacts.pythonSource === 'string' ? sha256Hex(emittedArtifacts.pythonSource) : null,
  };

  const formalPassed = Boolean(
    smtReport &&
    smtReport.ok === true &&
    smtReport.tier === 'PROVEN_DUAL_SMT' &&
    smtReport.implementationProven === true &&
    smtReport.verificationClass === 'FORMAL_IMPLEMENTATION_AND_CONTRACT_PROVEN' &&
    smtReport.graphHash === graphHash &&
    smtReport.executableIrHash === executableIrHash,
  );

  const coreEvidence = {
    schema: 'islx.bound-verification-evidence.v2',
    formalCorrectness: {
      status: formalPassed ? 'PROVEN_IMPLEMENTATION_DUAL_SMT' : smtReport?.tier || 'UNPROVEN',
      proven: formalPassed,
      verificationClass: smtReport?.verificationClass || 'UNPROVEN',
      solvers: smtReport?.solvers || null,
      totalObligations: smtReport?.totalObligations ?? 0,
      provenCount: smtReport?.provenCount ?? 0,
      implementationObligationsCount: smtReport?.implementationProof?.obligationCount ?? 0,
      obligationsDigestSha256: smtReport?.obligationsDigestSha256 || null,
    },
    translationEquivalence: translationEquivalence
      ? {
          status: translationEquivalence.passed ? 'BOUNDED_DIFFERENTIAL_PARITY_PASSED' : 'DIFFERENTIAL_PARITY_FAILED',
          passed: Boolean(translationEquivalence.passed),
          isFormalCorrectnessProof: false,
          vectorsChecked: translationEquivalence.vectorsChecked ?? 0,
          sourceRuntime: translationEquivalence.sourceRuntime || 'javascript',
          targetRuntime: translationEquivalence.targetRuntime || 'wasm-i64',
        }
      : {
          status: 'NOT_RUN',
          passed: false,
          isFormalCorrectnessProof: false,
          vectorsChecked: 0,
        },
    behavioralTesting: behavioralTesting
      ? {
          status: behavioralTesting.passed ? 'BEHAVIORAL_SUITE_PASSED' : 'BEHAVIORAL_SUITE_FAILED',
          passed: Boolean(behavioralTesting.passed),
          isFormalCorrectnessProof: false,
          suite: behavioralTesting.suite || 'custom',
          casesChecked: behavioralTesting.casesChecked ?? 0,
        }
      : {
          status: 'NOT_RUN',
          passed: false,
          isFormalCorrectnessProof: false,
          casesChecked: 0,
        },
    bindings: {
      contractSha256,
      contractsHash,
      graphHash,
      executableIrHash,
      compilerIdentityId: compilerIdentity.id,
      compilerFingerprintSha256: compilerIdentity.fingerprintSha256,
      artifacts: artifactHashes,
    },
  };

  const evidenceSha256 = sha256Hex(JSON.stringify(coreEvidence));
  return {
    ...coreEvidence,
    evidenceSha256,
  };
}

/**
 * Verifies that bound verification evidence matches the live contract, IR, compiler identity, and emitted artifacts.
 */
export function verifyBoundVerificationEvidence(
  evidence,
  {
    expectedContractSource = undefined,
    expectedContractsHash = undefined,
    expectedGraphHash = undefined,
    expectedExecutableIrHash = undefined,
    expectedWasmBytes = undefined,
    expectedEsmSource = undefined,
    requireFormalImplementationProof = true,
  } = {},
) {
  if (!evidence || typeof evidence !== 'object' || evidence.schema !== 'islx.bound-verification-evidence.v2') {
    return { ok: false, code: 'MISSING_OR_LEGACY_EVIDENCE', reason: 'Bound v2 verification evidence required.' };
  }
  const { evidenceSha256, ...core } = evidence;
  if (sha256Hex(JSON.stringify(core)) !== evidenceSha256) {
    return { ok: false, code: 'EVIDENCE_DIGEST_TAMPERED', reason: 'Verification evidence SHA-256 digest mismatch.' };
  }

  const currentCompiler = getProverCompilerIdentity();
  if (evidence.bindings?.compilerFingerprintSha256 !== currentCompiler.fingerprintSha256) {
    return {
      ok: false,
      code: 'COMPILER_IDENTITY_CHANGED',
      reason: 'Compiler or SMT prover code changed since verification evidence was produced; re-verification required.',
    };
  }

  if (expectedContractSource !== undefined && sha256Hex(String(expectedContractSource)) !== evidence.bindings?.contractSha256) {
    return { ok: false, code: 'CONTRACT_SOURCE_HASH_MISMATCH', reason: 'Contract source SHA-256 mismatch.' };
  }
  if (expectedContractsHash !== undefined && expectedContractsHash !== evidence.bindings?.contractsHash) {
    return { ok: false, code: 'CONTRACTS_HASH_MISMATCH', reason: 'Normative contractsHash mismatch.' };
  }
  if (expectedGraphHash !== undefined && expectedGraphHash !== evidence.bindings?.graphHash) {
    return { ok: false, code: 'GRAPH_HASH_MISMATCH', reason: 'Canonical graphHash mismatch.' };
  }
  if (expectedExecutableIrHash !== undefined && expectedExecutableIrHash !== evidence.bindings?.executableIrHash) {
    return { ok: false, code: 'EXECUTABLE_IR_HASH_MISMATCH', reason: 'Executable ProgramIR hash mismatch.' };
  }
  if (
    expectedWasmBytes !== undefined &&
    sha256Hex(Buffer.from(expectedWasmBytes)) !== evidence.bindings?.artifacts?.wasmSha256
  ) {
    return { ok: false, code: 'WASM_ARTIFACT_HASH_MISMATCH', reason: 'Emitted .wasm binary hash does not match bound evidence.' };
  }
  if (expectedEsmSource !== undefined && sha256Hex(String(expectedEsmSource)) !== evidence.bindings?.artifacts?.esmSha256) {
    return { ok: false, code: 'ESM_ARTIFACT_HASH_MISMATCH', reason: 'Emitted .mjs source hash does not match bound evidence.' };
  }

  if (requireFormalImplementationProof && evidence.formalCorrectness?.proven !== true) {
    return {
      ok: false,
      code: 'FORMAL_IMPLEMENTATION_PROOF_REQUIRED',
      reason: `Formal implementation proof unavailable (status=${evidence.formalCorrectness?.status || 'UNKNOWN'}); behavioral or translation-equivalence checks cannot substitute.`,
    };
  }

  return { ok: true, code: 'BOUND_EVIDENCE_VERIFIED', reason: null };
}
