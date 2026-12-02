// Verification-condition generator for executable ISLX function bodies.
//
// Derives SMT-LIB obligations from the implementation AST itself (no domain names,
// no regex over spec text). Semantics mirror packages/kernel/interpreter.mjs:
//   - bigint (i64) values: wrapping 64-bit two's-complement, encoded exactly as (_ BitVec 64)
//   - JS numbers: exact integer arithmetic, with an obligation that every +,-,* result
//     stays within ±(2^53-1) (where IEEE-754 is exact); bitwise ops use ToInt32 semantics
//   - strings (SMT String theory), null, object literals, byte buffers (modelled by length;
//     contents are unconstrained), and untrusted JSON input values (tagged unions)
//
// Contract syntax (optional, per function / loop):
//   fn f(n) requires n >= 0n ensures result >= 1n { ... }
//   fn decode(params) implements DecodeFrame { ... }   // check the spec behavior against this body
//   while (i < n) invariant i <= n invariant acc >= 0n { ... }   // inductive summary
//   while (i < n) unroll 64 { ... }   // exact bounded unrolling; proves exit within 64 iterations
//
// Guarantee: partial correctness plus absence of modelled runtime errors. For every path
// that returns, `ensures` and linked behavior postconditions hold; every reachable
// division, linear-memory / byte-buffer access, member access and callee precondition is
// safe; loop invariants hold on entry and are preserved. Termination is NOT proved.
// Assumptions: i64 parameters are integers in i64 range; JSON numbers are integers within
// ±(2^53-1); byte-buffer lengths stay below 2^32 (JS strings cannot encode more).
// Only functions that declare requires/ensures/invariant/unroll/implements are verified;
// others are listed as skipped. Anything outside the supported fragment fails closed.

import { parseImplementation } from '../kernel/parser.mjs';
import { WASM_MEMORY_BYTES } from '../kernel/intrinsics.mjs';
import { finalizeObligation } from './smtlib.mjs';

const BV = '(_ BitVec 64)';
const TAG = '(_ BitVec 8)';
const MAX_PATHS = 4096;
const SAFE = (1n << 53n) - 1n;
const MAX_BUF = (1n << 32n) - 1n; // JS strings cannot encode larger buffers
const T = { NULL: 0, BOOL: 1, NUM: 2, STR: 3, OBJ: 4 };

class Unsupported extends Error {}
const unsupported = (msg) => {
  throw new Unsupported(msg);
};
class LinkUnsupported extends Error {}
class MissingField extends Error {}

const bvLit = (v) => `(_ bv${BigInt.asUintN(64, BigInt(v))} 64)`;
const tagLit = (t) => `(_ bv${t} 8)`;
const andAll = (xs) => (xs.length === 0 ? 'true' : xs.length === 1 ? xs[0] : `(and ${xs.join(' ')})`);
const inRange = (x, lo, hi) => `(and (bvsge ${x} ${bvLit(lo)}) (bvsle ${x} ${bvLit(hi)}))`;
const isSafe = (x) => inRange(x, -SAFE, SAFE);

function smtStr(s) {
  let out = '"';
  for (const ch of String(s)) {
    const c = ch.codePointAt(0);
    if (ch === '"') out += '""';
    else if (c >= 0x20 && c <= 0x7e && ch !== '\\') out += ch;
    else out += `\\u{${c.toString(16)}}`;
  }
  return `${out}"`;
}

// Decimal integer strings accepted by toI64 (whitespace trimming not modelled: stricter, so sound).
const NUMERIC_RE = '(re.++ (re.opt (re.union (str.to_re "+") (str.to_re "-"))) (re.+ (re.range "0" "9")))';

const BV_BINOPS = { '+': 'bvadd', '-': 'bvsub', '*': 'bvmul', '/': 'bvsdiv', '%': 'bvsrem', '&': 'bvand', '|': 'bvor', '^': 'bvxor' };
const SHIFT_OPS = { '<<': 'bvshl', '>>': 'bvashr', '>>>': 'bvlshr' };
const CMP_OPS = { '<': 'bvslt', '<=': 'bvsle', '>': 'bvsgt', '>=': 'bvsge' };
const WRAP_INTRINSICS = { i64_wrap_add: 'bvadd', i64_wrap_sub: 'bvsub', i64_wrap_mul: 'bvmul', i64_and: 'bvand', i64_or: 'bvor', i64_xor: 'bvxor' };
const SHIFT_INTRINSICS = { i64_shl: 'bvshl', i64_shr: 'bvashr', i64_ushr: 'bvlshr' };
const CMP_INTRINSICS = { i64_lt: 'bvslt', i64_lte: 'bvsle', i64_gt: 'bvsgt', i64_gte: 'bvsge' };
const BYTES_CTORS = new Set(['bytes_empty', 'bytes_new', 'bytes_slice', 'bytes_concat']);
const SPEC_PURE = new Set(['bytes_len', 'len']);

// Value kinds. BV/Bool/String carry an SMT term; the rest are tracked structurally.
//   { sort: BV, smt, typed: 'i64' | 'num' | 'mixed' }   { sort: 'Bool', smt }   { sort: 'String', smt }
//   { sort: 'Null' }   { sort: 'Obj', fields: Map }   { sort: 'Bytes', cell }   { sort: 'Dyn', id }
const val = (sort, smt, typed) => ({ sort, smt, typed });
const NULL = { sort: 'Null' };
const isSmtSort = (s) => s === BV || s === 'Bool' || s === 'String';

function cloneState(st) {
  return {
    env: new Map(st.env),
    pc: [...st.pc],
    approx: st.approx,
    heap: new Map(st.heap),
    arrs: new Map(st.arrs),
    scopes: st.scopes.map((s) => ({ declared: new Set(s.declared), saved: new Map(s.saved) })),
  };
}

function assignedNames(stmts, out = new Set()) {
  for (const s of stmts || []) {
    if (s.kind === 'AssignStmt' && s.target.kind === 'Identifier') out.add(s.target.name);
    if (s.kind === 'IfStmt') {
      assignedNames(s.consequent, out);
      assignedNames(s.alternate, out);
    }
    if (s.kind === 'WhileStmt') assignedNames(s.body, out);
  }
  return out;
}

function walkExprs(stmts, visit) {
  const ex = (e) => {
    if (!e || typeof e !== 'object') return;
    if (Array.isArray(e)) return e.forEach(ex);
    if (e.kind) visit(e);
    for (const v of Object.values(e)) if (v && typeof v === 'object') ex(v);
  };
  ex(stmts);
}

function hasContracts(fn) {
  const loopInv = (stmts) =>
    (stmts || []).some(
      (s) =>
        (s.kind === 'WhileStmt' && (s.invariants?.length || s.unroll !== undefined || loopInv(s.body))) ||
        (s.kind === 'IfStmt' && (loopInv(s.consequent) || loopInv(s.alternate))),
    );
  return Boolean(fn.implements || fn.requires?.length || fn.ensures?.length || loopInv(fn.body));
}

// A callee whose every `return x` returns a local bound to a byte-buffer constructor returns bytes.
function returnsBytes(fn) {
  const lets = new Map();
  const returns = [];
  walkExprs(fn.body, (n) => {
    if (n.kind === 'LetStmt') lets.set(n.name, n.init);
    if (n.kind === 'ReturnStmt') returns.push(n.argument);
  });
  return (
    returns.length > 0 &&
    returns.every((r) => r.kind === 'Identifier' && lets.get(r.name)?.kind === 'CallExpr' && BYTES_CTORS.has(lets.get(r.name).callee))
  );
}

function sanitize(name) {
  return String(name).replace(/[^A-Za-z0-9_]/g, '_');
}

class FnVerifier {
  constructor(fn, fnTable, behavior = null) {
    this.fn = fn;
    this.fnTable = fnTable;
    this.behavior = behavior;
    this.decls = [];
    this.axioms = [];
    this.dyns = [];
    this.counter = 0;
    this.cellCounter = 0;
    this.inSpec = false;
    this.goals = [];
    this.unlinked = new Map(); // clause expression -> reason
    this.discovery = 0; // >0 while inferring array element shapes (no obligations)
    this.returnShape = undefined;
  }

  fresh(base, sort) {
    const name = `${sanitize(base)}__${this.counter++}`;
    this.decls.push({ name, sort });
    return name;
  }

  oblige(st, guard, kind, title, goal, extra = {}) {
    if (this.inSpec || this.discovery) return;
    const pc = [...st.pc, ...guard];
    const last = this.goals[this.goals.length - 1];
    // Many safe-integer checks share one program point: merge them (equivalent conjunction).
    if (
      kind === 'safe-integer' && last?.kind === 'safe-integer' && last.approx === st.approx &&
      last.pc.length === pc.length && last.pc.every((x, i) => x === pc[i])
    ) {
      last.goal = `(and ${last.goal} ${goal})`;
      last.count += 1;
      last.title = `${last.count} JS-number results stay within ±(2^53-1)`;
      return;
    }
    this.goals.push({ kind, title, pc, goal, approx: st.approx, count: 1, ...extra });
  }

  assume(st, guard, fact) {
    st.pc.push(guard.length ? `(=> ${andAll(guard)} ${fact})` : fact);
  }

  // Bind a term to a fresh constant so terms stay small across long straight-line code.
  bind(st, base, v) {
    if (!isSmtSort(v.sort)) return v;
    const name = this.fresh(base, v.sort);
    st.pc.push(`(= ${name} ${v.smt})`);
    return { ...v, smt: name };
  }

  requireBv(v, what) {
    if (v.sort !== BV) unsupported(`${what}: expected integer operand, got ${v.sort === BV ? 'integer' : v.sort}`);
    return v;
  }

  freshNum(st, guard, base, lo, hi) {
    const v = this.fresh(base, BV);
    this.assume(st, guard, inRange(v, lo, hi));
    return val(BV, v, 'num');
  }

  // ---- untrusted JSON values -------------------------------------------

  newDyn(base) {
    const id = this.dyns.length;
    const d = {
      tag: this.fresh(`${base}_tag`, TAG),
      num: this.fresh(`${base}_num`, BV),
      str: this.fresh(`${base}_str`, 'String'),
      b: this.fresh(`${base}_bool`, 'Bool'),
      fields: new Map(),
      base,
    };
    this.axioms.push(`(bvule ${d.tag} ${tagLit(5)})`, isSafe(d.num));
    this.dyns.push(d);
    return { sort: 'Dyn', id };
  }

  dynField(dv, field) {
    const d = this.dyns[dv.id];
    if (!d.fields.has(field)) {
      const child = this.newDyn(`${d.base}_${field}`);
      const hk = this.fresh(`${d.base}_has_${field}`, 'Bool');
      const c = this.dyns[child.id];
      this.axioms.push(`(=> ${hk} (= ${d.tag} ${tagLit(T.OBJ)}))`, `(=> (not ${hk}) (= ${c.tag} ${tagLit(T.NULL)}))`);
      d.fields.set(field, { child, hk });
    }
    return d.fields.get(field);
  }

  // `dv` is the same JSON value as `v` (scalar or another input value).
  dynEqual(dv, v) {
    const d = this.dyns[dv.id];
    if (v.sort === 'Dyn') {
      const o = this.dyns[v.id];
      return `(and (= ${d.tag} ${o.tag}) (= ${d.num} ${o.num}) (= ${d.str} ${o.str}) (= ${d.b} ${o.b}))`;
    }
    return this.eqVals(dv, v);
  }

  dynIs(dv, tag) {
    return `(= ${this.dyns[dv.id].tag} ${tagLit(tag)})`;
  }

  // ---- generic value helpers ------------------------------------------

  truthy(v) {
    switch (v.sort) {
      case 'Bool':
        return v.smt;
      case BV:
        return `(not (= ${v.smt} ${bvLit(0)}))`;
      case 'String':
        return `(not (= ${v.smt} ""))`;
      case 'Null':
        return 'false';
      case 'Obj':
      case 'Bytes':
        return 'true';
      case 'Dyn': {
        const d = this.dyns[v.id];
        return `(ite (= ${d.tag} ${tagLit(T.NULL)}) false (ite (= ${d.tag} ${tagLit(T.BOOL)}) ${d.b} (ite (= ${d.tag} ${tagLit(T.NUM)}) (not (= ${d.num} ${bvLit(0)})) (ite (= ${d.tag} ${tagLit(T.STR)}) (not (= ${d.str} "")) true))))`;
      }
      default:
        return unsupported(`truthiness of ${v.sort}`);
    }
  }

  // Strict equality following interpreter valuesEqual (number/bigint compare by value).
  eqVals(l, r) {
    if (l.sort === 'Dyn' && r.sort === 'Dyn') unsupported('=== between two untrusted input values');
    if (r.sort === 'Dyn') return this.eqVals(r, l);
    if (l.sort === 'Dyn') {
      const d = this.dyns[l.id];
      switch (r.sort) {
        case 'Null':
          return this.dynIs(l, T.NULL);
        case 'String':
          return `(and ${this.dynIs(l, T.STR)} (= ${d.str} ${r.smt}))`;
        case BV:
          return `(and ${this.dynIs(l, T.NUM)} (= ${d.num} ${r.smt}))`;
        case 'Bool':
          return `(and ${this.dynIs(l, T.BOOL)} (= ${d.b} ${r.smt}))`;
        default:
          return unsupported(`=== between input value and ${r.sort}`);
      }
    }
    if (l.sort === 'Null' || r.sort === 'Null') return l.sort === r.sort ? 'true' : 'false';
    if (l.sort === 'Obj' || l.sort === 'Bytes' || r.sort === 'Obj' || r.sort === 'Bytes') unsupported('=== on objects or byte buffers (identity)');
    if (l.sort !== r.sort) return 'false';
    return `(= ${l.smt} ${r.smt})`;
  }

  // Evaluate a contract expression in an explicit environment.
  evalSpec(expr, env, st, guard) {
    const saved = { env: st.env, inSpec: this.inSpec };
    st.env = env;
    this.inSpec = true;
    try {
      const v = this.evalExpr(expr, st, guard);
      if (v.sort !== 'Bool') unsupported('contract clause must be a boolean expression');
      return v.smt;
    } finally {
      st.env = saved.env;
      this.inSpec = saved.inSpec;
    }
  }

  evalExpr(e, st, guard) {
    switch (e.kind) {
      case 'Literal':
        if (e.literalType === 'bool') return val('Bool', String(e.value), 'bool');
        if (e.literalType === 'bigint') return val(BV, bvLit(BigInt(e.value)), 'i64');
        if (e.literalType === 'int') {
          if (!Number.isInteger(e.value) || BigInt(e.value) > SAFE || BigInt(e.value) < -SAFE) unsupported(`non-safe-integer literal ${e.value}`);
          return val(BV, bvLit(e.value), this.inSpec ? 'i64' : 'num');
        }
        if (e.literalType === 'string') return val('String', smtStr(e.value));
        if (e.literalType === 'null') return NULL;
        return unsupported(`${e.literalType} literal`);

      case 'Identifier':
        if (!st.env.has(e.name)) unsupported(`unbound or global identifier '${e.name}'`);
        return st.env.get(e.name);

      case 'ObjectExpr': {
        if (this.inSpec) unsupported('object literals inside contracts');
        const fields = new Map();
        for (const p of e.properties) fields.set(p.key, this.evalExpr(p.value, st, guard));
        return { sort: 'Obj', fields };
      }

      case 'ArrayExpr': {
        if (this.inSpec) unsupported('array literals inside contracts');
        const elems = e.elements.map((x) => this.evalExpr(x, st, guard));
        const arr = this.newArray(st, guard, bvLit(elems.length));
        for (const v of elems) this.setElemShape(st, arr.cell, this.shapeOf(v, st));
        return arr;
      }

      case 'IndexExpr': {
        const o = this.evalExpr(e.object, st, guard);
        const idx = this.evalExpr(e.index, st, guard);
        if (o.sort !== 'Array') unsupported(`indexing into ${o.sort}`);
        this.indexBounds(st, guard, o, idx, 'read');
        return this.readElem(st, guard, o, 'read');
      }

      case 'PerformExpr': {
        if (this.inSpec) unsupported('effects inside contracts');
        this.evalExpr(e.args, st, guard);
        // An effect's result comes from the host: model it as untrusted input.
        return this.newDyn(`effect_${e.effect}`);
      }

      case 'MemberExpr': {
        const o = this.evalExpr(e.object, st, guard);
        if (o.sort === 'Obj') return o.fields.has(e.property) ? o.fields.get(e.property) : NULL;
        if (o.sort === 'Dyn') {
          this.oblige(st, guard, 'runtime-safety', `'.${e.property}' is read from an object`, this.dynIs(o, T.OBJ));
          return this.dynField(o, e.property).child;
        }
        if (o.sort === 'Null') {
          this.oblige(st, guard, 'runtime-safety', `'.${e.property}' is not read from null`, 'false');
          return NULL;
        }
        return unsupported(`member access on ${o.sort}`);
      }

      case 'UnaryExpr': {
        const a = this.evalExpr(e.argument, st, guard);
        if (e.op === '!') return val('Bool', `(not ${this.truthy(a)})`, 'bool');
        this.requireBv(a, `unary ${e.op}`);
        if (this.inSpec || a.typed === 'i64') {
          if (e.op === '-') return val(BV, `(bvneg ${a.smt})`, 'i64');
          if (e.op === '~') return val(BV, `(bvnot ${a.smt})`, 'i64');
        } else if (a.typed === 'num') {
          if (e.op === '-') return val(BV, `(bvneg ${a.smt})`, 'num');
          if (e.op === '~') return val(BV, `((_ sign_extend 32) (bvnot ((_ extract 31 0) ${a.smt})))`, 'num');
        } else {
          unsupported(`unary ${e.op} on a value that may be number or bigint`);
        }
        return unsupported(`unary operator ${e.op}`);
      }

      case 'BinaryExpr':
        return this.evalBinary(e, st, guard);

      case 'ConditionalExpr': {
        const c = this.truthy(this.evalExpr(e.test, st, guard));
        const a = this.evalExpr(e.consequent, st, [...guard, c]);
        const b = this.evalExpr(e.alternate, st, [...guard, `(not ${c})`]);
        if ((a.sort === 'Dyn') !== (b.sort === 'Dyn') && (a.sort === 'Dyn' || isSmtSort(a.sort) || a.sort === 'Null') && (b.sort === 'Dyn' || isSmtSort(b.sort) || b.sort === 'Null')) {
          // e.g. `has_key(r, "v") ? r.v : "0"`: a fresh input value equal to whichever branch ran.
          const d = this.newDyn('ternary');
          st.approx = true;
          this.assume(st, guard, `(ite ${c} ${this.dynEqual(d, a)} ${this.dynEqual(d, b)})`);
          return d;
        }
        if (a.sort !== b.sort || !isSmtSort(a.sort)) unsupported('conditional branches must have the same scalar sort');
        return val(a.sort, `(ite ${c} ${a.smt} ${b.smt})`, a.typed === b.typed ? a.typed : 'mixed');
      }

      case 'CallExpr':
        if (this.inSpec && !SPEC_PURE.has(e.callee)) unsupported('function calls inside contracts');
        return this.evalCall(e, st, guard);

      default:
        return unsupported(`expression kind ${e.kind}`);
    }
  }

  evalBinary(e, st, guard) {
    const { op } = e;
    if (op === '&&' || op === '||') {
      const l = this.evalExpr(e.left, st, guard);
      const lc = this.truthy(l);
      const r = this.evalExpr(e.right, st, [...guard, op === '&&' ? lc : `(not ${lc})`]);
      if (l.sort !== 'Bool' || r.sort !== 'Bool') unsupported(`${op} on non-boolean operands (JS value semantics)`);
      return val('Bool', `(${op === '&&' ? 'and' : 'or'} ${l.smt} ${r.smt})`, 'bool');
    }

    const l = this.evalExpr(e.left, st, guard);
    const r = this.evalExpr(e.right, st, guard);

    if (op === '===' || op === '==' || op === '!==' || op === '!=') {
      const eq = this.eqVals(l, r);
      return val('Bool', op.startsWith('!') ? `(not ${eq})` : eq, 'bool');
    }

    this.requireBv(l, op);
    this.requireBv(r, op);

    if (CMP_OPS[op]) return val('Bool', `(${CMP_OPS[op]} ${l.smt} ${r.smt})`, 'bool');

    // Contracts and anything touching a bigint use exact i64 semantics.
    if (this.inSpec || l.typed === 'i64' || r.typed === 'i64') {
      if (SHIFT_OPS[op]) return val(BV, `(${SHIFT_OPS[op]} ${l.smt} (bvand ${r.smt} ${bvLit(63)}))`, 'i64');
      if (BV_BINOPS[op]) {
        if (op === '/' || op === '%') {
          this.oblige(st, guard, 'division-safety', `divisor of '${op}' is non-zero`, `(not (= ${r.smt} ${bvLit(0)}))`);
        }
        return val(BV, `(${BV_BINOPS[op]} ${l.smt} ${r.smt})`, 'i64');
      }
      return unsupported(`binary operator ${op}`);
    }
    if (l.typed !== 'num' || r.typed !== 'num') unsupported(`'${op}' on a value that may be number or bigint`);
    return this.numBinary(op, l, r, st, guard);
  }

  // JS number semantics for integer-valued operands within ±(2^53-1).
  numBinary(op, l, r, st, guard) {
    const lo32 = (x) => `((_ extract 31 0) ${x})`;
    const sx = (x) => `((_ sign_extend 32) ${x})`;
    if (op === '+' || op === '-') {
      const res = `(${op === '+' ? 'bvadd' : 'bvsub'} ${l.smt} ${r.smt})`;
      this.oblige(st, guard, 'safe-integer', `JS-number '${op}' stays within ±(2^53-1)`, isSafe(res));
      return val(BV, res, 'num');
    }
    if (op === '*') {
      const wide = `(bvmul ((_ sign_extend 64) ${l.smt}) ((_ sign_extend 64) ${r.smt}))`;
      const lo = `(_ bv${BigInt.asUintN(128, -SAFE)} 128)`;
      const hi = `(_ bv${SAFE} 128)`;
      this.oblige(st, guard, 'safe-integer', `JS-number '*' stays within ±(2^53-1)`, `(and (bvsge ${wide} ${lo}) (bvsle ${wide} ${hi}))`);
      return val(BV, `((_ extract 63 0) ${wide})`, 'num');
    }
    if (op === '%') {
      this.oblige(st, guard, 'division-safety', `divisor of '%' is non-zero (else NaN)`, `(not (= ${r.smt} ${bvLit(0)}))`);
      return val(BV, `(bvsrem ${l.smt} ${r.smt})`, 'num');
    }
    if (op === '&' || op === '|' || op === '^') {
      return val(BV, sx(`(${BV_BINOPS[op]} ${lo32(l.smt)} ${lo32(r.smt)})`), 'num');
    }
    if (SHIFT_OPS[op]) {
      const shifted = `(${SHIFT_OPS[op]} ${lo32(l.smt)} (bvand ${lo32(r.smt)} (_ bv31 32)))`;
      return val(BV, op === '>>>' ? `((_ zero_extend 32) ${shifted})` : sx(shifted), 'num');
    }
    return unsupported(`JS-number operator '${op}' (non-integer result)`);
  }

  memAccess(st, guard, name, addr, width) {
    this.requireBv(addr, name);
    this.oblige(st, guard, 'memory-safety', `${name} address within [0, ${WASM_MEMORY_BYTES - width}]`, inRange(addr.smt, 0, WASM_MEMORY_BYTES - width));
  }

  // ---- shapes & arrays ----------------------------------------------------
  // Arrays are modelled like byte buffers: exact length, unconstrained contents, plus the
  // shape of their elements (so a popped call frame is known to hold a 64-slot locals array).

  shapeOf(v, st) {
    switch (v.sort) {
      case BV:
        return { sort: BV, typed: v.typed };
      case 'Bool':
      case 'String':
      case 'Null':
      case 'Bytes':
      case 'Dyn':
        return { sort: v.sort };
      case 'Obj':
        return { sort: 'Obj', fields: [...v.fields].map(([k, f]) => [k, this.shapeOf(f, st)]).sort(([a], [b]) => (a < b ? -1 : 1)) };
      case 'Array': {
        const a = st.arrs.get(v.cell);
        return { sort: 'Array', elem: a.elem, fixedLen: a.fixedLen };
      }
      default:
        return unsupported(`shape of ${v.sort}`);
    }
  }

  sameShape(a, b) {
    return JSON.stringify(a) === JSON.stringify(b);
  }

  // A fresh value of a known shape (sound over-approximation of any value of that shape).
  materialize(shape, st, guard, base) {
    switch (shape.sort) {
      case BV: {
        const n = this.fresh(base, BV);
        if (shape.typed === 'num') this.assume(st, guard, isSafe(n));
        return val(BV, n, shape.typed);
      }
      case 'Bool':
        return val('Bool', this.fresh(base, 'Bool'), 'bool');
      case 'String':
        return val('String', this.fresh(base, 'String'));
      case 'Null':
        return NULL;
      case 'Dyn':
        return this.newDyn(base);
      case 'Bytes':
        return this.newCell(st, guard, this.fresh(`${base}_len`, BV));
      case 'Obj':
        return { sort: 'Obj', fields: new Map(shape.fields.map(([k, f]) => [k, this.materialize(f, st, guard, `${base}_${k}`)])) };
      case 'Array':
        return this.newArray(st, guard, shape.fixedLen !== null ? bvLit(shape.fixedLen) : this.fresh(`${base}_len`, BV), shape.elem, shape.fixedLen);
      default:
        return unsupported(`materialize ${shape.sort}`);
    }
  }

  newArray(st, guard, len, elem = null, fixedLen = null) {
    const cell = `arr${this.cellCounter++}`;
    const name = this.fresh(`${cell}_len`, BV);
    this.assume(st, guard, `(= ${name} ${len})`);
    this.assume(st, guard, inRange(name, 0, MAX_BUF));
    st.arrs.set(cell, { len: name, elem, fixedLen });
    return { sort: 'Array', cell };
  }

  arrayArg(v, what) {
    if (v.sort !== 'Array') unsupported(`${what}: expected an array, got ${v.sort}`);
    return v;
  }

  // Length update that only takes effect on paths where `guard` holds.
  setArrLen(st, guard, cell, newLen) {
    const a = st.arrs.get(cell);
    const name = this.fresh(`${cell}_len`, BV);
    this.assume(st, [], `(= ${name} ${guard.length ? `(ite ${andAll(guard)} ${newLen} ${a.len})` : newLen})`);
    st.arrs.set(cell, { ...a, len: name });
  }

  setElemShape(st, cell, shape) {
    const a = st.arrs.get(cell);
    if (a.elem && !this.sameShape(a.elem, shape)) unsupported('array holds values of different shapes');
    if (!a.elem) st.arrs.set(cell, { ...a, elem: shape });
  }

  readElem(st, guard, arr, what) {
    const a = st.arrs.get(arr.cell);
    if (!a.elem) unsupported(`${what} from an array whose element shape is unknown`);
    st.approx = true; // contents are not modelled
    return this.materialize(a.elem, st, guard, `${arr.cell}_elem`);
  }

  indexBounds(st, guard, arr, idx, what) {
    this.requireBv(idx, what);
    const len = st.arrs.get(arr.cell).len;
    this.oblige(st, guard, 'array-safety', `${what} index within array bounds`, `(and (bvsge ${idx.smt} ${bvLit(0)}) (bvslt ${idx.smt} ${len}))`);
  }

  // ---- byte buffers ------------------------------------------------------

  newCell(st, guard, len) {
    const cell = `cell${this.cellCounter++}`;
    const name = this.fresh(`${cell}_len`, BV);
    this.assume(st, guard, `(= ${name} ${len})`);
    this.assume(st, guard, inRange(name, 0, MAX_BUF));
    st.heap.set(cell, name);
    return { sort: 'Bytes', cell };
  }

  bytesArg(v, what) {
    if (v.sort !== 'Bytes') unsupported(`${what}: expected a byte buffer, got ${v.sort}`);
    return v;
  }

  bytesBounds(st, guard, name, b, off, width) {
    const len = st.heap.get(b.cell);
    this.requireBv(off, name);
    this.oblige(
      st,
      guard,
      'buffer-safety',
      `${name} offset within buffer bounds`,
      `(and (bvsge ${off.smt} ${bvLit(0)}) (bvsle (bvadd ${off.smt} ${bvLit(width)}) ${len}))`,
    );
  }

  clampIndex(x, len) {
    // max(0, min(len, x))
    return `(ite (bvslt ${x} ${bvLit(0)}) ${bvLit(0)} (ite (bvsgt ${x} ${len}) ${len} ${x}))`;
  }

  evalCall(e, st, guard) {
    const name = e.callee;
    const args = e.args.map((a) => this.evalExpr(a, st, guard));
    const arity = (n) => {
      if (args.length !== n) unsupported(`${name} expects ${n} argument(s)`);
    };

    if (name === 'i64') {
      arity(1);
      const a = args[0];
      if (a.sort === 'Bool') return val(BV, `(ite ${a.smt} ${bvLit(1)} ${bvLit(0)})`, 'i64');
      if (a.sort === BV) return val(BV, a.smt, 'i64');
      const lit = e.args[0].kind === 'Literal' && e.args[0].literalType === 'string' ? e.args[0].value.trim() : null;
      if (a.sort === 'String' && lit !== null && /^[+-]?\d+$/.test(lit)) return val(BV, bvLit(BigInt.asIntN(64, BigInt(lit))), 'i64');
      if (a.sort === 'String' || a.sort === 'Dyn') {
        // i64("abc") throws: require a number, boolean or decimal-integer string.
        const strOk = (s) => `(str.in_re ${s} ${NUMERIC_RE})`;
        const okSmt = a.sort === 'String'
          ? strOk(a.smt)
          : `(or ${this.dynIs(a, T.NUM)} ${this.dynIs(a, T.BOOL)} (and ${this.dynIs(a, T.STR)} ${strOk(this.dyns[a.id].str)}))`;
        this.oblige(st, guard, 'runtime-safety', 'i64() argument is a number or decimal-integer string', okSmt, { forceApprox: true });
        st.approx = true;
        if (a.sort === 'Dyn') {
          const d = this.dyns[a.id];
          return val(BV, `(ite ${this.dynIs(a, T.NUM)} ${d.num} (ite ${this.dynIs(a, T.BOOL)} (ite ${d.b} ${bvLit(1)} ${bvLit(0)}) ${this.fresh('i64_parsed', BV)}))`, 'i64');
        }
        return val(BV, this.fresh('i64_parsed', BV), 'i64');
      }
      return unsupported(`i64 of ${a.sort}`);
    }
    if (WRAP_INTRINSICS[name]) {
      arity(2);
      args.forEach((a) => this.requireBv(a, name));
      return val(BV, `(${WRAP_INTRINSICS[name]} ${args[0].smt} ${args[1].smt})`, 'i64');
    }
    if (SHIFT_INTRINSICS[name]) {
      arity(2);
      args.forEach((a) => this.requireBv(a, name));
      return val(BV, `(${SHIFT_INTRINSICS[name]} ${args[0].smt} (bvand ${args[1].smt} ${bvLit(63)}))`, 'i64');
    }
    if (CMP_INTRINSICS[name] || name === 'i64_eq') {
      arity(2);
      args.forEach((a) => this.requireBv(a, name));
      const smt = name === 'i64_eq' ? `(= ${args[0].smt} ${args[1].smt})` : `(${CMP_INTRINSICS[name]} ${args[0].smt} ${args[1].smt})`;
      return val('Bool', smt, 'bool');
    }
    if (name === 'i64_wrap_neg') {
      arity(1);
      return val(BV, `(bvneg ${this.requireBv(args[0], name).smt})`, 'i64');
    }
    if (name === 'i64_wrap_div' || name === 'i64_wrap_mod') {
      arity(2);
      args.forEach((a) => this.requireBv(a, name));
      this.oblige(st, guard, 'division-safety', `divisor of ${name} is non-zero`, `(not (= ${args[1].smt} ${bvLit(0)}))`);
      return val(BV, `(${name === 'i64_wrap_div' ? 'bvsdiv' : 'bvsrem'} ${args[0].smt} ${args[1].smt})`, 'i64');
    }

    // Linear memory is not modelled: loads return unconstrained values (sound over-approximation).
    if (name === 'wasm_load8_u' || name === 'wasm_load64') {
      arity(1);
      const width = name === 'wasm_load8_u' ? 1 : 8;
      this.memAccess(st, guard, name, args[0], width);
      st.approx = true;
      const v = this.fresh(name, BV);
      if (width === 1) this.assume(st, guard, inRange(v, 0, 255));
      return val(BV, v, width === 1 ? 'num' : 'i64');
    }
    if (name === 'wasm_store8' || name === 'wasm_store64') {
      arity(2);
      this.memAccess(st, guard, name, args[0], name === 'wasm_store8' ? 1 : 8);
      this.requireBv(args[1], name);
      return val(BV, bvLit(0), 'num');
    }

    // ---- value predicates over untrusted input ----
    if (name === 'is_obj' || name === 'is_str' || name === 'is_int') {
      arity(1);
      const a = args[0];
      const tag = { is_obj: T.OBJ, is_str: T.STR, is_int: T.NUM }[name];
      if (a.sort === 'Dyn') return val('Bool', this.dynIs(a, tag), 'bool');
      const staticSort = { is_obj: 'Obj', is_str: 'String', is_int: BV }[name];
      return val('Bool', a.sort === staticSort ? 'true' : 'false', 'bool');
    }
    if (name === 'has_key') {
      arity(2);
      const [o, k] = args;
      const key = e.args[1].kind === 'Literal' && e.args[1].literalType === 'string' ? e.args[1].value : null;
      if (key === null) unsupported('has_key with a non-literal key');
      if (o.sort === 'Dyn') return val('Bool', this.dynField(o, key).hk, 'bool');
      if (o.sort === 'Obj') return val('Bool', o.fields.has(key) ? 'true' : 'false', 'bool');
      return val('Bool', 'false', 'bool');
    }
    if (name === 'to_int') {
      arity(1);
      const a = args[0];
      if (a.sort === BV) return val(BV, a.smt, 'num');
      if (a.sort === 'Dyn') {
        const d = this.dyns[a.id];
        // Numeric strings parse too, so a non-number tag is only possibly an error: approximate.
        this.oblige(st, guard, 'runtime-safety', 'to_int argument is a number or boolean', `(or ${this.dynIs(a, T.NUM)} ${this.dynIs(a, T.BOOL)})`, { forceApprox: true });
        return val(BV, `(ite ${this.dynIs(a, T.BOOL)} (ite ${d.b} ${bvLit(1)} ${bvLit(0)}) ${d.num})`, 'num');
      }
      return unsupported(`to_int on ${a.sort}`);
    }

    // ---- byte buffers (lengths exact, contents unconstrained) ----
    if (name === 'bytes_empty') {
      arity(0);
      return this.newCell(st, guard, bvLit(0));
    }
    if (name === 'bytes_new') {
      arity(1);
      const n = this.requireBv(args[0], name);
      this.oblige(st, guard, 'runtime-safety', 'bytes_new length within [0, 67108864]', inRange(n.smt, 0, 67108864));
      return this.newCell(st, guard, n.smt);
    }
    if (name === 'bytes_len') {
      arity(1);
      return val(BV, st.heap.get(this.bytesArg(args[0], name).cell), 'num');
    }
    if (name === 'bytes_get' || name === 'bytes_set') {
      arity(name === 'bytes_get' ? 2 : 3);
      const b = this.bytesArg(args[0], name);
      this.bytesBounds(st, guard, name, b, args[1], 1);
      if (name === 'bytes_set') return NULL;
      st.approx = true;
      return this.freshNum(st, guard, 'byte', 0, 255);
    }
    if (name === 'bytes_push') {
      arity(2);
      const b = this.bytesArg(args[0], name);
      const old = st.heap.get(b.cell);
      const len = this.fresh(`${b.cell}_len`, BV);
      const grown = `(bvadd ${old} ${bvLit(1)})`;
      this.assume(st, [], `(= ${len} ${guard.length ? `(ite ${andAll(guard)} ${grown} ${old})` : grown})`);
      st.heap.set(b.cell, len);
      return NULL;
    }
    if (name === 'bytes_u16_be' || name === 'bytes_u32_be') {
      arity(2);
      const b = this.bytesArg(args[0], name);
      const width = name === 'bytes_u16_be' ? 2 : 4;
      this.bytesBounds(st, guard, name, b, args[1], width);
      st.approx = true;
      return this.freshNum(st, guard, name, 0, width === 2 ? 65535 : 4294967295);
    }
    if (name === 'bytes_write_u32_be') {
      arity(3);
      this.bytesBounds(st, guard, name, this.bytesArg(args[0], name), args[1], 4);
      return NULL;
    }
    if (name === 'bytes_slice') {
      arity(3);
      const len = st.heap.get(this.bytesArg(args[0], name).cell);
      const s = this.clampIndex(this.requireBv(args[1], name).smt, len);
      const e2 = this.clampIndex(this.requireBv(args[2], name).smt, len);
      return this.newCell(st, guard, `(ite (bvslt ${e2} ${s}) ${bvLit(0)} (bvsub ${e2} ${s}))`);
    }
    if (name === 'bytes_concat') {
      arity(2);
      const a = st.heap.get(this.bytesArg(args[0], name).cell);
      const b = st.heap.get(this.bytesArg(args[1], name).cell);
      return this.newCell(st, guard, `(bvadd ${a} ${b})`);
    }
    if (name === 'bytes_ascii' || name === 'bytes_to_b64') {
      arity(name === 'bytes_ascii' ? 3 : 1);
      this.bytesArg(args[0], name);
      st.approx = true;
      return val('String', this.fresh(name, 'String'));
    }
    if (name === 'crc32_ieee') {
      arity(1);
      this.bytesArg(args[0], name);
      st.approx = true;
      return this.freshNum(st, guard, 'crc32', 0, 4294967295);
    }
    if (name === 'bytes_from_b64') {
      arity(1);
      // Strict decoder: { ok, data }; data is empty when ok is false.
      st.approx = true;
      const ok = this.fresh('b64_ok', 'Bool');
      const data = this.newCell(st, guard, this.fresh('b64_len', BV));
      this.assume(st, guard, `(=> (not ${ok}) (= ${st.heap.get(data.cell)} ${bvLit(0)}))`);
      return { sort: 'Obj', fields: new Map([['ok', val('Bool', ok, 'bool')], ['data', data]]) };
    }

    if (name === 'str_len') {
      arity(1);
      const a = args[0];
      let str;
      if (a.sort === 'String') str = a.smt;
      else if (a.sort === 'Dyn') {
        this.oblige(st, guard, 'runtime-safety', 'str_len argument is a string', this.dynIs(a, T.STR));
        str = this.dyns[a.id].str;
      } else unsupported(`str_len of ${a.sort}`);
      // JS counts UTF-16 units, SMT counts code points: cp <= units <= 2*cp, and 0 iff empty.
      const n = this.fresh('str_len', BV);
      const cp = `((_ int2bv 64) (str.len ${str}))`;
      this.assume(st, guard, `(and (bvuge ${n} ${cp}) (bvule ${n} (bvmul ${cp} ${bvLit(2)})) (= (= ${n} ${bvLit(0)}) (= ${str} "")))`);
      this.assume(st, guard, inRange(n, 0, MAX_BUF));
      return val(BV, n, 'num');
    }

    // ---- arrays ----
    if (name === 'len') {
      arity(1);
      const a = args[0];
      if (a.sort === 'Array') return val(BV, st.arrs.get(a.cell).len, 'num');
      if (a.sort === 'Bytes') return val(BV, st.heap.get(a.cell), 'num');
      if (a.sort === 'Obj') return val(BV, bvLit(a.fields.size), 'num');
      return unsupported(`len of ${a.sort}`);
    }
    if (name === 'push') {
      arity(2);
      const arr = this.arrayArg(args[0], name);
      const a = st.arrs.get(arr.cell);
      if (a.fixedLen !== null) unsupported('push on a fixed-length array');
      this.setElemShape(st, arr.cell, this.shapeOf(args[1], st));
      this.setArrLen(st, guard, arr.cell, `(bvadd ${a.len} ${bvLit(1)})`);
      return val(BV, st.arrs.get(arr.cell).len, 'num');
    }
    if (name === 'pop') {
      arity(1);
      const arr = this.arrayArg(args[0], name);
      const a = st.arrs.get(arr.cell);
      if (a.fixedLen !== null) unsupported('pop on a fixed-length array');
      // pop() on an empty array yields null, which later crashes i64 code: require non-empty.
      this.oblige(st, guard, 'array-safety', 'pop from a non-empty array', `(bvsgt ${a.len} ${bvLit(0)})`);
      const v = this.readElem(st, guard, arr, 'pop');
      this.setArrLen(st, guard, arr.cell, `(bvsub ${a.len} ${bvLit(1)})`);
      return v;
    }

    // ---- checked i64 arithmetic: exact { ok, value } ----
    if (/^i64_checked_(add|sub|mul|div|mod|neg)$/.test(name)) {
      const op = name.slice('i64_checked_'.length);
      arity(op === 'neg' ? 1 : 2);
      args.forEach((a) => this.requireBv(a, name));
      const [a, b] = args.map((x) => x.smt);
      const MIN = bvLit(-(1n << 63n));
      let ok;
      let value;
      if (op === 'mul') {
        // SMT-LIB 2.7 overflow predicate. A 128-bit widened multiply means the same thing
        // but Z3 bit-blasts it slowly (~20s on a VM path vs 0.1s with bvsmulo).
        ok = `(not (bvsmulo ${a} ${b}))`;
        value = `(ite ${ok} (bvmul ${a} ${b}) ${bvLit(0)})`;
      } else if (op === 'add' || op === 'sub') {
        const wide = `(${op === 'add' ? 'bvadd' : 'bvsub'} ((_ sign_extend 64) ${a}) ((_ sign_extend 64) ${b}))`;
        const lo = `(_ bv${BigInt.asUintN(128, -(1n << 63n))} 128)`;
        const hi = `(_ bv${(1n << 63n) - 1n} 128)`;
        ok = `(and (bvsge ${wide} ${lo}) (bvsle ${wide} ${hi}))`;
        value = `(ite ${ok} ((_ extract 63 0) ${wide}) ${bvLit(0)})`;
      } else if (op === 'div' || op === 'mod') {
        ok = `(not (or (= ${b} ${bvLit(0)}) (and (= ${a} ${MIN}) (= ${b} ${bvLit(-1)}))))`;
        value = `(ite ${ok} (${op === 'div' ? 'bvsdiv' : 'bvsrem'} ${a} ${b}) ${bvLit(0)})`;
      } else {
        ok = `(not (= ${a} ${MIN}))`;
        value = `(ite ${ok} (bvneg ${a}) ${bvLit(0)})`;
      }
      return { sort: 'Obj', fields: new Map([['ok', val('Bool', ok, 'bool')], ['value', val(BV, value, 'i64')]]) };
    }
    if (name === 'i64_parse') {
      arity(1);
      const a = args[0];
      const okFresh = () => this.fresh('parse_ok', 'Bool');
      const strictRe = '(re.++ (re.opt (re.union (str.to_re "+") (str.to_re "-"))) (re.+ (re.range "0" "9")))';
      let ok;
      let value;
      if (a.sort === BV) {
        ok = 'true';
        value = a.smt;
      } else if (a.sort === 'Bool' || a.sort === 'Null' || a.sort === 'Obj' || a.sort === 'Array' || a.sort === 'Bytes') {
        ok = 'false';
        value = bvLit(0);
      } else if (a.sort === 'String') {
        st.approx = true;
        ok = okFresh();
        value = this.fresh('parse_value', BV);
        this.assume(st, guard, `(=> ${ok} (str.in_re ${a.smt} ${strictRe}))`);
      } else if (a.sort === 'Dyn') {
        st.approx = true;
        const d = this.dyns[a.id];
        ok = okFresh();
        const parsed = this.fresh('parse_value', BV);
        value = `(ite ${this.dynIs(a, T.NUM)} ${d.num} ${parsed})`;
        this.assume(st, guard, `(=> ${this.dynIs(a, T.NUM)} ${ok})`);
        this.assume(st, guard, `(=> (and ${ok} ${this.dynIs(a, T.STR)}) (str.in_re ${d.str} ${strictRe}))`);
        this.assume(st, guard, `(=> ${ok} (or ${this.dynIs(a, T.NUM)} ${this.dynIs(a, T.STR)}))`);
      } else {
        unsupported(`i64_parse of ${a.sort}`);
      }
      return { sort: 'Obj', fields: new Map([['ok', val('Bool', ok, 'bool')], ['value', val(BV, `(ite ${ok} ${value} ${bvLit(0)})`, 'i64')]]) };
    }
    if (name === 'i64_to_num') {
      arity(1);
      const a = this.requireBv(args[0], name);
      this.oblige(st, guard, 'safe-integer', 'i64_to_num argument is exactly representable (|x| <= 2^53-1)', isSafe(a.smt));
      return val(BV, a.smt, 'num');
    }
    if (name === 'i64_str') {
      arity(1);
      this.requireBv(args[0], name);
      st.approx = true;
      return val('String', this.fresh('i64_str', 'String'));
    }
    if (name === 'bytes_i64_be' || name === 'bytes_i64_le') {
      arity(2);
      this.bytesBounds(st, guard, name, this.bytesArg(args[0], name), args[1], 8);
      st.approx = true;
      return val(BV, this.fresh(name, BV), 'i64');
    }
    if (name === 'bytes_write_i64_le') {
      arity(3);
      this.bytesBounds(st, guard, name, this.bytesArg(args[0], name), args[1], 8);
      this.requireBv(args[2], name);
      return NULL;
    }

    const callee = this.fnTable.get(name);
    if (!callee) return unsupported(`call to unsupported intrinsic or unknown function '${name}'`);
    if (callee.params.length !== args.length) unsupported(`${name} expects ${callee.params.length} argument(s)`);
    if (callee.implements) unsupported(`call to behavior-linked function '${name}'`);
    st.approx = true; // callee body abstracted by its contract

    // The callee may mutate any byte buffer it receives.
    for (const a of args) {
      if (a.sort === 'Bytes') {
        const len = this.fresh(`${a.cell}_len`, BV);
        this.assume(st, guard, inRange(len, 0, MAX_BUF));
        st.heap.set(a.cell, len);
      }
    }

    if (!callee.ensures?.length && returnsBytes(callee)) {
      return this.newCell(st, guard, this.fresh(`${name}_result_len`, BV));
    }
    const shape = this.returnShapes?.get(name);

    // Modular reasoning: check callee precondition, assume callee postcondition.
    const calleeEnv = new Map(callee.params.map((p, i) => [p, args[i]]));
    for (const req of callee.requires || []) {
      const goal = this.evalSpec(req, calleeEnv, st, guard);
      this.oblige(st, guard, 'call-precondition', `precondition of ${name}(...) holds at call site`, goal);
    }
    const result = shape && shape.sort !== BV
      ? this.materialize(shape, st, guard, `${name}_result`)
      : val(BV, this.fresh(`${name}_result`, BV), 'mixed');
    calleeEnv.set('result', result);
    for (const ens of callee.ensures || []) {
      this.assume(st, guard, this.evalSpec(ens, calleeEnv, st, guard));
    }
    return result;
  }

  // ---- behavior linking ----------------------------------------------------

  // Translate a spec (ISL) expression over `input.*` and `result.*`.
  evalIsl(ast, ctx) {
    switch (ast.kind) {
      case 'NumberLiteral':
        if (ast.isFloat) throw new LinkUnsupported('non-integer literal');
        return val(BV, bvLit(ast.value), 'i64');
      case 'StringLiteral':
        return val('String', smtStr(ast.value));
      case 'BooleanLiteral':
        return val('Bool', String(Boolean(ast.value)), 'bool');
      case 'Identifier':
        if (ast.name === 'null') return NULL;
        if (ast.name === 'true' || ast.name === 'false') return val('Bool', ast.name, 'bool');
        throw new LinkUnsupported(`'${ast.name}' has no mapping to the implementation`);
      case 'MemberExpr': {
        if (ast.object?.kind === 'Identifier' && ast.object.name === 'input') {
          if (!ctx.inputs.has(ast.property)) throw new LinkUnsupported(`input.${ast.property} is not a declared input`);
          return ctx.inputs.get(ast.property);
        }
        const root = ast.object?.kind === 'Identifier' ? ast.object.name : ast.object?.kind;
        throw new LinkUnsupported(`'${root}' has no mapping to the implementation`);
      }
      case 'ResultExpr': {
        if (!ctx.result) throw new LinkUnsupported('result is not available here');
        if (!ctx.result.fields.has(ast.property)) throw new MissingField(ast.property);
        return ctx.result.fields.get(ast.property);
      }
      case 'UnaryExpr': {
        const a = this.evalIsl(ast.operand ?? ast.argument, ctx);
        if (ast.operator === 'not' || ast.operator === '!') return val('Bool', `(not ${this.truthy(a)})`, 'bool');
        if (ast.operator === '-') return val(BV, `(bvneg ${this.requireBv(a, '-').smt})`, 'i64');
        throw new LinkUnsupported(`unary operator ${ast.operator}`);
      }
      case 'BinaryExpr': {
        const l = this.evalIsl(ast.left, ctx);
        const r = this.evalIsl(ast.right, ctx);
        const op = ast.operator;
        if (op === 'and' || op === 'or' || op === 'implies') {
          if (l.sort !== 'Bool' || r.sort !== 'Bool') throw new LinkUnsupported(`${op} on non-boolean operands`);
          const smt = op === 'implies' ? `(=> ${l.smt} ${r.smt})` : `(${op} ${l.smt} ${r.smt})`;
          return val('Bool', smt, 'bool');
        }
        if (op === '==' || op === '!=') {
          const eq = this.eqVals(l, r);
          return val('Bool', op === '!=' ? `(not ${eq})` : eq, 'bool');
        }
        if (l.sort !== BV || r.sort !== BV) throw new LinkUnsupported(`'${op}' on non-integer operands`);
        if (CMP_OPS[op]) return val('Bool', `(${CMP_OPS[op]} ${l.smt} ${r.smt})`, 'bool');
        if (op === '+' || op === '-' || op === '*') return val(BV, `(${BV_BINOPS[op]} ${l.smt} ${r.smt})`, 'i64');
        throw new LinkUnsupported(`operator ${op}`);
      }
      default:
        throw new LinkUnsupported(`${ast.kind} (${ast.kind === 'OldExpr' ? 'pre-state reference' : ast.kind === 'QuantifierExpr' ? 'quantifier over entities' : 'construct'}) has no mapping to the implementation`);
    }
  }

  markUnlinked(clause, reason) {
    if (!this.unlinked.has(clause.expression)) this.unlinked.set(clause.expression, reason);
  }

  linkEntry(st) {
    const b = this.behavior;
    if (this.fn.params.length !== 1) unsupported(`'implements ${b.name}' requires a single params argument`);
    const params = this.newDyn('params');
    st.env.set(this.fn.params[0], params);
    st.pc.push(this.dynIs(params, T.OBJ));
    const inputs = new Map();
    for (const inp of b.inputs || []) {
      const { child, hk } = this.dynField(params, inp.name);
      const d = this.dyns[child.id];
      const typeTag = { String: T.STR, Int: T.NUM, Boolean: T.BOOL }[inp.type];
      if (inp.optional || typeTag === undefined) continue;
      st.pc.push(hk, this.dynIs(child, typeTag));
      inputs.set(inp.name, typeTag === T.STR ? val('String', d.str) : typeTag === T.NUM ? val(BV, d.num, 'num') : val('Bool', d.b, 'bool'));
    }
    this.linkInputs = inputs;
    for (const pre of b.preconditions || []) {
      try {
        const v = this.evalIsl(pre.ast, { inputs });
        if (v.sort === 'Bool') st.pc.push(v.smt);
      } catch (err) {
        if (!(err instanceof LinkUnsupported)) throw err;
        this.droppedPreconditions.push({ expression: pre.expression, reason: err.message });
      }
    }
    for (const inv of b.invariants || []) this.markUnlinked(inv, 'behavior invariant over entity collections');
  }

  linkReturn(st, v) {
    const b = this.behavior;
    if (v.sort !== 'Obj') unsupported(`'implements ${b.name}': every return must be an object literal`);
    const ok = v.fields.get('ok');
    const success = ok?.sort === 'Bool' ? ok.smt : 'false';
    // A statically failing return (`ok: false`) cannot violate a success postcondition;
    // emitting vacuous obligations for it would only inflate the proven count.
    if (success === 'false') return;
    for (const post of b.postconditions || []) {
      if (post.condition && post.condition !== 'success') {
        this.markUnlinked(post, `postcondition for '${post.condition}' outcome`);
        continue;
      }
      const title = `${b.name}: ${post.expression}`;
      try {
        const g = this.evalIsl(post.ast, { inputs: this.linkInputs, result: v });
        if (g.sort !== 'Bool') throw new LinkUnsupported('postcondition is not boolean');
        this.oblige(st, [], 'behavior-postcondition', title, `(=> ${success} ${g.smt})`);
      } catch (err) {
        if (err instanceof MissingField) {
          // Structural: report once per clause, not once per success path.
          if (this.structuralSeen?.has(post.expression)) continue;
          (this.structuralSeen ??= new Set()).add(post.expression);
          this.oblige(st, [], 'behavior-postcondition', `${title} — result.${err.message} is never returned by the implementation`, `(not ${success})`, { structural: true });
        } else if (err instanceof LinkUnsupported) {
          this.markUnlinked(post, err.message);
        } else {
          throw err;
        }
      }
    }
  }

  // ---- statements -------------------------------------------------------

  execBlock(stmts, states) {
    let cur = states.map((s) => {
      s.scopes.push({ declared: new Set(), saved: new Map() });
      return s;
    });
    for (const stmt of stmts || []) {
      // Join paths before a loop so its body is explored once, not once per incoming path.
      if (stmt.kind === 'WhileStmt' && cur.length > 1) cur = this.mergeStates(cur);
      const next = [];
      for (const s of cur) next.push(...this.execStmt(stmt, s));
      if (next.length > MAX_PATHS) unsupported(`path limit (${MAX_PATHS}) exceeded`);
      cur = next;
    }
    for (const s of cur) {
      const scope = s.scopes.pop();
      for (const n of scope.declared) {
        if (scope.saved.has(n)) s.env.set(n, scope.saved.get(n));
        else s.env.delete(n);
      }
    }
    return cur;
  }

  execStmt(stmt, st) {
    if (!this.discovery) return this.execStmtInner(stmt, st);
    try {
      return this.execStmtInner(stmt, st);
    } catch (err) {
      if (err instanceof Unsupported) return []; // discovery: drop paths that cannot proceed yet
      throw err;
    }
  }

  execStmtInner(stmt, st) {
    switch (stmt.kind) {
      case 'LetStmt': {
        const v = this.bind(st, stmt.name, this.evalExpr(stmt.init, st, []));
        const scope = st.scopes[st.scopes.length - 1];
        if (st.env.has(stmt.name) && !scope.declared.has(stmt.name)) scope.saved.set(stmt.name, st.env.get(stmt.name));
        scope.declared.add(stmt.name);
        st.env.set(stmt.name, v);
        return [st];
      }
      case 'AssignStmt': {
        if (stmt.target.kind === 'IndexExpr') {
          const arr = this.evalExpr(stmt.target.object, st, []);
          if (arr.sort !== 'Array') unsupported(`index assignment into ${arr.sort}`);
          const idx = this.evalExpr(stmt.target.index, st, []);
          const v = this.evalExpr(stmt.value, st, []);
          this.indexBounds(st, [], arr, idx, 'write');
          this.setElemShape(st, arr.cell, this.shapeOf(v, st));
          return [st];
        }
        if (stmt.target.kind !== 'Identifier') unsupported('assignment to member targets');
        if (!st.env.has(stmt.target.name)) unsupported(`assignment to unbound or global '${stmt.target.name}'`);
        st.env.set(stmt.target.name, this.bind(st, stmt.target.name, this.evalExpr(stmt.value, st, [])));
        return [st];
      }
      case 'ExprStmt':
        this.evalExpr(stmt.expression, st, []);
        return [st];
      case 'IfStmt': {
        const c = this.truthy(this.evalExpr(stmt.test, st, []));
        const thenSt = cloneState(st);
        thenSt.pc.push(c);
        const elseSt = cloneState(st);
        elseSt.pc.push(`(not ${c})`);
        const out = this.execBlock(stmt.consequent, [thenSt]);
        out.push(...(stmt.alternate ? this.execBlock(stmt.alternate, [elseSt]) : [elseSt]));
        return out;
      }
      case 'WhileStmt':
        return this.execWhile(stmt, st);
      case 'ReturnStmt': {
        const v = this.evalExpr(stmt.argument, st, []);
        if (this.discovery) return [];
        const shape = this.shapeOf(v, st);
        if (this.returnShape === undefined) this.returnShape = shape;
        else if (this.returnShape && !this.sameShape(this.returnShape, shape)) this.returnShape = null;
        if (this.behavior) this.linkReturn(st, v);
        if (this.fn.ensures?.length) {
          const env = new Map(this.entryEnv);
          env.set('result', v);
          for (const ens of this.fn.ensures) {
            const goal = this.evalSpec(ens, env, st, []);
            this.oblige(st, [], 'postcondition', `ensures ${this.describe(ens)}`, goal);
          }
        }
        return [];
      }
      default:
        return unsupported(`statement kind ${stmt.kind}`);
    }
  }

  // Bounded unrolling: exact (no abstraction). Sound because after K iterations we
  // prove the loop condition is false, so no path is cut off.
  execUnrolled(stmt, st) {
    if (stmt.invariants?.length) unsupported("loop has both 'unroll' and 'invariant'");
    const K = stmt.unroll;
    const exits = [];
    let active = [st];
    for (let k = 0; k <= K; k += 1) {
      const next = [];
      for (const s of active) {
        const c = this.truthy(this.evalExpr(stmt.test, s, []));
        if (k === K) {
          this.oblige(s, [], 'loop-bound', `loop exits within ${K} iterations (unroll bound)`, `(not ${c})`);
          s.pc.push(`(not ${c})`);
          exits.push(s);
          continue;
        }
        const exitSt = cloneState(s);
        exitSt.pc.push(`(not ${c})`);
        exits.push(exitSt);
        const bodySt = cloneState(s);
        bodySt.pc.push(c);
        next.push(...this.execBlock(stmt.body, [bodySt]));
      }
      if (next.length + exits.length > MAX_PATHS) unsupported(`path limit (${MAX_PATHS}) exceeded while unrolling`);
      active = next;
    }
    return exits;
  }

  execWhile(stmt, st) {
    if (stmt.unroll !== undefined) return this.execUnrolled(stmt, st);
    const invariants = stmt.invariants || [];
    invariants.forEach((inv, i) => {
      this.oblige(st, [], 'loop-invariant-entry', `loop invariant #${i + 1} holds on entry: ${this.describe(inv)}`, this.evalSpec(inv, st.env, st, []));
    });

    // Arrays first pushed inside the loop: learn their element shapes from the body.
    this.discoverElemShapes(stmt, st);

    // Havoc every variable the loop may assign, then assume the invariants.
    const havocked = new Map();
    for (const name of assignedNames(stmt.body)) {
      if (!st.env.has(name)) continue;
      const old = st.env.get(name);
      let v;
      if (old.sort === BV || old.sort === 'Bool') {
        v = val(old.sort, this.fresh(`${name}_loop`, old.sort), old.typed);
        // Every JS-number value is proven safe where it is produced, so this is inductive.
        if (old.sort === BV && old.typed === 'num') st.pc.push(isSafe(v.smt));
      } else if (old.sort === 'Array' || old.sort === 'Obj') {
        v = this.materialize(this.shapeOf(old, st), st, [], `${name}_loop`);
      } else {
        unsupported(`loop reassigns ${old.sort} variable '${name}'`);
      }
      st.env.set(name, v);
      havocked.set(name, { v, shape: this.shapeOf(v, st) });
    }
    // Havoc the length of every byte buffer / array the loop may grow or shrink.
    walkExprs(stmt.body, (n) => {
      if (n.kind !== 'CallExpr' || n.args[0]?.kind !== 'Identifier') return;
      const resizing = n.callee === 'bytes_push' || n.callee === 'push' || n.callee === 'pop';
      if (!resizing && !this.fnTable.has(n.callee)) return;
      for (const a of resizing ? [n.args[0]] : n.args) {
        const b = a.kind === 'Identifier' ? st.env.get(a.name) : null;
        if (b?.sort === 'Bytes') {
          const len = this.fresh(`${b.cell}_len_loop`, BV);
          st.pc.push(inRange(len, 0, MAX_BUF));
          st.heap.set(b.cell, len);
        } else if (b?.sort === 'Array' && st.arrs.get(b.cell).fixedLen === null) {
          const len = this.fresh(`${b.cell}_len_loop`, BV);
          st.pc.push(inRange(len, 0, MAX_BUF));
          st.arrs.set(b.cell, { ...st.arrs.get(b.cell), len });
        }
      }
    });
    st.approx = true; // the loop is summarized by its invariants
    for (const inv of invariants) st.pc.push(this.evalSpec(inv, st.env, st, []));

    const c = this.truthy(this.evalExpr(stmt.test, st, []));
    const bodySt = cloneState(st);
    bodySt.pc.push(c);
    for (const end of this.execBlock(stmt.body, [bodySt])) {
      for (const [name, { v, shape }] of havocked) {
        const now = end.env.get(name);
        const same = v.sort === BV || v.sort === 'Bool'
          ? now.sort === v.sort && (now.typed === v.typed || v.typed === 'mixed')
          : this.sameShape(this.shapeOf(now, end), shape);
        if (!same) unsupported(`variable '${name}' changes representation inside loop`);
      }
      invariants.forEach((inv, i) => {
        this.oblige(end, [], 'loop-invariant-preserved', `loop invariant #${i + 1} preserved by body: ${this.describe(inv)}`, this.evalSpec(inv, end.env, end, []));
      });
    }

    if (c === 'true') return []; // `while (true)`: leaves only via return
    st.pc.push(`(not ${c})`);
    return [st];
  }

  // ---- path merging ---------------------------------------------------------
  // Exact for scalars (fresh variable + disjunction over the incoming paths); merging two
  // different untrusted values or containers keeps their scalar facts / lengths only.

  mergeStates(states) {
    const first = states[0];
    const sameScopes = states.every(
      (s) =>
        s.scopes.length === first.scopes.length &&
        s.scopes.every((sc, i) => {
          const f = first.scopes[i];
          return sc.declared.size === f.declared.size && [...sc.declared].every((n) => f.declared.has(n)) &&
            sc.saved.size === f.saved.size && [...sc.saved].every(([n, v]) => f.saved.get(n) === v);
        }),
    );
    if (!sameScopes) return states;

    let k = 0;
    while (states.every((s) => k < s.pc.length && s.pc[k] === first.pc[k])) k += 1;
    const merged = cloneState(first);
    merged.pc = first.pc.slice(0, k);
    merged.approx = states.some((s) => s.approx);
    const eqs = states.map(() => []);
    const joint = new Map();

    const mergeLen = (lens, base) => {
      if (lens.every((l) => l === lens[0])) return lens[0];
      const x = this.fresh(base, BV);
      lens.forEach((l, i) => eqs[i].push(`(= ${x} ${l})`));
      return x;
    };
    for (const cell of new Set(states.flatMap((s) => [...s.heap.keys()]))) {
      if (!states.every((s) => s.heap.has(cell))) continue;
      merged.heap.set(cell, mergeLen(states.map((s) => s.heap.get(cell)), `${cell}_len_join`));
    }
    for (const cell of new Set(states.flatMap((s) => [...s.arrs.keys()]))) {
      if (!states.every((s) => s.arrs.has(cell))) continue;
      const entries = states.map((s) => s.arrs.get(cell));
      const elem = entries.find((e) => e.elem)?.elem || null;
      if (entries.some((e) => e.elem && !this.sameShape(e.elem, elem))) unsupported(`array ${cell} has different element shapes on merging paths`);
      merged.arrs.set(cell, { ...entries[0], elem, len: mergeLen(entries.map((e) => e.len), `${cell}_len_join`) });
    }

    const mergeValue = (name, vals) => {
      if (vals.every((v) => v === vals[0])) return vals[0];
      const sorts = new Set(vals.map((v) => v.sort));
      if (sorts.size === 1 && isSmtSort(vals[0].sort)) {
        if (vals.every((v) => v.smt === vals[0].smt)) return vals[0];
        const x = this.fresh(`${name}_join`, vals[0].sort);
        vals.forEach((v, i) => eqs[i].push(`(= ${x} ${v.smt})`));
        const typed = vals.every((v) => v.typed === vals[0].typed) ? vals[0].typed : 'mixed';
        return val(vals[0].sort, x, typed);
      }
      if ([...sorts].every((so) => so === 'Dyn' || so === 'Null' || isSmtSort(so))) {
        const d = this.newDyn(`${name}_join`);
        merged.approx = true;
        vals.forEach((v, i) => eqs[i].push(this.dynEqual(d, v)));
        return d;
      }
      if (sorts.size === 1 && vals[0].sort === 'Null') return NULL;
      if (sorts.size === 1 && (vals[0].sort === 'Bytes' || vals[0].sort === 'Array')) {
        if (vals.every((v) => v.cell === vals[0].cell)) return vals[0];
        // One joint cell per combination of per-path cells, so aliases stay aliases.
        const key = `${vals[0].sort}:${vals.map((v) => v.cell).join(',')}`;
        if (!joint.has(key)) {
          const cell = `${vals[0].sort === 'Bytes' ? 'cell' : 'arr'}${this.cellCounter++}`;
          if (vals[0].sort === 'Bytes') {
            merged.heap.set(cell, mergeLen(vals.map((v, i) => states[i].heap.get(v.cell)), `${cell}_len_join`));
          } else {
            const entries = vals.map((v, i) => states[i].arrs.get(v.cell));
            const elem = entries.find((e) => e.elem)?.elem || null;
            if (entries.some((e) => (e.elem && !this.sameShape(e.elem, elem)) || e.fixedLen !== entries[0].fixedLen)) {
              unsupported(`cannot merge paths: '${name}' arrays differ in shape`);
            }
            merged.arrs.set(cell, { elem, fixedLen: entries[0].fixedLen, len: mergeLen(entries.map((e) => e.len), `${cell}_len_join`) });
          }
          joint.set(key, { sort: vals[0].sort, cell });
        }
        return joint.get(key);
      }
      if (sorts.size === 1 && vals[0].sort === 'Obj') {
        const keys = [...vals[0].fields.keys()];
        if (vals.every((v) => v.fields.size === keys.length && keys.every((kk) => v.fields.has(kk)))) {
          return { sort: 'Obj', fields: new Map(keys.map((kk) => [kk, mergeValue(`${name}_${kk}`, vals.map((v) => v.fields.get(kk)))])) };
        }
      }
      return unsupported(`cannot merge paths: '${name}' differs in kind (${[...sorts].join(', ')})`);
    };
    for (const name of first.env.keys()) {
      if (!states.every((s) => s.env.has(name))) {
        merged.env.delete(name);
        continue;
      }
      merged.env.set(name, mergeValue(name, states.map((s) => s.env.get(name))));
    }
    merged.pc.push(`(or ${states.map((s, i) => andAll([...s.pc.slice(k), ...eqs[i]])).join(' ')})`);
    return [merged];
  }

  // Infer element shapes of arrays that are empty at loop entry but pushed in the body,
  // by executing the body without obligations (paths that cannot proceed are dropped).
  discoverElemShapes(stmt, st) {
    const cells = new Set();
    walkExprs(stmt.body, (n) => {
      if (n.kind === 'CallExpr' && n.callee === 'push' && n.args[0]?.kind === 'Identifier') {
        const a = st.env.get(n.args[0].name);
        if (a?.sort === 'Array' && !st.arrs.get(a.cell).elem) cells.add(a.cell);
      }
    });
    for (let round = 0; round < 3 && [...cells].some((c) => !st.arrs.get(c).elem); round += 1) {
      const probe = cloneState(st);
      probe.pc.push(this.truthy(this.evalExprQuiet(stmt.test, probe)));
      this.discovery += 1;
      let ends;
      try {
        ends = this.execBlock(stmt.body, [probe]);
      } finally {
        this.discovery -= 1;
      }
      for (const c of cells) {
        for (const end of ends) {
          const elem = end.arrs.get(c)?.elem;
          if (elem) this.setElemShape(st, c, elem);
        }
      }
    }
  }

  evalExprQuiet(e, st) {
    this.discovery += 1;
    try {
      return this.evalExpr(e, st, []);
    } finally {
      this.discovery -= 1;
    }
  }

  describe(expr) {
    return exprToString(expr);
  }

  run() {
    const st = { env: new Map(), pc: [], approx: false, scopes: [], heap: new Map(), arrs: new Map() };
    this.droppedPreconditions = [];
    if (this.behavior) {
      this.linkEntry(st);
    } else {
      for (const p of this.fn.params) st.env.set(p, val(BV, this.fresh(`param_${p}`, BV), 'i64'));
    }
    this.entryEnv = new Map(st.env);
    for (const req of this.fn.requires || []) st.pc.push(this.evalSpec(req, st.env, st, []));
    const fallthrough = this.execBlock(this.fn.body, [st]);
    if (fallthrough.length > 0 && (this.fn.ensures?.length || this.behavior)) {
      unsupported('a path reaches the end of the function without returning a value');
    }
    return this.goals;
  }
}

function exprToString(e) {
  switch (e?.kind) {
    case 'Literal':
      if (e.literalType === 'bigint') return `${e.value}n`;
      if (e.literalType === 'string') return JSON.stringify(e.value);
      return String(e.value);
    case 'Identifier':
      return e.name;
    case 'MemberExpr':
      return `${exprToString(e.object)}.${e.property}`;
    case 'UnaryExpr':
      return `${e.op}${exprToString(e.argument)}`;
    case 'BinaryExpr':
      return `${exprToString(e.left)} ${e.op} ${exprToString(e.right)}`;
    case 'ConditionalExpr':
      return `${exprToString(e.test)} ? ${exprToString(e.consequent)} : ${exprToString(e.alternate)}`;
    case 'CallExpr':
      return `${e.callee}(${e.args.map(exprToString).join(', ')})`;
    default:
      return e?.kind || '?';
  }
}

/**
 * Generate body verification obligations for every contracted function in an
 * `implementation { ... }` source. `behaviors` (canonicalGraph.semantic.behaviors)
 * resolves `implements` links.
 *
 * @returns {{ obligations: object[], unsupported: {fn:string, reason:string}[], verified: string[],
 *   skipped: string[], linked: {fn:string, behavior:string, unlinked:object[], droppedPreconditions:object[]}[] }}
 */
export function generateBodyObligations(implementationSource, { domain = 'Unknown', behaviors = [] } = {}) {
  const program = parseImplementation(implementationSource, { domain });
  const fnTable = new Map(program.functions.map((f) => [f.name, f]));
  const out = { obligations: [], unsupported: [], verified: [], skipped: [], linked: [] };
  const returnShapes = new Map();

  // Verify callees before callers so callers can use their verified return shapes.
  const ordered = [];
  const seen = new Set();
  const visit = (f) => {
    if (seen.has(f.name)) return;
    seen.add(f.name);
    walkExprs(f.body, (n) => {
      if (n.kind === 'CallExpr' && fnTable.has(n.callee)) visit(fnTable.get(n.callee));
    });
    ordered.push(f);
  };
  program.functions.forEach(visit);

  for (const fn of ordered) {
    if (!hasContracts(fn)) {
      out.skipped.push(fn.name);
      continue;
    }
    let behavior = null;
    if (fn.implements) {
      behavior = behaviors.find((b) => b.name === fn.implements) || null;
      if (!behavior) {
        out.unsupported.push({ fn: fn.name, reason: `implements unknown behavior '${fn.implements}'` });
        continue;
      }
    }
    const verifier = new FnVerifier(fn, fnTable, behavior);
    verifier.returnShapes = returnShapes;
    let goals;
    try {
      goals = verifier.run();
    } catch (err) {
      if (!(err instanceof Unsupported)) throw err;
      out.unsupported.push({ fn: fn.name, reason: err.message });
      continue;
    }
    out.verified.push(fn.name);
    if (verifier.returnShape) {
      // `ensures len(result) == K` pins an array result to a fixed length.
      const shape = verifier.returnShape;
      const pin = (fn.ensures || []).find(
        (en) => en.kind === 'BinaryExpr' && (en.op === '==' || en.op === '===') && en.left.kind === 'CallExpr' &&
          en.left.callee === 'len' && en.left.args[0]?.kind === 'Identifier' && en.left.args[0].name === 'result' &&
          en.right.kind === 'Literal' && (en.right.literalType === 'int' || en.right.literalType === 'bigint'),
      );
      returnShapes.set(fn.name, shape.sort === 'Array' && pin ? { ...shape, fixedLen: Number(pin.right.value) } : shape);
    }
    if (behavior) {
      out.linked.push({
        fn: fn.name,
        behavior: behavior.name,
        unlinked: [...verifier.unlinked].map(([expression, reason]) => ({ expression, reason })),
        droppedPreconditions: verifier.droppedPreconditions,
      });
    }
    const logic = verifier.decls.some((d) => d.sort === 'String') ? 'ALL' : 'QF_BV';
    // Declare only the symbols an obligation mentions (assumptions are kept whole: path
    // infeasibility often comes from facts that share no symbol with the goal).
    const symCache = new Map();
    const symbolsOf = (t) => {
      if (!symCache.has(t)) symCache.set(t, t.match(/[A-Za-z_][A-Za-z0-9_]*__\d+/g) || []);
      return symCache.get(t);
    };
    goals.forEach((g, i) => {
      const approx = g.approx || Boolean(g.forceApprox);
      const ob = finalizeObligation({
        id: `body.${sanitize(fn.name)}.${g.kind}.${i + 1}`,
        domain,
        behavior: behavior ? behavior.name : fn.name,
        title: g.title,
        description: `Function body VC (${g.kind}) for ${fn.name}, derived from the implementation AST.`,
        logic,
        ...(() => {
          const assumptions = [...verifier.axioms, ...g.pc];
          const live = new Set(symbolsOf(g.goal));
          for (const a of assumptions) for (const x of symbolsOf(a)) live.add(x);
          return {
            declarations: verifier.decls.filter((d) => live.has(d.name)),
            assumptions: assumptions.map((expr) => ({ expr })),
          };
        })(),
        goal: g.goal,
        comments: [
          g.structural
            ? 'Structural mismatch: the spec names a result field the implementation never returns.'
            : approx
              ? 'Path includes abstractions (loop invariants / callee contracts / memory / buffer contents); SAT may be spurious.'
              : 'Exact path semantics; SAT is a concrete counterexample.',
        ],
      });
      out.obligations.push({
        ...ob,
        fn: fn.name,
        kind: g.kind,
        source: 'function-body',
        approximated: approx,
        ...(g.structural ? { structural: true } : {}),
      });
    });
  }
  return out;
}
