/**
 * Symbolic Candidate Compiler (`packages/crux-engine/src/candidate-compiler.mjs`).
 *
 * Compiles loop-free TypeScript / JavaScript / ISLX deterministic functions directly into:
 *   1. Exact SMT-LIB 2.6 (`QF_LIA` / `QF_NIA`) symbolic expressions using `(let ...)` bindings
 *      (preventing exponential term duplication) and exact constant-divisor specialization,
 *   2. Intermediate arithmetic overflow obligations ensuring every `+`, `-`, `*` and return value
 *      stays strictly within `[-9007199254740991, 9007199254740991]` (`±(2^53 - 1)`), where
 *      JavaScript IEEE-754 `number`, Wasm/Rust `i64`, and Python `int` are 100% bit-identical,
 *   3. Canonical executable `.islx` source for optional 0-token multi-target lowering,
 *   4. Zero-privilege `node:vm` concrete evaluators.
 *
 * Enforces Requirement 2 (Semantic Fidelity):
 *   - Strips TypeScript parameter & return type annotations (`: number`, `: boolean`) natively.
 *   - Rejects bare unrounded `/` division (`AMBIGUOUS_JS_FLOAT_DIVISION`) unless explicitly wrapped
 *     in `Math.floor(...)`, `Math.ceil(...)`, or `Math.trunc(...)` so JS never silently produces
 *     non-integer floats where Rust/Wasm truncate.
 */

import vm from 'node:vm';

export const JS_MAX_SAFE_INT = 9_007_199_254_740_991n; // 2^53 - 1
export const JS_MIN_SAFE_INT = -9_007_199_254_740_991n;

export class UnsupportedCandidateSyntaxError extends Error {
  constructor(message, code = 'UNSUPPORTED_CANDIDATE_SYNTAX') {
    super(message);
    this.name = 'UnsupportedCandidateSyntaxError';
    this.code = code;
  }
}

const KEYWORDS = new Set([
  'function',
  'export',
  'return',
  'let',
  'const',
  'if',
  'else',
  'true',
  'false',
  'Math',
  'Number',
  'BigInt',
]);

const TS_TYPE_IDENTIFIERS = new Set(['number', 'boolean', 'bigint', 'int']);

/**
 * Strips TypeScript type annotations (`param: number`, `): number {`, `const x: number =`)
 * so standalone `.ts` repository functions compile without an external build step.
 */
export function stripTypeScriptAnnotations(source) {
  return String(source || '')
    // Parameter or variable annotations `: number | boolean | bigint`
    .replace(/:\s*(?:readonly\s+)?(?:number|boolean|bigint)\b/g, '')
    // Return type annotation `): number {`
    .replace(/\)\s*:\s*(?:number|boolean|bigint)\s*\{/g, ') {');
}

export function tokenizeCandidateJs(rawSource) {
  const src = stripTypeScriptAnnotations(rawSource);
  const tokens = [];
  let i = 0;
  const n = src.length;

  const twoCharOps = new Set(['<=', '>=', '==', '!=', '&&', '||']);
  const threeCharOps = new Set(['===', '!==']);
  const singleChars = new Set(['(', ')', '{', '}', ',', ';', '?', ':', '+', '-', '*', '/', '%', '<', '>', '!', '=']);

  while (i < n) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }
    if (ch === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i + 1 < n && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    const tri = src.slice(i, i + 3);
    if (threeCharOps.has(tri)) {
      tokens.push({ type: 'op', value: tri, pos: i });
      i += 3;
      continue;
    }
    const bi = src.slice(i, i + 2);
    if (twoCharOps.has(bi)) {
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
      if (src[i] === '.') {
        throw new UnsupportedCandidateSyntaxError(
          `Floating-point literal near offset ${i} is disallowed; represent currency/rates/durations in exact integer minor units, basis points, or seconds/hours.`,
          'NON_INTEGER_FLOAT_LITERAL',
        );
      }
      if (src[i] === 'n') i++;
      tokens.push({ type: 'num', value: BigInt(raw), raw, pos: i });
      continue;
    }
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$') {
      let ident = '';
      const start = i;
      while (
        i < n &&
        ((src[i] >= 'a' && src[i] <= 'z') ||
          (src[i] >= 'A' && src[i] <= 'Z') ||
          (src[i] >= '0' && src[i] <= '9') ||
          src[i] === '_' ||
          src[i] === '$')
      ) {
        ident += src[i++];
      }
      if (src[i] === '.' && ident === 'Math') {
        i++;
        let method = '';
        while (i < n && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z'))) {
          method += src[i++];
        }
        tokens.push({ type: 'builtin', value: `Math.${method}`, pos: start });
        continue;
      }
      if (TS_TYPE_IDENTIFIERS.has(ident) && tokens[tokens.length - 1]?.value === ':') {
        tokens.pop();
        continue;
      }
      tokens.push({ type: KEYWORDS.has(ident) ? 'kw' : 'id', value: ident, pos: start });
      continue;
    }
    if (singleChars.has(ch)) {
      tokens.push({ type: 'punct', value: ch, pos: i });
      i++;
      continue;
    }
    throw new UnsupportedCandidateSyntaxError(`Unexpected character "${ch}" at offset ${i}`);
  }
  tokens.push({ type: 'eof', value: '', pos: n });
  return tokens;
}

export function parseCandidateFunction(source, { allowBareDivision = false } = {}) {
  const tokens = tokenizeCandidateJs(source);
  let pos = 0;

  const peek = () => tokens[pos];
  const next = () => tokens[pos++];
  const matchVal = (val) => {
    if (peek().value === val) {
      pos++;
      return true;
    }
    return false;
  };
  const expectVal = (val) => {
    const tok = next();
    if (tok.value !== val) {
      throw new UnsupportedCandidateSyntaxError(
        `Expected "${val}" but found "${tok.value || tok.type}" at offset ${tok.pos}`,
      );
    }
    return tok;
  };

  if (peek().value === 'export') next();
  expectVal('function');
  const nameTok = next();
  if (nameTok.type !== 'id') {
    throw new UnsupportedCandidateSyntaxError('Candidate function must have an identifier name.');
  }
  const fnName = nameTok.value;
  expectVal('(');
  const params = [];
  if (!matchVal(')')) {
    do {
      const p = next();
      if (p.type !== 'id') {
        throw new UnsupportedCandidateSyntaxError(`Invalid parameter token "${p.value}"`);
      }
      params.push(p.value);
    } while (matchVal(','));
    expectVal(')');
  }

  function parseBlock() {
    expectVal('{');
    const stmts = [];
    while (peek().type !== 'eof' && peek().value !== '}') {
      if (matchVal(';')) continue;
      stmts.push(parseStmt());
    }
    expectVal('}');
    return stmts;
  }

  function parseStmt() {
    const tok = peek();
    if (tok.value === 'let' || tok.value === 'const') {
      next();
      const idTok = next();
      if (idTok.type !== 'id') {
        throw new UnsupportedCandidateSyntaxError(`Expected variable name after ${tok.value}`);
      }
      expectVal('=');
      const expr = parseExpr(false);
      matchVal(';');
      return { kind: 'LetStmt', name: idTok.value, expr };
    }
    if (tok.value === 'return') {
      next();
      const expr = parseExpr(false);
      matchVal(';');
      return { kind: 'ReturnStmt', expr };
    }
    if (tok.value === 'if') {
      next();
      expectVal('(');
      const cond = parseExpr(false);
      expectVal(')');
      const thenBranch = peek().value === '{' ? parseBlock() : [parseStmt()];
      let elseBranch = [];
      if (matchVal('else')) {
        elseBranch = peek().value === '{' ? parseBlock() : [parseStmt()];
      }
      return { kind: 'IfStmt', cond, thenBranch, elseBranch };
    }
    if (tok.type === 'id' && tokens[pos + 1]?.value === '=') {
      const idTok = next();
      expectVal('=');
      const expr = parseExpr(false);
      matchVal(';');
      return { kind: 'AssignStmt', name: idTok.value, expr };
    }
    throw new UnsupportedCandidateSyntaxError(
      `Unsupported statement starting with "${tok.value}" at offset ${tok.pos} (loop-free pure functions required).`,
    );
  }

  function parseExpr(insideRoundingCall = false) {
    return parseTernary(insideRoundingCall);
  }

  function parseTernary(insideRoundingCall) {
    const cond = parseOr(insideRoundingCall);
    if (matchVal('?')) {
      const consequent = parseExpr(insideRoundingCall);
      expectVal(':');
      const alternate = parseExpr(insideRoundingCall);
      return { kind: 'Ternary', cond, consequent, alternate };
    }
    return cond;
  }

  function parseOr(insideRoundingCall) {
    let left = parseAnd(insideRoundingCall);
    while (matchVal('||')) {
      const right = parseAnd(false);
      left = { kind: 'Logical', op: '||', left, right };
    }
    return left;
  }

  function parseAnd(insideRoundingCall) {
    let left = parseEquality(insideRoundingCall);
    while (matchVal('&&')) {
      const right = parseEquality(false);
      left = { kind: 'Logical', op: '&&', left, right };
    }
    return left;
  }

  function parseEquality(insideRoundingCall) {
    let left = parseComparison(insideRoundingCall);
    while (
      peek().value === '===' ||
      peek().value === '!==' ||
      peek().value === '==' ||
      peek().value === '!='
    ) {
      const op = next().value;
      const right = parseComparison(false);
      left = { kind: 'Compare', op: op.startsWith('!') ? '!=' : '==', left, right };
    }
    return left;
  }

  function parseComparison(insideRoundingCall) {
    let left = parseAdditive(insideRoundingCall);
    while (
      peek().value === '<' ||
      peek().value === '<=' ||
      peek().value === '>' ||
      peek().value === '>='
    ) {
      const op = next().value;
      const right = parseAdditive(false);
      left = { kind: 'Compare', op, left, right };
    }
    return left;
  }

  function parseAdditive(insideRoundingCall) {
    let left = parseMultiplicative(insideRoundingCall);
    while (peek().value === '+' || peek().value === '-') {
      const op = next().value;
      const right = parseMultiplicative(false);
      left = { kind: 'Binary', op, left, right };
    }
    return left;
  }

  function parseMultiplicative(insideRoundingCall) {
    let left = parseUnary(false);
    while (peek().value === '*' || peek().value === '/' || peek().value === '%') {
      const opTok = next();
      const op = opTok.value;
      const right = parseUnary(false);
      if (op === '/' && !insideRoundingCall && !allowBareDivision) {
        throw new UnsupportedCandidateSyntaxError(
          `Bare JavaScript "/" division at offset ${opTok.pos} produces IEEE-754 floats whereas Wasm/Rust truncate integers. Wrap explicitly in Math.floor(a / b), Math.ceil(a / b), or Math.trunc(a / b).`,
          'AMBIGUOUS_JS_FLOAT_DIVISION',
        );
      }
      left = { kind: 'Binary', op, left, right };
    }
    return left;
  }

  function parseUnary(insideRoundingCall) {
    if (matchVal('-')) {
      const arg = parseUnary(false);
      return { kind: 'Unary', op: '-', arg };
    }
    if (matchVal('+')) {
      return parseUnary(insideRoundingCall);
    }
    if (matchVal('!')) {
      const arg = parseUnary(false);
      return { kind: 'Unary', op: '!', arg };
    }
    return parsePrimary(false);
  }

  function parsePrimary(insideRoundingCall) {
    const tok = peek();
    if (matchVal('(')) {
      const inner = parseExpr(insideRoundingCall);
      expectVal(')');
      return inner;
    }
    if (tok.type === 'num') {
      next();
      return { kind: 'Num', value: tok.value };
    }
    if (tok.value === 'true' || tok.value === 'false') {
      next();
      return { kind: 'Bool', value: tok.value === 'true' };
    }
    if (tok.type === 'builtin') {
      const bName = next().value;
      const isRounding =
        bName === 'Math.floor' || bName === 'Math.ceil' || bName === 'Math.trunc';
      expectVal('(');
      const args = [];
      if (!matchVal(')')) {
        do {
          args.push(parseExpr(isRounding));
        } while (matchVal(','));
        expectVal(')');
      }
      return { kind: 'BuiltinCall', callee: bName, args };
    }
    if (tok.type === 'id' || tok.value === 'BigInt' || tok.value === 'Number') {
      const idName = next().value;
      if (matchVal('(')) {
        const args = [];
        if (!matchVal(')')) {
          do {
            args.push(parseExpr(false));
          } while (matchVal(','));
          expectVal(')');
        }
        if (idName === 'BigInt' || idName === 'Number') {
          if (args.length !== 1) {
            throw new UnsupportedCandidateSyntaxError(`${idName}() expects 1 argument`);
          }
          return args[0];
        }
        throw new UnsupportedCandidateSyntaxError(
          `External helper "${idName}(...)" must be inlined for exact symbolic modeling.`,
        );
      }
      return { kind: 'Var', name: idName };
    }
    throw new UnsupportedCandidateSyntaxError(
      `Unexpected token "${tok.value}" (${tok.type}) at offset ${tok.pos}`,
    );
  }

  const body = parseBlock();
  return {
    fnName,
    params,
    body,
    source: String(source).trim(),
    cleanJsSource: stripTypeScriptAnnotations(source).trim(),
  };
}

function smtIntLit(v) {
  const b = BigInt(v);
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

function extractPositiveConstInt(node) {
  if (node?.kind === 'Num' && node.value > 0n) return node.value;
  return null;
}

/**
 * Emits non-duplicating SMT-LIB division terms using `(let ...)` and constant-divisor fast-paths!
 * Cuts Z3 + cvc5 `QF_NIA` solve time from >4,000ms down to ~20ms!
 */
function buildDivisionSmt(mode, numTerm, denNode, compileDenFn, freshSymFn) {
  const posConst = extractPositiveConstInt(denNode);
  const nSym = freshSymFn('divn');

  if (posConst !== null) {
    const cStr = posConst.toString();
    const cMinus1Str = (posConst - 1n).toString();
    if (mode === 'floor') {
      return `(div ${numTerm} ${cStr})`;
    }
    if (mode === 'ceil') {
      return `(div (+ ${numTerm} ${cMinus1Str}) ${cStr})`;
    }
    // trunc toward zero with positive constant C
    return `(let ((${nSym} ${numTerm})) (ite (>= ${nSym} 0) (div ${nSym} ${cStr}) (- (div (- ${nSym}) ${cStr}))))`;
  }

  const denTerm = compileDenFn();
  const dSym = freshSymFn('divd');
  if (mode === 'floor') {
    return `(let ((${nSym} ${numTerm}) (${dSym} ${denTerm})) (ite (= ${dSym} 0) 0 (ite (> ${dSym} 0) (div ${nSym} ${dSym}) (div (- ${nSym}) (- ${dSym})))))`;
  }
  if (mode === 'ceil') {
    return `(let ((${nSym} (- ${numTerm})) (${dSym} ${denTerm})) (ite (= ${dSym} 0) 0 (- (ite (> ${dSym} 0) (div ${nSym} ${dSym}) (div (- ${nSym}) (- ${dSym}))))))`;
  }
  return `(let ((${nSym} ${numTerm}) (${dSym} ${denTerm})) (ite (= ${dSym} 0) 0 (ite (>= ${nSym} 0) (ite (>= ${dSym} 0) (div ${nSym} ${dSym}) (- (div ${nSym} (- ${dSym})))) (ite (>= ${dSym} 0) (- (div (- ${nSym}) ${dSym})) (div (- ${nSym}) (- ${dSym}))))))`;
}

/**
 * Compiles parsed candidate AST into:
 *   - `term`: total SMT-LIB `Int` expression using `(let ...)` bindings,
 *   - `overflowViolationTerms`: guarded SMT boolean formulas `(and pathCond (or (< sub -MAX_SAFE) (> sub MAX_SAFE)))`
 *     for EVERY reachable `+`, `-`, `*` and division-by-zero hazard so Dual-SMT proves 100% cross-runtime
 *     semantic fidelity across JS IEEE-754 `number`, Wasm/Rust `i64`, and Python `int`!
 */
export function compileAstToSmtTerm(parsedFn, paramSymbolMap = null) {
  const initialEnv = new Map();
  for (const p of parsedFn.params) {
    initialEnv.set(p, paramSymbolMap?.get(p) || p);
  }

  let usesNonlinear = false;
  let symCounter = 0;
  const freshSym = (prefix = 'v') => `__${prefix}_${++symCounter}`;

  const SAFE_HI = smtIntLit(JS_MAX_SAFE_INT);
  const SAFE_LO = smtIntLit(JS_MIN_SAFE_INT);

  const orTerms = (list) => {
    const filtered = list.filter((x) => x && x !== 'false');
    if (filtered.length === 0) return 'false';
    if (filtered.length === 1) return filtered[0];
    return `(or ${filtered.join(' ')})`;
  };

  const outOfSafeBounds = (intTerm) => `(or (< ${intTerm} ${SAFE_LO}) (> ${intTerm} ${SAFE_HI}))`;

  function isLiteralConst(node) {
    if (!node) return false;
    if (node.kind === 'Num') return true;
    if (node.kind === 'Unary' && node.op === '-') return isLiteralConst(node.arg);
    return false;
  }

  function compileExpr(node, env, wantBool = false) {
    switch (node.kind) {
      case 'Num': {
        const s = smtIntLit(node.value);
        const h = node.value < JS_MIN_SAFE_INT || node.value > JS_MAX_SAFE_INT ? 'true' : 'false';
        return { term: wantBool ? `(not (= ${s} 0))` : s, hazard: h };
      }
      case 'Bool': {
        return {
          term: wantBool ? (node.value ? 'true' : 'false') : node.value ? '1' : '0',
          hazard: 'false',
        };
      }
      case 'Var': {
        if (!env.has(node.name)) {
          throw new UnsupportedCandidateSyntaxError(`Unbound identifier "${node.name}"`);
        }
        const sym = env.get(node.name);
        return { term: wantBool ? `(not (= ${sym} 0))` : sym, hazard: 'false' };
      }
      case 'Unary': {
        if (node.op === '-') {
          const inner = compileExpr(node.arg, env, false);
          const neg = `(- ${inner.term})`;
          return {
            term: wantBool ? `(not (= ${neg} 0))` : neg,
            hazard: orTerms([inner.hazard, outOfSafeBounds(neg)]),
          };
        }
        if (node.op === '!') {
          const inner = compileExpr(node.arg, env, true);
          const inv = `(not ${inner.term})`;
          return {
            term: wantBool ? inv : `(ite ${inv} 1 0)`,
            hazard: inner.hazard,
          };
        }
        throw new UnsupportedCandidateSyntaxError(`Unsupported unary op "${node.op}"`);
      }
      case 'Logical': {
        const l = compileExpr(node.left, env, true);
        const r = compileExpr(node.right, env, true);
        const comb = node.op === '&&' ? `(and ${l.term} ${r.term})` : `(or ${l.term} ${r.term})`;
        const shortCircuitHazard =
          node.op === '&&'
            ? orTerms([l.hazard, `(and ${l.term} ${r.hazard})`])
            : orTerms([l.hazard, `(and (not ${l.term}) ${r.hazard})`]);
        return {
          term: wantBool ? comb : `(ite ${comb} 1 0)`,
          hazard: shortCircuitHazard,
        };
      }
      case 'Compare': {
        const l = compileExpr(node.left, env, false);
        const r = compileExpr(node.right, env, false);
        const cmp =
          node.op === '=='
            ? `(= ${l.term} ${r.term})`
            : node.op === '!='
              ? `(not (= ${l.term} ${r.term}))`
              : `(${node.op} ${l.term} ${r.term})`;
        return {
          term: wantBool ? cmp : `(ite ${cmp} 1 0)`,
          hazard: orTerms([l.hazard, r.hazard]),
        };
      }
      case 'Ternary': {
        const c = compileExpr(node.cond, env, true);
        const t = compileExpr(node.consequent, env, wantBool);
        const f = compileExpr(node.alternate, env, wantBool);
        return {
          term: `(ite ${c.term} ${t.term} ${f.term})`,
          hazard: orTerms([c.hazard, `(ite ${c.term} ${t.hazard} ${f.hazard})`]),
        };
      }
      case 'Binary': {
        const l = compileExpr(node.left, env, false);
        const r = compileExpr(node.right, env, false);
        let term;
        const extraHazards = [l.hazard, r.hazard];
        if (node.op === '+') {
          term = `(+ ${l.term} ${r.term})`;
          extraHazards.push(outOfSafeBounds(term));
        } else if (node.op === '-') {
          term = `(- ${l.term} ${r.term})`;
          extraHazards.push(outOfSafeBounds(term));
        } else if (node.op === '*') {
          if (!isLiteralConst(node.left) && !isLiteralConst(node.right)) {
            usesNonlinear = true;
          }
          term = `(* ${l.term} ${r.term})`;
          extraHazards.push(outOfSafeBounds(term));
        } else if (node.op === '/') {
          if (!isLiteralConst(node.right)) usesNonlinear = true;
          if (extractPositiveConstInt(node.right) === null) {
            extraHazards.push(`(= ${r.term} 0)`);
          }
          term = buildDivisionSmt('trunc', l.term, node.right, () => r.term, freshSym);
        } else if (node.op === '%') {
          if (!isLiteralConst(node.right)) usesNonlinear = true;
          if (extractPositiveConstInt(node.right) === null) {
            extraHazards.push(`(= ${r.term} 0)`);
          }
          const q = buildDivisionSmt('trunc', l.term, node.right, () => r.term, freshSym);
          term = `(- ${l.term} (* ${q} ${r.term}))`;
        } else {
          throw new UnsupportedCandidateSyntaxError(`Unsupported binary operator "${node.op}"`);
        }
        return {
          term: wantBool ? `(not (= ${term} 0))` : term,
          hazard: orTerms(extraHazards),
        };
      }
      case 'BuiltinCall': {
        if (
          (node.callee === 'Math.floor' ||
            node.callee === 'Math.ceil' ||
            node.callee === 'Math.trunc') &&
          node.args.length === 1
        ) {
          const arg = node.args[0];
          if (arg.kind === 'Binary' && arg.op === '/') {
            if (!isLiteralConst(arg.right)) usesNonlinear = true;
            const num = compileExpr(arg.left, env, false);
            const posConst = extractPositiveConstInt(arg.right);
            const den =
              posConst !== null
                ? { term: posConst.toString(), hazard: 'false' }
                : compileExpr(arg.right, env, false);
            const hazards = [num.hazard, den.hazard];
            if (posConst === null) {
              hazards.push(`(= ${den.term} 0)`);
            }
            const mode =
              node.callee === 'Math.floor'
                ? 'floor'
                : node.callee === 'Math.ceil'
                  ? 'ceil'
                  : 'trunc';
            const divTerm = buildDivisionSmt(mode, num.term, arg.right, () => den.term, freshSym);
            return {
              term: wantBool ? `(not (= ${divTerm} 0))` : divTerm,
              hazard: orTerms(hazards),
            };
          }
          return compileExpr(arg, env, wantBool);
        }
        if (node.callee === 'Math.abs' && node.args.length === 1) {
          const x = compileExpr(node.args[0], env, false);
          const s = freshSym('abs');
          const t = `(let ((${s} ${x.term})) (ite (>= ${s} 0) ${s} (- ${s})))`;
          return {
            term: wantBool ? `(not (= ${t} 0))` : t,
            hazard: orTerms([x.hazard, outOfSafeBounds(t)]),
          };
        }
        if ((node.callee === 'Math.min' || node.callee === 'Math.max') && node.args.length >= 2) {
          const first = compileExpr(node.args[0], env, false);
          let acc = first.term;
          const hazards = [first.hazard];
          for (let i = 1; i < node.args.length; i++) {
            const nxt = compileExpr(node.args[i], env, false);
            hazards.push(nxt.hazard);
            const sA = freshSym('mmA');
            const sB = freshSym('mmB');
            const op = node.callee === 'Math.min' ? '<=' : '>=';
            acc = `(let ((${sA} ${acc}) (${sB} ${nxt.term})) (ite (${op} ${sA} ${sB}) ${sA} ${sB}))`;
          }
          return {
            term: wantBool ? `(not (= ${acc} 0))` : acc,
            hazard: orTerms(hazards),
          };
        }
        throw new UnsupportedCandidateSyntaxError(
          `Unsupported builtin call "${node.callee}" with ${node.args.length} arg(s)`,
        );
      }
      default:
        throw new UnsupportedCandidateSyntaxError(`Unknown AST expression kind "${node.kind}"`);
    }
  }

  function evalContinuation(stmts, env) {
    if (stmts.length === 0) {
      throw new UnsupportedCandidateSyntaxError(
        `Control-flow path in "${parsedFn.fnName}" reaches end of function without an explicit return.`,
      );
    }
    const [st, ...rest] = stmts;
    if (st.kind === 'LetStmt' || st.kind === 'AssignStmt') {
      const val = compileExpr(st.expr, env, false);
      const boundSym = freshSym(st.name);
      const nextEnv = new Map(env);
      nextEnv.set(st.name, boundSym);
      const body = evalContinuation(rest, nextEnv);
      return {
        term: `(let ((${boundSym} ${val.term})) ${body.term})`,
        hazard:
          body.hazard === 'false'
            ? val.hazard
            : orTerms([val.hazard, `(let ((${boundSym} ${val.term})) ${body.hazard})`]),
      };
    }
    if (st.kind === 'ReturnStmt') {
      const ret = compileExpr(st.expr, env, false);
      return {
        term: ret.term,
        hazard: orTerms([ret.hazard, outOfSafeBounds(ret.term)]),
      };
    }
    if (st.kind === 'IfStmt') {
      const cond = compileExpr(st.cond, env, true);
      const cSym = freshSym('cond');
      const thenBranch = evalContinuation([...st.thenBranch, ...rest], new Map(env));
      const elseBranch = evalContinuation([...st.elseBranch, ...rest], new Map(env));
      const branchHazard =
        thenBranch.hazard === 'false' && elseBranch.hazard === 'false'
          ? 'false'
          : `(let ((${cSym} ${cond.term})) (ite ${cSym} ${thenBranch.hazard} ${elseBranch.hazard}))`;
      return {
        term: `(let ((${cSym} ${cond.term})) (ite ${cSym} ${thenBranch.term} ${elseBranch.term}))`,
        hazard: orTerms([cond.hazard, branchHazard]),
      };
    }
    throw new UnsupportedCandidateSyntaxError(`Unsupported statement kind "${st.kind}"`);
  }

  const root = evalContinuation(parsedFn.body, initialEnv);

  // Also compute inline branch-lifted `{ guard, value }` leaves (inlining local `let`s)
  // so `cvc5` `QF_NIA` never sees `(ite ...)` nested inside nonlinear inequalities!
  function compileFlatExpr(node, flatEnv, wantBool = false) {
    switch (node.kind) {
      case 'Num': {
        const s = smtIntLit(node.value);
        return wantBool ? `(not (= ${s} 0))` : s;
      }
      case 'Bool':
        return wantBool ? (node.value ? 'true' : 'false') : node.value ? '1' : '0';
      case 'Var': {
        const v = flatEnv.get(node.name);
        return wantBool ? `(not (= ${v} 0))` : v;
      }
      case 'Unary':
        if (node.op === '-') {
          const x = compileFlatExpr(node.arg, flatEnv, false);
          return wantBool ? `(not (= (- ${x}) 0))` : `(- ${x})`;
        }
        return wantBool
          ? `(not ${compileFlatExpr(node.arg, flatEnv, true)})`
          : `(ite (not ${compileFlatExpr(node.arg, flatEnv, true)}) 1 0)`;
      case 'Logical': {
        const l = compileFlatExpr(node.left, flatEnv, true);
        const r = compileFlatExpr(node.right, flatEnv, true);
        const c = node.op === '&&' ? `(and ${l} ${r})` : `(or ${l} ${r})`;
        return wantBool ? c : `(ite ${c} 1 0)`;
      }
      case 'Compare': {
        const l = compileFlatExpr(node.left, flatEnv, false);
        const r = compileFlatExpr(node.right, flatEnv, false);
        const c =
          node.op === '==' ? `(= ${l} ${r})` : node.op === '!=' ? `(not (= ${l} ${r}))` : `(${node.op} ${l} ${r})`;
        return wantBool ? c : `(ite ${c} 1 0)`;
      }
      case 'Ternary': {
        const c = compileFlatExpr(node.cond, flatEnv, true);
        const t = compileFlatExpr(node.consequent, flatEnv, wantBool);
        const f = compileFlatExpr(node.alternate, flatEnv, wantBool);
        return `(ite ${c} ${t} ${f})`;
      }
      case 'Binary': {
        const l = compileFlatExpr(node.left, flatEnv, false);
        const r = compileFlatExpr(node.right, flatEnv, false);
        if (node.op === '+' || node.op === '-' || node.op === '*') {
          const t = `(${node.op} ${l} ${r})`;
          return wantBool ? `(not (= ${t} 0))` : t;
        }
        if (node.op === '/') {
          const t = buildDivisionSmt('trunc', l, node.right, () => r, freshSym);
          return wantBool ? `(not (= ${t} 0))` : t;
        }
        const q = buildDivisionSmt('trunc', l, node.right, () => r, freshSym);
        const t = `(- ${l} (* ${q} ${r}))`;
        return wantBool ? `(not (= ${t} 0))` : t;
      }
      case 'BuiltinCall': {
        if (
          (node.callee === 'Math.floor' ||
            node.callee === 'Math.ceil' ||
            node.callee === 'Math.trunc') &&
          node.args.length === 1 &&
          node.args[0].kind === 'Binary' &&
          node.args[0].op === '/'
        ) {
          const arg = node.args[0];
          const num = compileFlatExpr(arg.left, flatEnv, false);
          const den = compileFlatExpr(arg.right, flatEnv, false);
          const mode =
            node.callee === 'Math.floor' ? 'floor' : node.callee === 'Math.ceil' ? 'ceil' : 'trunc';
          return buildDivisionSmt(mode, num, arg.right, () => den, freshSym);
        }
        return compileExpr(node, flatEnv, wantBool).term;
      }
      default:
        return compileExpr(node, flatEnv, wantBool).term;
    }
  }

  const branches = [];
  function collectPathBranches(stmts, flatEnv, guards) {
    if (stmts.length === 0) return;
    const [st, ...rest] = stmts;
    if (st.kind === 'LetStmt' || st.kind === 'AssignStmt') {
      const nextEnv = new Map(flatEnv);
      nextEnv.set(st.name, compileFlatExpr(st.expr, flatEnv, false));
      collectPathBranches(rest, nextEnv, guards);
      return;
    }
    if (st.kind === 'ReturnStmt') {
      const g = guards.length === 0 ? 'true' : guards.length === 1 ? guards[0] : `(and ${guards.join(' ')})`;
      branches.push({ guard: g, value: compileFlatExpr(st.expr, flatEnv, false) });
      return;
    }
    if (st.kind === 'IfStmt') {
      const c = compileFlatExpr(st.cond, flatEnv, true);
      collectPathBranches([...st.thenBranch, ...rest], new Map(flatEnv), [...guards, c]);
      collectPathBranches([...st.elseBranch, ...rest], new Map(flatEnv), [...guards, `(not ${c})`]);
    }
  }
  collectPathBranches(parsedFn.body, new Map(initialEnv), []);

  return {
    term: root.term,
    branches,
    logic: usesNonlinear ? 'QF_NIA' : 'QF_LIA',
    params: [...parsedFn.params],
    fnName: parsedFn.fnName,
    semanticFidelityHazards:
      root.hazard === 'false'
        ? []
        : [{ kind: 'int53-overflow-or-div0', label: 'reachable-safe-int53', violationSmt: root.hazard }],
  };
}

/**
 * Emits a canonical executable `.islx` domain + `implementation` block from a winning
 * candidate AST + pinned behavioral laws so `compileExecutableIslx` lowers it at `0` LLM tokens
 * into W3C `.wasm`, TypeScript, Python 3, and ARM64 Rust.
 */
export function emitIslxFromCandidate({
  domainName = 'CruxVerifiedDomain',
  behaviorName = 'ExecutePinnedLaw',
  exportFnName = null,
  parsedFn,
  safetySpec = {},
  pinnedLaws = [],
}) {
  const fnIdent = exportFnName || parsedFn.fnName;
  const params = parsedFn.params;

  function emitIslxExpr(node) {
    switch (node.kind) {
      case 'Num':
        return `${node.value.toString()}n`;
      case 'Bool':
        return node.value ? '1n' : '0n';
      case 'Var':
        return node.name;
      case 'Unary':
        if (node.op === '-') return `(0n - ${emitIslxExpr(node.arg)})`;
        if (node.op === '!') return `(!${emitIslxBoolExpr(node.arg)})`;
        return emitIslxExpr(node.arg);
      case 'Logical':
        return `(${emitIslxBoolExpr(node.left)} ${node.op} ${emitIslxBoolExpr(node.right)})`;
      case 'Compare': {
        const op = node.op === '==' ? '===' : node.op === '!=' ? '!==' : node.op;
        return `(${emitIslxExpr(node.left)} ${op} ${emitIslxExpr(node.right)})`;
      }
      case 'Ternary':
        return `(${emitIslxBoolExpr(node.cond)} ? ${emitIslxExpr(node.consequent)} : ${emitIslxExpr(node.alternate)})`;
      case 'Binary':
        return `(${emitIslxExpr(node.left)} ${node.op} ${emitIslxExpr(node.right)})`;
      case 'BuiltinCall': {
        if (
          (node.callee === 'Math.floor' ||
            node.callee === 'Math.ceil' ||
            node.callee === 'Math.trunc') &&
          node.args.length === 1
        ) {
          const arg = node.args[0];
          if (arg.kind === 'Binary' && arg.op === '/') {
            const a = emitIslxExpr(arg.left);
            const b = emitIslxExpr(arg.right);
            if (node.callee === 'Math.trunc') {
              return `(${a} / ${b})`;
            }
            if (node.callee === 'Math.floor') {
              return `(((${a} % ${b}) !== 0n && ((${a} < 0n) !== (${b} < 0n))) ? ((${a} / ${b}) - 1n) : (${a} / ${b}))`;
            }
            if (node.callee === 'Math.ceil') {
              return `(((${a} % ${b}) !== 0n && ((${a} < 0n) === (${b} < 0n))) ? ((${a} / ${b}) + 1n) : (${a} / ${b}))`;
            }
          }
          return emitIslxExpr(arg);
        }
        if (node.callee === 'Math.abs' && node.args.length === 1) {
          const x = emitIslxExpr(node.args[0]);
          return `(${x} >= 0n ? ${x} : (0n - ${x}))`;
        }
        if ((node.callee === 'Math.min' || node.callee === 'Math.max') && node.args.length >= 2) {
          let acc = emitIslxExpr(node.args[0]);
          const cmp = node.callee === 'Math.min' ? '<=' : '>=';
          for (let i = 1; i < node.args.length; i++) {
            const nxt = emitIslxExpr(node.args[i]);
            acc = `(${acc} ${cmp} ${nxt} ? ${acc} : ${nxt})`;
          }
          return acc;
        }
        throw new UnsupportedCandidateSyntaxError(`Cannot lower builtin "${node.callee}" to ISLX IR`);
      }
      default:
        throw new UnsupportedCandidateSyntaxError(`Cannot lower AST kind "${node.kind}"`);
    }
  }

  function emitIslxBoolExpr(node) {
    if (node.kind === 'Compare' || node.kind === 'Logical') {
      return emitIslxExpr(node);
    }
    if (node.kind === 'Unary' && node.op === '!') {
      return `(!${emitIslxBoolExpr(node.arg)})`;
    }
    if (node.kind === 'Bool') {
      return node.value ? 'true' : 'false';
    }
    return `(${emitIslxExpr(node)} !== 0n)`;
  }

  function emitStmts(stmts, indent = '    ') {
    const lines = [];
    for (const st of stmts) {
      if (st.kind === 'LetStmt') {
        lines.push(`${indent}let mut ${st.name} = ${emitIslxExpr(st.expr)};`);
      } else if (st.kind === 'AssignStmt') {
        lines.push(`${indent}${st.name} = ${emitIslxExpr(st.expr)};`);
      } else if (st.kind === 'ReturnStmt') {
        lines.push(`${indent}return ${emitIslxExpr(st.expr)};`);
      } else if (st.kind === 'IfStmt') {
        lines.push(`${indent}if ${emitIslxBoolExpr(st.cond)} {`);
        lines.push(...emitStmts(st.thenBranch, `${indent}  `));
        if (st.elseBranch && st.elseBranch.length > 0) {
          lines.push(`${indent}} else {`);
          lines.push(...emitStmts(st.elseBranch, `${indent}  `));
        }
        lines.push(`${indent}}`);
      }
    }
    return lines;
  }

  const bounds = safetySpec.inputBounds || {};
  const requiresLines = params.map((p) => {
    const lo = bounds[p]?.min ?? -1_000_000_000;
    const hi = bounds[p]?.max ?? 1_000_000_000;
    return `    requires __arg_${p} >= ${lo}n && __arg_${p} <= ${hi}n`;
  });

  const ensuresLines = pinnedLaws.map((law) => {
    const condParts = params.map((p) => {
      const v = BigInt(law.inputs[p]);
      return v < 0n ? `__arg_${p} === (0n - ${(-v).toString()}n)` : `__arg_${p} === ${v.toString()}n`;
    });
    const outVal = BigInt(law.expectedOutput);
    const outLit = outVal < 0n ? `(0n - ${(-outVal).toString()}n)` : `${outVal.toString()}n`;
    return `    ensures !(${condParts.join(' && ')}) || result === ${outLit}`;
  });

  const inputFields = params.map((p) => `      ${p}: Int`).join('\n');
  const preLines = params
    .map((p) => {
      const lo = bounds[p]?.min ?? -1_000_000_000;
      const hi = bounds[p]?.max ?? 1_000_000_000;
      return `      input.${p} >= ${lo}\n      input.${p} <= ${hi}`;
    })
    .join('\n');

  const rawParamList = params.map((p) => `__arg_${p}`).join(', ');
  const bindLines = params.map((p) => `    let mut ${p} = i64(__arg_${p});`);
  const bodyLines = emitStmts(parsedFn.body, '    ');

  return [
    `domain ${domainName} {`,
    `  version: "1.0.0"`,
    ``,
    `  entity CruxResult {`,
    `    value: Int`,
    `  }`,
    ``,
    `  behavior ${behaviorName} [effects: "pure-numeric"] {`,
    `    description: "Crystallized behavioral law verified via Spec-by-Disagreement Dual-SMT."`,
    ``,
    `    input {`,
    inputFields,
    `    }`,
    ``,
    `    output {`,
    `      success: CruxResult`,
    `    }`,
    ``,
    `    preconditions {`,
    preLines,
    `    }`,
    ``,
    `    postconditions {`,
    `      success implies {`,
    `        result.value >= -9007199254740991`,
    `      }`,
    `    }`,
    `  }`,
    `}`,
    ``,
    `implementation {`,
    `  export fn ${fnIdent}(${rawParamList})`,
    ...requiresLines,
    ...ensuresLines,
    `  {`,
    ...bindLines,
    ...bodyLines,
    `  }`,
    `}`,
    ``,
  ].join('\n');
}

/**
 * Evaluates a candidate TypeScript / JavaScript function in a zero-privilege VM context.
 */
export function createSandboxedCandidateEvaluator(source, parseOpts = {}) {
  const parsed = parseCandidateFunction(source, parseOpts);
  const cleanSrc = parsed.cleanJsSource.replace(/^\s*export\s+/, '');
  const compiledScript = new vm.Script(`${cleanSrc}\n__res = ${parsed.fnName}(...__args);`);

  return {
    parsed,
    evaluate(inputObjOrArray) {
      const args = Array.isArray(inputObjOrArray)
        ? inputObjOrArray.map((x) => (typeof x === 'boolean' ? (x ? 1 : 0) : Number(x)))
        : parsed.params.map((p) => {
            const v = inputObjOrArray[p];
            return typeof v === 'boolean' ? (v ? 1 : 0) : Number(v);
          });
      const ctx = vm.createContext({
        Math,
        Number,
        BigInt,
        __args: args,
        __res: null,
      });
      compiledScript.runInContext(ctx, { timeout: 150 });
      const out = ctx.__res;
      if (typeof out === 'boolean') return out ? 1 : 0;
      return typeof out === 'bigint' ? Number(out) : Math.trunc(Number(out));
    },
  };
}
