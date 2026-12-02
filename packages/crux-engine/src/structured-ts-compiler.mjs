/**
 * Rich Structured TypeScript Symbolic Compiler (`packages/crux-engine/src/structured-ts-compiler.mjs`).
 *
 * Extends Spec-by-Disagreement beyond scalar integers to idiomatic enterprise TypeScript:
 *   - Typed scalar & union parameters: `role: "admin" | "editor" | "viewer"`, `isMfa: boolean`, `cents: number`
 *   - Structured input objects: `req: { role: "admin" | "member"; status: "active" | "suspended"; amountCents: number }`
 *   - Property member access: `req.role === "admin"`, `req.amountCents`
 *   - Structured object-literal returns: `return { allowed: false, approvedCents: 0, reason: "SUSPENDED" }`
 *   - Compiles into exact SMT-LIB 2.6 `(set-logic ALL)` (`String` + `Int` + `Bool`) with per-field
 *     symbolic expressions and `±(2^53 - 1)` IEEE-754 SafeInt overflow obligations on numeric paths!
 */

import vm from 'node:vm';
import { JS_MAX_SAFE_INT, JS_MIN_SAFE_INT, UnsupportedCandidateSyntaxError } from './candidate-compiler.mjs';

function smtIntLit(v) {
  const b = BigInt(v);
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

export function smtStringLit(str) {
  let out = '"';
  for (const ch of String(str)) {
    const code = ch.codePointAt(0);
    if (ch === '"') out += '""';
    else if (code >= 0x20 && code <= 0x7e && ch !== '\\') out += ch;
    else out += `\\u{${code.toString(16)}}`;
  }
  return `${out}"`;
}

/**
 * Extracts rich parameter schema from TypeScript function header BEFORE stripping type annotations!
 * Supports:
 *   - `role: "admin" | "editor" | "viewer"` -> `{ kind: 'scalar', sort: 'String', enumValues: ['admin','editor','viewer'] }`
 *   - `status: string` -> `{ kind: 'scalar', sort: 'String', enumValues: null }`
 *   - `isMfa: boolean` -> `{ kind: 'scalar', sort: 'Bool' }`
 *   - `amountCents: number` -> `{ kind: 'scalar', sort: 'Int' }`
 *   - `req: { role: "admin" | "member"; status: string; amountCents: number; isMfa: boolean }` -> `{ kind: 'object', fields: [...] }`
 */
export function extractStructuredTsParamSchema(rawSource) {
  const src = String(rawSource || '');
  const fnHeaderMatch = src.match(/(?:export\s+)?function\s+([A-Za-z0-9_$]+)\s*\(([\s\S]*?)\)\s*(?::\s*(?:\{[\s\S]*?\}|[A-Za-z0-9_<>|[\]\s"]+))?\s*\{/);
  if (!fnHeaderMatch) {
    throw new UnsupportedCandidateSyntaxError('Could not parse TypeScript function signature.');
  }

  const fnName = fnHeaderMatch[1];
  const rawParamsBlock = fnHeaderMatch[2].trim();
  const headerFull = fnHeaderMatch[0];
  const bodyStartIdx = fnHeaderMatch.index + headerFull.length - 1; // points to `{`

  // Split top-level parameters respecting `{ ... }` braces
  const topParams = [];
  let cur = '';
  let braceDepth = 0;
  for (let i = 0; i < rawParamsBlock.length; i++) {
    const ch = rawParamsBlock[i];
    if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth--;
    if (ch === ',' && braceDepth === 0) {
      if (cur.trim()) topParams.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) topParams.push(cur.trim());

  function parseSingleTypeSpec(typeStr) {
    const t = String(typeStr || '').trim();
    if (!t || t === 'number' || t === 'bigint' || t === 'int') {
      return { sort: 'Int', enumValues: null };
    }
    if (t === 'boolean') {
      return { sort: 'Bool', enumValues: null };
    }
    if (t === 'string') {
      return { sort: 'String', enumValues: null };
    }
    // Check string literal union: `"admin" | "editor" | 'viewer'`
    if (t.includes('"') || t.includes("'")) {
      const literals = [];
      const litRe = /['"]([^'"]*)['"]/g;
      let m;
      while ((m = litRe.exec(t)) !== null) {
        literals.push(m[1]);
      }
      if (literals.length > 0) {
        return { sort: 'String', enumValues: literals };
      }
    }
    throw new UnsupportedCandidateSyntaxError(`Unsupported parameter type annotation "${t}"`);
  }

  const paramSchemas = topParams.map((decl) => {
    const colonIdx = decl.indexOf(':');
    if (colonIdx === -1) {
      return { name: decl.trim(), kind: 'scalar', sort: 'Int', enumValues: null };
    }
    const name = decl.slice(0, colonIdx).replace(/\?$/, '').trim();
    const typePart = decl.slice(colonIdx + 1).trim();
    if (typePart.startsWith('{') && typePart.endsWith('}')) {
      const inner = typePart.slice(1, -1).trim();
      const fieldDecls = inner
        .split(/[;,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const fields = fieldDecls.map((fd) => {
        const fc = fd.indexOf(':');
        if (fc === -1) throw new UnsupportedCandidateSyntaxError(`Missing type on object field "${fd}"`);
        const fName = fd.slice(0, fc).replace(/^readonly\s+/, '').replace(/\?$/, '').trim();
        const fType = parseSingleTypeSpec(fd.slice(fc + 1));
        return { name: fName, smtVar: `${name}__${fName}`, ...fType };
      });
      return { name, kind: 'object', fields };
    }
    const scalarSpec = parseSingleTypeSpec(typePart);
    return { name, kind: 'scalar', smtVar: name, ...scalarSpec };
  });

  // Extract balanced `{ ... }` body and strip inline `: Type` annotations inside `const x: Type =`
  let depth = 0;
  let bodyEndIdx = -1;
  for (let i = bodyStartIdx; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) {
        bodyEndIdx = i + 1;
        break;
      }
    }
  }
  if (bodyEndIdx === -1) {
    throw new UnsupportedCandidateSyntaxError('Unbalanced braces in TypeScript function body.');
  }

  const rawBody = src.slice(bodyStartIdx, bodyEndIdx);
  const cleanBody = rawBody.replace(
    /\b(const|let)\s+([A-Za-z0-9_$]+)\s*:\s*(?:number|string|boolean|[A-Za-z0-9_|'"\s]+)\s*=/g,
    '$1 $2 =',
  );
  const cleanJsFunction = `function ${fnName}(${paramSchemas.map((p) => p.name).join(', ')}) ${cleanBody}`;

  return {
    fnName,
    paramSchemas,
    numericInputsAreNumbers: !/:\s*(?:bigint|int)\b/.test(rawParamsBlock),
    cleanBody,
    cleanJsFunction,
  };
}

/**
 * Tokenizes clean JS function body supporting strings, member dots `req.role`, and object literals `{ a: 1, b }`.
 */
function tokenizeStructuredBody(src) {
  const tokens = [];
  let i = 0;
  const n = src.length;
  const triOps = new Set(['===', '!==']);
  const biOps = new Set(['<=', '>=', '==', '!=', '&&', '||']);
  const punct = new Set(['(', ')', '{', '}', ',', ';', '?', ':', '.', '+', '-', '*', '/', '%', '<', '>', '!', '=']);
  const kwSet = new Set(['return', 'let', 'const', 'if', 'else', 'true', 'false', 'Math']);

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
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i++;
      let s = '';
      while (i < n && src[i] !== quote) {
        if (src[i] === '\\' && i + 1 < n) {
          i++;
          s += src[i++];
        } else {
          s += src[i++];
        }
      }
      i++; // closing quote
      tokens.push({ type: 'str', value: s, pos: i });
      continue;
    }
    const tri = src.slice(i, i + 3);
    if (triOps.has(tri)) {
      tokens.push({ type: 'op', value: tri, pos: i });
      i += 3;
      continue;
    }
    const bi = src.slice(i, i + 2);
    if (biOps.has(bi)) {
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
          `Floating-point literal near offset ${i} is disallowed; use integer minor units / basis points.`,
          'NON_INTEGER_FLOAT_LITERAL',
        );
      }
      tokens.push({ type: 'num', value: BigInt(raw), pos: i });
      continue;
    }
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$') {
      const start = i;
      let id = '';
      while (
        i < n &&
        ((src[i] >= 'a' && src[i] <= 'z') ||
          (src[i] >= 'A' && src[i] <= 'Z') ||
          (src[i] >= '0' && src[i] <= '9') ||
          src[i] === '_' ||
          src[i] === '$')
      ) {
        id += src[i++];
      }
      if (id === 'Math' && src[i] === '.') {
        i++;
        let m = '';
        while (i < n && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z'))) {
          m += src[i++];
        }
        tokens.push({ type: 'builtin', value: `Math.${m}`, pos: start });
        continue;
      }
      tokens.push({ type: kwSet.has(id) ? 'kw' : 'id', value: id, pos: start });
      continue;
    }
    if (punct.has(ch)) {
      tokens.push({ type: 'punct', value: ch, pos: i });
      i++;
      continue;
    }
    throw new UnsupportedCandidateSyntaxError(`Unexpected character "${ch}" at offset ${i}`);
  }
  tokens.push({ type: 'eof', value: '', pos: n });
  return tokens;
}

/**
 * Parses and symbolically compiles a rich structured TypeScript function into:
 *   - `smtDeclarations`: flattened SMT-LIB `(declare-const ... Int|Bool|String)`
 *   - `enumAssertions`: automatic SMT constraints for union types (`"admin" | "editor"`) AND
 *     discovered string constants for open `string` types,
 *   - `returnShape`: `{ kind: 'scalar', sort } | { kind: 'record', fields: Array<{ name, sort }> }`
 *   - `fieldTerms`: `Map<fieldName, smtExpr>` (or `Map<'$value', smtExpr>` for scalar return),
 *   - `overflowHazardSmt`: reachable `±(2^53 - 1)` SafeInt / div-by-zero formula.
 */
export function compileStructuredTsCandidate(rawSource) {
  const schema = extractStructuredTsParamSchema(rawSource);
  const tokens = tokenizeStructuredBody(schema.cleanBody);
  const stringLiteralsSeen = new Set();
  const numberLiteralsSeen = new Set();
  for (const t of tokens) {
    if (t.type === 'str') stringLiteralsSeen.add(t.value);
    if (t.type === 'num' && Number.isSafeInteger(Number(t.value))) numberLiteralsSeen.add(Number(t.value));
  }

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
      throw new UnsupportedCandidateSyntaxError(`Expected "${v}" but got "${t.value}" at offset ${t.pos}`);
    }
    return t;
  };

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
    const t = peek();
    if (t.value === 'const' || t.value === 'let') {
      next();
      const id = next().value;
      expectVal('=');
      const expr = parseExpr(false);
      matchVal(';');
      return { kind: 'LetStmt', name: id, expr };
    }
    if (t.value === 'return') {
      next();
      const expr = parseExpr(false);
      matchVal(';');
      return { kind: 'ReturnStmt', expr };
    }
    if (t.value === 'if') {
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
    if (t.type === 'id' && tokens[pos + 1]?.value === '=') {
      const id = next().value;
      expectVal('=');
      const expr = parseExpr(false);
      matchVal(';');
      return { kind: 'AssignStmt', name: id, expr };
    }
    throw new UnsupportedCandidateSyntaxError(`Unsupported statement "${t.value}" at offset ${t.pos}`);
  }

  function parseExpr(inRound) {
    const cond = parseOr(inRound);
    if (matchVal('?')) {
      const cons = parseExpr(inRound);
      expectVal(':');
      const alt = parseExpr(inRound);
      return { kind: 'Ternary', cond, consequent: cons, alternate: alt };
    }
    return cond;
  }

  function parseOr(inRound) {
    let l = parseAnd(inRound);
    while (matchVal('||')) l = { kind: 'Logical', op: '||', left: l, right: parseAnd(false) };
    return l;
  }

  function parseAnd(inRound) {
    let l = parseEq(inRound);
    while (matchVal('&&')) l = { kind: 'Logical', op: '&&', left: l, right: parseEq(false) };
    return l;
  }

  function parseEq(inRound) {
    let l = parseCmp(inRound);
    while (['===', '!==', '==', '!='].includes(peek().value)) {
      const op = next().value;
      l = { kind: 'Compare', op: op.startsWith('!') ? '!=' : '==', left: l, right: parseCmp(false) };
    }
    return l;
  }

  function parseCmp(inRound) {
    let l = parseAdd(inRound);
    while (['<', '<=', '>', '>='].includes(peek().value)) {
      const op = next().value;
      l = { kind: 'Compare', op, left: l, right: parseAdd(false) };
    }
    return l;
  }

  function parseAdd(inRound) {
    let l = parseMul(inRound);
    while (peek().value === '+' || peek().value === '-') {
      const op = next().value;
      l = { kind: 'Binary', op, left: l, right: parseMul(false) };
    }
    return l;
  }

  function parseMul(inRound) {
    let l = parseUnary();
    while (['*', '/', '%'].includes(peek().value)) {
      const opTok = next();
      const r = parseUnary();
      if (opTok.value === '/' && !inRound) {
        throw new UnsupportedCandidateSyntaxError(
          `Bare JS "/" division at offset ${opTok.pos} produces floats; wrap in Math.floor/ceil/trunc.`,
          'AMBIGUOUS_JS_FLOAT_DIVISION',
        );
      }
      l = { kind: 'Binary', op: opTok.value, left: l, right: r };
    }
    return l;
  }

  function parseUnary() {
    if (matchVal('-')) return { kind: 'Unary', op: '-', arg: parseUnary() };
    if (matchVal('!')) return { kind: 'Unary', op: '!', arg: parseUnary() };
    return parsePrimary();
  }

  function parsePrimary() {
    const t = peek();
    if (matchVal('(')) {
      const inner = parseExpr(false);
      expectVal(')');
      return inner;
    }
    if (t.value === '{') {
      next();
      const props = [];
      if (!matchVal('}')) {
        do {
          if (peek().value === '}') break;
          const keyTok = next();
          const key = keyTok.value;
          if (matchVal(':')) {
            const valExpr = parseExpr(false);
            props.push({ key, expr: valExpr });
          } else {
            props.push({ key, expr: { kind: 'Var', name: key } });
          }
        } while (matchVal(','));
        expectVal('}');
      }
      return { kind: 'ObjectLiteral', props };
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
    if (t.type === 'builtin') {
      const callee = next().value;
      const isRound = callee === 'Math.floor' || callee === 'Math.ceil' || callee === 'Math.trunc';
      expectVal('(');
      const args = [];
      if (!matchVal(')')) {
        do {
          args.push(parseExpr(isRound));
        } while (matchVal(','));
        expectVal(')');
      }
      return { kind: 'BuiltinCall', callee, args };
    }
    if (t.type === 'id') {
      const base = next().value;
      if (matchVal('.')) {
        const prop = next().value;
        return { kind: 'Member', objectName: base, propName: prop };
      }
      if (matchVal('(')) {
        throw new UnsupportedCandidateSyntaxError(
          `External helper call "${base}(...)" is not inlined.`,
          'UNINLINED_HELPER_CALL',
        );
      }
      return { kind: 'Var', name: base };
    }
    throw new UnsupportedCandidateSyntaxError(`Unexpected token "${t.value}" at offset ${t.pos}`);
  }

  const bodyAst = parseBlock();

  // Build initial typed symbol environment
  // Value representation:
  //   - Scalar: `{ kind: 'scalar', sort: 'Int' | 'Bool' | 'String', term: string }`
  //   - Object: `{ kind: 'record', fields: Map<fieldName, { sort, term }> }`
  const initialEnv = new Map();
  const smtDecls = [];
  const enumConstraints = [];

  for (const p of schema.paramSchemas) {
    if (p.kind === 'scalar') {
      smtDecls.push({ name: p.smtVar, sort: p.sort, paramPath: [p.name], enumValues: p.enumValues });
      if (p.enumValues?.length) {
        enumConstraints.push(
          `(or ${p.enumValues.map((v) => `(= ${p.smtVar} ${smtStringLit(v)})`).join(' ')})`,
        );
      }
      initialEnv.set(p.name, { kind: 'scalar', sort: p.sort, term: p.smtVar });
    } else {
      const fieldMap = new Map();
      for (const f of p.fields) {
        smtDecls.push({
          name: f.smtVar,
          sort: f.sort,
          paramPath: [p.name, f.name],
          enumValues: f.enumValues,
        });
        if (f.enumValues?.length) {
          enumConstraints.push(
            `(or ${f.enumValues.map((v) => `(= ${f.smtVar} ${smtStringLit(v)})`).join(' ')})`,
          );
        }
        fieldMap.set(f.name, { sort: f.sort, term: f.smtVar });
      }
      initialEnv.set(p.name, { kind: 'record', fields: fieldMap });
    }
  }

  const SAFE_HI = smtIntLit(JS_MAX_SAFE_INT);
  const SAFE_LO = smtIntLit(JS_MIN_SAFE_INT);
  const hazards = [];

  function pushSafeIntHazard(guards, intTerm) {
    const g = guards.length === 0 ? 'true' : guards.length === 1 ? guards[0] : `(and ${guards.join(' ')})`;
    hazards.push(`(and ${g} (or (< ${intTerm} ${SAFE_LO}) (> ${intTerm} ${SAFE_HI})))`);
  }

  function toBoolTerm(val) {
    if (val.sort === 'Bool') return val.term;
    if (val.sort === 'Int') return `(not (= ${val.term} 0))`;
    return `(not (= ${val.term} ""))`;
  }

  function evalSymExpr(node, env, guards) {
    switch (node.kind) {
      case 'Num':
        return { kind: 'scalar', sort: 'Int', term: smtIntLit(node.value) };
      case 'Str':
        return { kind: 'scalar', sort: 'String', term: smtStringLit(node.value) };
      case 'Bool':
        return { kind: 'scalar', sort: 'Bool', term: node.value ? 'true' : 'false' };
      case 'Var': {
        const found = env.get(node.name);
        if (!found) throw new UnsupportedCandidateSyntaxError(`Unbound variable "${node.name}"`);
        return found;
      }
      case 'Member': {
        const rec = env.get(node.objectName);
        if (!rec || rec.kind !== 'record') {
          throw new UnsupportedCandidateSyntaxError(`"${node.objectName}" is not a structured object`);
        }
        const f = rec.fields.get(node.propName);
        if (!f) {
          throw new UnsupportedCandidateSyntaxError(
            `Unknown property "${node.objectName}.${node.propName}"`,
          );
        }
        return { kind: 'scalar', sort: f.sort, term: f.term };
      }
      case 'ObjectLiteral': {
        const fields = new Map();
        for (const p of node.props) {
          const v = evalSymExpr(p.expr, env, guards);
          if (v.kind !== 'scalar') {
            throw new UnsupportedCandidateSyntaxError('Nested return objects beyond 1 level unsupported');
          }
          fields.set(p.key, { sort: v.sort, term: v.term });
        }
        return { kind: 'record', fields };
      }
      case 'Unary': {
        const inner = evalSymExpr(node.arg, env, guards);
        if (node.op === '-') {
          const t = `(- ${inner.term})`;
          pushSafeIntHazard(guards, t);
          return { kind: 'scalar', sort: 'Int', term: t };
        }
        return { kind: 'scalar', sort: 'Bool', term: `(not ${toBoolTerm(inner)})` };
      }
      case 'Logical': {
        const l = evalSymExpr(node.left, env, guards);
        const lb = toBoolTerm(l);
        const rGuards = node.op === '&&' ? [...guards, lb] : [...guards, `(not ${lb})`];
        const r = evalSymExpr(node.right, env, rGuards);
        const rb = toBoolTerm(r);
        return {
          kind: 'scalar',
          sort: 'Bool',
          term: node.op === '&&' ? `(and ${lb} ${rb})` : `(or ${lb} ${rb})`,
        };
      }
      case 'Compare': {
        const l = evalSymExpr(node.left, env, guards);
        const r = evalSymExpr(node.right, env, guards);
        if (node.op === '==' || node.op === '!=') {
          const eq = `(= ${l.term} ${r.term})`;
          return { kind: 'scalar', sort: 'Bool', term: node.op === '==' ? eq : `(not ${eq})` };
        }
        return { kind: 'scalar', sort: 'Bool', term: `(${node.op} ${l.term} ${r.term})` };
      }
      case 'Ternary': {
        const c = toBoolTerm(evalSymExpr(node.cond, env, guards));
        const t = evalSymExpr(node.consequent, env, [...guards, c]);
        const f = evalSymExpr(node.alternate, env, [...guards, `(not ${c})`]);
        return mergeSymValues(c, t, f);
      }
      case 'Binary': {
        const l = evalSymExpr(node.left, env, guards);
        const r = evalSymExpr(node.right, env, guards);
        if (node.op === '+' && (l.sort === 'String' || r.sort === 'String')) {
          return { kind: 'scalar', sort: 'String', term: `(str.++ ${l.term} ${r.term})` };
        }
        if (node.op === '+' || node.op === '-' || node.op === '*') {
          const t = `(${node.op} ${l.term} ${r.term})`;
          pushSafeIntHazard(guards, t);
          return { kind: 'scalar', sort: 'Int', term: t };
        }
        if (node.op === '%') {
          return { kind: 'scalar', sort: 'Int', term: `(mod ${l.term} ${r.term})` };
        }
        throw new UnsupportedCandidateSyntaxError(`Unsupported binary op "${node.op}"`);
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
          const num = evalSymExpr(arg.left, env, guards).term;
          const denNode = arg.right;
          if (denNode.kind === 'Num' && denNode.value > 0n) {
            const c = denNode.value.toString();
            const cm1 = (denNode.value - 1n).toString();
            const term =
              node.callee === 'Math.floor'
                ? `(div ${num} ${c})`
                : node.callee === 'Math.ceil'
                  ? `(div (+ ${num} ${cm1}) ${c})`
                  : `(ite (>= ${num} 0) (div ${num} ${c}) (- (div (- ${num}) ${c})))`;
            return { kind: 'scalar', sort: 'Int', term };
          }
          const den = evalSymExpr(denNode, env, guards).term;
          const g = guards.length === 0 ? 'true' : `(and ${guards.join(' ')})`;
          hazards.push(`(and ${g} (= ${den} 0))`);
          const term =
            node.callee === 'Math.ceil'
              ? `(- (div (- ${num}) ${den}))`
              : `(div ${num} ${den})`;
          return { kind: 'scalar', sort: 'Int', term };
        }
        if (node.callee === 'Math.min' || node.callee === 'Math.max') {
          let acc = evalSymExpr(node.args[0], env, guards).term;
          const op = node.callee === 'Math.min' ? '<=' : '>=';
          for (let i = 1; i < node.args.length; i++) {
            const nxt = evalSymExpr(node.args[i], env, guards).term;
            acc = `(ite (${op} ${acc} ${nxt}) ${acc} ${nxt})`;
          }
          return { kind: 'scalar', sort: 'Int', term: acc };
        }
        if (node.callee === 'Math.abs') {
          const x = evalSymExpr(node.args[0], env, guards).term;
          return { kind: 'scalar', sort: 'Int', term: `(ite (>= ${x} 0) ${x} (- ${x}))` };
        }
        throw new UnsupportedCandidateSyntaxError(`Unsupported builtin "${node.callee}"`);
      }
      default:
        throw new UnsupportedCandidateSyntaxError(`Unknown AST node "${node.kind}"`);
    }
  }

  function mergeSymValues(condTerm, thenVal, elseVal) {
    if (thenVal.kind === 'scalar' && elseVal.kind === 'scalar') {
      if (thenVal.sort !== elseVal.sort) {
        throw new UnsupportedCandidateSyntaxError(
          `Mismatched return sorts across branches: ${thenVal.sort} vs ${elseVal.sort}`,
        );
      }
      return {
        kind: 'scalar',
        sort: thenVal.sort,
        term: `(ite ${condTerm} ${thenVal.term} ${elseVal.term})`,
      };
    }
    if (thenVal.kind === 'record' && elseVal.kind === 'record') {
      const merged = new Map();
      for (const [k, tf] of thenVal.fields.entries()) {
        const ef = elseVal.fields.get(k);
        if (!ef || ef.sort !== tf.sort) {
          throw new UnsupportedCandidateSyntaxError(
            `Return object branches must expose identical typed fields (mismatch on "${k}")`,
          );
        }
        merged.set(k, {
          sort: tf.sort,
          term: `(ite ${condTerm} ${tf.term} ${ef.term})`,
        });
      }
      return { kind: 'record', fields: merged };
    }
    throw new UnsupportedCandidateSyntaxError('Cannot mix scalar and object returns across branches.');
  }

  function evalStmts(stmts, env, guards) {
    if (stmts.length === 0) {
      throw new UnsupportedCandidateSyntaxError(`Missing explicit return in "${schema.fnName}".`);
    }
    const [st, ...rest] = stmts;
    if (st.kind === 'LetStmt' || st.kind === 'AssignStmt') {
      const v = evalSymExpr(st.expr, env, guards);
      const nextEnv = new Map(env);
      nextEnv.set(st.name, v);
      return evalStmts(rest, nextEnv, guards);
    }
    if (st.kind === 'ReturnStmt') {
      const r = evalSymExpr(st.expr, env, guards);
      if (r.kind === 'scalar' && r.sort === 'Int') pushSafeIntHazard(guards, r.term);
      if (r.kind === 'record') {
        for (const f of r.fields.values()) {
          if (f.sort === 'Int') pushSafeIntHazard(guards, f.term);
        }
      }
      return r;
    }
    if (st.kind === 'IfStmt') {
      const c = toBoolTerm(evalSymExpr(st.cond, env, guards));
      const tVal = evalStmts([...st.thenBranch, ...rest], new Map(env), [...guards, c]);
      const eVal = evalStmts([...st.elseBranch, ...rest], new Map(env), [...guards, `(not ${c})`]);
      return mergeSymValues(c, tVal, eVal);
    }
    throw new UnsupportedCandidateSyntaxError(`Unsupported statement "${st.kind}"`);
  }

  const returnVal = evalStmts(bodyAst, initialEnv, []);

  // Build sandboxed concrete evaluator
  const script = new vm.Script(`(${schema.cleanJsFunction}\n)(...JSON.parse(__args));`);
  function evaluateConcrete(structuredInputObj) {
    const args = schema.paramSchemas.map((p) => structuredInputObj[p.name]);
    const ctx = vm.createContext({ __args: JSON.stringify(args) }, { codeGeneration: { strings: false, wasm: false } });
    return script.runInContext(ctx, { timeout: 150 });
  }

  // Reconstruct structured nested input `{ req: { role: 'admin', ... } }` from flat SMT model!
  function unflattenModelToInputs(flatModel) {
    const out = {};
    for (const p of schema.paramSchemas) {
      if (p.kind === 'scalar') {
        out[p.name] = coerceSmtModelValue(flatModel?.[p.smtVar], p.sort, p.enumValues);
      } else {
        const obj = {};
        for (const f of p.fields) {
          obj[f.name] = coerceSmtModelValue(flatModel?.[f.smtVar], f.sort, f.enumValues);
        }
        out[p.name] = obj;
      }
    }
    return out;
  }

  function coerceSmtModelValue(v, sort, enumValues) {
    if (sort === 'Bool') return Boolean(v);
    if (sort === 'Int') return Number(v ?? 0);
    if (typeof v === 'string') return v;
    return enumValues?.[0] ?? '';
  }

  return {
    fnName: schema.fnName,
    paramSchemas: schema.paramSchemas,
    smtDecls,
    enumConstraints,
    stringLiteralsSeen: [...stringLiteralsSeen],
    numberLiteralsSeen: [...numberLiteralsSeen],
    numericInputsAreNumbers: schema.numericInputsAreNumbers,
    returnVal,
    overflowHazardSmt: hazards.length === 0 ? 'false' : `(or ${hazards.join(' ')})`,
    evaluateConcrete,
    unflattenModelToInputs,
    rawSource: String(rawSource).trim(),
  };
}
