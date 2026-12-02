import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as kernelModule from '../kernel/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PRELUDE_PATH = join(__dirname, 'runtime_prelude.rs');
export const DEFAULT_RUSTC_BIN = 'rustc';

const INTRINSIC_ARITY = new Map([
  ['i64', 1],
  ['i64_str', 1],
  ['i64_to_num', 1],
  ['i64_checked_add', 2],
  ['i64_checked_sub', 2],
  ['i64_checked_mul', 2],
  ['i64_checked_div', 2],
  ['i64_checked_mod', 2],
  ['i64_checked_neg', 1],
  ['i64_parse', 1],
  ['i64_wrap_add', 2],
  ['i64_wrap_sub', 2],
  ['i64_wrap_mul', 2],
  ['i64_wrap_div', 2],
  ['i64_wrap_mod', 2],
  ['i64_wrap_neg', 1],
  ['i64_and', 2],
  ['i64_or', 2],
  ['i64_xor', 2],
  ['i64_shl', 2],
  ['i64_shr', 2],
  ['i64_ushr', 2],
  ['i64_eq', 2],
  ['i64_lt', 2],
  ['i64_lte', 2],
  ['i64_gt', 2],
  ['i64_gte', 2],
  ['bytes_new', 1],
  ['bytes_empty', 0],
  ['bytes_from_b64', 1],
  ['bytes_to_b64', 1],
  ['bytes_len', 1],
  ['bytes_get', 2],
  ['bytes_set', 3],
  ['bytes_push', 2],
  ['bytes_slice', 3],
  ['bytes_concat', 2],
  ['bytes_ascii', 3],
  ['bytes_u16_be', 2],
  ['bytes_u32_be', 2],
  ['bytes_write_u32_be', 3],
  ['bytes_i64_be', 2],
  ['bytes_i64_le', 2],
  ['bytes_write_i64_le', 3],
  ['crc32_ieee', 1],
  ['len', 1],
  ['push', 2],
  ['pop', 1],
  ['has_key', 2],
  ['keys', 1],
  ['delete_key', 2],
  ['clone', 1],
  ['is_int', 1],
  ['is_str', 1],
  ['is_obj', 1],
  ['to_int', 1],
  ['str_len', 1],
  ['wasm_load8_u', 1],
  ['wasm_store8', 2],
  ['wasm_load64', 1],
  ['wasm_store64', 2],
]);

const RT_INTRINSICS = new Set([
  'wasm_load8_u',
  'wasm_store8',
  'wasm_load64',
  'wasm_store64',
]);

function rustStrLiteral(value) {
  const s = String(value);
  let out = '"';
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    const code = s.charCodeAt(i);
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (code < 0x20 || code === 0x7f) {
      out += `\\u{${code.toString(16)}}`;
    } else {
      out += ch;
    }
  }
  out += '"';
  return out;
}

function sanitizeIdent(name) {
  const cleaned = String(name).replace(/[^A-Za-z0-9_]/g, '_');
  return cleaned.length > 0 ? cleaned : '_';
}

function indent(level) {
  return '    '.repeat(level);
}

class RustEmitter {
  constructor(programIr) {
    this.programIr = programIr;
    this.stateNames = new Set((programIr.stateDecls || []).map((d) => d.name));
    this.userFnMap = new Map((programIr.functions || []).map((fn) => [fn.name, fn]));
    this.localScopes = [];
    this.tempCounter = 0;
  }

  nextTemp(prefix = 'tmp') {
    this.tempCounter += 1;
    return `__${prefix}_${this.tempCounter}`;
  }

  pushScope(names = []) {
    this.localScopes.push(new Set(names));
  }

  popScope() {
    this.localScopes.pop();
  }

  declareLocal(name) {
    if (this.localScopes.length === 0) {
      this.pushScope();
    }
    this.localScopes[this.localScopes.length - 1].add(name);
  }

  isLocal(name) {
    for (let i = this.localScopes.length - 1; i >= 0; i -= 1) {
      if (this.localScopes[i].has(name)) {
        return true;
      }
    }
    return false;
  }

  emitIntLiteral(rawVal) {
    if (typeof rawVal === 'bigint') {
      const s = rawVal.toString();
      if (s === '-9223372036854775808') return 'Val::Int(i64::MIN)';
      return `Val::Int(${s}_i64)`;
    }
    if (typeof rawVal === 'string') {
      const trimmed = rawVal.trim();
      if (trimmed === '-9223372036854775808') return 'Val::Int(i64::MIN)';
      return `Val::Int(${trimmed}_i64)`;
    }
    if (typeof rawVal === 'number') {
      if (!Number.isInteger(rawVal)) {
        return `Val::Float(${JSON.stringify(rawVal)}_f64)`;
      }
      if (rawVal === -9223372036854775808) return 'Val::Int(i64::MIN)';
      return `Val::Int(${rawVal}_i64)`;
    }
    throw new Error(`Unsupported integer literal value: ${String(rawVal)}`);
  }

  emitExpr(expr) {
    if (!expr || typeof expr !== 'object') {
      throw new Error(`Invalid expression node: ${JSON.stringify(expr)}`);
    }

    switch (expr.kind) {
      case 'Literal': {
        const lt = expr.literalType;
        if (lt === 'null' || expr.value === null) {
          return 'Val::Null';
        }
        if (lt === 'bool' || typeof expr.value === 'boolean') {
          return `Val::Bool(${expr.value ? 'true' : 'false'})`;
        }
        if (lt === 'int' || lt === 'bigint') {
          return this.emitIntLiteral(expr.value);
        }
        if (lt === 'float') {
          return `Val::Float(${Number(expr.value)}_f64)`;
        }
        if (lt === 'string' || typeof expr.value === 'string') {
          return `Val::Str(${rustStrLiteral(expr.value)}.to_string())`;
        }
        if (typeof expr.value === 'number') {
          return this.emitIntLiteral(expr.value);
        }
        throw new Error(`Unsupported Literal: ${JSON.stringify(expr)}`);
      }

      case 'Identifier': {
        const name = expr.name;
        if (this.isLocal(name)) {
          return `v_${sanitizeIdent(name)}.clone()`;
        }
        if (this.stateNames.has(name)) {
          return `rt.state.s_${sanitizeIdent(name)}.clone()`;
        }
        throw new Error(`Undeclared identifier '${name}' in ProgramIR`);
      }

      case 'UnaryExpr': {
        const arg = this.emitExpr(expr.argument);
        switch (expr.op) {
          case '!':
            return `Val::Bool(!(${arg}).is_truthy())`;
          case '-':
            return `op_neg(&(${arg}))?`;
          case '+':
            return `op_pos(&(${arg}))?`;
          case '~':
            return `op_bitnot(&(${arg}))?`;
          default:
            throw new Error(`Unsupported UnaryExpr op '${expr.op}'`);
        }
      }

      case 'LogicalExpr':
      case 'BinaryExpr': {
        const op = expr.op;
        if (op === '&&') {
          const tmp = this.nextTemp('and');
          const l = this.emitExpr(expr.left);
          const r = this.emitExpr(expr.right);
          return `{ let ${tmp} = ${l}; if ${tmp}.is_truthy() { ${r} } else { ${tmp} } }`;
        }
        if (op === '||') {
          const tmp = this.nextTemp('or');
          const l = this.emitExpr(expr.left);
          const r = this.emitExpr(expr.right);
          return `{ let ${tmp} = ${l}; if ${tmp}.is_truthy() { ${tmp} } else { ${r} } }`;
        }
        if (op === '??') {
          const tmp = this.nextTemp('nullish');
          const l = this.emitExpr(expr.left);
          const r = this.emitExpr(expr.right);
          return `{ let ${tmp} = ${l}; if ${tmp}.is_null() { ${r} } else { ${tmp} } }`;
        }

        const tl = this.nextTemp('lhs');
        const tr = this.nextTemp('rhs');
        const l = this.emitExpr(expr.left);
        const r = this.emitExpr(expr.right);
        let body;
        switch (op) {
          case '+':
            body = `op_add(&${tl}, &${tr})?`;
            break;
          case '-':
            body = `op_sub(&${tl}, &${tr})?`;
            break;
          case '*':
            body = `op_mul(&${tl}, &${tr})?`;
            break;
          case '/':
            body = `op_div(&${tl}, &${tr})?`;
            break;
          case '%':
            body = `op_mod(&${tl}, &${tr})?`;
            break;
          case '===':
          case '==':
            body = `Val::Bool(${tl} == ${tr})`;
            break;
          case '!==':
          case '!=':
            body = `Val::Bool(${tl} != ${tr})`;
            break;
          case '<':
            body = `op_lt(&${tl}, &${tr})?`;
            break;
          case '<=':
            body = `op_lte(&${tl}, &${tr})?`;
            break;
          case '>':
            body = `op_gt(&${tl}, &${tr})?`;
            break;
          case '>=':
            body = `op_gte(&${tl}, &${tr})?`;
            break;
          case '&':
            body = `op_bitand(&${tl}, &${tr})?`;
            break;
          case '|':
            body = `op_bitor(&${tl}, &${tr})?`;
            break;
          case '^':
            body = `op_bitxor(&${tl}, &${tr})?`;
            break;
          case '<<':
            body = `op_shl(&${tl}, &${tr})?`;
            break;
          case '>>':
            body = `op_shr(&${tl}, &${tr})?`;
            break;
          case '>>>':
            body = `op_ushr(&${tl}, &${tr})?`;
            break;
          default:
            throw new Error(`Unsupported BinaryExpr op '${op}'`);
        }
        return `{ let ${tl} = ${l}; let ${tr} = ${r}; ${body} }`;
      }

      case 'ConditionalExpr': {
        const test = this.emitExpr(expr.test);
        const cons = this.emitExpr(expr.consequent);
        const alt = this.emitExpr(expr.alternate);
        return `{ if (${test}).is_truthy() { ${cons} } else { ${alt} } }`;
      }

      case 'ArrayExpr': {
        const els = (expr.elements || []).map((e) => this.emitExpr(e));
        if (els.length === 0) {
          return 'Val::new_arr(Vec::new())';
        }
        return `Val::new_arr(vec![${els.join(', ')}])`;
      }

      case 'ObjectExpr': {
        const props = expr.properties || [];
        if (props.length === 0) {
          return 'Val::new_obj(BTreeMap::new())';
        }
        const m = this.nextTemp('map');
        const inserts = props.map((p) => {
          const valNode = p.value ?? { kind: 'Identifier', name: p.key };
          return `${m}.insert(${rustStrLiteral(p.key)}.to_string(), ${this.emitExpr(valNode)});`;
        });
        return `{ let mut ${m} = BTreeMap::new(); ${inserts.join(' ')} Val::new_obj(${m}) }`;
      }

      case 'MemberExpr': {
        const obj = this.emitExpr(expr.object);
        return `(${obj}).get_prop(${rustStrLiteral(expr.property)})?`;
      }

      case 'IndexExpr': {
        const obj = this.emitExpr(expr.object);
        const idx = this.emitExpr(expr.index);
        return `(${obj}).get_index(&(${idx}))?`;
      }

      case 'CallExpr': {
        const callee = expr.callee;
        const args = expr.args || [];
        if (INTRINSIC_ARITY.has(callee)) {
          const expectedArity = INTRINSIC_ARITY.get(callee);
          if (args.length !== expectedArity) {
            throw new Error(
              `Intrinsic '${callee}' expects ${expectedArity} argument(s), got ${args.length}`
            );
          }
          const temps = args.map((a) => [this.nextTemp('arg'), this.emitExpr(a)]);
          const needsRt = RT_INTRINSICS.has(callee);
          if (temps.length === 0) {
            return needsRt ? `intr_${callee}(rt)?` : `intr_${callee}()?`;
          }
          const bindings = temps.map(([t, e]) => `let ${t} = ${e};`).join(' ');
          const refs = temps.map(([t]) => `&${t}`).join(', ');
          const callArgs = needsRt ? `rt, ${refs}` : refs;
          return `{ ${bindings} intr_${callee}(${callArgs})? }`;
        }

        if (this.userFnMap.has(callee)) {
          const fnDecl = this.userFnMap.get(callee);
          const expected = (fnDecl.params || []).length;
          if (args.length !== expected) {
            throw new Error(
              `Function '${callee}' expects ${expected} argument(s), got ${args.length}`
            );
          }
          const temps = args.map((a) => [this.nextTemp('arg'), this.emitExpr(a)]);
          if (temps.length === 0) {
            return `usr_fn_${sanitizeIdent(callee)}(rt)?`;
          }
          const bindings = temps.map(([t, e]) => `let ${t} = ${e};`).join(' ');
          const allArgs = ['rt', ...temps.map(([t]) => t)].join(', ');
          return `{ ${bindings} usr_fn_${sanitizeIdent(callee)}(${allArgs})? }`;
        }

        throw new Error(`Unknown callee '${callee}' in CallExpr`);
      }

      case 'PerformExpr': {
        const effect = expr.effect;
        if (!expr.args) {
          return `rt.perform_effect(${rustStrLiteral(effect)}, Val::Null)?`;
        }
        const argTemp = this.nextTemp('eff');
        const argsExpr = this.emitExpr(expr.args);
        return `{ let ${argTemp} = ${argsExpr}; rt.perform_effect(${rustStrLiteral(effect)}, ${argTemp})? }`;
      }

      default:
        throw new Error(`Unsupported Expr kind '${expr.kind}'`);
    }
  }

  emitStmt(stmt, depth) {
    const pad = indent(depth);
    if (!stmt || typeof stmt !== 'object') {
      throw new Error(`Invalid statement node: ${JSON.stringify(stmt)}`);
    }

    switch (stmt.kind) {
      case 'LetStmt': {
        const initExpr = this.emitExpr(stmt.init);
        this.declareLocal(stmt.name);
        const mutKw = stmt.mutable ? 'mut ' : '';
        return `${pad}let ${mutKw}v_${sanitizeIdent(stmt.name)}: Val = ${initExpr};`;
      }

      case 'AssignStmt': {
        const target = stmt.target;
        if (!target) {
          throw new Error('AssignStmt missing target');
        }
        if (target.kind === 'Identifier') {
          const rhsTmp = this.nextTemp('rhs');
          const valCode = this.emitExpr(stmt.value);
          let lhs;
          if (this.isLocal(target.name)) {
            lhs = `v_${sanitizeIdent(target.name)}`;
          } else if (this.stateNames.has(target.name)) {
            lhs = `rt.state.s_${sanitizeIdent(target.name)}`;
          } else {
            throw new Error(`Assignment to undeclared identifier '${target.name}'`);
          }
          return `${pad}{\n${pad}    let ${rhsTmp} = ${valCode};\n${pad}    ${lhs} = ${rhsTmp};\n${pad}}`;
        }
        if (target.kind === 'MemberExpr') {
          const objTmp = this.nextTemp('obj');
          const rhsTmp = this.nextTemp('rhs');
          const objCode = this.emitExpr(target.object);
          const valCode = this.emitExpr(stmt.value);
          return `${pad}{\n${pad}    let ${objTmp} = ${objCode};\n${pad}    let ${rhsTmp} = ${valCode};\n${pad}    ${objTmp}.set_prop(${rustStrLiteral(target.property)}, ${rhsTmp})?;\n${pad}}`;
        }
        if (target.kind === 'IndexExpr') {
          const objTmp = this.nextTemp('obj');
          const idxTmp = this.nextTemp('idx');
          const rhsTmp = this.nextTemp('rhs');
          const objCode = this.emitExpr(target.object);
          const idxCode = this.emitExpr(target.index);
          const valCode = this.emitExpr(stmt.value);
          return `${pad}{\n${pad}    let ${objTmp} = ${objCode};\n${pad}    let ${idxTmp} = ${idxCode};\n${pad}    let ${rhsTmp} = ${valCode};\n${pad}    ${objTmp}.set_index(&${idxTmp}, ${rhsTmp})?;\n${pad}}`;
        }
        throw new Error(`Unsupported AssignStmt target kind '${target.kind}'`);
      }

      case 'IfStmt': {
        const testCode = this.emitExpr(stmt.test);
        const consCode = this.emitBlock(stmt.consequent || [], depth + 1);
        let out = `${pad}if (${testCode}).is_truthy() {\n${consCode}\n${pad}}`;
        if (Array.isArray(stmt.alternate) && stmt.alternate.length > 0) {
          const altCode = this.emitBlock(stmt.alternate, depth + 1);
          out += ` else {\n${altCode}\n${pad}}`;
        } else if (stmt.alternate && !Array.isArray(stmt.alternate) && stmt.alternate.kind === 'IfStmt') {
          const altCode = this.emitStmt(stmt.alternate, depth);
          out += ` else ${altCode.trimStart()}`;
        }
        return out;
      }

      case 'WhileStmt': {
        const testCode = this.emitExpr(stmt.test);
        const bodyCode = this.emitBlock(stmt.body || [], depth + 1);
        return `${pad}while (${testCode}).is_truthy() {\n${bodyCode}\n${pad}}`;
      }

      case 'ReturnStmt': {
        if (!stmt.argument) {
          return `${pad}return Ok(Val::Null);`;
        }
        const retTmp = this.nextTemp('ret');
        const valCode = this.emitExpr(stmt.argument);
        return `${pad}{\n${pad}    let ${retTmp} = ${valCode};\n${pad}    return Ok(${retTmp});\n${pad}}`;
      }

      case 'ExprStmt': {
        const exprCode = this.emitExpr(stmt.expression);
        return `${pad}let _ = ${exprCode};`;
      }

      case 'BlockStmt': {
        const inner = this.emitBlock(stmt.body || [], depth + 1);
        return `${pad}{\n${inner}\n${pad}}`;
      }

      default:
        throw new Error(`Unsupported Stmt kind '${stmt.kind}'`);
    }
  }

  emitBlock(stmts, depth) {
    this.pushScope();
    try {
      const lines = (stmts || []).map((s) => this.emitStmt(s, depth));
      return lines.join('\n');
    } finally {
      this.popScope();
    }
  }

  emitStateStruct() {
    const decls = this.programIr.stateDecls || [];
    const fields = decls.map((d) => `    s_${sanitizeIdent(d.name)}: Val,`).join('\n');
    const inits = decls
      .map((d) => `            s_${sanitizeIdent(d.name)}: ${this.emitExpr(d.init)},`)
      .join('\n');

    return [
      'struct AppState {',
      fields,
      '}',
      '',
      'impl AppState {',
      '    fn new() -> Result<Self, String> {',
      '        Ok(Self {',
      inits,
      '        })',
      '    }',
      '}',
    ].join('\n');
  }

  emitFunction(fnDecl) {
    const fnName = `usr_fn_${sanitizeIdent(fnDecl.name)}`;
    const params = fnDecl.params || [];
    this.pushScope(params);
    try {
      const sigParams = ['rt: &mut Runtime<\'_>', ...params.map((p) => `mut v_${sanitizeIdent(p)}: Val`)];
      const bodyCode = this.emitBlock(fnDecl.body || [], 1);
      return [
        `fn ${fnName}(${sigParams.join(', ')}) -> Result<Val, String> {`,
        bodyCode,
        '    Ok(Val::Null)',
        '}',
      ].join('\n');
    } finally {
      this.popScope();
    }
  }

  emitDispatchMethod() {
    const exportedFns = (this.programIr.functions || []).filter((f) => f.exported);
    const arms = exportedFns.map((f) => {
      const params = f.params || [];
      const fnIdent = `usr_fn_${sanitizeIdent(f.name)}`;
      let callArgs;
      if (params.length === 0) {
        callArgs = 'rt';
      } else if (params.length === 1) {
        callArgs =
          params[0] === 'params'
            ? 'rt, params'
            : `rt, extract_single_arg(&params, ${rustStrLiteral(params[0])})`;
      } else {
        const extracted = params.map(
          (p, idx) => `extract_call_arg(&params, ${idx}, ${rustStrLiteral(p)})`
        );
        callArgs = ['rt', ...extracted].join(', ');
      }
      return `        ${rustStrLiteral(f.name)} => ${fnIdent}(${callArgs}),`;
    });

    return [
      'fn dispatch_method(rt: &mut Runtime<\'_>, method: &str, params: Val) -> Result<Val, String> {',
      '    match method {',
      ...arms,
      '        _ => Err(format!("unknown method: {}", method)),',
      '    }',
      '}',
    ].join('\n');
  }

  emitProgram() {
    const domain = this.programIr.domain || 'Unknown';
    const hasUserReset = (this.programIr.functions || []).some(
      (f) => f.exported && f.name === 'reset'
    );
    const prelude = readFileSync(PRELUDE_PATH, 'utf8');

    const parts = [
      '// @generated by @islx/codegen-rust',
      '#![allow(dead_code, unused_variables, unused_mut, unused_assignments, unused_parens, non_snake_case, unreachable_code)]',
      '',
      `const ISLX_DOMAIN: &str = ${rustStrLiteral(domain)};`,
      `const HAS_USER_RESET: bool = ${hasUserReset ? 'true' : 'false'};`,
      '',
      prelude.trimEnd(),
      '',
      '// ============================================================================',
      '// Generated ProgramIR State, Functions & Method Dispatch',
      '// ============================================================================',
      '',
      this.emitStateStruct(),
      '',
      ...(this.programIr.functions || []).map((fn) => `${this.emitFunction(fn)}\n`),
      this.emitDispatchMethod(),
      '',
    ];

    return parts.join('\n');
  }
}

function resolveLinkedProgramIr(programIr, options = {}) {
  const imports = Array.isArray(programIr.imports) ? programIr.imports : [];
  if (imports.length === 0 || programIr.linked === true) {
    return { ok: true, programIr, errors: [] };
  }

  let registryOrMap =
    options.capabilityRegistry ?? options.capabilityIrMap ?? options.capabilities ?? null;
  if (
    registryOrMap &&
    typeof registryOrMap === 'object' &&
    typeof registryOrMap.getIrMap !== 'function' &&
    registryOrMap.registry &&
    typeof registryOrMap.registry.getIrMap === 'function'
  ) {
    registryOrMap = registryOrMap.registry;
  }
  if (!registryOrMap) {
    return {
      ok: false,
      programIr: null,
      errors: [
        'ProgramIR has unlinked capability imports; pass { capabilityRegistry } or pre-link via linkCapabilities()',
      ],
    };
  }

  const capMap =
    typeof registryOrMap.getIrMap === 'function' ? registryOrMap.getIrMap() : registryOrMap;
  const linkFn = options.linkCapabilities ?? kernelModule.linkCapabilities;
  if (typeof linkFn !== 'function') {
    return {
      ok: false,
      programIr: null,
      errors: ['linkCapabilities is not available from packages/kernel'],
    };
  }
  const linked = linkFn(programIr, capMap, {
    declaredEffects: options.declaredEffects ?? null,
  });
  if (!linked.ok) {
    return {
      ok: false,
      programIr: null,
      errors: (linked.errors || []).map((e) =>
        typeof e === 'string' ? e : e.message || JSON.stringify(e)
      ),
    };
  }
  return { ok: true, programIr: linked.programIr, errors: [] };
}

export function emitRustSource(programIr, options = {}) {
  const errors = [];
  if (!programIr || typeof programIr !== 'object' || programIr.kind !== 'Program') {
    return {
      ok: false,
      rustSource: null,
      errors: ['emitRustSource requires a valid ProgramIR object with kind === "Program"'],
    };
  }

  const resolved = resolveLinkedProgramIr(programIr, options);
  if (!resolved.ok) {
    return {
      ok: false,
      rustSource: null,
      errors: resolved.errors,
    };
  }

  try {
    const emitter = new RustEmitter(resolved.programIr);
    const rustSource = emitter.emitProgram();
    return { ok: true, rustSource, errors };
  } catch (err) {
    return {
      ok: false,
      rustSource: null,
      errors: [String(err?.message || err)],
    };
  }
}

export function resolveRustcBin() {
  // rustup installs to ~/.cargo/bin, which GUI-launched processes often lack on PATH.
  const rustupBin = join(homedir(), '.cargo/bin/rustc');
  return existsSync(rustupBin) ? rustupBin : DEFAULT_RUSTC_BIN;
}

export function compileIrToRustBinary(
  programIr,
  {
    outDir,
    binaryName = 'islx_app_rs',
    optLevel = '2',
    capabilityRegistry = null,
    capabilityIrMap = null,
    capabilities = null,
    declaredEffects = null,
  } = {}
) {
  if (!outDir) {
    return {
      ok: false,
      rustPath: null,
      binaryPath: null,
      compileMs: 0,
      errors: ['compileIrToRustBinary requires outDir'],
    };
  }

  const emitted = emitRustSource(programIr, {
    capabilityRegistry,
    capabilityIrMap,
    capabilities,
    declaredEffects,
  });
  if (!emitted.ok) {
    return {
      ok: false,
      rustPath: null,
      binaryPath: null,
      compileMs: 0,
      errors: emitted.errors,
    };
  }

  const resolvedOutDir = resolve(outDir);
  mkdirSync(resolvedOutDir, { recursive: true });

  const rustPath = join(resolvedOutDir, `${binaryName}.rs`);
  const binaryPath = join(resolvedOutDir, binaryName);
  const cacheStampPath = join(resolvedOutDir, `${binaryName}.sha256`);

  const sourceHash = createHash('sha256')
    .update(emitted.rustSource, 'utf8')
    .digest('hex');
  const cacheKey = `${sourceHash}:opt=${String(optLevel)}`;

  if (
    existsSync(rustPath) &&
    existsSync(binaryPath) &&
    existsSync(cacheStampPath) &&
    readFileSync(cacheStampPath, 'utf8').trim() === cacheKey
  ) {
    return {
      ok: true,
      rustPath,
      binaryPath,
      compileMs: 0,
      cached: true,
      sourceHash,
      warnings: '',
      errors: [],
    };
  }

  writeFileSync(rustPath, emitted.rustSource, 'utf8');

  const rustcBin = resolveRustcBin();
  const t0 = performance.now();
  const proc = spawnSync(
    rustcBin,
    ['--edition', '2021', '-C', `opt-level=${String(optLevel)}`, '-o', binaryPath, rustPath],
    { encoding: 'utf8' }
  );
  const compileMs = Math.round((performance.now() - t0) * 100) / 100;

  if (proc.error) {
    return {
      ok: false,
      rustPath,
      binaryPath: null,
      compileMs,
      errors: [proc.error.message],
    };
  }

  if (proc.status !== 0) {
    const errText = [proc.stderr, proc.stdout].filter(Boolean).join('\n').trim();
    return {
      ok: false,
      rustPath,
      binaryPath: null,
      compileMs,
      errors: [errText || `rustc exited with code ${proc.status}`],
    };
  }

  writeFileSync(cacheStampPath, `${cacheKey}\n`, 'utf8');

  return {
    ok: true,
    rustPath,
    binaryPath,
    compileMs,
    cached: false,
    sourceHash,
    warnings: (proc.stderr || '').trim(),
    errors: [],
  };
}
