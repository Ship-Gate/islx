// Pure-JS W3C WebAssembly 1.0 Binary Module Compiler for ISLX ProgramIR.
// Zero external dependencies. Lowers pure numeric/bitwise/memory ProgramIR functions
// (i64 params/locals/globals, arithmetic, bitwise, comparisons, if/else, while,
// recursive/helper calls, return, and 64KiB linear memory ops) into valid `.wasm` bytecode.

import {
  encodeS64,
  encodeSection,
  encodeString,
  encodeU32,
  encodeVec,
} from './leb128.mjs';

const WASM_MAGIC_HEADER = Object.freeze([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

const SECTION_TYPE = 1;
const SECTION_FUNCTION = 3;
const SECTION_MEMORY = 5;
const SECTION_GLOBAL = 6;
const SECTION_EXPORT = 7;
const SECTION_CODE = 10;

const VALTYPE_I64 = 0x7e;
const BLOCKTYPE_VOID = 0x40;
const BLOCKTYPE_I64 = 0x7e;

const EXPORT_FUNC = 0x00;
const EXPORT_MEMORY = 0x02;

const OP = Object.freeze({
  UNREACHABLE: 0x00,
  NOP: 0x01,
  BLOCK: 0x02,
  LOOP: 0x03,
  IF: 0x04,
  ELSE: 0x05,
  END: 0x0b,
  BR: 0x0c,
  BR_IF: 0x0d,
  RETURN: 0x0f,
  CALL: 0x10,
  DROP: 0x1a,
  LOCAL_GET: 0x20,
  LOCAL_SET: 0x21,
  LOCAL_TEE: 0x22,
  GLOBAL_GET: 0x23,
  GLOBAL_SET: 0x24,
  I64_LOAD: 0x29,
  I64_LOAD8_U: 0x31,
  I64_STORE: 0x37,
  I64_STORE8: 0x3c,
  I32_CONST: 0x41,
  I64_CONST: 0x42,
  I32_EQZ: 0x45,
  I64_EQZ: 0x50,
  I64_EQ: 0x51,
  I64_NE: 0x52,
  I64_LT_S: 0x53,
  I64_GT_S: 0x55,
  I64_LE_S: 0x57,
  I64_GE_S: 0x59,
  I64_ADD: 0x7c,
  I64_SUB: 0x7d,
  I64_MUL: 0x7e,
  I64_DIV_S: 0x7f,
  I64_REM_S: 0x81,
  I64_AND: 0x83,
  I64_OR: 0x84,
  I64_XOR: 0x85,
  I64_SHL: 0x86,
  I64_SHR_S: 0x87,
  I64_SHR_U: 0x88,
  I32_WRAP_I64: 0xa7,
  I64_EXTEND_I32_U: 0xad,
});

const CMP_OPCODES = Object.freeze({
  '===': OP.I64_EQ,
  '==': OP.I64_EQ,
  '!==': OP.I64_NE,
  '!=': OP.I64_NE,
  '<': OP.I64_LT_S,
  '<=': OP.I64_LE_S,
  '>': OP.I64_GT_S,
  '>=': OP.I64_GE_S,
});

const BINARY_I64_OPCODES = Object.freeze({
  '+': OP.I64_ADD,
  '-': OP.I64_SUB,
  '*': OP.I64_MUL,
  '/': OP.I64_DIV_S,
  '%': OP.I64_REM_S,
  '&': OP.I64_AND,
  '|': OP.I64_OR,
  '^': OP.I64_XOR,
  '<<': OP.I64_SHL,
  '>>': OP.I64_SHR_S,
  '>>>': OP.I64_SHR_U,
});

const INTRINSIC_BINARY_I64 = Object.freeze({
  i64_wrap_add: OP.I64_ADD,
  i64_wrap_sub: OP.I64_SUB,
  i64_wrap_mul: OP.I64_MUL,
  i64_wrap_div: OP.I64_DIV_S,
  i64_wrap_mod: OP.I64_REM_S,
  i64_and: OP.I64_AND,
  i64_or: OP.I64_OR,
  i64_xor: OP.I64_XOR,
  i64_shl: OP.I64_SHL,
  i64_shr: OP.I64_SHR_S,
  i64_ushr: OP.I64_SHR_U,
});

const INTRINSIC_CMP_I64 = Object.freeze({
  i64_eq: OP.I64_EQ,
  i64_lt: OP.I64_LT_S,
  i64_lte: OP.I64_LE_S,
  i64_gt: OP.I64_GT_S,
  i64_gte: OP.I64_GE_S,
});

function parseLiteralToI64(expr) {
  if (!expr || expr.kind !== 'Literal') return null;
  switch (expr.literalType) {
    case 'int':
      if (!Number.isInteger(expr.value)) return null;
      return BigInt.asIntN(64, BigInt(expr.value));
    case 'bigint':
      return BigInt.asIntN(64, BigInt(String(expr.value)));
    case 'bool':
      return expr.value ? 1n : 0n;
    case 'null':
      return 0n;
    default:
      return null;
  }
}

class WasmFunctionCompiler {
  constructor(fn, fnIndexMap, globalIndexMap) {
    this.fn = fn;
    this.fnIndexMap = fnIndexMap;
    this.globalIndexMap = globalIndexMap;
    this.errors = [];
    this.code = [];

    // Params occupy local indices [0 .. params.length - 1]
    this.paramCount = (fn.params || []).length;
    this.nextLocalIndex = this.paramCount;
    this.scopes = [];

    const paramScope = new Map();
    for (let i = 0; i < this.paramCount; i += 1) {
      paramScope.set(fn.params[i], i);
    }
    this.scopes.push(paramScope);
  }

  addError(code, message) {
    this.errors.push({ code, message, function: this.fn.name });
  }

  emit(...bytes) {
    for (let i = 0; i < bytes.length; i += 1) {
      this.code.push(bytes[i]);
    }
  }

  pushScope() {
    this.scopes.push(new Map());
  }

  popScope() {
    this.scopes.pop();
  }

  declareLocal(name) {
    const idx = this.nextLocalIndex;
    this.nextLocalIndex += 1;
    this.scopes[this.scopes.length - 1].set(name, idx);
    return idx;
  }

  resolveLocal(name) {
    for (let i = this.scopes.length - 1; i >= 0; i -= 1) {
      if (this.scopes[i].has(name)) {
        return this.scopes[i].get(name);
      }
    }
    return -1;
  }

  /**
   * Emits bytecode that evaluates `expr` and leaves a single `i32` condition (0 or 1) on the stack.
   */
  emitCondI32(expr) {
    if (!expr) {
      this.emit(OP.I32_CONST, 0);
      return;
    }
    if (expr.kind === 'BinaryExpr' && Object.prototype.hasOwnProperty.call(CMP_OPCODES, expr.op)) {
      this.emitExpr(expr.left);
      this.emitExpr(expr.right);
      this.emit(CMP_OPCODES[expr.op]);
      return;
    }
    if (expr.kind === 'CallExpr' && Object.prototype.hasOwnProperty.call(INTRINSIC_CMP_I64, expr.callee)) {
      const args = expr.args || [];
      if (args.length !== 2) {
        this.addError('WASM_INVALID_ARITY', `Intrinsic '${expr.callee}' expects 2 arguments`);
        this.emit(OP.I32_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emitExpr(args[1]);
      this.emit(INTRINSIC_CMP_I64[expr.callee]);
      return;
    }
    if (expr.kind === 'UnaryExpr' && expr.op === '!') {
      this.emitExpr(expr.argument);
      this.emit(OP.I64_EQZ);
      return;
    }
    this.emitExpr(expr);
    this.emit(OP.I64_CONST, 0);
    this.emit(OP.I64_NE);
  }

  /**
   * Emits bytecode that evaluates `expr` and leaves a single `i64` value on the stack.
   */
  emitExpr(expr) {
    if (!expr || typeof expr !== 'object') {
      this.addError('WASM_INVALID_EXPR', 'Malformed or null expression');
      this.emit(OP.I64_CONST, 0);
      return;
    }

    switch (expr.kind) {
      case 'Literal': {
        const val = parseLiteralToI64(expr);
        if (val === null) {
          this.addError(
            'WASM_UNSUPPORTED_LITERAL',
            `Unsupported literal type '${expr.literalType}' in Wasm numeric backend`
          );
          this.emit(OP.I64_CONST, 0);
          return;
        }
        this.emit(OP.I64_CONST, ...encodeS64(val));
        return;
      }

      case 'Identifier': {
        const localIdx = this.resolveLocal(expr.name);
        if (localIdx >= 0) {
          this.emit(OP.LOCAL_GET, ...encodeU32(localIdx));
          return;
        }
        if (this.globalIndexMap.has(expr.name)) {
          this.emit(OP.GLOBAL_GET, ...encodeU32(this.globalIndexMap.get(expr.name)));
          return;
        }
        this.addError('WASM_UNDECLARED_IDENTIFIER', `Undeclared identifier '${expr.name}'`);
        this.emit(OP.I64_CONST, 0);
        return;
      }

      case 'UnaryExpr': {
        if (expr.op === '-') {
          this.emit(OP.I64_CONST, 0);
          this.emitExpr(expr.argument);
          this.emit(OP.I64_SUB);
          return;
        }
        if (expr.op === '!') {
          this.emitExpr(expr.argument);
          this.emit(OP.I64_EQZ);
          this.emit(OP.I64_EXTEND_I32_U);
          return;
        }
        if (expr.op === '~') {
          this.emitExpr(expr.argument);
          this.emit(OP.I64_CONST, ...encodeS64(-1n));
          this.emit(OP.I64_XOR);
          return;
        }
        this.addError('WASM_UNSUPPORTED_OPERATOR', `Unsupported unary operator '${expr.op}'`);
        this.emit(OP.I64_CONST, 0);
        return;
      }

      case 'BinaryExpr': {
        if (expr.op === '&&') {
          this.emitCondI32(expr.left);
          this.emit(OP.IF, BLOCKTYPE_I64);
          this.emitCondI32(expr.right);
          this.emit(OP.I64_EXTEND_I32_U);
          this.emit(OP.ELSE);
          this.emit(OP.I64_CONST, 0);
          this.emit(OP.END);
          return;
        }
        if (expr.op === '||') {
          this.emitCondI32(expr.left);
          this.emit(OP.IF, BLOCKTYPE_I64);
          this.emit(OP.I64_CONST, 1);
          this.emit(OP.ELSE);
          this.emitCondI32(expr.right);
          this.emit(OP.I64_EXTEND_I32_U);
          this.emit(OP.END);
          return;
        }
        if (Object.prototype.hasOwnProperty.call(BINARY_I64_OPCODES, expr.op)) {
          this.emitExpr(expr.left);
          this.emitExpr(expr.right);
          this.emit(BINARY_I64_OPCODES[expr.op]);
          return;
        }
        if (Object.prototype.hasOwnProperty.call(CMP_OPCODES, expr.op)) {
          this.emitExpr(expr.left);
          this.emitExpr(expr.right);
          this.emit(CMP_OPCODES[expr.op]);
          this.emit(OP.I64_EXTEND_I32_U);
          return;
        }
        this.addError('WASM_UNSUPPORTED_OPERATOR', `Unsupported binary operator '${expr.op}'`);
        this.emit(OP.I64_CONST, 0);
        return;
      }

      case 'ConditionalExpr': {
        this.emitCondI32(expr.test);
        this.emit(OP.IF, BLOCKTYPE_I64);
        this.emitExpr(expr.consequent);
        this.emit(OP.ELSE);
        this.emitExpr(expr.alternate);
        this.emit(OP.END);
        return;
      }

      case 'CallExpr': {
        this.emitCallExpr(expr, false);
        return;
      }

      default: {
        this.addError(
          'WASM_UNSUPPORTED_EXPR',
          `Expression kind '${expr.kind}' is not supported by the pure numeric/memory Wasm backend`
        );
        this.emit(OP.I64_CONST, 0);
      }
    }
  }

  /**
   * Emits a call expression. If `voidContext` is true, does not leave a value on the stack.
   */
  emitCallExpr(expr, voidContext) {
    const callee = expr.callee;
    const args = expr.args || [];

    // Linear memory intrinsics (1 page = 64KiB)
    if (callee === 'wasm_load8_u') {
      if (args.length !== 1) {
        this.addError('WASM_INVALID_ARITY', `wasm_load8_u expects 1 argument, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emit(OP.I32_WRAP_I64);
      // align=0 (1-byte alignment), offset=0
      this.emit(OP.I64_LOAD8_U, 0x00, 0x00);
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    if (callee === 'wasm_store8') {
      if (args.length !== 2) {
        this.addError('WASM_INVALID_ARITY', `wasm_store8 expects 2 arguments, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emit(OP.I32_WRAP_I64);
      this.emitExpr(args[1]);
      this.emit(OP.I64_STORE8, 0x00, 0x00);
      if (!voidContext) this.emit(OP.I64_CONST, 0);
      return;
    }

    if (callee === 'wasm_load64') {
      if (args.length !== 1) {
        this.addError('WASM_INVALID_ARITY', `wasm_load64 expects 1 argument, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emit(OP.I32_WRAP_I64);
      // align=0 (natural 1-byte alignment, safe for any byte offset in [0, 65528])
      this.emit(OP.I64_LOAD, 0x00, 0x00);
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    if (callee === 'wasm_store64') {
      if (args.length !== 2) {
        this.addError('WASM_INVALID_ARITY', `wasm_store64 expects 2 arguments, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emit(OP.I32_WRAP_I64);
      this.emitExpr(args[1]);
      this.emit(OP.I64_STORE, 0x00, 0x00);
      if (!voidContext) this.emit(OP.I64_CONST, 0);
      return;
    }

    // Scalar i64 conversion / identity intrinsics
    if (callee === 'i64' || callee === 'to_int' || callee === 'i64_to_num') {
      if (args.length !== 1) {
        this.addError('WASM_INVALID_ARITY', `${callee} expects 1 argument, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    if (callee === 'i64_wrap_neg') {
      if (args.length !== 1) {
        this.addError('WASM_INVALID_ARITY', `i64_wrap_neg expects 1 argument, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emit(OP.I64_CONST, 0);
      this.emitExpr(args[0]);
      this.emit(OP.I64_SUB);
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    if (Object.prototype.hasOwnProperty.call(INTRINSIC_BINARY_I64, callee)) {
      if (args.length !== 2) {
        this.addError('WASM_INVALID_ARITY', `${callee} expects 2 arguments, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emitExpr(args[1]);
      this.emit(INTRINSIC_BINARY_I64[callee]);
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    if (Object.prototype.hasOwnProperty.call(INTRINSIC_CMP_I64, callee)) {
      if (args.length !== 2) {
        this.addError('WASM_INVALID_ARITY', `${callee} expects 2 arguments, got ${args.length}`);
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      this.emitExpr(args[0]);
      this.emitExpr(args[1]);
      this.emit(INTRINSIC_CMP_I64[callee]);
      this.emit(OP.I64_EXTEND_I32_U);
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    // User-defined function call (supports recursion & helper calls)
    if (this.fnIndexMap.has(callee)) {
      const targetInfo = this.fnIndexMap.get(callee);
      if (args.length !== targetInfo.paramCount) {
        this.addError(
          'WASM_INVALID_ARITY',
          `Function '${callee}' expects ${targetInfo.paramCount} argument(s), got ${args.length}`
        );
        if (!voidContext) this.emit(OP.I64_CONST, 0);
        return;
      }
      for (let i = 0; i < args.length; i += 1) {
        this.emitExpr(args[i]);
      }
      this.emit(OP.CALL, ...encodeU32(targetInfo.index));
      if (voidContext) this.emit(OP.DROP);
      return;
    }

    this.addError(
      'WASM_UNSUPPORTED_INTRINSIC',
      `Unknown or unsupported function/intrinsic '${callee}' in Wasm backend`
    );
    if (!voidContext) this.emit(OP.I64_CONST, 0);
  }

  emitBlock(stmts) {
    this.pushScope();
    for (let i = 0; i < (stmts || []).length; i += 1) {
      this.emitStmt(stmts[i]);
    }
    this.popScope();
  }

  emitStmt(stmt) {
    if (!stmt || typeof stmt !== 'object') {
      this.addError('WASM_INVALID_STMT', 'Malformed statement');
      return;
    }

    switch (stmt.kind) {
      case 'LetStmt': {
        // Evaluate initializer before introducing binding (preserves outer scope visibility)
        this.emitExpr(stmt.init);
        const idx = this.declareLocal(stmt.name);
        this.emit(OP.LOCAL_SET, ...encodeU32(idx));
        return;
      }

      case 'AssignStmt': {
        if (!stmt.target || stmt.target.kind !== 'Identifier') {
          this.addError(
            'WASM_UNSUPPORTED_ASSIGN',
            `Only scalar identifier assignment is supported in Wasm backend (got '${stmt.target?.kind}')`
          );
          return;
        }
        const name = stmt.target.name;
        const localIdx = this.resolveLocal(name);
        if (localIdx >= 0) {
          this.emitExpr(stmt.value);
          this.emit(OP.LOCAL_SET, ...encodeU32(localIdx));
          return;
        }
        if (this.globalIndexMap.has(name)) {
          this.emitExpr(stmt.value);
          this.emit(OP.GLOBAL_SET, ...encodeU32(this.globalIndexMap.get(name)));
          return;
        }
        this.addError('WASM_UNDECLARED_IDENTIFIER', `Assignment to undeclared identifier '${name}'`);
        return;
      }

      case 'IfStmt': {
        this.emitCondI32(stmt.test);
        this.emit(OP.IF, BLOCKTYPE_VOID);
        this.emitBlock(stmt.consequent);
        if (stmt.alternate && stmt.alternate.length > 0) {
          this.emit(OP.ELSE);
          this.emitBlock(stmt.alternate);
        }
        this.emit(OP.END);
        return;
      }

      case 'WhileStmt': {
        // block $exit { loop $continue { br_if $exit (!test); body; br $continue; } }
        this.emit(OP.BLOCK, BLOCKTYPE_VOID);
        this.emit(OP.LOOP, BLOCKTYPE_VOID);
        this.emitCondI32(stmt.test);
        this.emit(OP.I32_EQZ);
        this.emit(OP.BR_IF, ...encodeU32(1));
        this.emitBlock(stmt.body);
        this.emit(OP.BR, ...encodeU32(0));
        this.emit(OP.END);
        this.emit(OP.END);
        return;
      }

      case 'ReturnStmt': {
        if (stmt.argument) {
          this.emitExpr(stmt.argument);
        } else {
          this.emit(OP.I64_CONST, 0);
        }
        this.emit(OP.RETURN);
        return;
      }

      case 'ExprStmt': {
        if (stmt.expression && stmt.expression.kind === 'CallExpr') {
          this.emitCallExpr(stmt.expression, true);
        } else {
          this.emitExpr(stmt.expression);
          this.emit(OP.DROP);
        }
        return;
      }

      default:
        this.addError('WASM_UNSUPPORTED_STMT', `Unsupported statement kind '${stmt.kind}'`);
    }
  }

  compileBody() {
    this.emitBlock(this.fn.body || []);
    // Default return value if control reaches end of function
    this.emit(OP.I64_CONST, 0);
    this.emit(OP.END);

    const extraLocals = this.nextLocalIndex - this.paramCount;
    const localDecls = extraLocals > 0
      ? [...encodeU32(1), ...encodeU32(extraLocals), VALTYPE_I64]
      : [0x00];

    const bodyBytes = [...localDecls, ...this.code];
    return [...encodeU32(bodyBytes.length), ...bodyBytes];
  }
}

/**
 * Emits a complete W3C WebAssembly 1.0 binary module (`Uint8Array`) from a canonical `ProgramIR`.
 */
export function emitWasmModule(programIr) {
  const errors = [];
  if (!programIr || typeof programIr !== 'object' || programIr.kind !== 'Program') {
    return {
      ok: false,
      wasmBytes: null,
      errors: [{ code: 'WASM_INVALID_IR', message: 'emitWasmModule expects a canonical ProgramIR (kind === "Program")' }],
    };
  }

  const functions = programIr.functions || [];
  if (functions.length === 0) {
    return {
      ok: false,
      wasmBytes: null,
      errors: [{ code: 'WASM_EMPTY_PROGRAM', message: 'ProgramIR contains no functions to compile' }],
    };
  }

  // Optional scalar i64 globals from `stateDecls`
  const globalIndexMap = new Map();
  const globalEntries = [];
  for (const sd of programIr.stateDecls || []) {
    const initVal = parseLiteralToI64(sd.init);
    if (initVal === null) {
      errors.push({
        code: 'WASM_UNSUPPORTED_STATE',
        message: `State variable '${sd.name}' has non-scalar initializer unsupported by Wasm backend`,
      });
      continue;
    }
    globalIndexMap.set(sd.name, globalEntries.length);
    // globaltype: valtype (i64), mutability (1 = var), init expr: i64.const <val>, end
    globalEntries.push([
      VALTYPE_I64,
      0x01,
      OP.I64_CONST,
      ...encodeS64(initVal),
      OP.END,
    ]);
  }

  // Build deduplicated Type section & Function index table
  const typeSigMap = new Map(); // paramCount -> typeIdx
  const typeEntries = [];
  const funcTypeIndices = [];
  const fnIndexMap = new Map();

  for (let i = 0; i < functions.length; i += 1) {
    const fn = functions[i];
    if ((fn.declaredEffects || []).length > 0) {
      errors.push({
        code: 'WASM_UNSUPPORTED_EFFECT',
        message: `Function '${fn.name}' declares host effects [${fn.declaredEffects.join(', ')}] unsupported in pure Wasm backend`,
        function: fn.name,
      });
    }
    const paramCount = (fn.params || []).length;
    if (!typeSigMap.has(paramCount)) {
      const typeIdx = typeEntries.length;
      typeSigMap.set(paramCount, typeIdx);
      const paramTypes = new Array(paramCount).fill(VALTYPE_I64);
      // func type: 0x60, vec(paramTypes), vec([i64])
      typeEntries.push([
        0x60,
        ...encodeU32(paramCount),
        ...paramTypes,
        0x01,
        VALTYPE_I64,
      ]);
    }
    funcTypeIndices.push(encodeU32(typeSigMap.get(paramCount)));
    fnIndexMap.set(fn.name, { index: i, paramCount, exported: Boolean(fn.exported) });
  }

  // Compile all function bodies
  const codeBodies = [];
  for (let i = 0; i < functions.length; i += 1) {
    const compiler = new WasmFunctionCompiler(functions[i], fnIndexMap, globalIndexMap);
    const body = compiler.compileBody();
    if (compiler.errors.length > 0) {
      errors.push(...compiler.errors);
    }
    codeBodies.push(body);
  }

  if (errors.length > 0) {
    return {
      ok: false,
      wasmBytes: null,
      errors,
    };
  }

  // Section 1: Type
  const typeSection = encodeSection(SECTION_TYPE, encodeVec(typeEntries));

  // Section 3: Function
  const funcSection = encodeSection(SECTION_FUNCTION, encodeVec(funcTypeIndices));

  // Section 5: Memory (1 page = 64 KiB = 65536 bytes, min=1, max=1)
  const memoryEntries = [[0x01, ...encodeU32(1), ...encodeU32(1)]];
  const memorySection = encodeSection(SECTION_MEMORY, encodeVec(memoryEntries));

  // Section 6: Global (only if present)
  const globalSection = globalEntries.length > 0
    ? encodeSection(SECTION_GLOBAL, encodeVec(globalEntries))
    : [];

  // Section 7: Export (always export "memory" + every `export fn`)
  const exportEntries = [
    [...encodeString('memory'), EXPORT_MEMORY, ...encodeU32(0)],
  ];
  for (let i = 0; i < functions.length; i += 1) {
    const fn = functions[i];
    if (fn.exported) {
      exportEntries.push([...encodeString(fn.name), EXPORT_FUNC, ...encodeU32(i)]);
    }
  }
  const exportSection = encodeSection(SECTION_EXPORT, encodeVec(exportEntries));

  // Section 10: Code
  const codeSection = encodeSection(SECTION_CODE, encodeVec(codeBodies));

  // Assemble complete binary module
  const bytes = [
    ...WASM_MAGIC_HEADER,
    ...typeSection,
    ...funcSection,
    ...memorySection,
    ...globalSection,
    ...exportSection,
    ...codeSection,
  ];

  return {
    ok: true,
    wasmBytes: new Uint8Array(bytes),
    exportedFunctions: functions.filter((f) => f.exported).map((f) => f.name),
    errors: [],
  };
}
