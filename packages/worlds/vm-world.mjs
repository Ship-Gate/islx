import { canonicalJson, sha256 } from './journal.mjs';
import {
  deepFreeze,
  evaluateReleaseGate,
  initAuthorityBridges,
  snapshotGraphIntegrity,
} from './authority.mjs';
import { createSeededRng } from './world.mjs';
import { computeCrc32 } from './codec-world.mjs';

export const IVM1_MAGIC = 'IVM1';
export const IVM1_HEADER_BYTES = 8;
export const IVM1_MEMORY_BYTES = 65536;
export const IVM1_MAX_STACK = 256;
export const IVM1_MAX_FRAMES = 64;
export const IVM1_MAX_LOCALS = 64;
export const IVM1_DEFAULT_MAX_FUEL = 100000;

export const I64_MIN = -(1n << 63n);
export const I64_MAX = (1n << 63n) - 1n;
const U64_MASK = (1n << 64n) - 1n;

export const IVM1_OPCODES = Object.freeze({
  HALT: 0x00,
  PUSH_I64: 0x01,
  POP: 0x02,
  DUP: 0x03,
  SWAP: 0x04,
  ADD: 0x10,
  SUB: 0x11,
  MUL: 0x12,
  DIV: 0x13,
  MOD: 0x14,
  NEG: 0x15,
  AND: 0x20,
  OR: 0x21,
  XOR: 0x22,
  SHL: 0x23,
  SHR: 0x24,
  USHR: 0x25,
  EQ: 0x30,
  LT: 0x31,
  GT: 0x32,
  NOT: 0x33,
  JMP: 0x40,
  JZ: 0x41,
  JNZ: 0x42,
  LOCAL_GET: 0x50,
  LOCAL_SET: 0x51,
  LOAD8: 0x60,
  LOAD64: 0x61,
  STORE8: 0x62,
  STORE64: 0x63,
  CALL: 0x70,
  RET: 0x71,
  SYSCALL: 0x80,
});

function toSignedI64(n) {
  return BigInt.asIntN(64, BigInt(n));
}

function toUnsignedU64(n) {
  return BigInt.asUintN(64, BigInt(n));
}

function checkedI64(n) {
  if (n < I64_MIN || n > I64_MAX) {
    return { ok: false, value: 0n };
  }
  return { ok: true, value: n };
}

/**
 * Deterministic label-resolving assembler for IVM1 64-bit bytecode programs.
 */
export function assembleIvm1(instructions, { entryLabel = null, entryPc = 0, initialLocals = 0 } = {}) {
  const labels = new Map();
  let offset = 0;

  // Pass 1: compute byte offsets of labels
  for (const ins of instructions) {
    if (typeof ins === 'string') {
      offset += 1;
    } else if (ins.label !== undefined) {
      labels.set(ins.label, offset);
    } else if (ins.rawBytes) {
      offset += ins.rawBytes.length;
    } else {
      const op = ins.op;
      offset += 1;
      if (op === 'PUSH_I64') offset += 8;
      else if (op === 'JMP' || op === 'JZ' || op === 'JNZ') offset += 2;
      else if (op === 'LOCAL_GET' || op === 'LOCAL_SET' || op === 'SYSCALL') offset += 1;
      else if (op === 'CALL') offset += 3;
    }
  }

  const code = Buffer.alloc(offset);
  let pos = 0;

  const resolveTarget = (t) => {
    if (typeof t === 'number') return t;
    if (!labels.has(t)) {
      throw new Error(`Unknown IVM1 label: ${t}`);
    }
    return labels.get(t);
  };

  // Pass 2: emit bytes
  for (const ins of instructions) {
    if (typeof ins === 'string') {
      const opcode = IVM1_OPCODES[ins];
      if (opcode === undefined) throw new Error(`Unknown IVM1 op: ${ins}`);
      code[pos++] = opcode;
      continue;
    }
    if (ins.label !== undefined) continue;
    if (ins.rawBytes) {
      for (const b of ins.rawBytes) code[pos++] = b & 0xff;
      continue;
    }

    const op = ins.op;
    const opcode = typeof op === 'number' ? op : IVM1_OPCODES[op];
    if (opcode === undefined) throw new Error(`Unknown IVM1 op: ${op}`);
    code[pos++] = opcode;

    if (op === 'PUSH_I64') {
      code.writeBigInt64BE(toSignedI64(ins.value), pos);
      pos += 8;
    } else if (op === 'JMP' || op === 'JZ' || op === 'JNZ') {
      code.writeUInt16BE(resolveTarget(ins.target) & 0xffff, pos);
      pos += 2;
    } else if (op === 'LOCAL_GET' || op === 'LOCAL_SET') {
      code.writeUInt8(ins.index & 0xff, pos);
      pos += 1;
    } else if (op === 'SYSCALL') {
      code.writeUInt8(ins.id & 0xff, pos);
      pos += 1;
    } else if (op === 'CALL') {
      code.writeUInt16BE(resolveTarget(ins.target) & 0xffff, pos);
      pos += 2;
      code.writeUInt8((ins.argc ?? 0) & 0xff, pos);
      pos += 1;
    }
  }

  const resolvedEntryPc = entryLabel !== null ? resolveTarget(entryLabel) : entryPc;
  const header = Buffer.alloc(IVM1_HEADER_BYTES);
  header.write(IVM1_MAGIC, 0, 'ascii');
  header.writeUInt16BE(resolvedEntryPc & 0xffff, 4);
  header.writeUInt16BE(initialLocals & 0xffff, 6);

  return Buffer.concat([header, code]);
}

function isValidBase64String(str) {
  if (typeof str !== 'string') return false;
  if (str.length === 0) return true;
  if (str.length % 4 !== 0) return false;
  return /^[A-Za-z0-9+/]*={0,2}$/.test(str);
}

/**
 * Independent BigInt reference oracle implementing the exact IVM1 specification.
 */
export async function executeIvm1Reference(ctx, params) {
  const maxFuel = params.maxFuel ?? IVM1_DEFAULT_MAX_FUEL;
  const overflowPolicy = params.overflowPolicy ?? 'trap-integer-overflow';
  const sliceLen = params.memorySliceLen ?? 64;

  const trap = (code, fuelUsed) => ({
    ok: false,
    status: 'trapped',
    code,
    fuelUsed,
  });

  const b64 = params.bytecodeBase64 ?? params.programBase64;
  if (!isValidBase64String(b64)) {
    return trap('corrupt-bytecode', 0);
  }
  const raw = Buffer.from(b64, 'base64');
  if (raw.length < IVM1_HEADER_BYTES) {
    return trap('corrupt-bytecode', 0);
  }
  if (raw.subarray(0, 4).toString('ascii') !== IVM1_MAGIC) {
    return trap('corrupt-bytecode', 0);
  }
  const entryPc = raw.readUInt16BE(4);
  const initialLocals = raw.readUInt16BE(6);
  if (initialLocals > IVM1_MAX_LOCALS) {
    return trap('corrupt-bytecode', 0);
  }

  const code = raw.subarray(IVM1_HEADER_BYTES);
  if (code.length === 0 || entryPc >= code.length) {
    return trap('oob-pc', 0);
  }

  const memory = Buffer.alloc(IVM1_MEMORY_BYTES);
  if (params.initialMemoryBase64 && params.initialMemoryBase64.length > 0) {
    if (!isValidBase64String(params.initialMemoryBase64)) {
      return trap('corrupt-bytecode', 0);
    }
    const initMem = Buffer.from(params.initialMemoryBase64, 'base64');
    if (initMem.length > IVM1_MEMORY_BYTES) {
      return trap('oob-memory', 0);
    }
    initMem.copy(memory, 0);
  }

  if (!Number.isSafeInteger(maxFuel) || maxFuel <= 0) {
    return trap('fuel-exhausted', 0);
  }

  const stack = [];
  const frames = [{ returnPc: -1, locals: new Array(IVM1_MAX_LOCALS).fill(0n) }];
  let pc = entryPc;
  let fuelUsed = 0;
  let syscalls = 0;

  const pop = () => (stack.length === 0 ? null : stack.pop());
  const push = (val) => {
    if (stack.length >= IVM1_MAX_STACK) return false;
    stack.push(toSignedI64(val));
    return true;
  };
  const haltWith = (val) => ({
    ok: true,
    status: 'halted',
    exitValue: toSignedI64(val).toString(10),
    fuelUsed,
    memoryPrefixBase64: memory.subarray(0, Math.min(sliceLen, IVM1_MEMORY_BYTES)).toString('base64'),
    syscalls,
  });

  while (true) {
    if (pc < 0 || pc >= code.length) {
      return trap('oob-pc', fuelUsed);
    }
    if (fuelUsed >= maxFuel) {
      return trap('fuel-exhausted', fuelUsed);
    }
    fuelUsed += 1;
    const op = code[pc++];

    switch (op) {
      case IVM1_OPCODES.HALT: {
        const exitVal = stack.length > 0 ? stack.pop() : 0n;
        return haltWith(exitVal);
      }

      case IVM1_OPCODES.PUSH_I64: {
        if (pc + 8 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const val = code.readBigInt64BE(pc);
        pc += 8;
        if (!push(val)) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.POP: {
        if (pop() === null) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.DUP: {
        if (stack.length === 0) return trap('stack-bounds', fuelUsed);
        if (!push(stack[stack.length - 1])) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.SWAP: {
        if (stack.length < 2) return trap('stack-bounds', fuelUsed);
        const top = stack[stack.length - 1];
        stack[stack.length - 1] = stack[stack.length - 2];
        stack[stack.length - 2] = top;
        break;
      }

      case IVM1_OPCODES.ADD:
      case IVM1_OPCODES.SUB:
      case IVM1_OPCODES.MUL: {
        const b = pop();
        const a = pop();
        if (a === null || b === null) return trap('stack-bounds', fuelUsed);
        const exact = op === IVM1_OPCODES.ADD ? a + b : op === IVM1_OPCODES.SUB ? a - b : a * b;
        if (overflowPolicy === 'trap-integer-overflow') {
          const chk = checkedI64(exact);
          if (!chk.ok) return trap('integer-overflow', fuelUsed);
          if (!push(chk.value)) return trap('stack-bounds', fuelUsed);
        } else {
          if (!push(toSignedI64(exact))) return trap('stack-bounds', fuelUsed);
        }
        break;
      }

      case IVM1_OPCODES.DIV:
      case IVM1_OPCODES.MOD: {
        const b = pop();
        const a = pop();
        if (a === null || b === null) return trap('stack-bounds', fuelUsed);
        if (b === 0n) return trap('div-by-zero', fuelUsed);
        if (a === I64_MIN && b === -1n) {
          if (overflowPolicy === 'trap-integer-overflow') {
            return trap('integer-overflow', fuelUsed);
          }
          const wrapped = op === IVM1_OPCODES.DIV ? I64_MIN : 0n;
          if (!push(wrapped)) return trap('stack-bounds', fuelUsed);
        } else {
          const res = op === IVM1_OPCODES.DIV ? a / b : a % b;
          if (!push(res)) return trap('stack-bounds', fuelUsed);
        }
        break;
      }

      case IVM1_OPCODES.NEG: {
        const a = pop();
        if (a === null) return trap('stack-bounds', fuelUsed);
        if (a === I64_MIN) {
          if (overflowPolicy === 'trap-integer-overflow') {
            return trap('integer-overflow', fuelUsed);
          }
          if (!push(I64_MIN)) return trap('stack-bounds', fuelUsed);
        } else {
          if (!push(-a)) return trap('stack-bounds', fuelUsed);
        }
        break;
      }

      case IVM1_OPCODES.AND:
      case IVM1_OPCODES.OR:
      case IVM1_OPCODES.XOR: {
        const b = pop();
        const a = pop();
        if (a === null || b === null) return trap('stack-bounds', fuelUsed);
        const res =
          op === IVM1_OPCODES.AND
            ? a & b
            : op === IVM1_OPCODES.OR
              ? a | b
              : a ^ b;
        if (!push(toSignedI64(res))) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.SHL:
      case IVM1_OPCODES.SHR:
      case IVM1_OPCODES.USHR: {
        const shift = pop();
        const a = pop();
        if (a === null || shift === null) return trap('stack-bounds', fuelUsed);
        if (shift < 0n || shift >= 64n) return trap('invalid-operand', fuelUsed);
        let res;
        if (op === IVM1_OPCODES.SHL) {
          res = toSignedI64((toUnsignedU64(a) << shift) & U64_MASK);
        } else if (op === IVM1_OPCODES.SHR) {
          res = toSignedI64(a >> shift);
        } else {
          res = toSignedI64(toUnsignedU64(a) >> shift);
        }
        if (!push(res)) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.EQ:
      case IVM1_OPCODES.LT:
      case IVM1_OPCODES.GT: {
        const b = pop();
        const a = pop();
        if (a === null || b === null) return trap('stack-bounds', fuelUsed);
        const cond =
          op === IVM1_OPCODES.EQ ? a === b : op === IVM1_OPCODES.LT ? a < b : a > b;
        if (!push(cond ? 1n : 0n)) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.NOT: {
        const a = pop();
        if (a === null) return trap('stack-bounds', fuelUsed);
        if (!push(a === 0n ? 1n : 0n)) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.JMP: {
        if (pc + 2 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const target = code.readUInt16BE(pc);
        pc += 2;
        if (target >= code.length) return trap('oob-pc', fuelUsed);
        pc = target;
        break;
      }

      case IVM1_OPCODES.JZ:
      case IVM1_OPCODES.JNZ: {
        if (pc + 2 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const target = code.readUInt16BE(pc);
        pc += 2;
        const cond = pop();
        if (cond === null) return trap('stack-bounds', fuelUsed);
        const shouldJump = op === IVM1_OPCODES.JZ ? cond === 0n : cond !== 0n;
        if (shouldJump) {
          if (target >= code.length) return trap('oob-pc', fuelUsed);
          pc = target;
        }
        break;
      }

      case IVM1_OPCODES.LOCAL_GET: {
        if (pc + 1 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const idx = code[pc++];
        if (idx >= IVM1_MAX_LOCALS) return trap('invalid-operand', fuelUsed);
        if (!push(frames[frames.length - 1].locals[idx])) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.LOCAL_SET: {
        if (pc + 1 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const idx = code[pc++];
        if (idx >= IVM1_MAX_LOCALS) return trap('invalid-operand', fuelUsed);
        const val = pop();
        if (val === null) return trap('stack-bounds', fuelUsed);
        frames[frames.length - 1].locals[idx] = val;
        break;
      }

      case IVM1_OPCODES.LOAD8: {
        const addr = pop();
        if (addr === null) return trap('stack-bounds', fuelUsed);
        if (addr < 0n || addr >= BigInt(IVM1_MEMORY_BYTES)) return trap('oob-memory', fuelUsed);
        if (!push(BigInt(memory[Number(addr)]))) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.LOAD64: {
        const addr = pop();
        if (addr === null) return trap('stack-bounds', fuelUsed);
        if (addr < 0n || addr + 8n > BigInt(IVM1_MEMORY_BYTES)) return trap('oob-memory', fuelUsed);
        if (!push(memory.readBigInt64LE(Number(addr)))) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.STORE8: {
        const val = pop();
        const addr = pop();
        if (val === null || addr === null) return trap('stack-bounds', fuelUsed);
        if (addr < 0n || addr >= BigInt(IVM1_MEMORY_BYTES)) return trap('oob-memory', fuelUsed);
        memory[Number(addr)] = Number(toUnsignedU64(val) & 0xffn);
        break;
      }

      case IVM1_OPCODES.STORE64: {
        const val = pop();
        const addr = pop();
        if (val === null || addr === null) return trap('stack-bounds', fuelUsed);
        if (addr < 0n || addr + 8n > BigInt(IVM1_MEMORY_BYTES)) return trap('oob-memory', fuelUsed);
        memory.writeBigInt64LE(toSignedI64(val), Number(addr));
        break;
      }

      case IVM1_OPCODES.CALL: {
        if (pc + 3 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const target = code.readUInt16BE(pc);
        const argc = code[pc + 2];
        pc += 3;
        if (argc > IVM1_MAX_LOCALS) return trap('invalid-operand', fuelUsed);
        if (target >= code.length) return trap('oob-pc', fuelUsed);
        if (frames.length >= IVM1_MAX_FRAMES) return trap('callstack-overflow', fuelUsed);
        const locals = new Array(IVM1_MAX_LOCALS).fill(0n);
        for (let i = argc - 1; i >= 0; i -= 1) {
          const arg = pop();
          if (arg === null) return trap('stack-bounds', fuelUsed);
          locals[i] = arg;
        }
        frames.push({ returnPc: pc, locals });
        pc = target;
        break;
      }

      case IVM1_OPCODES.RET: {
        const retVal = pop();
        if (retVal === null) return trap('stack-bounds', fuelUsed);
        if (frames.length === 1) {
          return haltWith(retVal);
        }
        const popped = frames.pop();
        pc = popped.returnPc;
        if (!push(retVal)) return trap('stack-bounds', fuelUsed);
        break;
      }

      case IVM1_OPCODES.SYSCALL: {
        if (pc + 1 > code.length) return trap('corrupt-bytecode', fuelUsed);
        const id = code[pc++];
        const arg2 = pop();
        const arg1 = pop();
        if (arg1 === null || arg2 === null) return trap('stack-bounds', fuelUsed);
        if (id !== 1 && id !== 2) return trap('unauthorized-syscall', fuelUsed);
        const sysRes = await ctx.effects.vm_syscall({
          syscallId: id,
          arg1: arg1.toString(10),
          arg2: arg2.toString(10),
        });
        if (!sysRes || sysRes.ok !== true) return trap('unauthorized-syscall', fuelUsed);
        syscalls += 1;
        const retBig = BigInt(sysRes.returnValue ?? '0');
        if (!push(toSignedI64(retBig))) return trap('stack-bounds', fuelUsed);
        break;
      }

      default:
        return trap('invalid-opcode', fuelUsed);
    }
  }
}

// ---------- Algorithmic IVM1 Program Builders ----------

function buildIterativeFactorial(n) {
  // locals[0] = n, locals[1] = acc = 1
  return assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(n) },
    { op: 'LOCAL_SET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    { op: 'LOCAL_SET', index: 1 },
    { label: 'loop' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    'GT',
    { op: 'JZ', target: 'done' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'LOCAL_GET', index: 0 },
    'MUL',
    { op: 'LOCAL_SET', index: 1 },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    'SUB',
    { op: 'LOCAL_SET', index: 0 },
    { op: 'JMP', target: 'loop' },
    { label: 'done' },
    { op: 'LOCAL_GET', index: 1 },
    'HALT',
  ]);
}

function buildRecursiveFactorial(n) {
  return assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(n) },
    { op: 'CALL', target: 'fact', argc: 1 },
    'HALT',
    { label: 'fact' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    'GT',
    { op: 'JNZ', target: 'rec' },
    { op: 'PUSH_I64', value: 1n },
    'RET',
    { label: 'rec' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    'SUB',
    { op: 'CALL', target: 'fact', argc: 1 },
    'MUL',
    'RET',
  ]);
}

function buildRecursiveFib(n) {
  return assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(n) },
    { op: 'CALL', target: 'fib', argc: 1 },
    'HALT',
    { label: 'fib' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 2n },
    'LT',
    { op: 'JZ', target: 'rec' },
    { op: 'LOCAL_GET', index: 0 },
    'RET',
    { label: 'rec' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    'SUB',
    { op: 'CALL', target: 'fib', argc: 1 },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 2n },
    'SUB',
    { op: 'CALL', target: 'fib', argc: 1 },
    'ADD',
    'RET',
  ]);
}

function buildInsertionSortProgram(values) {
  // Initial memory holds values as little-endian i64 array at address 0..len*8
  // Sorts in-place using LOAD64/STORE64, returns sorted[0] + sorted[len-1]*31
  const len = values.length;
  const initMem = Buffer.alloc(len * 8);
  for (let i = 0; i < len; i += 1) {
    initMem.writeBigInt64LE(BigInt(values[i]), i * 8);
  }
  // locals: 0=len, 1=i, 2=key, 3=j
  const program = assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(len) },
    { op: 'LOCAL_SET', index: 0 },
    { op: 'PUSH_I64', value: 1n },
    { op: 'LOCAL_SET', index: 1 },

    { label: 'outer' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'LOCAL_GET', index: 0 },
    'LT',
    { op: 'JZ', target: 'done' },

    // key = mem[i*8]
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_SET', index: 2 },

    // j = i - 1
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'SUB',
    { op: 'LOCAL_SET', index: 3 },

    { label: 'inner' },
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 0n },
    'LT',
    { op: 'JNZ', target: 'inner_done' },

    // if mem[j*8] > key
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_GET', index: 2 },
    'GT',
    { op: 'JZ', target: 'inner_done' },

    // mem[(j+1)*8] = mem[j*8]
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    'STORE64',

    // j = j - 1
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'SUB',
    { op: 'LOCAL_SET', index: 3 },
    { op: 'JMP', target: 'inner' },

    { label: 'inner_done' },
    // mem[(j+1)*8] = key
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    { op: 'LOCAL_GET', index: 2 },
    'STORE64',

    // i = i + 1
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 1 },
    { op: 'JMP', target: 'outer' },

    { label: 'done' },
    // return mem[0] ^ mem[(len-1)*8]
    { op: 'PUSH_I64', value: 0n },
    'LOAD64',
    { op: 'PUSH_I64', value: BigInt((len - 1) * 8) },
    'LOAD64',
    'XOR',
    'HALT',
  ]);
  return { program, initialMemoryBase64: initMem.toString('base64'), memorySliceLen: Math.min(64, len * 8) };
}

function buildQuicksortProgram(values) {
  // Recursive Lomuto Quicksort in LOAD64/STORE64 linear memory!
  // qsort(lo=0, hi=1): locals 2=pivot, 3=i, 4=j, 5=tmp
  const len = values.length;
  const initMem = Buffer.alloc(len * 8);
  for (let i = 0; i < len; i += 1) {
    initMem.writeBigInt64LE(BigInt(values[i]), i * 8);
  }
  const program = assembleIvm1([
    { op: 'PUSH_I64', value: 0n },
    { op: 'PUSH_I64', value: BigInt(len - 1) },
    { op: 'CALL', target: 'qsort', argc: 2 },
    'POP',
    // compute weighted sum of sorted array
    { op: 'PUSH_I64', value: 0n },
    { op: 'LOCAL_SET', index: 0 }, // sum
    { op: 'PUSH_I64', value: 0n },
    { op: 'LOCAL_SET', index: 1 }, // idx
    { label: 'sum_loop' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: BigInt(len) },
    'LT',
    { op: 'JZ', target: 'sum_done' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    'MUL',
    'ADD',
    { op: 'LOCAL_SET', index: 0 },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 1 },
    { op: 'JMP', target: 'sum_loop' },
    { label: 'sum_done' },
    { op: 'LOCAL_GET', index: 0 },
    'HALT',

    // fn qsort(lo=0, hi=1)
    { label: 'qsort' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 1 },
    'LT',
    { op: 'JNZ', target: 'qs_part' },
    { op: 'PUSH_I64', value: 0n },
    'RET',

    { label: 'qs_part' },
    // pivot = mem[hi*8]
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_SET', index: 2 },
    // i = lo
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_SET', index: 3 },
    // j = lo
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_SET', index: 4 },

    { label: 'part_loop' },
    { op: 'LOCAL_GET', index: 4 },
    { op: 'LOCAL_GET', index: 1 },
    'LT',
    { op: 'JZ', target: 'part_end' },

    // if mem[j*8] <= pivot (i.e. !(mem[j*8] > pivot))
    { op: 'LOCAL_GET', index: 4 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_GET', index: 2 },
    'GT',
    { op: 'JNZ', target: 'part_next' },

    // swap mem[i*8] and mem[j*8]
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_SET', index: 5 },

    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    { op: 'LOCAL_GET', index: 4 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    'STORE64',

    { op: 'LOCAL_GET', index: 4 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    { op: 'LOCAL_GET', index: 5 },
    'STORE64',

    // i++
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 3 },

    { label: 'part_next' },
    { op: 'LOCAL_GET', index: 4 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 4 },
    { op: 'JMP', target: 'part_loop' },

    { label: 'part_end' },
    // swap mem[i*8] and mem[hi*8]
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    { op: 'LOCAL_SET', index: 5 },

    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    'LOAD64',
    'STORE64',

    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 3n },
    'SHL',
    { op: 'LOCAL_GET', index: 5 },
    'STORE64',

    // recurse qsort(lo, i - 1)
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'SUB',
    { op: 'CALL', target: 'qsort', argc: 2 },
    'POP',

    // recurse qsort(i + 1, hi)
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_GET', index: 1 },
    { op: 'CALL', target: 'qsort', argc: 2 },
    'POP',

    { op: 'PUSH_I64', value: 0n },
    'RET',
  ]);
  return { program, initialMemoryBase64: initMem.toString('base64'), memorySliceLen: Math.min(64, len * 8) };
}

function buildSieveProgram(limit) {
  // Sieve of Eratosthenes in LOAD8/STORE8 linear memory:
  // mem[k] == 0 means prime candidate, 1 means composite; counts primes <= limit
  // locals: 0=limit, 1=p, 2=m, 3=count
  return assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(limit) },
    { op: 'LOCAL_SET', index: 0 },
    { op: 'PUSH_I64', value: 0n },
    { op: 'PUSH_I64', value: 1n },
    'STORE8',
    { op: 'PUSH_I64', value: 1n },
    { op: 'PUSH_I64', value: 1n },
    'STORE8',

    { op: 'PUSH_I64', value: 2n },
    { op: 'LOCAL_SET', index: 1 },

    { label: 'p_loop' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'LOCAL_GET', index: 1 },
    'MUL',
    { op: 'LOCAL_GET', index: 0 },
    'GT',
    { op: 'JNZ', target: 'count_init' },

    // if mem[p] == 0
    { op: 'LOCAL_GET', index: 1 },
    'LOAD8',
    { op: 'JNZ', target: 'p_next' },

    // m = p * p
    { op: 'LOCAL_GET', index: 1 },
    { op: 'LOCAL_GET', index: 1 },
    'MUL',
    { op: 'LOCAL_SET', index: 2 },

    { label: 'm_loop' },
    { op: 'LOCAL_GET', index: 2 },
    { op: 'LOCAL_GET', index: 0 },
    'GT',
    { op: 'JNZ', target: 'p_next' },
    { op: 'LOCAL_GET', index: 2 },
    { op: 'PUSH_I64', value: 1n },
    'STORE8',
    { op: 'LOCAL_GET', index: 2 },
    { op: 'LOCAL_GET', index: 1 },
    'ADD',
    { op: 'LOCAL_SET', index: 2 },
    { op: 'JMP', target: 'm_loop' },

    { label: 'p_next' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 1 },
    { op: 'JMP', target: 'p_loop' },

    { label: 'count_init' },
    { op: 'PUSH_I64', value: 2n },
    { op: 'LOCAL_SET', index: 1 },
    { op: 'PUSH_I64', value: 0n },
    { op: 'LOCAL_SET', index: 3 },

    { label: 'c_loop' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'LOCAL_GET', index: 0 },
    'GT',
    { op: 'JNZ', target: 'done' },
    { op: 'LOCAL_GET', index: 1 },
    'LOAD8',
    { op: 'JNZ', target: 'c_next' },
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 3 },
    { label: 'c_next' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 1 },
    { op: 'JMP', target: 'c_loop' },

    { label: 'done' },
    { op: 'LOCAL_GET', index: 3 },
    'HALT',
  ]);
}

function buildCrc32Program(dataBuf) {
  // Computes IEEE 802.3 CRC-32 directly in IVM1 bytecode using LOAD8, XOR, AND, USHR!
  // locals: 0=len, 1=i, 2=crc, 3=bit
  const program = assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(dataBuf.length) },
    { op: 'LOCAL_SET', index: 0 },
    { op: 'PUSH_I64', value: 0n },
    { op: 'LOCAL_SET', index: 1 },
    { op: 'PUSH_I64', value: 0xffffffffn },
    { op: 'LOCAL_SET', index: 2 },

    { label: 'byte_loop' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'LOCAL_GET', index: 0 },
    'LT',
    { op: 'JZ', target: 'done' },

    // crc ^= mem[i]
    { op: 'LOCAL_GET', index: 2 },
    { op: 'LOCAL_GET', index: 1 },
    'LOAD8',
    'XOR',
    { op: 'LOCAL_SET', index: 2 },

    // bit = 0..7
    { op: 'PUSH_I64', value: 0n },
    { op: 'LOCAL_SET', index: 3 },

    { label: 'bit_loop' },
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 8n },
    'LT',
    { op: 'JZ', target: 'byte_next' },

    // if (crc & 1) != 0 -> crc = (crc >>> 1) ^ 0xEDB88320 else crc = crc >>> 1
    { op: 'LOCAL_GET', index: 2 },
    { op: 'PUSH_I64', value: 1n },
    'AND',
    { op: 'JZ', target: 'no_poly' },

    { op: 'LOCAL_GET', index: 2 },
    { op: 'PUSH_I64', value: 1n },
    'USHR',
    { op: 'PUSH_I64', value: 0xedb88320n },
    'XOR',
    { op: 'LOCAL_SET', index: 2 },
    { op: 'JMP', target: 'bit_next' },

    { label: 'no_poly' },
    { op: 'LOCAL_GET', index: 2 },
    { op: 'PUSH_I64', value: 1n },
    'USHR',
    { op: 'LOCAL_SET', index: 2 },

    { label: 'bit_next' },
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 3 },
    { op: 'JMP', target: 'bit_loop' },

    { label: 'byte_next' },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'PUSH_I64', value: 1n },
    'ADD',
    { op: 'LOCAL_SET', index: 1 },
    { op: 'JMP', target: 'byte_loop' },

    { label: 'done' },
    { op: 'LOCAL_GET', index: 2 },
    { op: 'PUSH_I64', value: 0xffffffffn },
    'XOR',
    'HALT',
  ]);
  return {
    program,
    initialMemoryBase64: dataBuf.toString('base64'),
    expectedCrc32: computeCrc32(dataBuf),
  };
}

function buildNestedCallSyscallProgram(seed, a, b) {
  // Multi-function nested CALL/RET + SYSCALL id=1 (emit_event) + SYSCALL id=2 (read_oracle_word)
  return assembleIvm1([
    { op: 'PUSH_I64', value: BigInt(a) },
    { op: 'PUSH_I64', value: BigInt(b) },
    { op: 'CALL', target: 'outer_fn', argc: 2 },
    'HALT',

    // fn outer_fn(x=0, y=1): emit syscall 1, call inner_fn, read syscall 2, combine
    { label: 'outer_fn' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'SYSCALL', id: 1 },
    { op: 'LOCAL_SET', index: 2 },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 1 },
    { op: 'CALL', target: 'inner_fn', argc: 2 },
    { op: 'LOCAL_SET', index: 3 },
    { op: 'LOCAL_GET', index: 3 },
    { op: 'PUSH_I64', value: BigInt(seed) },
    { op: 'SYSCALL', id: 2 },
    { op: 'LOCAL_GET', index: 2 },
    'ADD',
    'RET',

    // fn inner_fn(u=0, v=1): returns (u * 7 - v) ^ (u + v)
    { label: 'inner_fn' },
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 7n },
    'MUL',
    { op: 'LOCAL_GET', index: 1 },
    'SUB',
    { op: 'LOCAL_GET', index: 0 },
    { op: 'LOCAL_GET', index: 1 },
    'ADD',
    'XOR',
    'RET',
  ]);
}

function buildRandomValidProgram(seed) {
  const rand = createSeededRng(seed * 7919 + 17);
  const ops = [];
  // Initialize 4 locals with small signed values
  for (let i = 0; i < 4; i += 1) {
    const val = BigInt((rand() % 2001) - 1000);
    ops.push({ op: 'PUSH_I64', value: val }, { op: 'LOCAL_SET', index: i });
  }
  // Store 2 values in linear memory
  ops.push(
    { op: 'PUSH_I64', value: 0n },
    { op: 'LOCAL_GET', index: 0 },
    'STORE64',
    { op: 'PUSH_I64', value: 8n },
    { op: 'LOCAL_GET', index: 1 },
    'STORE64'
  );
  // Seeded arithmetic, bitwise, shift, comparison, and local ops
  const steps = 6 + (rand() % 10);
  for (let s = 0; s < steps; s += 1) {
    const l1 = rand() % 4;
    const l2 = rand() % 4;
    const dst = rand() % 4;
    const kind = rand() % 10;
    ops.push({ op: 'LOCAL_GET', index: l1 });
    if (kind === 0) {
      ops.push({ op: 'LOCAL_GET', index: l2 }, 'ADD');
    } else if (kind === 1) {
      ops.push({ op: 'LOCAL_GET', index: l2 }, 'SUB');
    } else if (kind === 2) {
      // keep multiplier bounded to avoid unintended overflow in valid-random programs
      ops.push({ op: 'PUSH_I64', value: BigInt((rand() % 11) - 5) }, 'MUL');
    } else if (kind === 3) {
      ops.push({ op: 'PUSH_I64', value: BigInt(1 + (rand() % 17)) }, 'DIV');
    } else if (kind === 4) {
      ops.push({ op: 'PUSH_I64', value: BigInt(1 + (rand() % 17)) }, 'MOD');
    } else if (kind === 5) {
      ops.push({ op: 'LOCAL_GET', index: l2 }, 'XOR');
    } else if (kind === 6) {
      ops.push({ op: 'LOCAL_GET', index: l2 }, 'AND');
    } else if (kind === 7) {
      ops.push({ op: 'LOCAL_GET', index: l2 }, 'OR');
    } else if (kind === 8) {
      ops.push({ op: 'PUSH_I64', value: BigInt(rand() % 8) }, 'SHR');
    } else {
      ops.push({ op: 'LOCAL_GET', index: l2 }, 'LT', 'NOT');
    }
    ops.push({ op: 'LOCAL_SET', index: dst });
  }
  // Store final result at mem[16] and halt with locals[0] ^ mem[0]
  ops.push(
    { op: 'PUSH_I64', value: 16n },
    { op: 'LOCAL_GET', index: 0 },
    'STORE64',
    { op: 'LOCAL_GET', index: 0 },
    { op: 'PUSH_I64', value: 0n },
    'LOAD64',
    'XOR',
    'HALT'
  );
  return assembleIvm1(ops);
}

/**
 * Generates deterministic IVM1 test program #seed (1..500) covering algorithmic corpus,
 * every single adversarial trap class + wrap-i64 overflow policy, and randomized programs.
 */
export function buildVmProgramSeed(seed) {
  const rand = createSeededRng(seed * 104729 + 31);

  // Seeds 1..25: Fixed adversarial trap + wrap-i64 coverage matrix
  switch (seed) {
    case 1:
      return {
        seed,
        category: 'trap-fuel-exhausted',
        expectedTrap: 'fuel-exhausted',
        params: {
          programBase64: assembleIvm1([{ label: 'inf' }, { op: 'JMP', target: 'inf' }]).toString('base64'),
          maxFuel: 250,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 2:
      return {
        seed,
        category: 'trap-callstack-overflow',
        expectedTrap: 'callstack-overflow',
        params: {
          programBase64: assembleIvm1([
            { label: 'bomb' },
            { op: 'CALL', target: 'bomb', argc: 0 },
            'HALT',
          ]).toString('base64'),
          maxFuel: 5000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 3:
      return {
        seed,
        category: 'trap-stack-underflow',
        expectedTrap: 'stack-bounds',
        params: {
          programBase64: assembleIvm1(['POP', 'HALT']).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 4: {
      // Loop pushing > 256 items onto operand stack
      return {
        seed,
        category: 'trap-stack-overflow',
        expectedTrap: 'stack-bounds',
        params: {
          programBase64: assembleIvm1([
            { label: 'push_loop' },
            { op: 'PUSH_I64', value: 42n },
            { op: 'JMP', target: 'push_loop' },
          ]).toString('base64'),
          maxFuel: 2000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    }
    case 5:
      return {
        seed,
        category: 'trap-oob-memory-neg',
        expectedTrap: 'oob-memory',
        params: {
          programBase64: assembleIvm1([{ op: 'PUSH_I64', value: -1n }, 'LOAD8', 'HALT']).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 6:
      return {
        seed,
        category: 'trap-oob-memory-high64',
        expectedTrap: 'oob-memory',
        params: {
          programBase64: assembleIvm1([{ op: 'PUSH_I64', value: 65530n }, 'LOAD64', 'HALT']).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 7:
      return {
        seed,
        category: 'trap-oob-memory-store64',
        expectedTrap: 'oob-memory',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: 65536n },
            { op: 'PUSH_I64', value: 1n },
            'STORE64',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 8:
      return {
        seed,
        category: 'trap-oob-pc',
        expectedTrap: 'oob-pc',
        params: {
          programBase64: assembleIvm1([{ op: 'JMP', target: 999 }, 'HALT']).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 9:
      return {
        seed,
        category: 'trap-div-by-zero',
        expectedTrap: 'div-by-zero',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: 100n },
            { op: 'PUSH_I64', value: 0n },
            'DIV',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 10:
      return {
        seed,
        category: 'trap-mod-by-zero',
        expectedTrap: 'div-by-zero',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: 100n },
            { op: 'PUSH_I64', value: 0n },
            'MOD',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 11:
      return {
        seed,
        category: 'trap-overflow-add',
        expectedTrap: 'integer-overflow',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MAX },
            { op: 'PUSH_I64', value: 1n },
            'ADD',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 12:
      return {
        seed,
        category: 'wrap-overflow-add',
        expectedTrap: null,
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MAX },
            { op: 'PUSH_I64', value: 1n },
            'ADD',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'wrap-i64',
          memorySliceLen: 16,
        },
      };
    case 13:
      return {
        seed,
        category: 'trap-overflow-sub',
        expectedTrap: 'integer-overflow',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MIN },
            { op: 'PUSH_I64', value: 1n },
            'SUB',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 14:
      return {
        seed,
        category: 'trap-overflow-div-min',
        expectedTrap: 'integer-overflow',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MIN },
            { op: 'PUSH_I64', value: -1n },
            'DIV',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 15:
      return {
        seed,
        category: 'wrap-overflow-div-min',
        expectedTrap: null,
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MIN },
            { op: 'PUSH_I64', value: -1n },
            'DIV',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'wrap-i64',
          memorySliceLen: 16,
        },
      };
    case 16:
      return {
        seed,
        category: 'trap-overflow-neg-min',
        expectedTrap: 'integer-overflow',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MIN },
            'NEG',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 17:
      return {
        seed,
        category: 'wrap-overflow-neg-min',
        expectedTrap: null,
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: I64_MIN },
            'NEG',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'wrap-i64',
          memorySliceLen: 16,
        },
      };
    case 18:
      return {
        seed,
        category: 'trap-invalid-shift-neg',
        expectedTrap: 'invalid-operand',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: 10n },
            { op: 'PUSH_I64', value: -1n },
            'SHL',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 19:
      return {
        seed,
        category: 'trap-invalid-shift-64',
        expectedTrap: 'invalid-operand',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: 10n },
            { op: 'PUSH_I64', value: 64n },
            'USHR',
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 20:
      return {
        seed,
        category: 'trap-invalid-opcode',
        expectedTrap: 'invalid-opcode',
        params: {
          programBase64: assembleIvm1([{ rawBytes: [0xfe] }]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 21: {
      const badMagic = Buffer.from('BAD1\x00\x00\x00\x00\x00', 'binary');
      return {
        seed,
        category: 'trap-corrupt-magic',
        expectedTrap: 'corrupt-bytecode',
        params: {
          programBase64: badMagic.toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    }
    case 22: {
      // Truncated PUSH_I64 immediate (only 3 bytes instead of 8)
      return {
        seed,
        category: 'trap-corrupt-truncated-imm',
        expectedTrap: 'corrupt-bytecode',
        params: {
          programBase64: assembleIvm1([{ rawBytes: [IVM1_OPCODES.PUSH_I64, 0x01, 0x02, 0x03] }]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    }
    case 23:
      return {
        seed,
        category: 'trap-unauthorized-syscall',
        expectedTrap: 'unauthorized-syscall',
        params: {
          programBase64: assembleIvm1([
            { op: 'PUSH_I64', value: 1n },
            { op: 'PUSH_I64', value: 2n },
            { op: 'SYSCALL', id: 99 },
            'HALT',
          ]).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 24:
      return {
        seed,
        category: 'trap-invalid-local-idx',
        expectedTrap: 'invalid-operand',
        params: {
          programBase64: assembleIvm1([{ op: 'LOCAL_GET', index: 64 }, 'HALT']).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    case 25: {
      // Top-level RET halts with value
      return {
        seed,
        category: 'algo-top-level-ret',
        expectedTrap: null,
        params: {
          programBase64: assembleIvm1([{ op: 'PUSH_I64', value: -1234567890123n }, 'RET']).toString('base64'),
          maxFuel: 1000,
          overflowPolicy: 'trap-integer-overflow',
          memorySliceLen: 16,
        },
      };
    }
    default:
      break;
  }

  // Seeds 26..500: Rich algorithmic corpus + seeded differential fuzzing
  const bucket = seed % 9;
  if (bucket === 0) {
    const n = rand() % 21; // 0! .. 20! (20! = 2432902008176640000 fits in signed i64!)
    return {
      seed,
      category: 'algo-iter-factorial',
      expectedTrap: null,
      params: {
        programBase64: buildIterativeFactorial(n).toString('base64'),
        maxFuel: 10000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: 16,
      },
    };
  }
  if (bucket === 1) {
    const n = rand() % 21;
    return {
      seed,
      category: 'algo-rec-factorial',
      expectedTrap: null,
      params: {
        programBase64: buildRecursiveFactorial(n).toString('base64'),
        maxFuel: 10000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: 16,
      },
    };
  }
  if (bucket === 2) {
    const n = rand() % 14; // fib(0)..fib(13) stays fast and within fuel
    return {
      seed,
      category: 'algo-rec-fibonacci',
      expectedTrap: null,
      params: {
        programBase64: buildRecursiveFib(n).toString('base64'),
        maxFuel: 50000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: 16,
      },
    };
  }
  if (bucket === 3) {
    const len = 4 + (rand() % 12);
    const vals = [];
    for (let i = 0; i < len; i += 1) {
      vals.push((rand() % 20001) - 10000);
    }
    const built = buildInsertionSortProgram(vals);
    return {
      seed,
      category: 'algo-insertion-sort',
      expectedTrap: null,
      params: {
        programBase64: built.program.toString('base64'),
        initialMemoryBase64: built.initialMemoryBase64,
        maxFuel: 50000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: built.memorySliceLen,
      },
    };
  }
  if (bucket === 4) {
    const len = 4 + (rand() % 10);
    const vals = [];
    for (let i = 0; i < len; i += 1) {
      vals.push((rand() % 20001) - 10000);
    }
    const built = buildQuicksortProgram(vals);
    return {
      seed,
      category: 'algo-quicksort',
      expectedTrap: null,
      params: {
        programBase64: built.program.toString('base64'),
        initialMemoryBase64: built.initialMemoryBase64,
        maxFuel: 80000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: built.memorySliceLen,
      },
    };
  }
  if (bucket === 5) {
    const limit = 15 + (rand() % 100);
    return {
      seed,
      category: 'algo-sieve-primes',
      expectedTrap: null,
      params: {
        programBase64: buildSieveProgram(limit).toString('base64'),
        maxFuel: 50000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: 64,
      },
    };
  }
  if (bucket === 6) {
    const len = 4 + (rand() % 32);
    const buf = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) buf[i] = rand() & 0xff;
    const built = buildCrc32Program(buf);
    return {
      seed,
      category: 'algo-crc32-bytecode',
      expectedTrap: null,
      expectedExitValue: String(built.expectedCrc32),
      params: {
        programBase64: built.program.toString('base64'),
        initialMemoryBase64: built.initialMemoryBase64,
        maxFuel: 50000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: Math.min(64, len),
      },
    };
  }
  if (bucket === 7) {
    const a = (rand() % 2001) - 1000;
    const b = (rand() % 2001) - 1000;
    return {
      seed,
      category: 'algo-nested-call-syscall',
      expectedTrap: null,
      params: {
        programBase64: buildNestedCallSyscallProgram(seed, a, b).toString('base64'),
        maxFuel: 10000,
        overflowPolicy: 'trap-integer-overflow',
        memorySliceLen: 16,
      },
    };
  }

  return {
    seed,
    category: 'fuzz-random-valid',
    expectedTrap: null,
    params: {
      programBase64: buildRandomValidProgram(seed).toString('base64'),
      maxFuel: 10000,
      overflowPolicy: seed % 2 === 0 ? 'wrap-i64' : 'trap-integer-overflow',
      memorySliceLen: 24,
    },
  };
}

function createVmSyscallContext(seed, frozenGraph) {
  const syscallEvents = [];
  const effects = Object.freeze({
    async vm_syscall({ syscallId, arg1, arg2 }) {
      const id = Number(syscallId);
      const a1 = BigInt(arg1 ?? '0');
      const a2 = BigInt(arg2 ?? '0');
      if (id === 1) {
        syscallEvents.push({ syscallId: 1, arg1: a1.toString(10), arg2: a2.toString(10) });
        return { ok: true, returnValue: String(syscallEvents.length) };
      }
      if (id === 2) {
        syscallEvents.push({ syscallId: 2, arg1: a1.toString(10), arg2: a2.toString(10) });
        const word = toSignedI64(BigInt(seed) * 1000003n + a1 * 31n + a2);
        return { ok: true, returnValue: word.toString(10) };
      }
      return { ok: false, code: 'unauthorized-syscall' };
    },
  });
  return {
    ctx: Object.freeze({ seed, graph: frozenGraph, effects }),
    syscallEvents,
  };
}

function normalizeVmOutcome(rawResult, syscallEvents) {
  if (!rawResult || typeof rawResult !== 'object') {
    return {
      ok: false,
      status: 'error',
      code: 'invalid-response',
      exitValue: null,
      fuelUsed: null,
      memoryPrefixBase64: null,
      syscalls: 0,
      syscallEvents,
    };
  }
  if (rawResult.ok === true && rawResult.status === 'halted') {
    return {
      ok: true,
      status: 'halted',
      code: null,
      exitValue: String(rawResult.exitValue),
      fuelUsed: Number(rawResult.fuelUsed),
      memoryPrefixBase64: String(rawResult.memoryPrefixBase64 ?? ''),
      syscalls: Number(rawResult.syscalls ?? 0),
      syscallEvents,
    };
  }
  return {
    ok: false,
    status: rawResult.status ?? 'trapped',
    code: rawResult.code ?? null,
    exitValue: null,
    fuelUsed: Number(rawResult.fuelUsed ?? 0),
    memoryPrefixBase64: null,
    syscalls: 0,
    syscallEvents,
  };
}

async function resolveVmCandidate(entry) {
  if (typeof entry === 'function') {
    const inst = await entry();
    if (inst && typeof inst.execute === 'function') return inst;
    if (typeof entry.execute === 'function') return entry;
    return inst;
  }
  return entry;
}

/**
 * Runs a single IVM1 program seed against one candidate realization and compares
 * bit-for-bit against the independent IVM1 reference oracle.
 */
export async function runVmScenario({ seed = 1, candidate, graph = null } = {}) {
  const spec = buildVmProgramSeed(seed);
  const frozenGraph = graph
    ? deepFreeze(structuredClone(graph))
    : deepFreeze({ graphHash: sha256('default-islx-vm-graph'), semantic: { domain: 'IslxVM' } });

  // Execute independent reference oracle
  const refEnv = createVmSyscallContext(seed, frozenGraph);
  const refRaw = await executeIvm1Reference(refEnv.ctx, spec.params);
  const refOutcome = normalizeVmOutcome(refRaw, refEnv.syscallEvents);

  // Execute candidate realization (pass both bytecodeBase64 and programBase64 for full ABI compatibility)
  const candEnv = createVmSyscallContext(seed, frozenGraph);
  const violations = [];
  let candRaw = null;
  const invokeParams = {
    ...spec.params,
    bytecodeBase64: spec.params.bytecodeBase64 ?? spec.params.programBase64,
    programBase64: spec.params.programBase64 ?? spec.params.bytecodeBase64,
  };
  try {
    candRaw = await candidate.execute(candEnv.ctx, deepFreeze(invokeParams));
  } catch (err) {
    violations.push('candidate-exception');
    candRaw = { ok: false, status: 'error', code: 'candidate-exception', error: String(err?.message || err) };
  }
  const candOutcome = normalizeVmOutcome(candRaw, candEnv.syscallEvents);

  // Validate against expected trap / expected exitValue (e.g., CRC-32 cross-check)
  if (spec.expectedTrap && (candOutcome.status !== 'trapped' || candOutcome.code !== spec.expectedTrap)) {
    violations.push(`expected-trap:${spec.expectedTrap}`);
  }
  if (spec.expectedExitValue !== undefined && candOutcome.exitValue !== spec.expectedExitValue) {
    violations.push('crc32-exit-value-mismatch');
  }

  // Bit-exact comparison against reference oracle
  if (candOutcome.ok !== refOutcome.ok || candOutcome.status !== refOutcome.status) {
    violations.push('status-mismatch');
  }
  if (candOutcome.code !== refOutcome.code) {
    violations.push('trap-code-mismatch');
  }
  if (candOutcome.exitValue !== refOutcome.exitValue) {
    violations.push('exit-value-mismatch');
  }
  if (candOutcome.fuelUsed !== refOutcome.fuelUsed) {
    violations.push('fuel-used-mismatch');
  }
  if (candOutcome.memoryPrefixBase64 !== refOutcome.memoryPrefixBase64) {
    violations.push('memory-prefix-mismatch');
  }
  if (candOutcome.syscalls !== refOutcome.syscalls) {
    violations.push('syscall-count-mismatch');
  }
  if (canonicalJson(candOutcome.syscallEvents) !== canonicalJson(refOutcome.syscallEvents)) {
    violations.push('syscall-events-mismatch');
  }

  const observableHash = sha256(canonicalJson(candOutcome));

  return {
    seed,
    category: spec.category,
    pass: violations.length === 0,
    violations: [...new Set(violations)].sort(),
    observableOutcome: { ...candOutcome, observableHash },
    referenceOutcome: { ...refOutcome, observableHash: sha256(canonicalJson(refOutcome)) },
  };
}

/**
 * Runs the 500-program IslxVM differential verification suite across one or more
 * realizations (ISLX Kernel, Rust, TypeScript, Python), grading N-way bit-exact
 * differential equivalence on exitValue, status, trap code, fuelUsed, memoryPrefixBase64,
 * and syscalls!
 */
export async function runVmSuite({
  programs = 500,
  seeds = null,
  realizations,
  graph = null,
  replaySampleCount = 5,
} = {}) {
  const startTime = Date.now();
  await initAuthorityBridges();

  const totalPrograms = seeds ?? programs;
  if (!realizations || typeof realizations !== 'object' || Object.keys(realizations).length === 0) {
    throw new Error('runVmSuite requires a non-empty realizations map { [name]: candidateOrFactory }');
  }

  const frozenGraph = graph
    ? deepFreeze(structuredClone(graph))
    : deepFreeze({
        graphHash: sha256('default-islx-vm-graph'),
        semantic: { domain: 'IslxVM', effects: ['vm_syscall'] },
      });
  const graphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? snapshotGraphIntegrity(frozenGraph);

  const names = Object.keys(realizations);
  const resolved = {};
  for (const name of names) {
    resolved[name] = await resolveVmCandidate(realizations[name]);
  }

  const perRealization = {};
  for (const name of names) {
    perRealization[name] = {
      name,
      totalPrograms,
      passed: 0,
      failed: 0,
      passRate: 0,
      violationCounts: {},
      elapsedMs: 0,
    };
  }

  const corpusStats = {
    totalPrograms,
    byCategory: {},
    trapCounts: {},
  };
  const failures = [];
  let observationalEquivalencePassed = true;
  let sampleCapsule = null;

  const replaySampleSeeds = new Set();
  if (totalPrograms > 0 && replaySampleCount > 0) {
    replaySampleSeeds.add(1);
    replaySampleSeeds.add(totalPrograms);
    const step = Math.max(1, Math.floor(totalPrograms / replaySampleCount));
    for (let s = 1; s <= totalPrograms && replaySampleSeeds.size < replaySampleCount; s += step) {
      replaySampleSeeds.add(s);
    }
  }
  const replayCandidates = [];

  for (let seed = 1; seed <= totalPrograms; seed += 1) {
    const outcomesForSeed = {};

    for (const name of names) {
      const t0 = Date.now();
      const res = await runVmScenario({
        seed,
        candidate: resolved[name],
        graph: frozenGraph,
      });
      perRealization[name].elapsedMs += Date.now() - t0;
      outcomesForSeed[name] = res.observableOutcome;

      if (name === names[0]) {
        corpusStats.byCategory[res.category] =
          (corpusStats.byCategory[res.category] ?? 0) + 1;
        if (res.observableOutcome.status === 'trapped' && res.observableOutcome.code) {
          corpusStats.trapCounts[res.observableOutcome.code] =
            (corpusStats.trapCounts[res.observableOutcome.code] ?? 0) + 1;
        }
      }

      if (res.pass) {
        perRealization[name].passed += 1;
      } else {
        perRealization[name].failed += 1;
        for (const v of res.violations) {
          perRealization[name].violationCounts[v] =
            (perRealization[name].violationCounts[v] ?? 0) + 1;
        }
        if (failures.length < 50) {
          failures.push({
            kind: 'vm-invariant-violation',
            seed,
            category: res.category,
            realization: name,
            violations: res.violations,
            actual: res.observableOutcome,
            expected: res.referenceOutcome,
          });
        }
      }

      if (replaySampleSeeds.has(seed)) {
        const capsule = {
          version: 'islx-vm-witness-v1',
          domain: 'IslxVM',
          seed,
          graphHash,
          category: res.category,
          observableHash: res.observableOutcome.observableHash,
          pass: res.pass,
          violations: res.violations,
        };
        if (seed === 1 && !sampleCapsule) {
          sampleCapsule = capsule;
        }
        replayCandidates.push({ name, candidate: resolved[name], capsule });
      }
    }

    // N-way bit-exact differential equivalence check
    if (names.length > 1) {
      const refHash = outcomesForSeed[names[0]]?.observableHash;
      for (let i = 1; i < names.length; i += 1) {
        const otherHash = outcomesForSeed[names[i]]?.observableHash;
        if (otherHash !== refHash) {
          observationalEquivalencePassed = false;
          if (failures.length < 50) {
            failures.push({
              kind: 'vm-differential-mismatch',
              seed,
              reference: names[0],
              realization: names[i],
              expected: outcomesForSeed[names[0]],
              actual: outcomesForSeed[names[i]],
            });
          }
        }
      }
    }
  }

  for (const name of names) {
    perRealization[name].passRate =
      totalPrograms > 0 ? perRealization[name].passed / totalPrograms : 1;
  }

  // Deterministic replay verification
  let replayDeterminismPassed = true;
  for (const item of replayCandidates) {
    const rr = await runVmScenario({
      seed: item.capsule.seed,
      candidate: item.candidate,
      graph: frozenGraph,
    });
    if (
      rr.observableOutcome.observableHash !== item.capsule.observableHash ||
      rr.pass !== item.capsule.pass
    ) {
      replayDeterminismPassed = false;
      if (failures.length < 50) {
        failures.push({
          kind: 'vm-replay-nondeterminism',
          seed: item.capsule.seed,
          realization: item.name,
        });
      }
    }
  }

  const allRealizationsPassed = names.every((n) => perRealization[n].failed === 0);
  const passedAll =
    allRealizationsPassed &&
    observationalEquivalencePassed &&
    replayDeterminismPassed;

  const elapsedMs = Date.now() - startTime;
  const suiteSummary = {
    domain: 'IslxVM',
    graphHash,
    totalPrograms,
    totalSeeds: totalPrograms,
    passedAll,
    observationalEquivalencePassed,
    replayDeterminismPassed,
    perRealization,
    corpusStats,
    failures,
    sampleCapsule,
    elapsedMs,
  };

  const releaseStatus = evaluateReleaseGate({
    graph: frozenGraph,
    suiteReport: suiteSummary,
    hasProductionAuth: false,
  });

  return {
    ...suiteSummary,
    releaseStatus,
  };
}
