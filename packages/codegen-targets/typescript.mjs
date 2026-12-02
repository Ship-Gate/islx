import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as kernelModule from '../kernel/index.mjs';

const LOCAL_TSC_BIN = fileURLToPath(new URL('../../node_modules/.bin/tsc', import.meta.url));
const HOISTED_TSC_BIN = fileURLToPath(new URL('../../../../.bin/tsc', import.meta.url));
function resolveTscBin() {
  if (process.env.TSC_BIN) return process.env.TSC_BIN;
  const cwdTsc = resolve(process.cwd(), 'node_modules', '.bin', 'tsc');
  for (const candidate of [LOCAL_TSC_BIN, HOISTED_TSC_BIN, cwdTsc]) {
    if (existsSync(candidate)) return candidate;
  }
  return 'tsc';
}
export const TSC_BIN = resolveTscBin();

function resolveLinkedProgramIr(programIr, options = {}) {
  if (!programIr || programIr.kind !== 'Program') {
    throw new Error('Expected a valid ProgramIR with kind === "Program"');
  }
  const hasImports = Array.isArray(programIr.imports) && programIr.imports.length > 0;
  if (!hasImports || programIr.linked === true) {
    return { ok: true, programIr, errors: [] };
  }
  const capSource = options?.capabilityIrMap ?? options?.capabilityRegistry ?? null;
  if (typeof kernelModule.linkCapabilities !== 'function') {
    if (!capSource) return { ok: true, programIr, errors: [] };
    throw new Error('packages/kernel/index.mjs does not export linkCapabilities yet');
  }
  const linked = kernelModule.linkCapabilities(programIr, capSource, {
    declaredEffects: options?.declaredEffects ?? null,
  });
  if (!linked || !linked.ok) {
    const errs = (linked?.errors ?? []).map((e) =>
      typeof e === 'string' ? e : `[${e.code ?? 'LINK_ERROR'}] ${e.message ?? JSON.stringify(e)}`
    );
    return { ok: false, programIr: null, errors: errs.length > 0 ? errs : ['Capability linking failed'] };
  }
  return { ok: true, programIr: linked.programIr, errors: [] };
}

const TS_RUNTIME_PRELUDE = `// Generated deterministically by ISLX codegen-targets (TypeScript, strict ES2022)
interface ReadableStdin {
  setEncoding(encoding: "utf8"): void;
  on(event: "data", listener: (chunk: string) => void): void;
  on(event: "end", listener: () => void): void;
  resume(): void;
}

interface NodeWritableStream {
  write(chunk: string): boolean;
}

declare const process: {
  readonly stdin: ReadableStdin;
  readonly stdout: NodeWritableStream;
  readonly stderr: NodeWritableStream;
  exit(code?: number): never;
};

type V = unknown;
type Obj = Record<string, V>;

const I64_MIN: bigint = -9223372036854775808n;
const I64_MAX: bigint = 9223372036854775807n;
const MASK64: bigint = 0xFFFFFFFFFFFFFFFFn;

class ByteBuf {
  data: Uint8Array;
  len: number;

  constructor(cap: number, fillLen: number) {
    this.data = new Uint8Array(cap);
    this.len = fillLen;
  }
}

function _isObj(v: V): v is Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof ByteBuf);
}

function _hasOwn(obj: Obj, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function _truthy(v: V): boolean {
  return Boolean(v);
}

function _v(x: V): V {
  return x;
}

function _toInt(v: V): number {
  if (typeof v === "number") {
    return Number.isFinite(v) ? Math.trunc(v) : 0;
  }
  if (typeof v === "bigint") {
    return Number(v);
  }
  if (typeof v === "boolean") {
    return v ? 1 : 0;
  }
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (trimmed.length === 0) return 0;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? Math.trunc(parsed) : 0;
  }
  return 0;
}

function _toBigInt(v: V): bigint {
  if (typeof v === "bigint") {
    return v;
  }
  if (typeof v === "number") {
    return Number.isFinite(v) ? BigInt(Math.trunc(v)) : 0n;
  }
  if (typeof v === "boolean") {
    return v ? 1n : 0n;
  }
  if (typeof v === "string") {
    let s = v.trim();
    if (s.endsWith("n") && s.length > 1) {
      s = s.slice(0, -1);
    }
    if (s.length === 0) {
      throw new Error("Invalid empty i64 string");
    }
    return BigInt(s);
  }
  throw new Error("Cannot convert value to i64");
}

function _toI64(v: V): bigint {
  return BigInt.asIntN(64, _toBigInt(v));
}

function _toStr(v: V): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return v;
  if (typeof v === "bigint") return v.toString(10);
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return String(v);
}

function _rt_add(a: V, b: V): V {
  if (typeof a === "string" || typeof b === "string") {
    return _toStr(a) + _toStr(b);
  }
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) + _toBigInt(b));
  }
  return _toInt(a) + _toInt(b);
}

function _rt_sub(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) - _toBigInt(b));
  }
  return _toInt(a) - _toInt(b);
}

function _rt_mul(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) * _toBigInt(b));
  }
  return _toInt(a) * _toInt(b);
}

function _rt_div(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    const y = _toBigInt(b);
    if (y === 0n) throw new Error("Division by zero");
    return BigInt.asIntN(64, _toBigInt(a) / y);
  }
  const y = _toInt(b);
  if (y === 0) throw new Error("Division by zero");
  const q = Math.trunc(_toInt(a) / y);
  return q === 0 ? 0 : q;
}

function _rt_mod(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    const y = _toBigInt(b);
    if (y === 0n) throw new Error("Modulo by zero");
    return BigInt.asIntN(64, _toBigInt(a) % y);
  }
  const y = _toInt(b);
  if (y === 0) throw new Error("Modulo by zero");
  const r = _toInt(a) % y;
  return r === 0 ? 0 : r;
}

function _rt_neg(a: V): V {
  if (typeof a === "bigint") {
    return BigInt.asIntN(64, -a);
  }
  const r = -_toInt(a);
  return r === 0 ? 0 : r;
}

function _rt_bnot(a: V): V {
  if (typeof a === "bigint") {
    return BigInt.asIntN(64, ~a);
  }
  return ~_toInt(a);
}

function _rt_band(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) & _toBigInt(b));
  }
  return _toInt(a) & _toInt(b);
}

function _rt_bor(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) | _toBigInt(b));
  }
  return _toInt(a) | _toInt(b);
}

function _rt_bxor(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) ^ _toBigInt(b));
  }
  return _toInt(a) ^ _toInt(b);
}

function _rt_shl(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) << (_toBigInt(b) & 63n));
  }
  return _toInt(a) << _toInt(b);
}

function _rt_shr(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    return BigInt.asIntN(64, _toBigInt(a) >> (_toBigInt(b) & 63n));
  }
  return _toInt(a) >> _toInt(b);
}

function _rt_ushr(a: V, b: V): V {
  if (typeof a === "bigint" || typeof b === "bigint") {
    const sh = _toBigInt(b) & 63n;
    return BigInt.asIntN(64, BigInt.asUintN(64, _toBigInt(a)) >> sh);
  }
  return _toInt(a) >>> _toInt(b);
}

function _rt_eq(a: V, b: V): boolean {
  const na = a === undefined ? null : a;
  const nb = b === undefined ? null : b;
  if (na === nb) return true;
  if (typeof na === "bigint" && typeof nb === "number" && Number.isInteger(nb)) {
    return na === BigInt(nb);
  }
  if (typeof na === "number" && typeof nb === "bigint" && Number.isInteger(na)) {
    return BigInt(na) === nb;
  }
  return false;
}

function _rt_loose_eq(a: V, b: V): boolean {
  if (_rt_eq(a, b)) return true;
  return (a == null) && (b == null);
}

function _rt_lt(a: V, b: V): boolean {
  if (typeof a === "string" && typeof b === "string") return a < b;
  if (typeof a === "bigint" || typeof b === "bigint") return _toBigInt(a) < _toBigInt(b);
  return _toInt(a) < _toInt(b);
}

function _rt_lte(a: V, b: V): boolean {
  if (typeof a === "string" && typeof b === "string") return a <= b;
  if (typeof a === "bigint" || typeof b === "bigint") return _toBigInt(a) <= _toBigInt(b);
  return _toInt(a) <= _toInt(b);
}

function _rt_gt(a: V, b: V): boolean {
  if (typeof a === "string" && typeof b === "string") return a > b;
  if (typeof a === "bigint" || typeof b === "bigint") return _toBigInt(a) > _toBigInt(b);
  return _toInt(a) > _toInt(b);
}

function _rt_gte(a: V, b: V): boolean {
  if (typeof a === "string" && typeof b === "string") return a >= b;
  if (typeof a === "bigint" || typeof b === "bigint") return _toBigInt(a) >= _toBigInt(b);
  return _toInt(a) >= _toInt(b);
}

function _getProp(obj: V, prop: string): V {
  if (obj === null || obj === undefined) {
    throw new TypeError("Cannot read property '" + prop + "' of null");
  }
  if (_isObj(obj)) {
    if (!_hasOwn(obj, prop)) return null;
    const val = obj[prop];
    return val === undefined ? null : val;
  }
  throw new TypeError("Cannot read property '" + prop + "' of non-object");
}

function _setProp(obj: V, prop: string, val: V): void {
  if (!_isObj(obj)) {
    throw new Error("Cannot set property '" + prop + "' on non-object");
  }
  obj[prop] = val;
}

function _getIndex(obj: V, idx: V): V {
  if (Array.isArray(obj)) {
    const i = _toInt(idx);
    return i >= 0 && i < obj.length ? obj[i] : null;
  }
  if (_isObj(obj)) {
    const k = _toStr(idx);
    return _hasOwn(obj, k) ? obj[k] : null;
  }
  if (typeof obj === "string") {
    const i = _toInt(idx);
    return i >= 0 && i < obj.length ? obj[i] : null;
  }
  if (obj instanceof ByteBuf) {
    const i = _toInt(idx);
    return i >= 0 && i < obj.len ? obj.data[i] : null;
  }
  return null;
}

function _setIndex(obj: V, idx: V, val: V): void {
  if (Array.isArray(obj)) {
    const i = _toInt(idx);
    if (i < 0) throw new Error("Array index out of bounds");
    obj[i] = val;
    return;
  }
  if (_isObj(obj)) {
    obj[_toStr(idx)] = val;
    return;
  }
  if (obj instanceof ByteBuf) {
    const i = _toInt(idx);
    if (i < 0 || i >= obj.len) throw new Error("ByteBuf index out of bounds");
    obj.data[i] = _toInt(val) & 0xFF;
    return;
  }
  throw new Error("Cannot index-assign on value");
}

// ---- i64 Intrinsics ----
function _intr_i64(x: V): bigint {
  return _toI64(x);
}

function _intr_i64_str(x: V): string {
  return _toI64(x).toString(10);
}

function _intr_i64_to_num(x: V): number {
  return Number(_toI64(x));
}

function _intr_i64_checked_add(a: V, b: V): Obj {
  const r = _toI64(a) + _toI64(b);
  if (r < I64_MIN || r > I64_MAX) return { ok: false, value: 0n };
  return { ok: true, value: r };
}

function _intr_i64_checked_sub(a: V, b: V): Obj {
  const r = _toI64(a) - _toI64(b);
  if (r < I64_MIN || r > I64_MAX) return { ok: false, value: 0n };
  return { ok: true, value: r };
}

function _intr_i64_checked_mul(a: V, b: V): Obj {
  const r = _toI64(a) * _toI64(b);
  if (r < I64_MIN || r > I64_MAX) return { ok: false, value: 0n };
  return { ok: true, value: r };
}

function _intr_i64_checked_div(a: V, b: V): Obj {
  const x = _toI64(a);
  const y = _toI64(b);
  if (y === 0n || (x === I64_MIN && y === -1n)) return { ok: false, value: 0n };
  return { ok: true, value: x / y };
}

function _intr_i64_checked_mod(a: V, b: V): Obj {
  const x = _toI64(a);
  const y = _toI64(b);
  if (y === 0n || (x === I64_MIN && y === -1n)) return { ok: false, value: 0n };
  return { ok: true, value: x % y };
}

function _intr_i64_parse(x: V): Obj {
  const fail = { ok: false, value: 0n };
  const inRange = (b: bigint) => b >= I64_MIN && b <= I64_MAX;
  if (typeof x === "bigint") return inRange(x) ? { ok: true, value: x } : fail;
  if (typeof x === "number") {
    if (!Number.isInteger(x)) return fail;
    const b = BigInt(x);
    return inRange(b) ? { ok: true, value: b } : fail;
  }
  if (typeof x === "string" && /^[+-]?[0-9]+$/.test(x)) {
    const b = BigInt(x);
    return inRange(b) ? { ok: true, value: b } : fail;
  }
  return fail;
}

function _intr_i64_checked_neg(a: V): Obj {
  const x = _toI64(a);
  if (x === I64_MIN) return { ok: false, value: 0n };
  return { ok: true, value: -x };
}

function _intr_i64_wrap_add(a: V, b: V): bigint {
  return BigInt.asIntN(64, _toI64(a) + _toI64(b));
}

function _intr_i64_wrap_sub(a: V, b: V): bigint {
  return BigInt.asIntN(64, _toI64(a) - _toI64(b));
}

function _intr_i64_wrap_mul(a: V, b: V): bigint {
  return BigInt.asIntN(64, _toI64(a) * _toI64(b));
}

function _intr_i64_wrap_div(a: V, b: V): bigint {
  const x = _toI64(a);
  const y = _toI64(b);
  if (y === 0n) throw new Error("Division by zero");
  if (x === I64_MIN && y === -1n) return I64_MIN;
  return BigInt.asIntN(64, x / y);
}

function _intr_i64_wrap_mod(a: V, b: V): bigint {
  const x = _toI64(a);
  const y = _toI64(b);
  if (y === 0n) throw new Error("Modulo by zero");
  if (x === I64_MIN && y === -1n) return 0n;
  return BigInt.asIntN(64, x % y);
}

function _intr_i64_wrap_neg(a: V): bigint {
  return BigInt.asIntN(64, -_toI64(a));
}

function _intr_i64_and(a: V, b: V): bigint {
  return BigInt.asIntN(64, _toI64(a) & _toI64(b));
}

function _intr_i64_or(a: V, b: V): bigint {
  return BigInt.asIntN(64, _toI64(a) | _toI64(b));
}

function _intr_i64_xor(a: V, b: V): bigint {
  return BigInt.asIntN(64, _toI64(a) ^ _toI64(b));
}

function _intr_i64_shl(a: V, s: V): bigint {
  const sh = _toI64(s) & 63n;
  return BigInt.asIntN(64, (BigInt.asUintN(64, _toI64(a)) << sh) & MASK64);
}

function _intr_i64_shr(a: V, s: V): bigint {
  const sh = _toI64(s) & 63n;
  return BigInt.asIntN(64, _toI64(a) >> sh);
}

function _intr_i64_ushr(a: V, s: V): bigint {
  const sh = _toI64(s) & 63n;
  return BigInt.asIntN(64, BigInt.asUintN(64, _toI64(a)) >> sh);
}

function _intr_i64_eq(a: V, b: V): boolean {
  return _toI64(a) === _toI64(b);
}

function _intr_i64_lt(a: V, b: V): boolean {
  return _toI64(a) < _toI64(b);
}

function _intr_i64_lte(a: V, b: V): boolean {
  return _toI64(a) <= _toI64(b);
}

function _intr_i64_gt(a: V, b: V): boolean {
  return _toI64(a) > _toI64(b);
}

function _intr_i64_gte(a: V, b: V): boolean {
  return _toI64(a) >= _toI64(b);
}

// ---- Base64 (Strict RFC 4648) & CRC-32 IEEE 802.3 ----
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_DECODE: Int8Array = (() => {
  const tbl = new Int8Array(256);
  tbl.fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i += 1) {
    tbl[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return tbl;
})();

const CRC32_TABLE: Uint32Array = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? (0xEDB88320 ^ (c >>> 1)) >>> 0 : c >>> 1;
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function _asByteBuf(b: V): ByteBuf {
  if (b instanceof ByteBuf) return b;
  throw new Error("Expected ByteBuf");
}

function _intr_bytes_new(length: V): ByteBuf {
  const n = _toInt(length);
  if (n < 0) throw new Error("bytes_new negative length");
  return new ByteBuf(n, n);
}

function _intr_bytes_empty(): ByteBuf {
  return new ByteBuf(64, 0);
}

function _intr_bytes_from_b64(input: V): Obj {
  if (typeof input !== "string") {
    return { ok: false, data: new ByteBuf(0, 0) };
  }
  const len = input.length;
  if (len === 0) {
    return { ok: true, data: new ByteBuf(0, 0) };
  }
  if ((len & 3) !== 0) {
    return { ok: false, data: new ByteBuf(0, 0) };
  }
  let pad = 0;
  if (input.charCodeAt(len - 1) === 61) {
    pad += 1;
    if (input.charCodeAt(len - 2) === 61) {
      pad += 1;
    }
  }
  const outLen = (len >>> 2) * 3 - pad;
  const out = new ByteBuf(outLen, outLen);
  let outPos = 0;
  const groups = len >>> 2;
  for (let g = 0; g < groups; g += 1) {
    const idx = g * 4;
    const c0 = input.charCodeAt(idx);
    const c1 = input.charCodeAt(idx + 1);
    const c2 = input.charCodeAt(idx + 2);
    const c3 = input.charCodeAt(idx + 3);
    if (c0 > 255 || c1 > 255 || c2 > 255 || c3 > 255) {
      return { ok: false, data: new ByteBuf(0, 0) };
    }
    const v0 = B64_DECODE[c0];
    const v1 = B64_DECODE[c1];
    if (v0 < 0 || v1 < 0) {
      return { ok: false, data: new ByteBuf(0, 0) };
    }
    const isLast = g === groups - 1;
    if (isLast && pad > 0) {
      if (pad === 2) {
        if (c2 !== 61 || c3 !== 61 || (v1 & 0x0F) !== 0) {
          return { ok: false, data: new ByteBuf(0, 0) };
        }
        out.data[outPos++] = ((v0 << 2) | (v1 >>> 4)) & 0xFF;
      } else {
        const v2 = B64_DECODE[c2];
        if (v2 < 0 || c3 !== 61 || (v2 & 0x03) !== 0) {
          return { ok: false, data: new ByteBuf(0, 0) };
        }
        const n = (v0 << 12) | (v1 << 6) | v2;
        out.data[outPos++] = (n >>> 10) & 0xFF;
        out.data[outPos++] = (n >>> 2) & 0xFF;
      }
    } else {
      const v2 = B64_DECODE[c2];
      const v3 = B64_DECODE[c3];
      if (v2 < 0 || v3 < 0) {
        return { ok: false, data: new ByteBuf(0, 0) };
      }
      const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
      out.data[outPos++] = (n >>> 16) & 0xFF;
      out.data[outPos++] = (n >>> 8) & 0xFF;
      out.data[outPos++] = n & 0xFF;
    }
  }
  return { ok: true, data: out };
}

function _intr_bytes_to_b64(b: V): string {
  const buf = _asByteBuf(b);
  const len = buf.len;
  if (len === 0) return "";
  const chunks: string[] = [];
  let i = 0;
  while (i + 2 < len) {
    const n = (buf.data[i] << 16) | (buf.data[i + 1] << 8) | buf.data[i + 2];
    chunks.push(
      B64_ALPHABET[(n >>> 18) & 63] +
      B64_ALPHABET[(n >>> 12) & 63] +
      B64_ALPHABET[(n >>> 6) & 63] +
      B64_ALPHABET[n & 63]
    );
    i += 3;
  }
  const rem = len - i;
  if (rem === 1) {
    const n = buf.data[i];
    chunks.push(B64_ALPHABET[(n >>> 2) & 63] + B64_ALPHABET[(n & 3) << 4] + "==");
  } else if (rem === 2) {
    const n = (buf.data[i] << 8) | buf.data[i + 1];
    chunks.push(
      B64_ALPHABET[(n >>> 10) & 63] +
      B64_ALPHABET[(n >>> 4) & 63] +
      B64_ALPHABET[(n & 15) << 2] +
      "="
    );
  }
  return chunks.join("");
}

function _intr_bytes_len(b: V): number {
  return _asByteBuf(b).len;
}

function _intr_bytes_get(b: V, idx: V): number {
  const buf = _asByteBuf(b);
  const i = _toInt(idx);
  if (i < 0 || i >= buf.len) throw new Error("bytes_get out of bounds");
  return buf.data[i];
}

function _intr_bytes_set(b: V, idx: V, val: V): null {
  const buf = _asByteBuf(b);
  const i = _toInt(idx);
  if (i < 0 || i >= buf.len) throw new Error("bytes_set out of bounds");
  buf.data[i] = _toInt(val) & 0xFF;
  return null;
}

function _intr_bytes_push(b: V, val: V): null {
  const buf = _asByteBuf(b);
  if (buf.len >= buf.data.length) {
    const nextCap = Math.max(64, buf.data.length * 2);
    const next = new Uint8Array(nextCap);
    next.set(buf.data.subarray(0, buf.len));
    buf.data = next;
  }
  buf.data[buf.len++] = _toInt(val) & 0xFF;
  return null;
}

function _intr_bytes_slice(b: V, start: V, end: V): ByteBuf {
  const buf = _asByteBuf(b);
  const s = Math.max(0, Math.min(buf.len, _toInt(start)));
  const e = Math.max(s, Math.min(buf.len, _toInt(end)));
  const out = new ByteBuf(e - s, e - s);
  out.data.set(buf.data.subarray(s, e));
  return out;
}

function _intr_bytes_concat(a: V, b: V): ByteBuf {
  const ba = _asByteBuf(a);
  const bb = _asByteBuf(b);
  const out = new ByteBuf(ba.len + bb.len, ba.len + bb.len);
  out.data.set(ba.data.subarray(0, ba.len), 0);
  out.data.set(bb.data.subarray(0, bb.len), ba.len);
  return out;
}

function _intr_bytes_ascii(b: V, start: V, end: V): string {
  const buf = _asByteBuf(b);
  const s = Math.max(0, Math.min(buf.len, _toInt(start)));
  const e = Math.max(s, Math.min(buf.len, _toInt(end)));
  let out = "";
  for (let i = s; i < e; i += 1) {
    out += String.fromCharCode(buf.data[i]);
  }
  return out;
}

function _intr_bytes_u16_be(b: V, off: V): number {
  const buf = _asByteBuf(b);
  const o = _toInt(off);
  if (o < 0 || o + 2 > buf.len) throw new Error("bytes_u16_be out of bounds");
  return (buf.data[o] << 8) | buf.data[o + 1];
}

function _intr_bytes_u32_be(b: V, off: V): number {
  const buf = _asByteBuf(b);
  const o = _toInt(off);
  if (o < 0 || o + 4 > buf.len) throw new Error("bytes_u32_be out of bounds");
  return ((buf.data[o] << 24) | (buf.data[o + 1] << 16) | (buf.data[o + 2] << 8) | buf.data[o + 3]) >>> 0;
}

function _intr_bytes_write_u32_be(b: V, off: V, val: V): null {
  const buf = _asByteBuf(b);
  const o = _toInt(off);
  if (o < 0 || o + 4 > buf.len) throw new Error("bytes_write_u32_be out of bounds");
  const u = typeof val === "bigint" ? Number(BigInt.asUintN(32, val)) : (_toInt(val) >>> 0);
  buf.data[o] = (u >>> 24) & 0xFF;
  buf.data[o + 1] = (u >>> 16) & 0xFF;
  buf.data[o + 2] = (u >>> 8) & 0xFF;
  buf.data[o + 3] = u & 0xFF;
  return null;
}

function _intr_bytes_i64_be(b: V, off: V): bigint {
  const buf = _asByteBuf(b);
  const o = _toInt(off);
  if (o < 0 || o + 8 > buf.len) throw new Error("bytes_i64_be out of bounds");
  let u = 0n;
  for (let i = 0; i < 8; i += 1) {
    u = (u << 8n) | BigInt(buf.data[o + i]);
  }
  return BigInt.asIntN(64, u);
}

function _intr_bytes_i64_le(b: V, off: V): bigint {
  const buf = _asByteBuf(b);
  const o = _toInt(off);
  if (o < 0 || o + 8 > buf.len) throw new Error("bytes_i64_le out of bounds");
  let u = 0n;
  for (let i = 7; i >= 0; i -= 1) {
    u = (u << 8n) | BigInt(buf.data[o + i]);
  }
  return BigInt.asIntN(64, u);
}

function _intr_bytes_write_i64_le(b: V, off: V, val: V): null {
  const buf = _asByteBuf(b);
  const o = _toInt(off);
  if (o < 0 || o + 8 > buf.len) throw new Error("bytes_write_i64_le out of bounds");
  let u = BigInt.asUintN(64, _toI64(val));
  for (let i = 0; i < 8; i += 1) {
    buf.data[o + i] = Number(u & 0xFFn);
    u >>= 8n;
  }
  return null;
}

function _intr_crc32_ieee(b: V): number {
  const buf = _asByteBuf(b);
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < buf.len; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf.data[i]) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

// ---- Value / Collection Intrinsics ----
function _intr_len(v: V): number {
  if (Array.isArray(v)) return v.length;
  if (typeof v === "string") return v.length;
  if (v instanceof ByteBuf) return v.len;
  if (_isObj(v)) return Object.keys(v).length;
  throw new TypeError("len: unsupported value of type " + typeof v);
}

function _intr_push(arr: V, item: V): number {
  if (!Array.isArray(arr)) throw new Error("push requires an array");
  return arr.push(item);
}

function _intr_pop(arr: V): V {
  if (!Array.isArray(arr)) throw new TypeError("pop requires an array");
  return arr.length > 0 ? arr.pop() : null;
}

function _intr_has_key(obj: V, key: V): boolean {
  if (!_isObj(obj)) return false;
  return _hasOwn(obj, _toStr(key));
}

function _intr_keys(obj: V): string[] {
  if (!_isObj(obj)) return [];
  return Object.keys(obj).sort();
}

function _intr_delete_key(obj: V, key: V): null {
  if (_isObj(obj)) {
    delete obj[_toStr(key)];
  }
  return null;
}

function _intr_clone(v: V): V {
  if (v === null || v === undefined || typeof v !== "object") return v;
  if (v instanceof ByteBuf) {
    const out = new ByteBuf(v.len, v.len);
    out.data.set(v.data.subarray(0, v.len));
    return out;
  }
  if (Array.isArray(v)) {
    const out: V[] = [];
    for (let i = 0; i < v.length; i += 1) {
      out.push(_intr_clone(v[i]));
    }
    return out;
  }
  const src = v as Obj;
  const out: Obj = {};
  for (const k of Object.keys(src)) {
    out[k] = _intr_clone(src[k]);
  }
  return out;
}

function _intr_is_int(v: V): boolean {
  return (typeof v === "number" && Number.isInteger(v)) || typeof v === "bigint";
}

function _intr_is_str(v: V): boolean {
  return typeof v === "string";
}

function _intr_is_obj(v: V): boolean {
  return _isObj(v);
}

function _intr_to_int(v: V): number {
  return _toInt(v);
}

function _intr_str_len(v: V): number {
  return _toStr(v).length;
}

function _toJsonSafe(v: V): V {
  if (v === undefined) return null;
  if (v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string") {
    return v;
  }
  if (typeof v === "bigint") {
    const n = Number(v);
    return Number.isSafeInteger(n) ? n : v.toString(10);
  }
  if (v instanceof ByteBuf) {
    return _intr_bytes_to_b64(v);
  }
  if (Array.isArray(v)) {
    return v.map((item) => _toJsonSafe(item));
  }
  if (_isObj(v)) {
    const out: Obj = {};
    for (const k of Object.keys(v)) {
      if (v[k] !== undefined) {
        out[k] = _toJsonSafe(v[k]);
      }
    }
    return out;
  }
  return null;
}
`;

const INTRINSIC_FN_MAP = new Map([
  ['i64', '_intr_i64'],
  ['i64_str', '_intr_i64_str'],
  ['i64_to_num', '_intr_i64_to_num'],
  ['i64_checked_add', '_intr_i64_checked_add'],
  ['i64_checked_sub', '_intr_i64_checked_sub'],
  ['i64_checked_mul', '_intr_i64_checked_mul'],
  ['i64_checked_div', '_intr_i64_checked_div'],
  ['i64_checked_mod', '_intr_i64_checked_mod'],
  ['i64_checked_neg', '_intr_i64_checked_neg'],
  ['i64_parse', '_intr_i64_parse'],
  ['i64_wrap_add', '_intr_i64_wrap_add'],
  ['i64_wrap_sub', '_intr_i64_wrap_sub'],
  ['i64_wrap_mul', '_intr_i64_wrap_mul'],
  ['i64_wrap_div', '_intr_i64_wrap_div'],
  ['i64_wrap_mod', '_intr_i64_wrap_mod'],
  ['i64_wrap_neg', '_intr_i64_wrap_neg'],
  ['i64_and', '_intr_i64_and'],
  ['i64_or', '_intr_i64_or'],
  ['i64_xor', '_intr_i64_xor'],
  ['i64_shl', '_intr_i64_shl'],
  ['i64_shr', '_intr_i64_shr'],
  ['i64_ushr', '_intr_i64_ushr'],
  ['i64_eq', '_intr_i64_eq'],
  ['i64_lt', '_intr_i64_lt'],
  ['i64_lte', '_intr_i64_lte'],
  ['i64_gt', '_intr_i64_gt'],
  ['i64_gte', '_intr_i64_gte'],
  ['bytes_new', '_intr_bytes_new'],
  ['bytes_empty', '_intr_bytes_empty'],
  ['bytes_from_b64', '_intr_bytes_from_b64'],
  ['bytes_to_b64', '_intr_bytes_to_b64'],
  ['bytes_len', '_intr_bytes_len'],
  ['bytes_get', '_intr_bytes_get'],
  ['bytes_set', '_intr_bytes_set'],
  ['bytes_push', '_intr_bytes_push'],
  ['bytes_slice', '_intr_bytes_slice'],
  ['bytes_concat', '_intr_bytes_concat'],
  ['bytes_ascii', '_intr_bytes_ascii'],
  ['bytes_u16_be', '_intr_bytes_u16_be'],
  ['bytes_u32_be', '_intr_bytes_u32_be'],
  ['bytes_write_u32_be', '_intr_bytes_write_u32_be'],
  ['bytes_i64_be', '_intr_bytes_i64_be'],
  ['bytes_i64_le', '_intr_bytes_i64_le'],
  ['bytes_write_i64_le', '_intr_bytes_write_i64_le'],
  ['crc32_ieee', '_intr_crc32_ieee'],
  ['len', '_intr_len'],
  ['push', '_intr_push'],
  ['pop', '_intr_pop'],
  ['has_key', '_intr_has_key'],
  ['keys', '_intr_keys'],
  ['delete_key', '_intr_delete_key'],
  ['clone', '_intr_clone'],
  ['is_int', '_intr_is_int'],
  ['is_str', '_intr_is_str'],
  ['is_obj', '_intr_is_obj'],
  ['to_int', '_intr_to_int'],
  ['str_len', '_intr_str_len'],
]);

const WASM_INTRINSIC_MAP = new Map([
  ['wasm_load8_u', 'this._wasm_load8_u'],
  ['wasm_store8', 'this._wasm_store8'],
  ['wasm_load64', 'this._wasm_load64'],
  ['wasm_store64', 'this._wasm_store64'],
]);

function sanitizeIdent(raw) {
  return String(raw).replace(/[^A-Za-z0-9_]/g, '_');
}

function formatBigIntLiteral(val) {
  let s = typeof val === 'bigint' ? val.toString(10) : String(val).trim();
  if (s.endsWith('n') && s.length > 1) s = s.slice(0, -1);
  return `${BigInt(s).toString(10)}n`;
}

class TsEmitter {
  constructor(programIr) {
    this.programIr = programIr;
    this.stateNames = new Set((programIr.stateDecls ?? []).map((s) => s.name));
    this.fnMap = new Map((programIr.functions ?? []).map((f) => [f.name, f]));
    this.scopes = [];
    this.varCounter = 0;
  }

  pushScope() {
    this.scopes.push(new Map());
  }

  popScope() {
    this.scopes.pop();
  }

  declareVar(name) {
    const id = ++this.varCounter;
    const mangled = `v_${sanitizeIdent(name)}_${id}`;
    this.scopes[this.scopes.length - 1].set(name, mangled);
    return mangled;
  }

  resolveVar(name) {
    for (let i = this.scopes.length - 1; i >= 0; i -= 1) {
      if (this.scopes[i].has(name)) {
        return this.scopes[i].get(name);
      }
    }
    if (this.stateNames.has(name)) {
      return `this._st_${sanitizeIdent(name)}`;
    }
    throw new Error(`Unresolved identifier '${name}' in ProgramIR`);
  }

  emitExpr(expr) {
    if (!expr || typeof expr !== 'object') {
      return 'null';
    }
    switch (expr.kind) {
      case 'Literal': {
        switch (expr.literalType) {
          case 'bigint':
            return formatBigIntLiteral(expr.value);
          case 'int':
            return String(Math.trunc(Number(expr.value)));
          case 'string':
            return JSON.stringify(String(expr.value));
          case 'bool':
            return expr.value ? 'true' : 'false';
          case 'null':
            return 'null';
          default:
            return JSON.stringify(expr.value ?? null);
        }
      }
      case 'Identifier':
        return this.resolveVar(expr.name);
      case 'UnaryExpr': {
        const arg = this.emitExpr(expr.argument);
        if (expr.op === '-') return `_rt_neg(${arg})`;
        if (expr.op === '!') return `(!_truthy(${arg}))`;
        if (expr.op === '~') return `_rt_bnot(${arg})`;
        throw new Error(`Unsupported unary op: ${expr.op}`);
      }
      case 'BinaryExpr': {
        const left = this.emitExpr(expr.left);
        const right = this.emitExpr(expr.right);
        switch (expr.op) {
          case '+': return `_rt_add(${left}, ${right})`;
          case '-': return `_rt_sub(${left}, ${right})`;
          case '*': return `_rt_mul(${left}, ${right})`;
          case '/': return `_rt_div(${left}, ${right})`;
          case '%': return `_rt_mod(${left}, ${right})`;
          case '===': return `_rt_eq(${left}, ${right})`;
          case '!==': return `(!_rt_eq(${left}, ${right}))`;
          case '==': return `_rt_loose_eq(${left}, ${right})`;
          case '!=': return `(!_rt_loose_eq(${left}, ${right}))`;
          case '<': return `_rt_lt(${left}, ${right})`;
          case '<=': return `_rt_lte(${left}, ${right})`;
          case '>': return `_rt_gt(${left}, ${right})`;
          case '>=': return `_rt_gte(${left}, ${right})`;
          case '&': return `_rt_band(${left}, ${right})`;
          case '|': return `_rt_bor(${left}, ${right})`;
          case '^': return `_rt_bxor(${left}, ${right})`;
          case '<<': return `_rt_shl(${left}, ${right})`;
          case '>>': return `_rt_shr(${left}, ${right})`;
          case '>>>': return `_rt_ushr(${left}, ${right})`;
          case '&&': return `(_v(${left}) && (${right}))`;
          case '||': return `(_v(${left}) || (${right}))`;
          case '??': return `(_v(${left}) ?? (${right}))`;
          default:
            throw new Error(`Unsupported binary op: ${expr.op}`);
        }
      }
      case 'ConditionalExpr': {
        const test = this.emitExpr(expr.test);
        const cons = this.emitExpr(expr.consequent);
        const alt = this.emitExpr(expr.alternate);
        return `(_truthy(${test}) ? (${cons}) : (${alt}))`;
      }
      case 'CallExpr': {
        const args = (expr.args ?? []).map((a) => this.emitExpr(a));
        if (WASM_INTRINSIC_MAP.has(expr.callee)) {
          return `${WASM_INTRINSIC_MAP.get(expr.callee)}(${args.join(', ')})`;
        }
        if (INTRINSIC_FN_MAP.has(expr.callee)) {
          return `${INTRINSIC_FN_MAP.get(expr.callee)}(${args.join(', ')})`;
        }
        if (this.fnMap.has(expr.callee)) {
          const fnArgs = ['_callId', ...args].join(', ');
          return `(await this._fn_${sanitizeIdent(expr.callee)}(${fnArgs}))`;
        }
        throw new Error(`Unknown callee '${expr.callee}' in ProgramIR`);
      }
      case 'PerformExpr': {
        const argCode = expr.args ? this.emitExpr(expr.args) : '{}';
        return `(await this._perform(_callId, ${JSON.stringify(expr.effect)}, ${argCode}))`;
      }
      case 'ObjectExpr': {
        const props = (expr.properties ?? []).map(
          (p) => `${JSON.stringify(p.key)}: (${this.emitExpr(p.value)})`
        );
        return `({ ${props.join(', ')} } as Obj)`;
      }
      case 'ArrayExpr': {
        const elems = (expr.elements ?? []).map((e) => this.emitExpr(e));
        return `([${elems.join(', ')}] as V[])`;
      }
      case 'MemberExpr':
        return `_getProp(${this.emitExpr(expr.object)}, ${JSON.stringify(expr.property)})`;
      case 'IndexExpr':
        return `_getIndex(${this.emitExpr(expr.object)}, ${this.emitExpr(expr.index)})`;
      default:
        throw new Error(`Unsupported Expr kind: ${expr.kind}`);
    }
  }

  emitStmtList(stmts, indent) {
    const lines = [];
    for (const stmt of stmts ?? []) {
      lines.push(this.emitStmt(stmt, indent));
    }
    return lines.join('\n');
  }

  emitStmt(stmt, indent) {
    const pad = ' '.repeat(indent);
    switch (stmt.kind) {
      case 'LetStmt': {
        const initCode = this.emitExpr(stmt.init);
        const mangled = this.declareVar(stmt.name);
        return `${pad}let ${mangled}: V = ${initCode};`;
      }
      case 'AssignStmt': {
        const valCode = this.emitExpr(stmt.value);
        const target = stmt.target;
        if (target.kind === 'Identifier') {
          return `${pad}${this.resolveVar(target.name)} = ${valCode};`;
        }
        if (target.kind === 'MemberExpr') {
          return `${pad}_setProp(${this.emitExpr(target.object)}, ${JSON.stringify(target.property)}, ${valCode});`;
        }
        if (target.kind === 'IndexExpr') {
          return `${pad}_setIndex(${this.emitExpr(target.object)}, ${this.emitExpr(target.index)}, ${valCode});`;
        }
        throw new Error(`Unsupported AssignStmt target kind: ${target?.kind}`);
      }
      case 'IfStmt': {
        const testCode = this.emitExpr(stmt.test);
        this.pushScope();
        const consBody = this.emitStmtList(stmt.consequent, indent + 2);
        this.popScope();
        let out = `${pad}if (_truthy(${testCode})) {\n${consBody}\n${pad}}`;
        if (stmt.alternate) {
          this.pushScope();
          const altList = Array.isArray(stmt.alternate) ? stmt.alternate : [stmt.alternate];
          const altBody = this.emitStmtList(altList, indent + 2);
          this.popScope();
          out += ` else {\n${altBody}\n${pad}}`;
        }
        return out;
      }
      case 'WhileStmt': {
        const testCode = this.emitExpr(stmt.test);
        this.pushScope();
        const bodyCode = this.emitStmtList(stmt.body, indent + 2);
        this.popScope();
        return `${pad}while (_truthy(${testCode})) {\n${bodyCode}\n${pad}}`;
      }
      case 'ReturnStmt': {
        const argCode = stmt.argument ? this.emitExpr(stmt.argument) : 'null';
        return `${pad}return ${argCode};`;
      }
      case 'ExprStmt':
        return `${pad}${this.emitExpr(stmt.expression)};`;
      case 'BreakStmt':
        return `${pad}break;`;
      case 'ContinueStmt':
        return `${pad}continue;`;
      default:
        throw new Error(`Unsupported Stmt kind: ${stmt.kind}`);
    }
  }

  emitProgram() {
    const domainName = String(this.programIr.domain || 'Unknown');
    const stateDecls = this.programIr.stateDecls ?? [];
    const functions = this.programIr.functions ?? [];
    const exportedFns = functions.filter((f) => f.exported);
    const hasCustomReset = exportedFns.some((f) => f.name === 'reset');

    const classLines = [];
    classLines.push('class IslxApp {');
    classLines.push('  private _nextEffectId: number = 0;');
    classLines.push('  private _pendingEffects: Map<string, (val: V) => void> = new Map();');
    classLines.push('  private _wasmMem: Uint8Array = new Uint8Array(65536);');

    for (const st of stateDecls) {
      classLines.push(`  private _st_${sanitizeIdent(st.name)}: V = null;`);
    }

    classLines.push('');
    classLines.push('  constructor() {');
    classLines.push('    this._resetState();');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  _resetState(): void {');
    classLines.push('    this._wasmMem.fill(0);');
    this.scopes = [];
    for (const st of stateDecls) {
      const initExpr = st.init ? this.emitExpr(st.init) : 'null';
      classLines.push(`    this._st_${sanitizeIdent(st.name)} = ${initExpr};`);
    }
    classLines.push('  }');
    classLines.push('');
    classLines.push('  private _wasm_load8_u(addr: V): number {');
    classLines.push('    const a = _toInt(addr);');
    classLines.push('    if (a < 0 || a + 1 > 65536) throw new RangeError("wasm_load8_u out of bounds");');
    classLines.push('    return this._wasmMem[a];');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  private _wasm_store8(addr: V, val: V): number {');
    classLines.push('    const a = _toInt(addr);');
    classLines.push('    if (a < 0 || a + 1 > 65536) throw new RangeError("wasm_store8 out of bounds");');
    classLines.push('    this._wasmMem[a] = _toInt(val) & 0xFF;');
    classLines.push('    return 0;');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  private _wasm_load64(addr: V): bigint {');
    classLines.push('    const a = _toInt(addr);');
    classLines.push('    if (a < 0 || a + 8 > 65536) throw new RangeError("wasm_load64 out of bounds");');
    classLines.push('    let u = 0n;');
    classLines.push('    for (let i = 7; i >= 0; i -= 1) {');
    classLines.push('      u = (u << 8n) | BigInt(this._wasmMem[a + i]);');
    classLines.push('    }');
    classLines.push('    return BigInt.asIntN(64, u);');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  private _wasm_store64(addr: V, val: V): number {');
    classLines.push('    const a = _toInt(addr);');
    classLines.push('    if (a < 0 || a + 8 > 65536) throw new RangeError("wasm_store64 out of bounds");');
    classLines.push('    let u = BigInt.asUintN(64, _toI64(val));');
    classLines.push('    for (let i = 0; i < 8; i += 1) {');
    classLines.push('      this._wasmMem[a + i] = Number(u & 0xFFn);');
    classLines.push('      u >>= 8n;');
    classLines.push('    }');
    classLines.push('    return 0;');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  resolveEffect(callId: number, effectId: number, result: V): void {');
    classLines.push('    const key = String(callId) + ":" + String(effectId);');
    classLines.push('    const resolver = this._pendingEffects.get(key);');
    classLines.push('    if (resolver) {');
    classLines.push('      this._pendingEffects.delete(key);');
    classLines.push('      resolver(result);');
    classLines.push('    }');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  private _perform(callId: number, effect: string, args: V): Promise<V> {');
    classLines.push('    this._nextEffectId += 1;');
    classLines.push('    const effectId = this._nextEffectId;');
    classLines.push('    const key = String(callId) + ":" + String(effectId);');
    classLines.push('    return new Promise<V>((resolve) => {');
    classLines.push('      this._pendingEffects.set(key, resolve);');
    classLines.push('      const frame = { type: "effect", callId, effectId, effect, args: _toJsonSafe(args) };');
    classLines.push('      process.stdout.write(JSON.stringify(frame) + "\\n");');
    classLines.push('    });');
    classLines.push('  }');

    for (const fn of functions) {
      this.scopes = [];
      this.varCounter = 0;
      this.pushScope();
      const paramDecls = ['_callId: number'];
      for (const p of fn.params ?? []) {
        const mangled = this.declareVar(p);
        paramDecls.push(`${mangled}: V`);
      }
      const bodyCode = this.emitStmtList(fn.body, 4);
      this.popScope();

      classLines.push('');
      classLines.push(`  async _fn_${sanitizeIdent(fn.name)}(${paramDecls.join(', ')}): Promise<V> {`);
      if (bodyCode.length > 0) {
        classLines.push(bodyCode);
      }
      classLines.push('    return null;');
      classLines.push('  }');
    }

    classLines.push('');
    classLines.push('  private _unpackArgs(params: V, paramNames: string[]): V[] {');
    classLines.push('    if (paramNames.length === 0) return [];');
    classLines.push('    if (paramNames.length === 1) {');
    classLines.push('      const p0 = paramNames[0];');
    classLines.push('      if (p0 !== "params" && _isObj(params) && _hasOwn(params, p0)) {');
    classLines.push('        return [params[p0]];');
    classLines.push('      }');
    classLines.push('      return [params];');
    classLines.push('    }');
    classLines.push('    if (Array.isArray(params)) {');
    classLines.push('      return paramNames.map((_, i) => (i < params.length ? params[i] : null));');
    classLines.push('    }');
    classLines.push('    if (_isObj(params)) {');
    classLines.push('      return paramNames.map((name) => (_hasOwn(params, name) ? params[name] : null));');
    classLines.push('    }');
    classLines.push('    return paramNames.map((_, i) => (i === 0 ? params : null));');
    classLines.push('  }');
    classLines.push('');
    classLines.push('  async _dispatchCall(callId: number, method: string, params: V): Promise<V> {');
    classLines.push('    if (method === "ping") {');
    classLines.push(`      return { ok: true, protocol: "islx-stdio/v1", domain: ${JSON.stringify(domainName)}, language: "typescript" };`);
    classLines.push('    }');
    classLines.push('    if (method === "reset") {');
    classLines.push('      this._resetState();');
    if (hasCustomReset) {
      const resetFn = exportedFns.find((f) => f.name === 'reset');
      const resetParams = resetFn?.params ?? [];
      if (resetParams.length === 0) {
        classLines.push('      return await this._fn_reset(callId);');
      } else {
        classLines.push(`      const args = this._unpackArgs(params, ${JSON.stringify(resetParams)});`);
        const callExprs = resetParams.map((_, i) => `args[${i}]`);
        classLines.push(`      return await this._fn_reset(callId, ${callExprs.join(', ')});`);
      }
    } else {
      classLines.push('      return { ok: true };');
    }
    classLines.push('    }');
    for (const fn of exportedFns) {
      if (fn.name === 'reset') continue;
      const fnParams = fn.params ?? [];
      classLines.push(`    if (method === ${JSON.stringify(fn.name)}) {`);
      if (fnParams.length === 0) {
        classLines.push(`      return await this._fn_${sanitizeIdent(fn.name)}(callId);`);
      } else {
        classLines.push(`      const args = this._unpackArgs(params, ${JSON.stringify(fnParams)});`);
        const callExprs = fnParams.map((_, i) => `args[${i}]`);
        classLines.push(`      return await this._fn_${sanitizeIdent(fn.name)}(callId, ${callExprs.join(', ')});`);
      }
      classLines.push('    }');
    }
    classLines.push('    return { ok: false, status: "rejected", code: "unknown-method", method };');
    classLines.push('  }');
    classLines.push('}');
    classLines.push('');
    classLines.push('function main(): void {');
    classLines.push('  const app = new IslxApp();');
    classLines.push('  let buffer = "";');
    classLines.push('  process.stdin.setEncoding("utf8");');
    classLines.push('  const handleCall = async (callId: number, method: string, params: V): Promise<void> => {');
    classLines.push('    try {');
    classLines.push('      const res = await app._dispatchCall(callId, method, params);');
    classLines.push('      process.stdout.write(JSON.stringify({ type: "result", callId, result: _toJsonSafe(res) }) + "\\n");');
    classLines.push('    } catch (err: unknown) {');
    classLines.push('      const msg = err instanceof Error ? err.message : String(err);');
    classLines.push('      process.stdout.write(JSON.stringify({ type: "error", callId, error: msg }) + "\\n");');
    classLines.push('    }');
    classLines.push('  };');
    classLines.push('  const processLine = (line: string): void => {');
    classLines.push('    let msg: Obj;');
    classLines.push('    try {');
    classLines.push('      const parsed: V = JSON.parse(line);');
    classLines.push('      if (!_isObj(parsed)) return;');
    classLines.push('      msg = parsed;');
    classLines.push('    } catch {');
    classLines.push('      return;');
    classLines.push('    }');
    classLines.push('    if (msg.type === "effect_result") {');
    classLines.push('      app.resolveEffect(_toInt(msg.callId), _toInt(msg.effectId), _hasOwn(msg, "result") ? msg.result : null);');
    classLines.push('      return;');
    classLines.push('    }');
    classLines.push('    if (msg.type === "call") {');
    classLines.push('      const callId = _toInt(msg.callId);');
    classLines.push('      const method = typeof msg.method === "string" ? msg.method : "";');
    classLines.push('      const params: V = _hasOwn(msg, "params") && msg.params !== null && msg.params !== undefined ? msg.params : {};');
    classLines.push('      void handleCall(callId, method, params);');
    classLines.push('    }');
    classLines.push('  };');
    classLines.push('  process.stdin.on("data", (chunk: string): void => {');
    classLines.push('    buffer += chunk;');
    classLines.push('    let idx = buffer.indexOf("\\n");');
    classLines.push('    while (idx !== -1) {');
    classLines.push('      const line = buffer.slice(0, idx).trim();');
    classLines.push('      buffer = buffer.slice(idx + 1);');
    classLines.push('      if (line.length > 0) processLine(line);');
    classLines.push('      idx = buffer.indexOf("\\n");');
    classLines.push('    }');
    classLines.push('  });');
    classLines.push('  process.stdin.on("end", (): void => {');
    classLines.push('    const rem = buffer.trim();');
    classLines.push('    if (rem.length > 0) processLine(rem);');
    classLines.push('  });');
    classLines.push('  process.stdin.resume();');
    classLines.push('}');
    classLines.push('');
    classLines.push('main();');

    return `${TS_RUNTIME_PRELUDE}\n${classLines.join('\n')}\n`;
  }
}

export function emitTypeScriptSource(programIr, options = {}) {
  const resolved = resolveLinkedProgramIr(programIr, options);
  if (!resolved.ok) {
    throw new Error(resolved.errors.join('\n'));
  }
  const emitter = new TsEmitter(resolved.programIr);
  const tsSource = emitter.emitProgram();
  return { ok: true, tsSource };
}

export function compileIrToTypeScript(
  programIr,
  { outDir, fileStem = 'islx_app_ts', capabilityRegistry = null, capabilityIrMap = null, declaredEffects = null } = {}
) {
  if (!outDir) {
    throw new Error('compileIrToTypeScript requires { outDir }');
  }
  const startMs = Date.now();
  const absOutDir = resolve(outDir);
  mkdirSync(absOutDir, { recursive: true });

  const tsPath = join(absOutDir, `${fileStem}.ts`);
  const jsOutPath = join(absOutDir, `${fileStem}.js`);
  const mjsPath = join(absOutDir, `${fileStem}.mjs`);
  const tsconfigPath = join(absOutDir, `tsconfig.${fileStem}.json`);

  let tsSource;
  try {
    ({ tsSource } = emitTypeScriptSource(programIr, {
      capabilityRegistry,
      capabilityIrMap,
      declaredEffects,
    }));
  } catch (err) {
    return {
      ok: false,
      tsPath,
      mjsPath,
      compileMs: Date.now() - startMs,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  const sourceHash = createHash('sha256').update(tsSource).digest('hex');
  const hashMarkerPath = join(absOutDir, `.${fileStem}.sha256`);

  if (
    existsSync(tsPath) &&
    existsSync(mjsPath) &&
    existsSync(hashMarkerPath) &&
    readFileSync(hashMarkerPath, 'utf8').trim() === sourceHash
  ) {
    return {
      ok: true,
      tsPath,
      mjsPath,
      compileMs: Date.now() - startMs,
      errors: [],
    };
  }

  writeFileSync(tsPath, tsSource, 'utf8');
  const tsconfig = {
    compilerOptions: {
      target: 'ES2022',
      lib: ['ES2022'],
      module: 'ES2022',
      strict: true,
      noImplicitAny: true,
      strictNullChecks: true,
      noImplicitReturns: true,
      noFallthroughCasesInSwitch: true,
      types: [],
      outDir: '.',
      skipLibCheck: false,
    },
    files: [`${fileStem}.ts`],
  };
  writeFileSync(tsconfigPath, `${JSON.stringify(tsconfig, null, 2)}\n`, 'utf8');

  try {
    execFileSync(resolveTscBin(), ['-p', tsconfigPath], {
      cwd: absOutDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (!existsSync(jsOutPath)) {
      return {
        ok: false,
        tsPath,
        mjsPath,
        compileMs: Date.now() - startMs,
        errors: [`tsc succeeded but expected output missing: ${jsOutPath}`],
      };
    }
    renameSync(jsOutPath, mjsPath);
    writeFileSync(hashMarkerPath, `${sourceHash}\n`, 'utf8');
    return {
      ok: true,
      tsPath,
      mjsPath,
      compileMs: Date.now() - startMs,
      errors: [],
    };
  } catch (err) {
    const stdout = err && typeof err === 'object' && 'stdout' in err ? String(err.stdout || '') : '';
    const stderr = err && typeof err === 'object' && 'stderr' in err ? String(err.stderr || '') : '';
    const detail = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n') || (err instanceof Error ? err.message : String(err));
    return {
      ok: false,
      tsPath,
      mjsPath,
      compileMs: Date.now() - startMs,
      errors: detail.split('\n').filter(Boolean),
    };
  }
}
