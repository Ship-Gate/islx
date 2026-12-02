// Zero-Dependency Binary WebAssembly (.wasm) Compiler Backend for ISLX ProgramIR.
// Emits W3C WebAssembly 1.0 binary modules, validates with `WebAssembly.validate`,
// instantiates via `WebAssembly.instantiate`, and optionally writes `.wasm` to disk.

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { encodeS32, encodeS64, encodeSection, encodeString, encodeU32, encodeVec } from './leb128.mjs';
import { emitWasmModule } from './wasm-emitter.mjs';

export {
  encodeU32,
  encodeS32,
  encodeS64,
  encodeString,
  encodeVec,
  encodeSection,
  emitWasmModule,
};

/**
 * Compiles a canonical `ProgramIR` directly into valid WebAssembly `.wasm` bytecode,
 * validates it via `WebAssembly.validate(wasmBytes)`, instantiates it via
 * `WebAssembly.instantiate(wasmBytes)`, and optionally writes the `.wasm` binary to `outFile`.
 *
 * @param {object} programIr
 * @param {{ outFile?: string | null }} [options]
 * @returns {Promise<{ ok: boolean, wasmBytes: Uint8Array | null, valid: boolean, exports: object | null, memory: WebAssembly.Memory | null, compileMs: number, outFile: string | null, errors: Array<object> }>}
 */
export async function compileIrToWasm(programIr, { outFile = null } = {}) {
  const t0 = performance.now();

  const emitted = emitWasmModule(programIr);
  if (!emitted.ok || !emitted.wasmBytes) {
    const compileMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmBytes: null,
      valid: false,
      exports: null,
      memory: null,
      compileMs,
      outFile: null,
      errors: emitted.errors || [{ code: 'WASM_EMIT_FAILED', message: 'Failed to emit Wasm module' }],
    };
  }

  const wasmBytes = emitted.wasmBytes;
  let valid = false;
  try {
    valid = WebAssembly.validate(wasmBytes);
  } catch (err) {
    const compileMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmBytes,
      valid: false,
      exports: null,
      memory: null,
      compileMs,
      outFile: null,
      errors: [{ code: 'WASM_VALIDATE_ERROR', message: String(err?.message || err) }],
    };
  }

  if (!valid) {
    const compileMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmBytes,
      valid: false,
      exports: null,
      memory: null,
      compileMs,
      outFile: null,
      errors: [{ code: 'WASM_INVALID_MODULE', message: 'WebAssembly.validate(wasmBytes) returned false' }],
    };
  }

  let resolvedOutFile = null;
  if (outFile) {
    resolvedOutFile = resolve(outFile);
    mkdirSync(dirname(resolvedOutFile), { recursive: true });
    writeFileSync(resolvedOutFile, wasmBytes);
  }

  try {
    const { instance } = await WebAssembly.instantiate(wasmBytes, {});
    const exports = instance.exports;
    const memory = exports.memory instanceof WebAssembly.Memory ? exports.memory : null;
    const compileMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: true,
      wasmBytes,
      valid: true,
      exports,
      memory,
      compileMs,
      outFile: resolvedOutFile,
      errors: [],
    };
  } catch (err) {
    const compileMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmBytes,
      valid: true,
      exports: null,
      memory: null,
      compileMs,
      outFile: resolvedOutFile,
      errors: [{ code: 'WASM_INSTANTIATE_ERROR', message: String(err?.message || err) }],
    };
  }
}
