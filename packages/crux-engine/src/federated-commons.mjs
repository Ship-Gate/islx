/**
 * Federated Zero-Trust Proof-Carrying Capability Commons ("Post-npm")
 * (`packages/crux-engine/src/federated-commons.mjs`).
 *
 * Solves the two root failures of traditional package registries (`npm` / `PyPI`) and raw AI codegen:
 *   1. **Mathematical Supply-Chain Immunity (`ZERO_AMBIENT_AUTHORITY_PROVEN`):**
 *      Parses raw W3C WebAssembly 1.0 binary sections + `WebAssembly.Module.imports()` to prove
 *      the capability binary contains **0 host imports** (incapable of reading `process.env`,
 *      opening sockets, touching the filesystem, or spawning processes).
 *   2. **Zero-Trust Independent Dual-SMT Re-Verification:**
 *      Consumers never trust the publisher's signature alone; `importAndVerifyCapabilityPackage`
 *      re-verifies Ed25519 signatures, checks revocations, AND independently re-proves all
 *      safety & pinned-law obligations locally in `Z3` + `cvc5` before instantiating `.wasm`
 *      or emitting `0`-token TypeScript / Python / Rust wrappers.
 */

import { emitRustSource } from '../../codegen-rust/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../../codegen-targets/index.mjs';
import { compileExecutableIslx } from '../../kernel/index.mjs';
import { emitIslxFromCandidate, parseCandidateFunction } from './candidate-compiler.mjs';
import {
  generateCruxSignerKeyPair,
  sha256Hex,
  signCruxPayload,
  verifyCruxSignature,
  verifyImplementationAgainstCruxLock,
} from './law-crystallizer.mjs';

export const CRUX_COMMONS_PKG_SCHEMA = 'islx.crux-commons-pkg/v1';

/**
 * Decodes an unsigned LEB128 integer at `offset` in `bytes`.
 */
function readUleb128(bytes, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.length) {
    const byte = bytes[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: pos };
    }
    shift += 7;
    if (shift > 35) throw new Error('Invalid LEB128 u32 in Wasm header');
  }
  throw new Error('Truncated LEB128 in Wasm binary');
}

/**
 * Binary W3C WebAssembly 1.0 Zero-Authority Inspector:
 *   1. Validates 8-byte `\0asm` v1 header,
 *   2. Walks every binary section header and rejects Section ID `2` (`Import Section`) if non-empty,
 *   3. Cross-checks `WebAssembly.Module.imports(compiledModule)` === `0`.
 */
export function verifyWasmZeroAmbientAuthority(wasmBytes) {
  const buf = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  if (
    buf.length < 8 ||
    buf[0] !== 0x00 ||
    buf[1] !== 0x61 ||
    buf[2] !== 0x73 ||
    buf[3] !== 0x6d ||
    buf[4] !== 0x01 ||
    buf[5] !== 0x00 ||
    buf[6] !== 0x00 ||
    buf[7] !== 0x00
  ) {
    return { ok: false, code: 'INVALID_WASM_MAGIC_OR_VERSION', imports: [] };
  }

  let offset = 8;
  let importSectionCount = 0;
  while (offset < buf.length) {
    const secId = buf[offset++];
    const { value: secLen, nextOffset } = readUleb128(buf, offset);
    if (nextOffset + secLen > buf.length) {
      return { ok: false, code: 'TRUNCATED_WASM_SECTION', imports: [] };
    }
    if (secId === 2 && secLen > 0) {
      const { value: numImports } = readUleb128(buf, nextOffset);
      importSectionCount += numImports;
    }
    offset = nextOffset + secLen;
  }

  if (!WebAssembly.validate(buf)) {
    return { ok: false, code: 'WASM_VALIDATION_FAILED', imports: [] };
  }

  const mod = new WebAssembly.Module(buf);
  const declaredImports = WebAssembly.Module.imports(mod);
  if (importSectionCount > 0 || declaredImports.length > 0) {
    return {
      ok: false,
      code: 'AMBIENT_WASM_IMPORT_FORBIDDEN',
      imports: declaredImports,
    };
  }

  const declaredExports = WebAssembly.Module.exports(mod);
  return {
    ok: true,
    code: 'ZERO_AMBIENT_AUTHORITY_PROVEN',
    imports: [],
    exports: declaredExports,
  };
}

/**
 * Packages a crystallized Crux Lock + zero-import Wasm binary into a federated `.cruxpkg` envelope.
 */
export function publishProofCarryingPackage({
  packageId,
  lockBundle,
  wasmBytes,
  publisherId = 'verified-publisher',
  publisherKeyPair = null,
} = {}) {
  if (!packageId || typeof packageId !== 'string') {
    throw new Error('packageId is required (e.g. "@commons/thirty-day-refund")');
  }
  if (!lockBundle?.payload || !lockBundle?.signature) {
    throw new Error('Valid Ed25519-signed lockBundle is required.');
  }

  const wasmCheck = verifyWasmZeroAmbientAuthority(wasmBytes);
  if (!wasmCheck.ok) {
    throw new Error(
      `SUPPLY_CHAIN_GATE_REFUSED (${wasmCheck.code}): Federated capability packages must have 0 host imports.`,
    );
  }

  const wasmBuf = Buffer.from(wasmBytes);
  const wasmSha = sha256Hex(wasmBuf);
  if (
    lockBundle.payload.artifacts?.wasmSha256 &&
    lockBundle.payload.artifacts.wasmSha256 !== wasmSha
  ) {
    throw new Error('WASM_LOCK_DIGEST_MISMATCH: wasmBytes does not match lockBundle.payload.artifacts.wasmSha256');
  }

  const pubKeys = publisherKeyPair || generateCruxSignerKeyPair();
  const pkgPayload = {
    schema: CRUX_COMMONS_PKG_SCHEMA,
    packageId,
    version: lockBundle.payload.requirementVersion || '1.0.0',
    publisherId,
    publishedAtIso: new Date().toISOString(),
    zeroAuthorityAttestation: {
      wasmHostImports: 0,
      exportedSymbols: wasmCheck.exports.map((e) => `${e.kind}:${e.name}`),
      wasmSha256: wasmSha,
    },
    wasmBase64: wasmBuf.toString('base64'),
    lockBundle,
  };

  return {
    payload: pkgPayload,
    publisherSignature: signCruxPayload(pkgPayload, pubKeys),
  };
}

/**
 * Zero-Trust Consumer Import & Independent Local Re-Verifier:
 *   1. Verifies outer publisher Ed25519 signature + inner human-authority Crux Lock signature,
 *   2. Checks signed revocation list (`CRUX_LOCK_REVOKED`),
 *   3. Verifies binary `.wasm` SHA-256 digest AND `0` host imports (`AMBIENT_WASM_IMPORT_FORBIDDEN`),
 *   4. Re-runs local Dual-SMT (`Z3` + `cvc5`) over the embedded canonical implementation,
 *   5. Instantiates the sandboxed 0-import Wasm module, cross-checks all pinned laws, and emits
 *      `0`-token local TypeScript, Python 3, and Rust source modules!
 */
export async function importAndVerifyCapabilityPackage(
  pkgEnvelope,
  { revocations = [], trustedPublisherFingerprints = null, emitLocalTargets = true } = {},
) {
  if (!pkgEnvelope?.payload || !pkgEnvelope?.publisherSignature) {
    return { ok: false, verdict: 'MALFORMED_CAPABILITY_PACKAGE' };
  }

  const outerSig = verifyCruxSignature(pkgEnvelope.payload, pkgEnvelope.publisherSignature);
  if (!outerSig.valid) {
    return { ok: false, verdict: 'TAMPERED_PACKAGE_SIGNATURE', reason: outerSig.reason };
  }

  if (
    Array.isArray(trustedPublisherFingerprints) &&
    !trustedPublisherFingerprints.includes(pkgEnvelope.publisherSignature.keyFingerprint)
  ) {
    return { ok: false, verdict: 'UNTRUSTED_PUBLISHER_KEY' };
  }

  const { lockBundle, wasmBase64, zeroAuthorityAttestation } = pkgEnvelope.payload;
  const wasmBytes = Buffer.from(wasmBase64, 'base64');
  if (sha256Hex(wasmBytes) !== zeroAuthorityAttestation?.wasmSha256) {
    return { ok: false, verdict: 'TAMPERED_WASM_BINARY_DIGEST' };
  }

  // 1. Supply-chain gate: strictly enforce 0 Wasm host imports!
  const authCheck = verifyWasmZeroAmbientAuthority(wasmBytes);
  if (!authCheck.ok) {
    return {
      ok: false,
      verdict: authCheck.code,
      forbiddenImports: authCheck.imports,
    };
  }

  // 2. Independent local Dual-SMT (`Z3` + `cvc5`) + revocation verification of lockBundle
  const canonicalCode = lockBundle.payload.crystallizedWinner.canonicalCode;
  const lockCheck = await verifyImplementationAgainstCruxLock(lockBundle, canonicalCode, {
    revocations,
  });
  if (!lockCheck.ok) {
    return {
      ok: false,
      verdict: lockCheck.verdict,
      reason: lockCheck.reason || null,
    };
  }

  // 3. Instantiate Wasm with an explicitly frozen empty imports object `{}` (zero host capabilities!)
  const { instance } = await WebAssembly.instantiate(wasmBytes, Object.freeze({}));
  const exportFnName = lockBundle.payload.exportFnName;
  const wasmFn = instance.exports[exportFnName];
  if (typeof wasmFn !== 'function') {
    return { ok: false, verdict: 'MISSING_DECLARED_WASM_EXPORT' };
  }

  // Verify every pinned law directly against the imported binary!
  const params = lockBundle.payload.params;
  for (const law of lockBundle.payload.pinnedLaws || []) {
    const args = params.map((p) => BigInt(law.inputs[p]));
    const actual = Number(wasmFn(...args));
    if (actual !== law.expectedOutput) {
      return {
        ok: false,
        verdict: 'WASM_BEHAVIOR_MISMATCH_AGAINST_LOCK',
        lawId: law.lawId,
      };
    }
  }

  // 4. Deterministic 0-token local language lowering (TS / Python / Rust) for polyglot repos!
  let loweredSources = null;
  if (emitLocalTargets) {
    const parsedFn = parseCandidateFunction(canonicalCode);
    const islxSource = emitIslxFromCandidate({
      domainName: lockBundle.payload.domainName,
      behaviorName: lockBundle.payload.behaviorName,
      exportFnName,
      parsedFn,
      safetySpec: lockBundle.payload.safetySpec,
      pinnedLaws: lockBundle.payload.pinnedLaws,
    });
    const ir = compileExecutableIslx(islxSource);
    if (ir.ok) {
      loweredSources = {
        islxSource,
        tsSource: emitTypeScriptSource(ir.programIr).tsSource,
        pySource: emitPythonSource(ir.programIr).pySource,
        rustSource: emitRustSource(ir.programIr).rustSource,
      };
    }
  }

  return {
    ok: true,
    verdict: 'ZERO_TRUST_IMPORT_VERIFIED_DUAL_SMT',
    packageId: pkgEnvelope.payload.packageId,
    version: pkgEnvelope.payload.version,
    zeroAuthorityProven: true,
    wasmHostImports: 0,
    executeWasm: (...numericArgs) => {
      const bigArgs = numericArgs.map((n) => BigInt(Math.trunc(Number(n))));
      return Number(wasmFn(...bigArgs));
    },
    loweredSources,
  };
}
