#!/usr/bin/env node
/**
 * Standalone Vendor-Neutral Reference Verifier for `islx.portable-proof.v1`
 * (`packages/repair-loop/verify-portable-proof.mjs`).
 *
 * ZERO proprietary compiler imports (`packages/core`, `packages/kernel`, etc. are NOT imported).
 * Uses ONLY Node.js built-ins (`node:crypto`, `node:child_process`, `node:fs`, `WebAssembly`)
 * plus standard open-source SMT solvers (`z3` and `cvc5`) to independently verify:
 *   1. Deterministic canonical JSON SHA-256 payload integrity
 *   2. Asymmetric Ed25519 signature + optional pinned SPKI trust-root fingerprint
 *   3. Embedded SMT-LIB 2.6 obligation hashes & live independent Z3 + cvc5 re-verification
 *   4. Embedded W3C WebAssembly 1.0 `.wasm` SHA-256 & `WebAssembly.validate`
 */

import { spawn } from 'node:child_process';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PORTABLE_PROOF_SCHEMA = 'islx.portable-proof.v1';
const PORTABLE_PROOF_SIGN_DOMAIN = 'IslxPortableProof.v1\0';

function canonicalJsonStandalone(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStandalone(item === undefined ? null : item)).join(',')}]`;
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStandalone(value[k])}`).join(',')}}`;
}

function sha256Hex(bufOrStr) {
  return createHash('sha256')
    .update(Buffer.isBuffer(bufOrStr) || bufOrStr instanceof Uint8Array ? Buffer.from(bufOrStr) : Buffer.from(String(bufOrStr), 'utf8'))
    .digest('hex');
}

function computeSpkiFingerprint(publicKeyPem) {
  const keyObj = createPublicKey(publicKeyPem);
  const der = keyObj.export({ type: 'spki', format: 'der' });
  return sha256Hex(der);
}

function resolveBinary(candidates) {
  for (const c of candidates) {
    if (c && existsSync(c)) return c;
  }
  return candidates[0];
}

function runSmt2Standalone(bin, args, smt2Text, timeoutMs = 5000) {
  return new Promise((res) => {
    let stdout = '';
    let stderr = '';
    const proc = spawn(bin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const timer = setTimeout(() => {
      proc.kill('SIGKILL');
      res({ ok: false, status: 'timeout', error: `Timed out after ${timeoutMs}ms` });
    }, timeoutMs);

    proc.stdout.setEncoding('utf8');
    proc.stderr.setEncoding('utf8');
    proc.stdout.on('data', (d) => { stdout += d; });
    proc.stderr.on('data', (d) => { stderr += d; });
    proc.on('error', (err) => {
      clearTimeout(timer);
      res({ ok: false, status: 'missing', error: err.message });
    });
    proc.on('close', () => {
      clearTimeout(timer);
      const firstToken = stdout
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l === 'unsat' || l === 'sat' || l === 'unknown');
      res({
        ok: Boolean(firstToken),
        status: firstToken || 'error',
        error: firstToken ? null : (stderr.trim() || stdout.trim() || 'No solver status'),
      });
    });

    proc.stdin.write(smt2Text);
    proc.stdin.end();
  });
}

/**
 * Independently verifies a portable proof certificate without trusting or importing ISLX internals.
 */
export async function verifyPortableProofBundle(
  bundleOrPath,
  {
    trustedFingerprints = [],
    requirePinnedTrustRoot = false,
    recheckSolvers = true,
    z3Bin = resolveBinary([process.env.Z3_BIN, '/opt/homebrew/bin/z3', '/usr/bin/z3', 'z3']),
    cvc5Bin = resolveBinary([process.env.CVC5_BIN, resolve(homedir(), '.local/bin/cvc5'), '/opt/homebrew/bin/cvc5', '/usr/bin/cvc5', 'cvc5']),
    timeoutMs = 5000,
  } = {},
) {
  const bundle =
    typeof bundleOrPath === 'string'
      ? JSON.parse(readFileSync(resolve(bundleOrPath), 'utf8'))
      : bundleOrPath;

  const reasons = [];
  if (!bundle || bundle.schema !== PORTABLE_PROOF_SCHEMA || !bundle.payload || !bundle.attestation) {
    return {
      valid: false,
      reasons: [`Invalid or unsupported portable proof schema (expected ${PORTABLE_PROOF_SCHEMA})`],
    };
  }

  const { payload, attestation } = bundle;
  const computedPayloadSha = sha256Hex(canonicalJsonStandalone(payload));
  if (computedPayloadSha !== attestation.payloadSha256) {
    reasons.push(
      `PAYLOAD_DIGEST_MISMATCH: expected ${attestation.payloadSha256}, computed ${computedPayloadSha}`,
    );
  }

  let computedFingerprint = null;
  let signatureValid = false;
  try {
    computedFingerprint = computeSpkiFingerprint(attestation.publicKeyPem);
    if (attestation.publicKeyFingerprint && computedFingerprint !== attestation.publicKeyFingerprint) {
      reasons.push('SIGNER_FINGERPRINT_MISMATCH: attestation publicKeyFingerprint does not match SPKI key');
    }
    const sigInput = Buffer.from(`${PORTABLE_PROOF_SIGN_DOMAIN}${computedPayloadSha}`, 'utf8');
    signatureValid = cryptoVerify(
      null,
      sigInput,
      createPublicKey(attestation.publicKeyPem),
      Buffer.from(String(attestation.signatureBase64 || ''), 'base64'),
    );
    if (!signatureValid) {
      reasons.push('INVALID_ED25519_SIGNATURE: cryptographic signature verification failed');
    }
  } catch (err) {
    reasons.push(`INVALID_PUBLIC_KEY_OR_SIGNATURE: ${err?.message || err}`);
  }

  const isPinned =
    Array.isArray(trustedFingerprints) &&
    trustedFingerprints.length > 0 &&
    Boolean(computedFingerprint) &&
    trustedFingerprints.map((f) => f.toLowerCase()).includes(computedFingerprint.toLowerCase());

  if (requirePinnedTrustRoot && !isPinned) {
    reasons.push(
      `UNTRUSTED_SIGNER_FINGERPRINT: signer "${computedFingerprint}" is not in pinned trustedFingerprints`,
    );
  }

  // Verify embedded Wasm binary digest and W3C validity if present
  let wasmVerified = null;
  if (payload.wasmBase64 || payload.wasmSha256) {
    if (!payload.wasmBase64 || !payload.wasmSha256) {
      reasons.push('INCOMPLETE_WASM_ATTESTATION: both wasmBase64 and wasmSha256 are required when Wasm is attested');
      wasmVerified = false;
    } else {
      const wasmBytes = Buffer.from(payload.wasmBase64, 'base64');
      const actualWasmSha = sha256Hex(wasmBytes);
      const validWasm = WebAssembly.validate(wasmBytes);
      wasmVerified = actualWasmSha === payload.wasmSha256 && validWasm;
      if (actualWasmSha !== payload.wasmSha256) {
        reasons.push(`WASM_HASH_MISMATCH: expected ${payload.wasmSha256}, computed ${actualWasmSha}`);
      }
      if (!validWasm) {
        reasons.push('WASM_VALIDATE_FAILED: embedded binary failed WebAssembly.validate');
      }
    }
  }

  // Verify every embedded SMT-LIB 2.6 obligation hash & independently re-solve with Z3 + cvc5
  const obligations = Array.isArray(payload.obligations) ? payload.obligations : [];
  if (obligations.length === 0) {
    reasons.push('EMPTY_OBLIGATIONS: portable proof contains zero SMT-LIB 2.6 obligations');
  }

  const obligationChecks = [];
  for (const ob of obligations) {
    const actualSmtSha = sha256Hex(ob.smt2 || '');
    if (actualSmtSha !== ob.smt2Sha256) {
      reasons.push(`SMT2_TAMPERED [${ob.id}]: expected ${ob.smt2Sha256}, computed ${actualSmtSha}`);
      obligationChecks.push({ id: ob.id, passed: false, reason: 'smt2 hash mismatch' });
      continue;
    }

    if (recheckSolvers) {
      const expectedStatus = ob.expectedSolverStatus || (ob.expectSat ? 'sat' : 'unsat');
      const [z3Res, cvc5Res] = await Promise.all([
        runSmt2Standalone(z3Bin, ['-in', '-smt2'], ob.smt2, timeoutMs),
        runSmt2Standalone(cvc5Bin, ['--lang', 'smt2', '--incremental'], ob.smt2, timeoutMs),
      ]);
      const z3Ok = z3Res.status === expectedStatus;
      const cvc5Ok = cvc5Res.status === expectedStatus;
      if (!z3Ok || !cvc5Ok) {
        reasons.push(
          `SOLVER_RECHECK_FAILED [${ob.id}]: expected ${expectedStatus}, got z3=${z3Res.status}, cvc5=${cvc5Res.status}`,
        );
      }
      obligationChecks.push({
        id: ob.id,
        expectedStatus,
        z3Status: z3Res.status,
        cvc5Status: cvc5Res.status,
        passed: z3Ok && cvc5Ok,
      });
    } else {
      obligationChecks.push({ id: ob.id, passed: true, recheckedSolvers: false });
    }
  }

  return {
    valid: reasons.length === 0,
    domain: payload.domain,
    version: payload.version,
    graphHash: payload.graphHash,
    irHash: payload.irHash,
    verificationClass: payload.verificationClass,
    implementationProven: Boolean(payload.implementationProven),
    signatureValid,
    signerFingerprint: computedFingerprint,
    isPinned,
    wasmVerified,
    obligationsChecked: obligationChecks.length,
    obligationsPassed: obligationChecks.filter((o) => o.passed).length,
    proofBoundaries: payload.proofBoundaries,
    obligationChecks,
    reasons,
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const fileArg = process.argv[2];
  if (!fileArg) {
    console.error('Usage: node packages/repair-loop/verify-portable-proof.mjs <proof-bundle.json> [--fingerprint <hex>]');
    process.exit(1);
  }
  const fpIdx = process.argv.indexOf('--fingerprint');
  const fps = fpIdx !== -1 && process.argv[fpIdx + 1] ? [process.argv[fpIdx + 1]] : [];
  const res = await verifyPortableProofBundle(fileArg, {
    trustedFingerprints: fps,
    requirePinnedTrustRoot: fps.length > 0,
  });
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.valid ? 0 : 1);
}
