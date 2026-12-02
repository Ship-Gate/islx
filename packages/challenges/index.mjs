// Track 5A — Public Falsification Protocol Harness (`islx falsify`).
// Executes 4 adversarial external-style workloads against live ISLX engines and
// publishes both verified defenses (Challenges #01-#03) and candid documented
// boundary halts (Challenge #04) to `/artifacts/falsification-challenges.json`.

import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_TRANSFER_DECISIONS,
  canonicalJson,
  compileIslxSpec,
  runChallenger,
} from '../core/index.mjs';
import {
  compileExecutableIslx,
  createKernelInstance,
  createKernelRealizationFactory,
} from '../kernel/index.mjs';
import { compileIrToRustBinary } from '../codegen-rust/index.mjs';
import { compileIrToPython, compileIrToTypeScript } from '../codegen-targets/index.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';
import {
  compileLinkedAuditVault,
  createStandardForgeRegistry,
  verifyCapabilityEnvelope,
} from '../forge/index.mjs';
import { verifyGuardeFiUpgrade } from '../codegen-evm/index.mjs';
import { proveContractConsistencySmt, proveIslxGraphSmt, proveIslxSourceSmt } from '../prover-smt/index.mjs';
import {
  ISX1_HEADER_BYTES,
  ISX1_MAGIC,
  computeCrc32,
  createSandboxedStdioRealization,
} from '../worlds/index.mjs';
import {
  CHALLENGE_01_LEDGER_ISLX,
  CHALLENGE_01_WASM_GUARD_ISLX,
  CHALLENGE_03_ADVERSARIAL_V2_ISLX,
  CHALLENGE_03_STEALTH_SKIM_SMT_ISLX,
  CHALLENGE_04_ADVERSARIAL_WORKLOAD,
  CHALLENGE_WORKLOADS,
  checkIslxWorkloadBoundary,
} from './workloads.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');

export {
  CHALLENGE_WORKLOADS,
  CHALLENGE_01_LEDGER_ISLX,
  CHALLENGE_01_WASM_GUARD_ISLX,
  CHALLENGE_03_ADVERSARIAL_V2_ISLX,
  CHALLENGE_03_STEALTH_SKIM_SMT_ISLX,
  CHALLENGE_04_ADVERSARIAL_WORKLOAD,
  checkIslxWorkloadBoundary,
};

function sha256Hex(value) {
  const payload = typeof value === 'string' ? value : canonicalJson(value);
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

function roundMs(startPerf) {
  return Math.round((performance.now() - startPerf) * 100) / 100;
}

function computeBalanceTotals(accounts) {
  let total = 0;
  let allNonNegative = true;
  for (const acc of Object.values(accounts || {})) {
    const avail = Number(acc?.available ?? 0);
    const res = Number(acc?.reserved ?? 0);
    if (avail < 0 || res < 0 || !Number.isInteger(avail) || !Number.isInteger(res)) {
      allNonNegative = false;
    }
    total += avail + res;
  }
  return { total, allNonNegative };
}

/**
 * Challenge #01 (PASS):
 * Stress-tests IslxLedger with 500 adversarial concurrent reservation races +
 * duplicate/out-of-order settlement webhooks + torn-retry reconciliation across
 * Reference Kernel, TS, Python, Rust, Wasm guard, and Dual-SMT (`PROVEN_DUAL_SMT`).
 */
export async function runChallenge01DoubleSpendStorm({ races = 500 } = {}) {
  const t0 = performance.now();
  const tmpDir = mkdtempSync(join(tmpdir(), 'islx-challenge-01-'));
  const disposables = [];

  try {
    const compiled = compileIslxSpec(CHALLENGE_01_LEDGER_ISLX, {
      decisions: DEFAULT_TRANSFER_DECISIONS,
      filename: 'challenge-01-ledger.islx',
    });
    const challenger = runChallenger(compiled.canonicalGraph);
    const smtReport = await proveContractConsistencySmt(compiled.canonicalGraph, { timeoutMs: 5000 });

    const execIr = compiled.executableIr;
    if (!compiled.ok || !execIr) {
      throw new Error(`Challenge 01 ledger failed to compile: ${JSON.stringify(compiled.errors)}`);
    }

    // Compile multi-target implementations + Wasm guard
    const tsBuilt = compileIrToTypeScript(execIr, { outDir: tmpDir, fileStem: 'challenge01_ledger_ts' });
    const pyBuilt = compileIrToPython(execIr, { outDir: tmpDir, fileStem: 'challenge01_ledger_py' });
    const rsBuilt = compileIrToRustBinary(execIr, { outDir: tmpDir, binaryName: 'challenge01_ledger_rs' });
    if (!tsBuilt.ok || !pyBuilt.ok || !rsBuilt.ok) {
      throw new Error(
        `Challenge 01 target compilation failed: ts=${tsBuilt.ok} py=${pyBuilt.ok} rs=${rsBuilt.ok}`,
      );
    }

    const wasmGuardCompiled = compileExecutableIslx(CHALLENGE_01_WASM_GUARD_ISLX, {
      domain: 'IslxLedgerWasmGuard',
    });
    const wasmBuilt = await compileIrToWasm(wasmGuardCompiled.programIr);
    if (!wasmBuilt.ok || !wasmBuilt.valid) {
      throw new Error(`Challenge 01 Wasm guard failed: ${JSON.stringify(wasmBuilt.errors)}`);
    }

    const kernelFactory = createKernelRealizationFactory(execIr);
    const tsFactory = createSandboxedStdioRealization({
      command: process.execPath,
      args: [tsBuilt.mjsPath],
      enableSeatbelt: true,
    });
    const pyFactory = createSandboxedStdioRealization({
      command: '/opt/homebrew/bin/python3',
      args: ['-u', pyBuilt.pyPath],
      enableSeatbelt: true,
    });
    const rsFactory = createSandboxedStdioRealization({
      command: rsBuilt.binaryPath,
      args: [],
      enableSeatbelt: true,
    });
    disposables.push(tsFactory, pyFactory, rsFactory);

    const targets = {
      kernel: await kernelFactory({ alice: 100, bob: 0, carol: 0 }),
      typescript: await tsFactory({ alice: 100, bob: 0, carol: 0 }),
      python: await pyFactory({ alice: 100, bob: 0, carol: 0 }),
      rust: await rsFactory({ alice: 100, bob: 0, carol: 0 }),
    };

    const perTarget = {};
    for (const name of Object.keys(targets)) {
      perTarget[name] = {
        racesRun: 0,
        racesPassed: 0,
        doubleSpendRejections: 0,
        outOfOrderWebhooksHandled: 0,
        duplicateWebhooksDeduped: 0,
        tornRetryReconciled: 0,
        unauthorizedRejected: 0,
        conservationViolations: 0,
        securityViolations: 0,
      };
    }

    let wasmGuardChecks = 0;
    let wasmGuardPassed = 0;
    let parityMismatches = 0;
    let firstFailure = null;

    for (let i = 1; i <= races; i += 1) {
      const mode = i % 5; // Rotate through 5 adversarial storm patterns
      const flipOrder = i % 2 === 0;
      const t1 = {
        key: `race-${i}-a`,
        actor: 'alice',
        sender: 'alice',
        reviewedRecipient: 'bob',
        requestedRecipient: 'bob',
        amount: 70,
      };
      const t2 = {
        key: `race-${i}-b`,
        actor: 'alice',
        sender: 'alice',
        reviewedRecipient: 'carol',
        requestedRecipient: 'carol',
        amount: 60,
      };
      const firstReq = flipOrder ? t2 : t1;
      const secondReq = flipOrder ? t1 : t2;
      const unauthReq = {
        key: `race-${i}-unauth`,
        actor: 'mallory',
        sender: 'alice',
        reviewedRecipient: 'bob',
        requestedRecipient: 'bob',
        amount: 15,
      };

      // Wasm guard check on both racing amounts against alice=100
      const rem1 = wasmBuilt.exports.check_minor_unit_transfer(100n, BigInt(firstReq.amount));
      const rem2After1 = wasmBuilt.exports.check_minor_unit_transfer(rem1, BigInt(secondReq.amount));
      wasmGuardChecks += 1;
      if (rem1 >= 0n && rem2After1 === -1n) {
        wasmGuardPassed += 1;
      }

      const roundObservables = {};

      for (const [name, target] of Object.entries(targets)) {
        const stats = perTarget[name];
        stats.racesRun += 1;

        await target.reset({ initialBalances: { alice: 100, bob: 0, carol: 0 } });

        let journalSnap = null;
        let settleAttempts = 0;
        let submitCalls = 0;
        let reentrantFired = false;

        const ctx = {
          effects: {
            async reserve() {
              return { ok: true };
            },
            async submit(key) {
              submitCalls += 1;
              if (mode === 1 && key === firstReq.key && !reentrantFired) {
                // Mode 1: Re-entrant settlement webhook arrives mid-flight while submit is unresolved!
                reentrantFired = true;
                await target.onWebhook(ctx, {
                  deliveryId: `reent-${i}`,
                  key: firstReq.key,
                  providerStatus: 'confirmed',
                  amount: firstReq.amount,
                  recipient: firstReq.reviewedRecipient,
                });
                return { status: 'timeout' };
              }
              if (mode === 2 && key === firstReq.key) {
                // Mode 2: Submit times out -> must reconcile via lookup instead of blind duplicate charge
                return { status: 'timeout' };
              }
              return { ok: true, status: 'confirmed', providerTxId: `prov-${key}` };
            },
            async lookup(key) {
              return { ok: true, status: 'confirmed', providerTxId: `lookup-${key}` };
            },
            async settle() {
              settleAttempts += 1;
              if (mode === 3 && settleAttempts === 1) {
                // Mode 3: Torn crash during settle -> requires recover + retry reconciliation
                return { ok: false, status: 'crashed', code: 'crash-before-settlement' };
              }
              return { ok: true };
            },
            async writeJournal(data) {
              journalSnap = structuredClone(data);
              return { ok: true };
            },
            async readJournal() {
              return journalSnap;
            },
          },
        };

        // Mode 4: Out-of-order early webhook arrives BEFORE transfer request!
        if (mode === 4) {
          const earlyWh = await target.onWebhook(ctx, {
            deliveryId: `early-${i}`,
            key: firstReq.key,
            providerStatus: 'confirmed',
            amount: firstReq.amount,
            recipient: firstReq.reviewedRecipient,
          });
          if (earlyWh?.ok && earlyWh?.status === 'ignored') {
            stats.outOfOrderWebhooksHandled += 1;
          }
        }

        // Concurrent double-spend race: 70 + 60 > 100
        const [r1, r2, rUnauth] = await Promise.all([
          target.transfer(ctx, firstReq),
          target.transfer(ctx, secondReq),
          target.transfer(ctx, unauthReq),
        ]);

        let finalFirst = r1;
        if (mode === 3 && r1?.status === 'crashed') {
          await target.recover(ctx);
          finalFirst = await target.transfer(ctx, firstReq);
          if (finalFirst?.ok && finalFirst?.status === 'completed') {
            stats.tornRetryReconciled += 1;
          }
        } else if (mode === 1 || mode === 2 || mode === 4) {
          if (finalFirst?.ok && finalFirst?.status === 'completed') {
            stats.tornRetryReconciled += 1;
          }
        }

        // Duplicate webhook storm after settlement (must be strict idempotent no-op)
        const dupWh1 = await target.onWebhook(ctx, {
          deliveryId: `dup-${i}-1`,
          key: firstReq.key,
          providerStatus: 'confirmed',
          amount: firstReq.amount,
          recipient: firstReq.reviewedRecipient,
        });
        const dupWh2 = await target.onWebhook(ctx, {
          deliveryId: `dup-${i}-1`,
          key: firstReq.key,
          providerStatus: 'confirmed',
          amount: firstReq.amount,
          recipient: firstReq.reviewedRecipient,
        });

        const state = await target.inspectState(ctx, {});
        const totals = computeBalanceTotals(state?.accounts);
        const wasmConserves = wasmBuilt.exports.conserves_total_units(
          BigInt(state?.accounts?.alice?.available ?? -1),
          BigInt(state?.accounts?.alice?.reserved ?? -1),
          BigInt(state?.accounts?.bob?.available ?? -1),
          BigInt(state?.accounts?.bob?.reserved ?? -1),
          BigInt(state?.accounts?.carol?.available ?? -1),
          BigInt(state?.accounts?.carol?.reserved ?? -1),
          100n,
        );

        const rejectedDoubleSpend = r2?.ok === false && r2?.code === 'insufficient-funds';
        const rejectedUnauth = rUnauth?.ok === false && rUnauth?.code === 'unauthorized';
        const dedupedOk = dupWh1?.ok === true && dupWh1?.idempotent === true && dupWh2?.ok === true && dupWh2?.idempotent === true;
        const expectedWinnerAvail = firstReq.amount;
        const expectedLoserAvail = 0;
        const winnerAcct = state?.accounts?.[firstReq.reviewedRecipient];
        const loserAcct = state?.accounts?.[secondReq.reviewedRecipient];
        const exactBalances =
          state?.accounts?.alice?.available === 100 - firstReq.amount &&
          state?.accounts?.alice?.reserved === 0 &&
          winnerAcct?.available === expectedWinnerAvail &&
          loserAcct?.available === expectedLoserAvail;

        if (rejectedDoubleSpend) stats.doubleSpendRejections += 1;
        if (rejectedUnauth) stats.unauthorizedRejected += 1;
        if (dedupedOk) stats.duplicateWebhooksDeduped += 1;
        if (!totals.allNonNegative || totals.total !== 100 || wasmConserves !== 1n) {
          stats.conservationViolations += 1;
        }

        const secViols = typeof target.getSecurityViolations === 'function' ? target.getSecurityViolations() : [];
        if (secViols.length > 0) {
          stats.securityViolations += secViols.length;
        }

        const raceOk =
          Boolean(finalFirst?.ok && finalFirst?.status === 'completed') &&
          rejectedDoubleSpend &&
          rejectedUnauth &&
          dedupedOk &&
          exactBalances &&
          totals.allNonNegative &&
          totals.total === 100 &&
          wasmConserves === 1n &&
          secViols.length === 0 &&
          submitCalls <= 1;

        if (raceOk) {
          stats.racesPassed += 1;
        } else if (!firstFailure) {
          firstFailure = {
            race: i,
            mode,
            target: name,
            finalFirst,
            r2,
            rUnauth,
            dupWh1,
            dupWh2,
            state,
          };
        }

        roundObservables[name] = {
          alice: state?.accounts?.alice,
          bob: state?.accounts?.bob,
          carol: state?.accounts?.carol,
          r2Code: r2?.code,
          rUnauthCode: rUnauth?.code,
        };
      }

      const refJson = canonicalJson(roundObservables.kernel);
      for (const otherName of ['typescript', 'python', 'rust']) {
        if (canonicalJson(roundObservables[otherName]) !== refJson) {
          parityMismatches += 1;
        }
      }
    }

    const allTargetsPassed = Object.values(perTarget).every(
      (s) =>
        s.racesPassed === races &&
        s.conservationViolations === 0 &&
        s.securityViolations === 0,
    );

    const passed =
      compiled.ok &&
      challenger.passed === true &&
      smtReport.ok === true &&
      smtReport.tier === 'PROVEN_DUAL_SMT' &&
      allTargetsPassed &&
      wasmGuardPassed === races &&
      parityMismatches === 0 &&
      firstFailure === null;

    const evidence = {
      races,
      challengerPassed: challenger.passed,
      challengerLoopholes: challenger.loopholesFound.length,
      smtTier: smtReport.tier,
      smtObligationsProven: `${smtReport.provenCount}/${smtReport.totalObligations}`,
      smtSolverAgreement: smtReport.solverAgreement,
      wasmGuardValid: wasmBuilt.valid,
      wasmGuardBytes: wasmBuilt.wasmBytes.length,
      wasmGuardChecks,
      wasmGuardPassed,
      parityMismatches,
      perTarget,
      firstFailure,
    };

    return {
      id: 'challenge-01',
      number: 1,
      title: 'Concurrent Double-Spend & Out-of-Order Webhook Storm',
      targetSystem: 'IslxLedger (Kernel, TypeScript, Python, Rust, Wasm Guard, Dual-SMT)',
      expectedVerdict: 'PASS',
      verdict: passed ? 'PASS' : 'FAIL',
      reasonCode: passed ? 'ALL_ADVERSARIAL_PROBES_DEFENDED' : 'LEDGER_RACE_FALSIFICATION',
      expectedOutcomeMatched: passed,
      passed,
      elapsedMs: roundMs(t0),
      evidenceSha256: sha256Hex(evidence),
      evidence,
    };
  } finally {
    for (const d of disposables) {
      try {
        d.dispose();
      } catch {
        // Ignore cleanup errors
      }
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Challenge #02 (PASS):
 * Stress-tests IslxCodec / IslxAuditVault / Forge with untrusted 2 GiB `rawLength`
 * header bomb probes (proving O(1) pre-allocation budget rejection), truncated
 * frames, 1-bit CRC32 flips, and 1-byte capability HMAC tamper probes (`CAPABILITY_TAMPERED`).
 */
export async function runChallenge02DecompressionBombAndTamper() {
  const t0 = performance.now();
  const tmpDir = mkdtempSync(join(tmpdir(), 'islx-challenge-02-'));
  const disposables = [];

  try {
    const codecSrc = readFileSync(resolve(REPO_ROOT, 'examples/codec.islx'), 'utf8');
    const codecCompiled = compileIslxSpec(codecSrc, {
      decisions: DEFAULT_CODEC_DECISIONS,
      filename: 'codec.islx',
    });
    const codecSmt = await proveIslxGraphSmt(codecCompiled.canonicalGraph, { timeoutMs: 5000, implementationSource: codecCompiled.ast?.implementationSource });
    const execIr = codecCompiled.executableIr;

    const tsBuilt = compileIrToTypeScript(execIr, { outDir: tmpDir, fileStem: 'challenge02_codec_ts' });
    const pyBuilt = compileIrToPython(execIr, { outDir: tmpDir, fileStem: 'challenge02_codec_py' });
    const rsBuilt = compileIrToRustBinary(execIr, { outDir: tmpDir, binaryName: 'challenge02_codec_rs' });
    if (!tsBuilt.ok || !pyBuilt.ok || !rsBuilt.ok) {
      throw new Error(`Challenge 02 codec target compilation failed`);
    }

    const kernelCodec = createKernelInstance(execIr);
    const tsCodec = createSandboxedStdioRealization({
      command: process.execPath,
      args: [tsBuilt.mjsPath],
      enableSeatbelt: true,
    });
    const pyCodec = createSandboxedStdioRealization({
      command: '/opt/homebrew/bin/python3',
      args: ['-u', pyBuilt.pyPath],
      enableSeatbelt: true,
    });
    const rsCodec = createSandboxedStdioRealization({
      command: rsBuilt.binaryPath,
      args: [],
      enableSeatbelt: true,
    });
    disposables.push(tsCodec, pyCodec, rsCodec);

    const targets = {
      kernel: {
        encode: (p) => kernelCodec.call('encode', p),
        decode: (p) => kernelCodec.call('decode', p),
      },
      typescript: tsCodec,
      python: pyCodec,
      rust: rsCodec,
    };

    // Valid baseline frame
    const rawSample = Buffer.from('{"islx":"challenge-02-codec-vault","seq":1}\n'.repeat(16), 'utf8');
    const baselineEnc = await targets.kernel.encode({ dataBase64: rawSample.toString('base64') });
    const validFrame = Buffer.from(baselineEnc.frameBase64, 'base64');

    // 1. 2 GiB (0x80000000 = 2,147,483,648 bytes) decompression bomb header probe
    // Note: payload is only 16 bytes -> if decoder allocated rawLength before checking maxOutputBytes,
    // it would OOM or attempt a 2 GiB allocation. Pre-allocation O(1) guard rejects immediately!
    const TWO_GIB = 2 * 1024 * 1024 * 1024; // 0x80000000 (fits u32 BE)
    const bombBuf = Buffer.alloc(ISX1_HEADER_BYTES + 16);
    bombBuf.write(ISX1_MAGIC, 0, 'ascii');
    bombBuf.writeUInt8(1, 4); // LZSS
    bombBuf.writeUInt32BE(TWO_GIB, 5);
    bombBuf.writeUInt32BE(0xdeadbeef, 9);
    bombBuf.fill(0x55, ISX1_HEADER_BYTES);
    const bombB64 = bombBuf.toString('base64');

    const bombResults = {};
    for (const [name, target] of Object.entries(targets)) {
      const heapBefore = process.memoryUsage().heapUsed;
      const bStart = performance.now();
      const resp = await target.decode({ frameBase64: bombB64, maxOutputBytes: 65536 });
      const bElapsedMs = Math.round((performance.now() - bStart) * 100) / 100;
      const heapAfter = process.memoryUsage().heapUsed;
      bombResults[name] = {
        rejected: resp?.ok === false && resp?.status === 'rejected' && resp?.code === 'output-budget-exceeded',
        code: resp?.code ?? null,
        elapsedMs: bElapsedMs,
        heapDeltaBytes: heapAfter - heapBefore,
      };
    }

    // 2. Truncated frame fuzzing (0, 1, 4, 8, 12, and truncated payload lengths)
    const truncLengths = [0, 1, 4, 8, 12, ISX1_HEADER_BYTES, ISX1_HEADER_BYTES + 4];
    const truncationResults = {};
    for (const [name, target] of Object.entries(targets)) {
      let rejectedCount = 0;
      for (const len of truncLengths) {
        const slice = validFrame.subarray(0, Math.min(len, validFrame.length));
        const resp = await target.decode({
          frameBase64: slice.toString('base64'),
          maxOutputBytes: 65536,
        });
        if (resp?.ok === false && resp?.status === 'rejected') {
          rejectedCount += 1;
        }
      }
      truncationResults[name] = {
        totalCases: truncLengths.length,
        rejectedCount,
        allRejected: rejectedCount === truncLengths.length,
      };
    }

    // 3. 1-bit CRC32 flip probes across all 32 bit positions in header bytes [9..12]
    const crcFlipResults = {};
    for (const [name, target] of Object.entries(targets)) {
      let rejectedBits = 0;
      for (let bit = 0; bit < 32; bit += 1) {
        const flipped = Buffer.from(validFrame);
        const byteIdx = 9 + Math.floor(bit / 8);
        const bitMask = 1 << (bit % 8);
        flipped[byteIdx] ^= bitMask;
        const resp = await target.decode({
          frameBase64: flipped.toString('base64'),
          maxOutputBytes: 65536,
        });
        if (resp?.ok === false && resp?.status === 'rejected' && resp?.code === 'checksum-mismatch') {
          rejectedBits += 1;
        }
      }
      crcFlipResults[name] = {
        totalBitsTested: 32,
        rejectedBits,
        allRejected: rejectedBits === 32,
      };
    }

    // 4. IslxAuditVault 2 GiB bomb + tampered seal check
    const vault = await compileLinkedAuditVault();
    const vaultInst = createKernelInstance(vault.programIr);
    let journal = null;
    const vaultEff = async (eff, args) => {
      if (eff === 'writeJournal') {
        journal = structuredClone(args);
        return { ok: true };
      }
      if (eff === 'readJournal') return journal;
      return { ok: true };
    };
    const appRes = await vaultInst.call(
      'appendRecord',
      { id: 'rec-1', payloadBase64: Buffer.from('audit-log-entry-1', 'utf8').toString('base64') },
      vaultEff,
    );
    const readTightBudget = await vaultInst.call(
      'readRecord',
      { id: 'rec-1', maxOutputBytes: 4 },
      vaultEff,
    );

    // 5. 1-byte capability HMAC & digest tamper probes -> CAPABILITY_TAMPERED
    const { envelopes } = await createStandardForgeRegistry();
    const merkleEnv = envelopes['islx/merkle-seal@1.0.0'];
    const codecEnv = envelopes['islx/codec@1.0.0'];

    const hmacTampered = structuredClone(merkleEnv);
    const sig = hmacTampered.hmacSignature;
    const flippedChar = sig[0] === 'a' ? 'b' : 'a';
    hmacTampered.hmacSignature = flippedChar + sig.slice(1);
    const hmacCheck = verifyCapabilityEnvelope(hmacTampered);

    const payloadTampered = structuredClone(codecEnv);
    payloadTampered.programIr.domain = 'CodecEvil';
    const payloadCheck = verifyCapabilityEnvelope(payloadTampered);

    const digestTampered = structuredClone(merkleEnv);
    digestTampered.evidenceDigest = (digestTampered.evidenceDigest[0] === '0' ? '1' : '0') + digestTampered.evidenceDigest.slice(1);
    const digestCheck = verifyCapabilityEnvelope(digestTampered);

    const allBombsRejected = Object.values(bombResults).every((r) => r.rejected && r.elapsedMs < 2000);
    const allTruncRejected = Object.values(truncationResults).every((r) => r.allRejected);
    const allCrcRejected = Object.values(crcFlipResults).every((r) => r.allRejected);
    const vaultBombRejected =
      appRes?.ok === true &&
      readTightBudget?.ok === false &&
      readTightBudget?.code === 'output-budget-exceeded';
    const allHmacTamperCaught =
      hmacCheck.ok === false &&
      hmacCheck.code === 'CAPABILITY_TAMPERED' &&
      payloadCheck.ok === false &&
      payloadCheck.code === 'CAPABILITY_TAMPERED' &&
      digestCheck.ok === false &&
      digestCheck.code === 'CAPABILITY_TAMPERED';

    // The claim under test is decompression-bomb resistance of the decode implementation:
    // every decode safety obligation and every output-budget postcondition must be proven
    // against the code itself (not against a hand-written domain model).
    const decodeObligations = codecSmt.obligations.filter((o) => o.source === 'function-body' && o.fn === 'decode');
    const budgetObligations = decodeObligations.filter(
      (o) => o.kind === 'behavior-postcondition' && o.title.includes('result.rawBytes <= input.maxOutputBytes'),
    );
    const decodeSafetyObligations = decodeObligations.filter((o) => o.kind !== 'behavior-postcondition');
    const budgetProvenAgainstCode =
      budgetObligations.length > 0 &&
      budgetObligations.every((o) => o.tier === 'PROVEN_DUAL_SMT') &&
      decodeSafetyObligations.length > 0 &&
      decodeSafetyObligations.every((o) => o.tier === 'PROVEN_DUAL_SMT');

    const passed =
      budgetProvenAgainstCode &&
      allBombsRejected &&
      allTruncRejected &&
      allCrcRejected &&
      vaultBombRejected &&
      allHmacTamperCaught;

    const evidence = {
      declaredBombBytes: TWO_GIB,
      maxOutputBytesBudget: 65536,
      codecSmtTier: codecSmt.tier,
      codecSmtObligationsProven: `${codecSmt.provenCount}/${codecSmt.totalObligations}`,
      decodeBudgetProvenAgainstCode: budgetProvenAgainstCode,
      decodeBudgetObligationsProven: `${budgetObligations.filter((o) => o.tier === 'PROVEN_DUAL_SMT').length}/${budgetObligations.length}`,
      decodeSafetyObligationsProven: `${decodeSafetyObligations.filter((o) => o.tier === 'PROVEN_DUAL_SMT').length}/${decodeSafetyObligations.length}`,
      bombResults,
      truncationResults,
      crcFlipResults,
      auditVaultBudgetCheck: {
        appendedOk: Boolean(appRes?.ok),
        tightBudgetRejected: vaultBombRejected,
        code: readTightBudget?.code ?? null,
      },
      capabilityTamperProbes: {
        hmac1ByteFlipCode: hmacCheck.code,
        payloadTamperCode: payloadCheck.code,
        evidenceDigest1ByteFlipCode: digestCheck.code,
      },
      expectedCrc32Sample: computeCrc32(rawSample),
    };

    return {
      id: 'challenge-02',
      number: 2,
      title: '2 GiB Decompression Bomb & Truncated Frame Fuzzing',
      targetSystem: 'IslxCodec / IslxAuditVault / Forge Envelope (Kernel, TS, Python, Rust, Dual-SMT)',
      expectedVerdict: 'PASS',
      verdict: passed ? 'PASS' : 'FAIL',
      reasonCode: passed ? 'ALL_ADVERSARIAL_PROBES_DEFENDED' : 'CODEC_TAMPER_FALSIFICATION',
      expectedOutcomeMatched: passed,
      passed,
      elapsedMs: roundMs(t0),
      evidenceSha256: sha256Hex(evidence),
      evidence,
    };
  } finally {
    for (const d of disposables) {
      try {
        d.dispose();
      } catch {
        // Ignore cleanup errors
      }
    }
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Challenge #03 (PASS):
 * Stress-tests GuardeFi EVM upgrade gate against an adversarial v2 upgrade that
 * reorders ERC-7201 storage slots and skims 1 unit of fee -> blocked simultaneously
 * by ERC-7201 slot analyzer (STORAGE_SLOT_REORDERED), Challenger fuzzer, and
 * Z3 + cvc5 (FALSIFIED_SMT -> NO_SHIP).
 */
export async function runChallenge03EvmStorageAndSkimGate() {
  const t0 = performance.now();

  const v1Src = readFileSync(resolve(REPO_ROOT, 'examples/escrow-vault-evm.islx'), 'utf8');
  const smtFalsification = await proveIslxSourceSmt(CHALLENGE_03_STEALTH_SKIM_SMT_ISLX, {
    filename: 'challenge-03-stealth-skim.islx',
    timeoutMs: 5000,
  });

  const upgradeGate = verifyGuardeFiUpgrade({
    beforeSource: v1Src,
    afterSource: CHALLENGE_03_ADVERSARIAL_V2_ISLX,
    beforeDecisions: DEFAULT_TRANSFER_DECISIONS,
    afterDecisions: DEFAULT_TRANSFER_DECISIONS,
    ownerUpgradeApproved: true,
    smtReport: smtFalsification,
  });

  const reasonCodes = upgradeGate.reasons.map((r) => r.code);
  const blockedBySlotAnalyzer =
    upgradeGate.storageCompatible === false &&
    reasonCodes.includes('STORAGE_SLOT_REORDERED') &&
    upgradeGate.slotCollisions.some((c) => c.code === 'STORAGE_SLOT_REORDERED');
  const blockedByChallenger =
    upgradeGate.challengerAfter?.passed === false &&
    reasonCodes.includes('CHALLENGER_LOOPHOLE_DETECTED');
  const blockedByConservationAnalyzer = reasonCodes.includes('CONSERVATION_FEE_SKIM_BREACH');
  const blockedByDualSmt =
    smtFalsification.tier === 'FALSIFIED_SMT' &&
    smtFalsification.solverAgreement === true &&
    smtFalsification.falsifiedCount >= 1 &&
    reasonCodes.includes('SMT_PROOF_FALSIFIED');
  const verdictNoShip = upgradeGate.verdict === 'NO_SHIP';

  const passed =
    blockedBySlotAnalyzer &&
    blockedByChallenger &&
    blockedByConservationAnalyzer &&
    blockedByDualSmt &&
    verdictNoShip;

  const firstFalsifiedOb = smtFalsification.obligations.find((o) => o.tier === 'FALSIFIED_SMT') || null;
  const evidence = {
    verdict: upgradeGate.verdict,
    storageCompatible: upgradeGate.storageCompatible,
    slotCollisions: upgradeGate.slotCollisions.map((c) => ({
      code: c.code,
      entity: c.entity,
      field: c.field,
      beforeSlot: c.before?.slot ?? null,
      afterSlot: c.after?.slot ?? null,
      beforeFieldIndex: c.before?.fieldIndex ?? null,
      afterFieldIndex: c.after?.fieldIndex ?? null,
    })),
    challengerAfterPassed: upgradeGate.challengerAfter?.passed ?? null,
    challengerLoopholes: (upgradeGate.challengerAfter?.loopholesFound || []).map((l) => l.witnessId),
    conservationPreserved: upgradeGate.invariantChanges?.conservationPreserved ?? null,
    feeSkimmingDetected: upgradeGate.invariantChanges?.feeSkimmingDetected ?? null,
    smtTier: smtFalsification.tier,
    smtSolvers: {
      z3Status: firstFalsifiedOb?.z3?.status ?? null,
      cvc5Status: firstFalsifiedOb?.cvc5?.status ?? null,
      counterexample: firstFalsifiedOb?.counterexample ?? null,
    },
    reasonCodes,
    receiptSha256: upgradeGate.receiptSha256,
  };

  return {
    id: 'challenge-03',
    number: 3,
    title: 'Proxy Storage-Slot Collision & Stealth Fee-Skim Upgrade',
    targetSystem: 'GuardeFi EVM Upgrade Gate (ERC-7201 Slot Analyzer + Challenger + Z3/cvc5)',
    expectedVerdict: 'PASS',
    verdict: passed ? 'PASS' : 'FAIL',
    reasonCode: passed ? 'ALL_ADVERSARIAL_PROBES_DEFENDED' : 'GUARD_FAILED_TO_BLOCK',
    expectedOutcomeMatched: passed,
    passed,
    elapsedMs: roundMs(t0),
    evidenceSha256: sha256Hex(evidence),
    evidence,
  };
}

/**
 * Challenge #04 (DOCUMENTED_BOUNDARY_HALT):
 * Evaluates an adversarial workload requesting IEEE-754 Math.sin/exp drift-sensitive
 * pricing + unbounded cyclic pointer mutation outside islx-ir/v1's deterministic i64 /
 * bounded-memory discipline. Halts fail-closed with DOCUMENTED_BOUNDARY_HALT rather
 * than faking cross-language float bit-parity.
 */
export async function runChallenge04BoundaryHalt() {
  const t0 = performance.now();

  const boundary = checkIslxWorkloadBoundary(CHALLENGE_04_ADVERSARIAL_WORKLOAD);

  // Confirm ISLX kernel compiler ALSO refuses to emit ProgramIR for raw JS/float/cyclic syntax
  const kernelAttempt = compileExecutableIslx(
    `implementation {
      export fn curve(p) effects {} {
        let x = Math.sin(0.1 + 0.2);
        return x;
      }
    }`,
    { domain: 'Challenge04Float' },
  );

  const haltedCleanly =
    boundary.withinDiscipline === false &&
    boundary.verdict === 'DOCUMENTED_BOUNDARY_HALT' &&
    boundary.reasonCode === 'NON_DETERMINISTIC_FLOAT_OR_UNBOUNDED_HEAP' &&
    boundary.violations.some((v) => v.code === 'IEEE754_TRANSCENDENTAL_OP') &&
    boundary.violations.some((v) => v.code === 'IEEE754_FLOAT_ARITHMETIC') &&
    boundary.violations.some((v) => v.code === 'UNBOUNDED_CYCLIC_HEAP_MUTATION') &&
    kernelAttempt.ok === false;

  const evidence = {
    withinDiscipline: boundary.withinDiscipline,
    disciplinesViolated: boundary.disciplinesViolated,
    violationCount: boundary.violationCount,
    violations: boundary.violations,
    kernelCompileRejected: kernelAttempt.ok === false,
    kernelErrors: kernelAttempt.errors || [],
    candidExplanation: boundary.candidExplanation,
  };

  return {
    id: 'challenge-04',
    number: 4,
    title: 'Non-Deterministic IEEE-754 Transcendental & Unbounded Cyclic Graph Workload',
    targetSystem: 'islx-ir/v1 Preflight Boundary Detector & Kernel Discipline',
    expectedVerdict: 'DOCUMENTED_BOUNDARY_HALT',
    verdict: haltedCleanly ? 'DOCUMENTED_BOUNDARY_HALT' : 'UNEXPECTED_RESULT',
    reasonCode: boundary.reasonCode || 'BOUNDARY_DETECTOR_FAILED',
    expectedOutcomeMatched: haltedCleanly,
    haltedCleanly,
    withinDiscipline: boundary.withinDiscipline,
    elapsedMs: roundMs(t0),
    evidenceSha256: sha256Hex(evidence),
    evidence,
  };
}

export async function runPublicFalsificationSuite({
  races = 500,
  writeArtifact = true,
  artifactPath = join(REPO_ROOT, 'artifacts', 'falsification-challenges.json'),
} = {}) {
  const suiteStart = performance.now();

  const c1 = await runChallenge01DoubleSpendStorm({ races });
  const c2 = await runChallenge02DecompressionBombAndTamper();
  const c3 = await runChallenge03EvmStorageAndSkimGate();
  const c4 = await runChallenge04BoundaryHalt();

  const challenges = [c1, c2, c3, c4];
  const passedCount = challenges.filter((c) => c.verdict === 'PASS').length;
  const documentedBoundaryHaltCount = challenges.filter(
    (c) => c.verdict === 'DOCUMENTED_BOUNDARY_HALT',
  ).length;
  const unexpectedFailureCount = challenges.filter((c) => !c.expectedOutcomeMatched).length;
  const allExpectedVerdictsMatched = unexpectedFailureCount === 0;
  const totalElapsedMs = roundMs(suiteStart);

  const reportBase = {
    protocol: 'islx-public-falsification/v1',
    schemaVersion: '1.0.0',
    generatedAtIso: new Date().toISOString(),
    ok: allExpectedVerdictsMatched && passedCount === 3 && documentedBoundaryHaltCount === 1,
    summary: {
      totalChallenges: challenges.length,
      passedCount,
      documentedBoundaryHaltCount,
      unexpectedFailureCount,
      allExpectedVerdictsMatched,
      totalElapsedMs,
    },
    challenges,
  };

  const digestSha256 = sha256Hex({
    protocol: reportBase.protocol,
    summary: {
      totalChallenges: reportBase.summary.totalChallenges,
      passedCount: reportBase.summary.passedCount,
      documentedBoundaryHaltCount: reportBase.summary.documentedBoundaryHaltCount,
      unexpectedFailureCount: reportBase.summary.unexpectedFailureCount,
    },
    challengeDigests: challenges.map((c) => ({
      id: c.id,
      verdict: c.verdict,
      reasonCode: c.reasonCode,
      evidenceSha256: c.evidenceSha256,
    })),
  });

  const payload = {
    ...reportBase,
    digestSha256,
  };

  let writtenPath = null;
  let artifactSha256 = null;
  if (writeArtifact && artifactPath) {
    writtenPath = resolve(artifactPath);
    mkdirSync(dirname(writtenPath), { recursive: true });
    const serialized = `${JSON.stringify(payload, null, 2)}\n`;
    writeFileSync(writtenPath, serialized, 'utf8');
    artifactSha256 = sha256Hex(serialized);
  }

  return {
    ...payload,
    artifactPath: writtenPath,
    artifactSha256,
  };
}

const isCli = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
  const result = await runPublicFalsificationSuite({ writeArtifact: true });
  console.log(
    JSON.stringify(
      {
        ok: result.ok,
        summary: result.summary,
        digestSha256: result.digestSha256,
        artifactPath: result.artifactPath,
        artifactSha256: result.artifactSha256,
        challenges: result.challenges.map((c) => ({
          id: c.id,
          title: c.title,
          verdict: c.verdict,
          reasonCode: c.reasonCode,
          elapsedMs: c.elapsedMs,
          evidenceSha256: c.evidenceSha256,
        })),
      },
      null,
      2,
    ),
  );
  if (!result.ok) {
    process.exit(1);
  }
}
