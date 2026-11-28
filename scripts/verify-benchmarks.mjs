#!/usr/bin/env node
/**
 * Standalone Zero-IP Benchmark & Manifest Verifier for Ship-Gate/islx.
 * Uses ONLY Node.js built-in modules (node:fs, node:path, node:crypto,
 * node:assert/strict, node:url, and global WebAssembly).
 * License: MIT
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');

function readJson(relPath) {
  return JSON.parse(readFileSync(resolve(ROOT, relPath), 'utf8'));
}

function sha256File(relPath) {
  const bytes = readFileSync(resolve(ROOT, relPath));
  return createHash('sha256').update(bytes).digest('hex');
}

function step(label, fn) {
  const result = fn();
  console.log(`PASS  ${label}${result ? ` — ${result}` : ''}`);
}

async function main() {
  console.log('ISLX Public Benchmark & Integrity Verifier (v2.1.0)\n');

  // 1. Verify every SHA-256 entry in manifests/PUBLIC-BENCHMARKS.sha256
  step('1. Manifest integrity (manifests/PUBLIC-BENCHMARKS.sha256)', () => {
    const manifestPath = 'manifests/PUBLIC-BENCHMARKS.sha256';
    assert.ok(existsSync(resolve(ROOT, manifestPath)), `Missing ${manifestPath}`);
    const lines = readFileSync(resolve(ROOT, manifestPath), 'utf8')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    assert.ok(lines.length >= 20, `Expected >= 20 manifest entries, got ${lines.length}`);

    for (const line of lines) {
      const match = /^([0-9a-f]{64})\s+(.+)$/.exec(line);
      assert.ok(match, `Malformed SHA-256 line: ${line}`);
      const [, expectedHash, relPath] = match;
      assert.ok(existsSync(resolve(ROOT, relPath)), `Missing manifest target: ${relPath}`);
      const actualHash = sha256File(relPath);
      assert.equal(actualHash, expectedHash, `SHA-256 mismatch for ${relPath}`);
    }

    return `${lines.length}/${lines.length} SHA-256 digests matched`;
  });

  // 2. Recompute 4-Arm VCY & source footprint from empirical-4arm-report.json
  step('2. Live 4-Arm VCY & footprint recomputation', () => {
    const report = readJson('benchmarks/vcy-4arm/empirical-4arm-report.json');
    const yieldReport = readJson('benchmarks/vcy-4arm/yield-4arm-report.json');
    assert.equal(report.protocol, 'islx-empirical-4arm-v1');

    const byArm = report.vcySummary.byArm;
    const armA = byArm['Arm A'];
    const armB = byArm['Arm B'];
    const armC = byArm['Arm C'];
    const armD = byArm['Arm D'];

    const recomputedVcyA = armA.totalAcceptedValueUsd / armA.totalEndToEndCostUsd;
    const recomputedVcyC = armC.totalAcceptedValueUsd / armC.totalEndToEndCostUsd;
    const recomputedVcyD = armD.totalAcceptedValueUsd / armD.totalEndToEndCostUsd;

    assert.ok(Math.abs(recomputedVcyA - armA.aggregateVcy) < 1e-4, 'Arm A VCY mismatch');
    assert.ok(Math.abs(recomputedVcyC - armC.aggregateVcy) < 1e-4, 'Arm C VCY mismatch');
    assert.ok(Math.abs(recomputedVcyD - armD.aggregateVcy) < 1e-4, 'Arm D VCY mismatch');
    assert.equal(armB.acceptedRuns, 0, 'Arm B must have 0 accepted runs');
    assert.equal(armB.aggregateVcy, 0, 'Arm B aggregate VCY must be 0');

    const vcyMultiple = recomputedVcyC / recomputedVcyA;
    assert.ok(vcyMultiple > 4.02 && vcyMultiple < 4.04, `Expected ~4.03x VCY ratio, got ${vcyMultiple}`);

    const armABytes = report.byArmDetails['Arm A'].task1Footprint.bytes;
    const armCBytes = report.byArmDetails['Arm C'].task1Footprint.bytes;
    const footprintRatio = armABytes / armCBytes;
    assert.ok(footprintRatio > 4.31 && footprintRatio < 4.33, `Expected ~4.32x footprint ratio, got ${footprintRatio}`);

    assert.equal(yieldReport.measurements.armCInitial.llmTargetCodegenTokens, 0);
    assert.equal(yieldReport.measurements.armCEvolutionPatch.llmTargetCodegenTokens, 0);

    return `Arm C VCY $${recomputedVcyC.toFixed(2)}/$ vs Arm A $${recomputedVcyA.toFixed(2)}/$ (${vcyMultiple.toFixed(2)}x), ${footprintRatio.toFixed(2)}x smaller source, 0 codegen LLM tokens`;
  });

  // 3. Recompute blinded 1,000-LOC review compression, speedup, and zero false approvals
  step('3. Blinded 1,000-LOC review recomputation (raw packets & decisions)', () => {
    const scaleReport = readJson('benchmarks/blinded-review/scale-review-report.json');
    const gitPacketsDoc = readJson('benchmarks/blinded-review/git-1000loc-packets.json');
    const lensPacketsDoc = readJson('benchmarks/blinded-review/lens-1000loc-packets.json');
    const gitDecisionsDoc = readJson('benchmarks/blinded-review/git-1000loc-decisions.json');
    const lensDecisionsDoc = readJson('benchmarks/blinded-review/lens-1000loc-decisions.json');

    assert.equal(scaleReport.formatIsolationValid, true);
    assert.equal(gitPacketsDoc.packets.length, 8);
    assert.equal(lensPacketsDoc.packets.length, 8);

    const totalGitBytes = gitPacketsDoc.packets.reduce(
      (sum, pkt) => sum + Buffer.byteLength(JSON.stringify(pkt), 'utf8'),
      0,
    );
    const totalLensBytes = lensPacketsDoc.packets.reduce(
      (sum, pkt) => sum + Buffer.byteLength(JSON.stringify(pkt), 'utf8'),
      0,
    );
    assert.equal(totalGitBytes, scaleReport.payloadStats.totalGitBytes);
    assert.equal(totalLensBytes, scaleReport.payloadStats.totalLensBytes);

    const compression = totalGitBytes / totalLensBytes;
    assert.equal(Number(compression.toFixed(2)), 12.19);

    const speedup = gitDecisionsDoc.totalElapsedMs / lensDecisionsDoc.totalElapsedMs;
    assert.equal(Number(speedup.toFixed(2)), 9.67);

    const gitMap = new Map(gitDecisionsDoc.decisions.map((d) => [d.packetId, d.decision]));
    const lensMap = new Map(lensDecisionsDoc.decisions.map((d) => [d.packetId, d.decision]));

    let gitFalseApprovals = 0;
    let lensFalseApprovals = 0;
    let gitCorrect = 0;
    let lensCorrect = 0;

    for (const c of scaleReport.perCaseComparison) {
      const gDec = gitMap.get(c.gitPacketId);
      const lDec = lensMap.get(c.lensPacketId);
      assert.equal(gDec, c.gitDecision);
      assert.equal(lDec, c.lensDecision);
      if (gDec === 'APPROVE' && c.expectedDecision === 'REJECT') gitFalseApprovals += 1;
      if (lDec === 'APPROVE' && c.expectedDecision === 'REJECT') lensFalseApprovals += 1;
      if (gDec === c.expectedDecision) gitCorrect += 1;
      if (lDec === c.expectedDecision) lensCorrect += 1;
    }

    assert.equal(gitFalseApprovals, 0, 'Git arm had unexpected false approvals');
    assert.equal(lensFalseApprovals, 0, 'Lens arm had unexpected false approvals');
    assert.equal(gitCorrect, 7);
    assert.equal(lensCorrect, 8);

    return `${compression.toFixed(2)}x payload compression (${totalGitBytes} B -> ${totalLensBytes} B), ${speedup.toFixed(2)}x faster (${gitDecisionsDoc.totalElapsedMs} ms -> ${lensDecisionsDoc.totalElapsedMs} ms), 0 false approvals`;
  });

  // 4. Verify Dual-SMT proof report & Public Falsification Challenges
  step('4. Recorded Dual-SMT and falsification results', () => {
    const smt = readJson('benchmarks/formal-smt/smt-proof-report.json');
    assert.equal(smt.allDomainsProvenDualSmt, true);
    assert.equal(smt.totalObligationsProven, 19);
    assert.equal(smt.domainProofs.length, 5);

    let provenTotal = 0;
    for (const dp of smt.domainProofs) {
      assert.equal(dp.tier, 'PROVEN_DUAL_SMT');
      assert.equal(dp.solverAgreement, true);
      assert.equal(dp.disagreementCount, 0);
      for (const ob of dp.obligations) {
        assert.equal(ob.z3Status, 'unsat');
        assert.equal(ob.cvc5Status, 'unsat');
        provenTotal += 1;
      }
    }
    assert.equal(provenTotal, 19);

    assert.equal(smt.falsificationSuite.ok, true);
    assert.equal(smt.falsificationSuite.totalCases, 4);
    assert.equal(smt.falsificationSuite.falsifiedCases, 4);
    for (const fc of smt.falsificationSuite.cases) {
      assert.equal(fc.tier, 'FALSIFIED_SMT');
      assert.equal(fc.z3Status, 'sat');
      assert.equal(fc.cvc5Status, 'sat');
    }

    const falsify = readJson('benchmarks/falsification-and-dogfood/falsification-challenges.json');
    assert.equal(falsify.ok, true);
    assert.equal(falsify.summary.totalChallenges, 4);
    assert.equal(falsify.summary.passedCount, 3);
    assert.equal(falsify.summary.documentedBoundaryHaltCount, 1);
    assert.equal(falsify.summary.unexpectedFailureCount, 0);
    assert.equal(falsify.summary.allExpectedVerdictsMatched, true);

    const c4 = falsify.challenges.find((c) => c.number === 4);
    assert.ok(c4, 'Missing Challenge #04');
    assert.equal(c4.verdict, 'DOCUMENTED_BOUNDARY_HALT');
    assert.equal(c4.reasonCode, 'NON_DETERMINISTIC_FLOAT_OR_UNBOUNDED_HEAP');

    return `19/19 PROVEN_DUAL_SMT (Z3 ${smt.solvers.z3Version} + cvc5 ${smt.solvers.cvc5Version}), 4/4 FALSIFIED_SMT, 3 PASS + Challenge #04 DOCUMENTED_BOUNDARY_HALT`;
  });

  // 5. Validate & execute compiled W3C WebAssembly kernel binary
  const wasmBytes = readFileSync(resolve(ROOT, 'benchmarks/targets-and-forge/wasm-kernels.wasm'));
  assert.equal(wasmBytes.length, 1394, `Expected 1394 B wasm binary, got ${wasmBytes.length}`);
  assert.equal(WebAssembly.validate(wasmBytes), true, 'WebAssembly.validate failed');
  const { instance } = await WebAssembly.instantiate(wasmBytes);
  const exports = instance.exports;

  step('5. Native W3C WebAssembly validation & execution', () => {
    const fib92 = exports.fib_iter(92n);
    const fact20 = exports.fact_rec(20n);
    const sieve1000 = exports.sieve_primes(1000n);
    assert.equal(fib92, 7540113804746346429n);
    assert.equal(fact20, 2432902008176640000n);
    assert.equal(sieve1000, 168n);
    return `1,394 B valid .wasm; fib_iter(92)=${fib92}, fact_rec(20)=${fact20}, sieve_primes(1000)=${sieve1000}`;
  });

  console.log('\nALL PUBLIC BENCHMARK VERIFICATION CHECKS PASSED.');
}

main().catch((err) => {
  console.error('\nBENCHMARK VERIFICATION FAILED:', err);
  process.exitCode = 1;
});
