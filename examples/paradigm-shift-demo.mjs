#!/usr/bin/env node
/**
 * Wave 5 Post-Syntax Paradigm Shift Showcase (`examples/paradigm-shift-demo.mjs`).
 *
 * Demonstrates all 5 Wave 5 formal capabilities end-to-end in < 3s using live Dual-SMT (Z3 + cvc5):
 *   1. Single-Draft Silent-Decision X-Ray (`xraySingleDraftForSilentDecisions`)
 *   2. Infinite-Horizon Symbolic k-Induction & Bisimulation (`k -> infinity`)
 *   3. Bidirectional Law-to-Code Synthesis ("Spreadsheets for Software" + Zero Blast Radius)
 *   4. Distributed Multi-Service Choreography Verification (`auth-svc -> checkout-svc -> ledger-svc`)
 *   5. Polyglot Python (.py) + Rust (.rs) + TypeScript (.ts) Cross-Language Equivalence
 */

import assert from 'node:assert/strict';
import {
  generateCruxSignerKeyPair,
  proveCrossLanguageEquivalence,
  proveInductiveInvariantUnbounded,
  proveUnboundedProtocolBisimulation,
  resynthesizeFromUpdatedLaws,
  startCruxSession,
  startStructuredCruxSession,
  verifyDistributedChoreography,
  xraySingleDraftForSilentDecisions,
} from '../packages/crux-engine/src/index.mjs';

const tStart = performance.now();
const keys = generateCruxSignerKeyPair();

console.log('=== 1. SINGLE-DRAFT SILENT-DECISION X-RAY (Zero Candidate Variants Supplied) ===');
const xray = await xraySingleDraftForSilentDecisions({
  intent: 'Evaluate enterprise rebate eligibility and cent payout',
  draftCode: `export function evaluateRebate(req: {
    spendCents: number;
    isVerified: boolean;
    hasCleanAudit: boolean;
  }) {
    if (req.spendCents < 1000) {
      return { eligible: false, rebateCents: 0, reason: "BELOW_THRESHOLD" };
    }
    if (req.spendCents < 500) {
      return { eligible: false, rebateCents: 0, reason: "DEAD_UNREACHABLE_BRANCH" };
    }
    if (req.isVerified && req.hasCleanAudit) {
      return { eligible: true, rebateCents: Math.floor(req.spendCents / 30), reason: "GRANTED" };
    }
    return { eligible: false, rebateCents: 0, reason: "COMPLIANCE_HOLD" };
  }`,
  safetySpec: { intBounds: { spendCents: { min: 0, max: 100_000 } } },
});
assert.equal(xray.deadOrEquivalentSuppressedCount, 1);
assert.ok(xray.snapshot.cruxes.length >= 3);
console.log(
  `  Perturbations: ${xray.synthesizedPerturbationCount} | Dead/Equivalent Suppressed (UNSAT): ${xray.deadOrEquivalentSuppressedCount} | Live Policy Classes: ${xray.liveDistinctPolicyCount}`,
);
console.log(
  `  Top Silent Assumption [${xray.snapshot.topCrux.severity}]: witness=${JSON.stringify(xray.snapshot.topCrux.inputs)}`,
);

console.log('\n=== 2. INFINITE-HORIZON SYMBOLIC k-INDUCTION (k -> infinity) ===');
const ledgerStepA = `export function stepEscrow(
  state: { vaultCents: number; walletCents: number; feePoolCents: number; totalSupplyCents: number },
  event: { action: "deposit" | "withdraw"; amountCents: number }
) {
  if (event.amountCents <= 0) {
    return { vaultCents: state.vaultCents, walletCents: state.walletCents, feePoolCents: state.feePoolCents, totalSupplyCents: state.totalSupplyCents };
  }
  if (event.action === "deposit" && event.amountCents <= state.walletCents) {
    return { vaultCents: state.vaultCents + event.amountCents, walletCents: state.walletCents - event.amountCents, feePoolCents: state.feePoolCents, totalSupplyCents: state.totalSupplyCents };
  }
  if (event.action === "withdraw" && event.amountCents <= state.vaultCents) {
    const fee = Math.floor(event.amountCents / 100);
    return { vaultCents: state.vaultCents - event.amountCents, walletCents: state.walletCents + (event.amountCents - fee), feePoolCents: state.feePoolCents + fee, totalSupplyCents: state.totalSupplyCents };
  }
  return { vaultCents: state.vaultCents, walletCents: state.walletCents, feePoolCents: state.feePoolCents, totalSupplyCents: state.totalSupplyCents };
}`;
const ledgerInv =
  '(and (>= $state.vaultCents 0) (>= $state.walletCents 0) (>= $state.feePoolCents 0) (= (+ $state.vaultCents $state.walletCents $state.feePoolCents) $state.totalSupplyCents))';
const initLedger = { vaultCents: 0, walletCents: 10_000, feePoolCents: 0, totalSupplyCents: 10_000 };

const indOk = await proveInductiveInvariantUnbounded({
  stepCode: ledgerStepA,
  initialState: initLedger,
  invariantSmt: ledgerInv,
  intBounds: { amountCents: { min: 0, max: 50_000 } },
});
assert.equal(indOk.horizonGuarantee, 'UNBOUNDED_ALL_STEPS_INFINITY');

const ledgerStepRefactored = `export function stepEscrowRefactored(
  s: { vaultCents: number; walletCents: number; feePoolCents: number; totalSupplyCents: number },
  ev: { action: "deposit" | "withdraw"; amountCents: number }
) {
  const validDeposit = ev.action === "deposit" && ev.amountCents > 0 && ev.amountCents <= s.walletCents;
  if (validDeposit) {
    return { vaultCents: s.vaultCents + ev.amountCents, walletCents: s.walletCents - ev.amountCents, feePoolCents: s.feePoolCents, totalSupplyCents: s.totalSupplyCents };
  }
  const validWithdraw = ev.action === "withdraw" && ev.amountCents > 0 && ev.amountCents <= s.vaultCents;
  if (validWithdraw) {
    const fee = Math.floor(ev.amountCents / 100);
    const net = ev.amountCents - fee;
    return { vaultCents: s.vaultCents - ev.amountCents, walletCents: s.walletCents + net, feePoolCents: s.feePoolCents + fee, totalSupplyCents: s.totalSupplyCents };
  }
  return { vaultCents: s.vaultCents, walletCents: s.walletCents, feePoolCents: s.feePoolCents, totalSupplyCents: s.totalSupplyCents };
}`;

const bisim = await proveUnboundedProtocolBisimulation({
  stepCodeA: ledgerStepA,
  stepCodeB: ledgerStepRefactored,
  initialState: initLedger,
  reachableStateInvariantSmt: ledgerInv,
  intBounds: { amountCents: { min: 0, max: 50_000 } },
});
assert.equal(bisim.verdict, 'PROVEN_UNBOUNDED_BISIMULATION_DUAL_SMT');
console.log(
  `  Induction: ${indOk.verdict} (${indOk.horizonGuarantee}, ${indOk.elapsedMs}ms) | Bisimulation: ${bisim.verdict}`,
);

console.log('\n=== 3. BIDIRECTIONAL LAW-TO-CODE SYNTHESIS ("Spreadsheets for Software") ===');
const s30 = await startCruxSession({ intent: 'Customers can receive a refund within 30 days.' });
let snap30 = s30.getStateSnapshot();
while (!snap30.converged) {
  const opt = snap30.topCrux.options.find((o) =>
    o.survivingCandidateIds.includes('before-day-30-exclusive'),
  );
  snap30 = await s30.choose(snap30.topCrux.cruxId, opt.optionId, { decidedBy: 'pm@acme.dev' });
}
const lockV1 = await s30.crystallize({
  approvedBy: 'pm@acme.dev',
  requirementVersion: '1.0.0',
  lowerIslxTargets: true,
  signerKeyPair: keys,
});

const toggledV2 = await resynthesizeFromUpdatedLaws({
  previousLockBundle: lockV1.lockBundle,
  updatedLaws: [
    { inputs: { paidCents: 500, elapsedDays: 30, elapsedHours: 725 }, expectedOutput: 500 },
  ],
  approvedBy: 'pm@acme.dev',
  signerKeyPair: keys,
  lowerIslxTargets: true,
});
assert.equal(toggledV2.synthesisStrategy, 'idiomatic-ast-switch-1edit');
assert.equal(toggledV2.targets.wasmExports.evaluate_refund_cents(500n, 30n, 725n), 500n);

const structVip = startStructuredCruxSession({
  intent: 'Authorize corporate payout',
  candidates: [
    {
      id: 'admin-mfa',
      code: `export function authorize(req: { role: "admin" | "viewer"; status: "active" | "suspended"; amountCents: number }) {
        if (req.status === "suspended") return { allowed: false, approvedCents: 0 };
        if (req.role === "admin") return { allowed: true, approvedCents: req.amountCents };
        return { allowed: false, approvedCents: 0 };
      }`,
    },
  ],
  safetySpec: {
    intBounds: { amountCents: { min: 0, max: 100_000 } },
    invariants: [
      {
        id: 'no-suspended',
        description: 'Never approve suspended accounts',
        violationSmt: '(and (= req__status "suspended") $result.allowed)',
      },
    ],
  },
});
const structV1 = (await structVip).crystallize({ approvedBy: 'ciso@acme.dev', signerKeyPair: keys });
const vipV2 = await resynthesizeFromUpdatedLaws({
  previousLockBundle: structV1.lockBundle,
  updatedLaws: [
    {
      inputs: { req: { role: 'viewer', status: 'active', amountCents: 250 } },
      expectedOutput: { allowed: true, approvedCents: 250 },
    },
  ],
  approvedBy: 'ciso@acme.dev',
  signerKeyPair: keys,
});
assert.equal(vipV2.synthesisStrategy, 'guarded-clause-zero-blast-radius-proven');
console.log(
  `  Strategy A (<30 -> <=30): ${toggledV2.synthesisStrategy} -> v${toggledV2.newRequirementVersion} (${toggledV2.targets.wasmBytes.length}B Wasm, v1.0.0 revoked)`,
);
console.log(
  `  Strategy B (VIP Exception): ${vipV2.synthesisStrategy} (Zero-Blast-Radius SHA256=${vipV2.zeroBlastRadiusProofSha256.slice(0, 16)}...)`,
);

console.log('\n=== 4. DISTRIBUTED MULTI-SERVICE CHOREOGRAPHY (auth -> checkout -> ledger) ===');
const authCode = `export function auth(req: { active: boolean }) { return { authorized: req.active }; }`;
const checkoutCode = `export function checkout(inp: { authorized: boolean; orderCents: number; refundCents: number }) {
  if (!inp.authorized || inp.orderCents <= 0) return { status: "failed", netCents: 0 };
  if (inp.refundCents <= 0) return { status: "settled", netCents: inp.orderCents };
  if (inp.refundCents < inp.orderCents) return { status: "partially_refunded", netCents: inp.orderCents - inp.refundCents };
  return { status: "refunded", netCents: 0 };
}`;
const buggyLedger = `export function ledger(wh: { status: "settled" | "failed"; netCents: number }) {
  if (wh.status === "settled") return { bookedCents: wh.netCents };
  return { bookedCents: 0 };
}`;
const fixedLedger = `export function ledger(wh: { status: "settled" | "partially_refunded" | "refunded" | "failed"; netCents: number }) {
  if (wh.status === "settled" || wh.status === "partially_refunded") return { bookedCents: wh.netCents };
  return { bookedCents: 0 };
}`;
const dagInv = [
  {
    id: 'net-settlement-conservation',
    description: 'Ledger bookedCents must always match checkout netCents',
    violationSmt: '(not (= $ledger-svc.bookedCents $checkout-svc.netCents))',
  },
];

const dagBug = await verifyDistributedChoreography({
  intBounds: { orderCents: { min: 0, max: 10_000 }, refundCents: { min: 0, max: 10_000 } },
  services: [
    { serviceId: 'auth-svc', code: authCode },
    { serviceId: 'checkout-svc', code: checkoutCode, bindings: { 'inp.authorized': 'auth-svc.authorized' } },
    {
      serviceId: 'ledger-svc',
      code: buggyLedger,
      bindings: { 'wh.status': 'checkout-svc.status', 'wh.netCents': 'checkout-svc.netCents' },
    },
  ],
  globalInvariants: dagInv,
});
assert.equal(dagBug.verdict, 'DISTRIBUTED_CHOREOGRAPHY_INVARIANT_VIOLATED');

const dagFixed = await verifyDistributedChoreography({
  intBounds: { orderCents: { min: 0, max: 10_000 }, refundCents: { min: 0, max: 10_000 } },
  services: [
    { serviceId: 'auth-svc', code: authCode },
    { serviceId: 'checkout-svc', code: checkoutCode, bindings: { 'inp.authorized': 'auth-svc.authorized' } },
    {
      serviceId: 'ledger-svc',
      code: fixedLedger,
      bindings: { 'wh.status': 'checkout-svc.status', 'wh.netCents': 'checkout-svc.netCents' },
    },
  ],
  globalInvariants: dagInv,
});
assert.equal(dagFixed.verdict, 'PROVEN_DISTRIBUTED_CHOREOGRAPHY_DUAL_SMT');
console.log(
  `  Buggy DAG Caught: ${dagBug.verdict} (checkout emitted "${dagBug.firstViolation.distributedCounterexampleTrace.servicePayloads['checkout-svc'].status}")`,
);
console.log(`  Fixed DAG Proven: ${dagFixed.verdict}`);

console.log('\n=== 5. POLYGLOT PYTHON (.py) + RUST (.rs) + TYPESCRIPT (.ts) EQUIVALENCE ===');
const pyFee = `def split_adjustment(delta_cents: int) -> int:
    return delta_cents // 2
`;
const rsFee = `pub fn split_adjustment(delta_cents: i64) -> i64 {
    delta_cents / 2
}`;
const tsFee = `export function split_adjustment(delta_cents: number): number {
  return Math.floor(delta_cents / 2);
}`;

const polyNonNeg = await proveCrossLanguageEquivalence({
  pyCode: pyFee,
  rsCode: rsFee,
  tsCode: tsFee,
  safetySpec: { inputBounds: { delta_cents: { min: 0, max: 100_000 } } },
});
assert.equal(polyNonNeg.verdict, 'PROVEN_POLYGLOT_EQUIVALENT_DUAL_SMT');

const polySigned = await proveCrossLanguageEquivalence({
  pyCode: pyFee,
  rsCode: rsFee,
  tsCode: tsFee,
  safetySpec: { inputBounds: { delta_cents: { min: -1000, max: 1000 } } },
});
assert.equal(polySigned.ok, false);

const totalMs = Math.round(performance.now() - tStart);
assert.ok(totalMs < 3000, `Expected < 3000ms showcase runtime, took ${totalMs}ms`);
console.log(`  Non-Negative Domain: ${polyNonNeg.verdict}`);
console.log(
  `  Signed Domain Drift Caught (Python // floor vs Rust / trunc): ok=${polySigned.ok} witness=${JSON.stringify(polySigned.divergenceWitness || polySigned.counterexample || polySigned.disagreementWitness)}`,
);
console.log(`\nCompleted all 5 Wave 5 Paradigm Proofs in ${totalMs}ms (< 3000ms budget).`);
