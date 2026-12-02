#!/usr/bin/env node
/**
 * Complete Three-Pillar Platform Showcase (`examples/full-trilogy-demo.mjs`).
 *
 * Runs the entire human + AI post-syntax lifecycle end-to-end:
 *   1. Pillar 1 (Spec-by-Disagreement): Prompt -> Dual-SMT Crux -> v1.0.0 Signed Law + 145B Wasm
 *   2. Pillar 2 (Post-Git Causal VCS): Real `.git` repository with concurrent `agent/pricing` +
 *      `agent/checkout` branches (`0` git text conflicts) -> cross-file `import` collision blocked!
 *   3. Pillar 3 (Zero-Trust Commons + Reality Self-Falsification):
 *      - Malicious Wasm host import blocked (`AMBIENT_WASM_IMPORT_FORBIDDEN`)
 *      - Clean 0-import `.cruxpkg` imported & independently re-proven in Z3 + cvc5
 *      - Live DST clock-skew anomaly captured by Reality Sentinel -> evolved to `v1.1.0` -> `v1.0.0` revoked!
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createRealityMonitoredCapability,
  evolveLockFromRealitySeed,
  generateCruxSignerKeyPair,
  importAndVerifyCapabilityPackage,
  publishProofCarryingPackage,
  startCruxSession,
  verifyGitConcurrentBranchMerge,
  verifyWasmZeroAmbientAuthority,
} from '../packages/crux-engine/src/index.mjs';

const GIT_ENV = {
  PATH: '/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin',
  LANG: 'C',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'Trilogy Demo',
  GIT_AUTHOR_EMAIL: 'demo@example.invalid',
  GIT_COMMITTER_NAME: 'Trilogy Demo',
  GIT_COMMITTER_EMAIL: 'demo@example.invalid',
};

const tmp = mkdtempSync(join(tmpdir(), 'crux-trilogy-'));

try {
  const keys = generateCruxSignerKeyPair();

  console.log('=== PILLAR 1 · SPEC-BY-DISAGREEMENT ("Within 30 Days" -> v1.0.0 Law) ===');
  const s1 = await startCruxSession({ intent: 'Customers can receive a refund within 30 days.' });
  let snap = s1.getStateSnapshot();
  while (!snap.converged) {
    const opt = snap.topCrux.options.find((o) =>
      o.survivingCandidateIds.includes('through-day-30-inclusive'),
    );
    snap = await s1.choose(snap.topCrux.cruxId, opt.optionId, { decidedBy: 'founder@acme.dev' });
  }
  const v1 = await s1.crystallize({
    approvedBy: 'founder@acme.dev',
    requirementVersion: '1.0.0',
    signerKeyPair: keys,
  });
  console.log(
    `  Locked v1.0.0 (${v1.lockBundle.payload.crystallizedWinner.candidateId}) -> ${v1.targets.wasmBytes.length}B 0-import Wasm + TS + Python + Rust`,
  );

  console.log('\n=== PILLAR 2 · NATIVE GIT CONCURRENT BRANCH MERGE GUARD ===');
  const gitRepo = join(tmp, 'git-commerce');
  mkdirSync(join(gitRepo, 'src'), { recursive: true });
  writeFileSync(
    join(gitRepo, 'src/pricing.ts'),
    `export function applyFloorPrice(priceCents: number, couponCents: number): number {\n  return Math.max(100, priceCents - couponCents);\n}\n`,
  );
  writeFileSync(
    join(gitRepo, 'src/checkout.ts'),
    `import { applyFloorPrice } from './pricing.ts';\nexport function computeFinalCharge(priceCents: number, couponCents: number): number {\n  return applyFloorPrice(priceCents, couponCents) - 50;\n}\n`,
  );
  execFileSync('git', ['-C', gitRepo, 'init', '-b', 'main', '-q'], { env: GIT_ENV });
  execFileSync('git', ['-C', gitRepo, 'add', '.'], { env: GIT_ENV });
  execFileSync('git', ['-C', gitRepo, 'commit', '-q', '-m', 'init'], { env: GIT_ENV });

  execFileSync('git', ['-C', gitRepo, 'checkout', '-b', 'agent/pricing', '-q'], { env: GIT_ENV });
  writeFileSync(
    join(gitRepo, 'src/pricing.ts'),
    `export function applyFloorPrice(priceCents: number, couponCents: number): number {\n  return Math.max(60, priceCents - couponCents);\n}\n`,
  );
  execFileSync('git', ['-C', gitRepo, 'commit', '-am', 'lower floor', '-q'], { env: GIT_ENV });

  execFileSync('git', ['-C', gitRepo, 'checkout', 'main', '-q'], { env: GIT_ENV });
  execFileSync('git', ['-C', gitRepo, 'checkout', '-b', 'agent/checkout', '-q'], { env: GIT_ENV });
  writeFileSync(
    join(gitRepo, 'src/checkout.ts'),
    `import { applyFloorPrice } from './pricing.ts';\nexport function computeFinalCharge(priceCents: number, couponCents: number): number {\n  return applyFloorPrice(priceCents, couponCents) - 80;\n}\n`,
  );
  execFileSync('git', ['-C', gitRepo, 'commit', '-am', 'raise vip credit', '-q'], { env: GIT_ENV });

  const gitMerge = await verifyGitConcurrentBranchMerge({
    repoRoot: gitRepo,
    branchA: 'agent/pricing',
    branchB: 'agent/checkout',
    inputBounds: { priceCents: { min: 100, max: 5000 }, couponCents: { min: 0, max: 500 } },
    invariantViolationSmt: '(< $final 0)',
  });
  console.log(
    `  Git Text Conflict: ${gitMerge.gitTextConflict} | Cross-File Verdict: ${gitMerge.verdict} | Witness: ${JSON.stringify(gitMerge.blockedPipeline.collisionCounterexample)}`,
  );

  console.log('\n=== PILLAR 3 · ZERO-TRUST COMMONS & SELF-FALSIFYING REALITY EVOLUTION ===');
  const evilWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e,
    0x02, 0x0d, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x05, 0x73, 0x74, 0x65, 0x61, 0x6c, 0x00, 0x00,
  ]);
  console.log(`  Malicious Wasm Supply-Chain Probe: ${verifyWasmZeroAmbientAuthority(evilWasm).code}`);

  const pkg = publishProofCarryingPackage({
    packageId: '@commons/thirty-day-refund',
    lockBundle: v1.lockBundle,
    wasmBytes: v1.targets.wasmBytes,
    publisherKeyPair: keys,
  });
  const imported = await importAndVerifyCapabilityPackage(pkg);
  console.log(
    `  Zero-Trust Package Import: ${imported.verdict} (Wasm Host Imports = ${imported.wasmHostImports}, Output(2500, 30, 725) = ${imported.executeWasm(2500, 30, 725)})`,
  );

  const monitor = await createRealityMonitoredCapability(v1.lockBundle, {
    wasmBytes: v1.targets.wasmBytes,
  });
  const prodAnomaly = monitor.invoke({ paidCents: 2500, elapsedDays: 30, elapsedHours: 719 });
  console.log(
    `  Live Prod DST Skew Captured: ${prodAnomaly.realitySeed.seedId} (${prodAnomaly.realitySeed.breachKind})`,
  );

  const evo = await evolveLockFromRealitySeed({
    previousLockBundle: v1.lockBundle,
    realitySeed: prodAnomaly.realitySeed,
    evolutionCandidates: [
      {
        id: 'strict-720h',
        label: 'Enforce physical <= 720h under DST skew',
        code: `export function evaluate_refund_cents(paidCents: number, elapsedDays: number, elapsedHours: number): number {
          if (paidCents < 0 || elapsedDays < 0 || elapsedHours < 0) return -1;
          return elapsedHours <= 720 ? paidCents : 0;
        }`,
      },
      {
        id: 'lenient-day-or-hour',
        label: 'Grant refund if elapsedDays <= 30 OR elapsedHours <= 720',
        code: `export function evaluate_refund_cents(paidCents: number, elapsedDays: number, elapsedHours: number): number {
          if (paidCents < 0 || elapsedDays < 0 || elapsedHours < 0) return -1;
          return (elapsedDays <= 30 || elapsedHours <= 720) ? paidCents : 0;
        }`,
      },
    ],
  });
  let evoSnap = evo.session.getStateSnapshot();
  while (!evoSnap.converged) {
    evoSnap = await evo.session.choose(evoSnap.topCrux.cruxId, 'option-b', {
      decidedBy: 'founder@acme.dev',
    });
  }
  const v1_1 = await evo.finalizeEvolution({ approvedBy: 'founder@acme.dev', signerKeyPair: keys });
  const revokedImport = await importAndVerifyCapabilityPackage(pkg, {
    revocations: [v1_1.revocationCertificate],
  });
  console.log(
    `  Evolved to v${v1_1.lockBundle.payload.requirementVersion} | Stale v1.0.0 Import Verdict: ${revokedImport.verdict}`,
  );
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
