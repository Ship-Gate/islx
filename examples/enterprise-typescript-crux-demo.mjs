#!/usr/bin/env node
/**
 * Enterprise Structured TypeScript & CEGIS Demo (`examples/enterprise-typescript-crux-demo.mjs`).
 *
 * Demonstrates Spec-by-Disagreement over real TypeScript objects, string unions, and booleans:
 *   `req: { role: "admin" | "editor" | "viewer"; status: "active" | "suspended"; isMfa: boolean; amountCents: number }`
 *   returning `{ allowed: boolean; approvedCents: number; reason: string }`,
 *   with Field-Projected Impact Severity (`CRITICAL` vs `LOW` cosmetic reason-string diffs)
 *   and CEGIS Compiler-Guided LLM Self-Repair!
 */

import {
  startStructuredCruxSession,
  synthesizeCandidatesWithCegisRepair,
  verifyStructuredTsAgainstLock,
} from '../packages/crux-engine/src/index.mjs';

console.log('=== 1. CEGIS COMPILER-GUIDED LLM SELF-REPAIR ===');
const cegis = await synthesizeCandidatesWithCegisRepair({
  intent: 'Authorize corporate card payout with MFA threshold and basis-point limit',
  llmGenerateFn: async ({ mode, candidate, compilerDiagnostic }) => {
    if (mode === 'cegis-compiler-repair') {
      console.log(`  [CEGIS Repair Round ${compilerDiagnostic.round}] Caught ${compilerDiagnostic.errorCode} -> rewriting float division to Math.floor(...)`);
      return {
        ...candidate,
        code: candidate.code.replace('req.amountCents / 2', 'Math.floor(req.amountCents / 2)'),
      };
    }
    return [
      {
        id: 'unsafe-suspended-admin',
        label: 'UNSAFE Draft: Admin bypasses suspension check',
        code: `export function authorizePayout(req: { role: "admin" | "editor" | "viewer"; status: "active" | "suspended"; isMfa: boolean; amountCents: number }) {
          if (req.role === "admin") return { allowed: true, approvedCents: req.amountCents, reason: "ADMIN_OVERRIDE" };
          return { allowed: false, approvedCents: 0, reason: "DENIED" };
        }`,
      },
      {
        id: 'strict-mfa-all-admin',
        label: 'Strict MFA required for all admin payouts',
        code: `export function authorizePayout(req: { role: "admin" | "editor" | "viewer"; status: "active" | "suspended"; isMfa: boolean; amountCents: number }) {
          if (req.status === "suspended") return { allowed: false, approvedCents: 0, reason: "SUSPENDED" };
          if (req.role === "admin" && req.isMfa) return { allowed: true, approvedCents: req.amountCents, reason: "OK" };
          return { allowed: false, approvedCents: 0, reason: "MFA_OR_ROLE_DENIED" };
        }`,
      },
      {
        id: 'editor-half-limit-draft',
        label: 'Editors allowed up to 50% of requested amount with MFA (initially had bare / 2 bug)',
        code: `export function authorizePayout(req: { role: "admin" | "editor" | "viewer"; status: "active" | "suspended"; isMfa: boolean; amountCents: number }) {
          if (req.status === "suspended") return { allowed: false, approvedCents: 0, reason: "SUSPENDED" };
          if (req.role === "admin" && req.isMfa) return { allowed: true, approvedCents: req.amountCents, reason: "OK" };
          if (req.role === "editor" && req.isMfa) return { allowed: true, approvedCents: req.amountCents / 2, reason: "HALF_APPROVED" };
          return { allowed: false, approvedCents: 0, reason: "MFA_OR_ROLE_DENIED" };
        }`,
      },
    ];
  },
});

console.log('\n=== 2. STRUCTURED DUAL-SMT CRUX DISCOVERY (String + Bool + Int) ===');
const session = await startStructuredCruxSession({
  intent: cegis.intent,
  candidates: cegis.validCandidates,
  safetySpec: {
    intBounds: { amountCents: { min: 0, max: 1_000_000 } },
    invariants: [
      {
        id: 'never-authorize-suspended',
        description: 'Suspended accounts must always return allowed == false',
        violationSmt: '(and (= req__status "suspended") $result.allowed)',
      },
    ],
  },
});

let snap = session.getStateSnapshot();
console.log(
  `  Pruned Unsafe Candidates: ${snap.prunedUnsafeCandidates.length} (${snap.prunedUnsafeCandidates[0].id} -> witness ${JSON.stringify(snap.prunedUnsafeCandidates[0].witnessInputs)})`,
);
console.log(
  `  Top Crux [${snap.topCrux.severity} · fields=${JSON.stringify(snap.topCrux.differingFields)}]:`,
  JSON.stringify(snap.topCrux.inputs),
);
for (const o of snap.topCrux.options) {
  console.log(`    - ${o.badge}: ${JSON.stringify(o.expectedOutput)} (${o.rationale})`);
}

snap = await session.choose(snap.topCrux.cruxId, 'option-a', { decidedBy: 'ciso@acme.dev' });
const locked = session.crystallize({ approvedBy: 'ciso@acme.dev', requirementVersion: '1.0.0' });
const check = await verifyStructuredTsAgainstLock(
  locked.lockBundle,
  locked.lockBundle.payload.crystallizedWinner.canonicalCode,
);
console.log(`\n=== 3. STRUCTURED LOCK VERIFICATION ===\n  Verdict: ${check.verdict} (${check.elapsedMs}ms)`);
