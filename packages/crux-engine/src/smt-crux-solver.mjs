/**
 * Dual-SMT Counterfactual Disagreement, Int53 Semantic Fidelity & Severity-Weighted Solver
 * (`packages/crux-engine/src/smt-crux-solver.mjs`).
 *
 * Enforces:
 *   - Requirement 2 (Cross-Runtime Semantic Fidelity): Proves in `Z3` + `cvc5` that every reachable
 *     intermediate `+`, `-`, `*`, `/` and return value stays strictly within `±(2^53 - 1)` and has
 *     zero division-by-zero across the domain, ensuring JS `number`, Wasm `i64`, Rust `i64`, and
 *     Python `int` execute identically.
 *   - Requirement 3 (Severity-Weighted Ranking): Combines operational/financial severity (`CRITICAL`,
 *     `HIGH`, `MEDIUM`) with Shannon Information Gain (`entropyBits`) so critical authorization,
 *     refund-eligibility, or negative-invoice flips are ALWAYS surfaced ahead of 1-cent tie-breakers.
 */

import { createHash } from 'node:crypto';
import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import {
  compileAstToSmtTerm,
  createSandboxedCandidateEvaluator,
  parseCandidateFunction,
} from './candidate-compiler.mjs';

export const CRUX_SEVERITY = Object.freeze({
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
});

export const SEVERITY_WEIGHTS = Object.freeze({
  CRITICAL: 4.0,
  HIGH: 2.5,
  MEDIUM: 1.4,
  LOW: 1.0,
});

function sha256Hex(text) {
  return createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function smtIntLit(v) {
  const b = BigInt(v);
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

export function scoreWitnessLegibility(witnessObj) {
  let penalty = 0;
  for (const rawVal of Object.values(witnessObj)) {
    const v = Math.abs(Number(rawVal));
    if (
      v === 0 ||
      v === 1 ||
      v === 10 ||
      v === 30 ||
      v === 50 ||
      v === 100 ||
      v === 250 ||
      v === 500 ||
      v === 720 ||
      v === 1000 ||
      v === 10000
    ) {
      penalty += 0.4;
    } else if (v <= 31) {
      penalty += 1.5;
    } else if (v % 100 === 0 && v <= 100_000) {
      penalty += 2.5;
    } else if (v % 10 === 0 && v <= 10_000) {
      penalty += 3.5;
    } else if (v <= 1_000) {
      penalty += 7 + Math.log10(v + 1);
    } else {
      penalty += 20 + Math.log10(v + 1) * 4;
    }
  }
  return Math.round((100 / (1 + penalty)) * 1000) / 1000;
}

export function shannonEntropyBits(groupSizes) {
  const total = groupSizes.reduce((a, b) => a + b, 0);
  if (total <= 1) return 0;
  let h = 0;
  for (const count of groupSizes) {
    if (count <= 0) continue;
    const p = count / total;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 10000) / 10000;
}

/**
 * Classifies the operational/financial severity of a behavioral disagreement across candidate outputs.
 * Prevents trivial 1-cent rounding questions from outranking authorization or eligibility flips!
 */
export function classifyDisagreementSeverity(outputs, domainSeverityHint = null) {
  const nums = outputs.map(Number);
  const minOut = Math.min(...nums);
  const maxOut = Math.max(...nums);
  const spread = maxOut - minOut;

  // 1. Authorization / Allow-vs-Deny / Rejection vs Positive Execution / Negative Balance Flip!
  const hasRejectOrDeny = nums.some((v) => v <= 0);
  const hasPositiveGrant = nums.some((v) => v > 0);
  const hasNegativeUnderflow = nums.some((v) => v < -1);
  const hasRejectionSentinel = nums.some((v) => v === -1);
  const hasNonNegativeValid = nums.some((v) => v >= 0);

  if (
    hasNegativeUnderflow ||
    (hasRejectionSentinel && hasNonNegativeValid) ||
    (domainSeverityHint === CRUX_SEVERITY.CRITICAL && hasRejectOrDeny && hasPositiveGrant)
  ) {
    return {
      severity: CRUX_SEVERITY.CRITICAL,
      severityWeight: SEVERITY_WEIGHTS.CRITICAL,
      severityReason: hasNegativeUnderflow
        ? 'Negative balance / credit underflow divergence'
        : 'Allow-vs-Reject / authorization or eligibility flip',
    };
  }

  // 2. Zero-vs-Positive Eligibility Flip (e.g., Day-30 full/partial refund vs $0 expired, or access 1 vs 0)
  if (hasRejectOrDeny && hasPositiveGrant) {
    return {
      severity: spread >= 10 || domainSeverityHint === CRUX_SEVERITY.CRITICAL ? CRUX_SEVERITY.CRITICAL : CRUX_SEVERITY.HIGH,
      severityWeight:
        spread >= 10 || domainSeverityHint === CRUX_SEVERITY.CRITICAL
          ? SEVERITY_WEIGHTS.CRITICAL
          : SEVERITY_WEIGHTS.HIGH,
      severityReason: 'Eligibility boundary flip (grant vs zero/deny)',
    };
  }

  // 3. Material financial spread (> 10 minor units)
  if (spread > 10) {
    return {
      severity: CRUX_SEVERITY.HIGH,
      severityWeight: SEVERITY_WEIGHTS.HIGH,
      severityReason: `Material magnitude spread (${spread} units)`,
    };
  }

  // 4. Unit rounding / tie-breaker (spread <= 10, all same sign)
  return {
    severity: CRUX_SEVERITY.MEDIUM,
    severityWeight: SEVERITY_WEIGHTS.MEDIUM,
    severityReason: `Sub-unit rounding / tie-breaker (${spread} unit delta)`,
  };
}

function buildDomainAssertions(params, safetySpec = {}) {
  const bounds = safetySpec.inputBounds || {};
  const clauses = [];
  for (const p of params) {
    const lo = bounds[p]?.min ?? -1_000_000;
    const hi = bounds[p]?.max ?? 1_000_000_000;
    clauses.push(`(>= ${p} ${smtIntLit(lo)})`);
    clauses.push(`(<= ${p} ${smtIntLit(hi)})`);
  }
  if (safetySpec.domainConstraintSmt) {
    clauses.push(safetySpec.domainConstraintSmt);
  }
  return clauses.length > 0 ? `(and ${clauses.join(' ')})` : 'true';
}

export function buildSafetyAxiomObligations(params, resultSym, safetySpec = {}) {
  const archetype = safetySpec.archetype || 'non-negative-with-error-sentinel';
  const validDomainClauses = [];
  const invalidDomainClauses = [];

  const validBounds = safetySpec.validBounds || {};
  for (const p of params) {
    const minVal = validBounds[p]?.min ?? 0;
    validDomainClauses.push(`(>= ${p} ${smtIntLit(minVal)})`);
    invalidDomainClauses.push(`(< ${p} ${smtIntLit(minVal)})`);
    if (validBounds[p]?.max !== undefined) {
      validDomainClauses.push(`(<= ${p} ${smtIntLit(validBounds[p].max)})`);
      invalidDomainClauses.push(`(> ${p} ${smtIntLit(validBounds[p].max)})`);
    }
  }

  const validCond = validDomainClauses.length ? `(and ${validDomainClauses.join(' ')})` : 'true';
  const invalidCond = invalidDomainClauses.length ? `(or ${invalidDomainClauses.join(' ')})` : 'false';
  const obligations = [];

  if (safetySpec.requireInvalidSentinel !== false && invalidDomainClauses.length > 0) {
    const sentinel = safetySpec.invalidSentinel ?? -1;
    obligations.push({
      id: 'fail-closed-invalid-input-sentinel',
      description: `Inputs outside valid operating bounds must fail closed with sentinel ${sentinel}.`,
      violationSmt: `(and ${invalidCond} (not (= ${resultSym} ${smtIntLit(sentinel)})))`,
    });
  }

  if (archetype === 'conservation-deduction') {
    const primaryParam = safetySpec.primaryAmountParam || params[0];
    obligations.push({
      id: 'non-negative-net-or-policy-reject',
      description: `Valid outputs must never underflow below explicit rejection sentinel (${safetySpec.invalidSentinel ?? -1}).`,
      violationSmt: `(and ${validCond} (< ${resultSym} ${smtIntLit(safetySpec.invalidSentinel ?? -1)}))`,
    });
    obligations.push({
      id: 'net-never-exceeds-gross-conservation',
      description: `Valid outputs must never exceed ${primaryParam} (no phantom money creation).`,
      violationSmt: `(and ${validCond} (> ${resultSym} ${primaryParam}))`,
    });
  } else if (archetype === 'bounded-refund-or-charge') {
    const capParam = safetySpec.capParam || params[0];
    obligations.push({
      id: 'bounded-by-cap',
      description: `Valid output must stay within [0, ${capParam}] (or explicit -1 rejection when configured).`,
      violationSmt: safetySpec.allowRejectOnValid
        ? `(and ${validCond} (or (< ${resultSym} -1) (> ${resultSym} ${capParam})))`
        : `(and ${validCond} (or (< ${resultSym} 0) (> ${resultSym} ${capParam})))`,
    });
  } else if (archetype === 'rate-limit-admission') {
    const capParam = safetySpec.capacityParam || params[1] || params[0];
    obligations.push({
      id: 'non-negative-remaining-tokens-within-capacity',
      description: `Remaining bucket tokens must either reject (-1) or stay within [0, ${capParam}].`,
      violationSmt: `(and ${validCond} (or (< ${resultSym} -1) (> ${resultSym} ${capParam})))`,
    });
  } else if (archetype === 'boolean-authorization') {
    obligations.push({
      id: 'boolean-decision-domain',
      description: 'Authorization decision must strictly return 0 (deny) or 1 (allow).',
      violationSmt: `(not (or (= ${resultSym} 0) (= ${resultSym} 1)))`,
    });
  } else if (archetype === 'non-negative-with-error-sentinel') {
    obligations.push({
      id: 'non-negative-or-sentinel',
      description: 'Output on valid inputs must be non-negative (or explicit -1 rejection sentinel).',
      violationSmt: `(and ${validCond} (< ${resultSym} -1))`,
    });
  }

  for (const custom of safetySpec.customAxioms || []) {
    const expr = custom.violationSmt.replaceAll('$result', resultSym);
    obligations.push({
      id: custom.id,
      description: custom.description || custom.id,
      violationSmt: expr,
    });
  }

  return obligations;
}

export function prepareCandidates(rawCandidates, parseOpts = {}) {
  if (!Array.isArray(rawCandidates) || rawCandidates.length === 0) {
    throw new Error('prepareCandidates requires at least one candidate implementation.');
  }

  const prepared = rawCandidates.map((cand, idx) => {
    const id = cand.id || `candidate-${idx + 1}`;
    const label = cand.label || id;
    const rationale = cand.rationale || '';
    const origin = cand.origin || 'synthesized'; // 'observed-repo-code' | 'synthesized'
    const code = String(cand.code || '').trim();
    const evaluator = createSandboxedCandidateEvaluator(code, parseOpts);
    const smt = compileAstToSmtTerm(evaluator.parsed);
    return {
      id,
      label,
      rationale,
      origin,
      code,
      codeSha256: sha256Hex(code),
      parsed: evaluator.parsed,
      params: smt.params,
      fnName: smt.fnName,
      smtTerm: smt.term,
      smtBranches: smt.branches,
      smtLogic: smt.logic,
      semanticFidelityHazards: smt.semanticFidelityHazards,
      evaluate: evaluator.evaluate,
    };
  });

  const canonicalParams = prepared[0].params;
  for (let i = 1; i < prepared.length; i++) {
    if (prepared[i].params.length !== canonicalParams.length) {
      throw new Error(
        `Candidate "${prepared[i].id}" has ${prepared[i].params.length} param(s), expected ${canonicalParams.length} (${canonicalParams.join(', ')}).`,
      );
    }
    const sameNames = prepared[i].params.every((p, idx) => p === canonicalParams[idx]);
    if (!sameNames) {
      const symMap = new Map();
      prepared[i].params.forEach((p, idx) => symMap.set(p, canonicalParams[idx]));
      const recompiled = compileAstToSmtTerm(prepared[i].parsed, symMap);
      prepared[i].smtTerm = recompiled.term;
      prepared[i].smtBranches = recompiled.branches;
      prepared[i].smtLogic = recompiled.logic;
      prepared[i].semanticFidelityHazards = recompiled.semanticFidelityHazards;
      prepared[i].params = [...canonicalParams];
      const origEval = prepared[i].evaluate;
      prepared[i].evaluate = (inputObjOrArr) => {
        const positional = Array.isArray(inputObjOrArr)
          ? inputObjOrArr
          : canonicalParams.map((cp) => inputObjOrArr[cp]);
        return origEval(positional);
      };
    }
  }

  return { canonicalParams, candidates: prepared };
}

/**
 * Requirement 2: Dual-SMT Cross-Runtime Semantic Fidelity Proof (`±(2^53 - 1)` SafeInt & div-by-0).
 * Ensures JS `number`, Wasm `i64`, Rust `i64`, and Python `int` never diverge due to intermediate overflow!
 */
export async function verifyCandidateSemanticFidelity(
  cand,
  canonicalParams,
  safetySpec = {},
  { timeoutMs = 3000, solverInfo = null } = {},
) {
  const info = solverInfo || detectSmtSolvers();
  const hazards = cand.semanticFidelityHazards || [];
  if (hazards.length === 0) {
    return {
      ok: true,
      tier: 'PROVEN_DUAL_SMT',
      smt2Sha256: null,
      overflowWitness: null,
    };
  }

  const domainAssert = buildDomainAssertions(canonicalParams, safetySpec);
  const decls = canonicalParams.map((p) => `(declare-const ${p} Int)`).join('\n');
  const combinedHazard =
    hazards.length === 1
      ? hazards[0].violationSmt
      : `(or ${hazards.map((h) => h.violationSmt).join(' ')})`;

  const smt2 = [
    `(set-logic ${cand.smtLogic})`,
    `(set-option :produce-models true)`,
    decls,
    `(assert ${domainAssert})`,
    `(assert ${combinedHazard})`,
    `(check-sat)`,
    `(get-model)`,
    ``,
  ].join('\n');

  const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
  if (res.tier === 'PROVEN_DUAL_SMT') {
    return {
      ok: true,
      tier: 'PROVEN_DUAL_SMT',
      z3Status: res.z3.status,
      cvc5Status: res.cvc5.status,
      elapsedMs: res.elapsedMs,
      smt2Sha256: sha256Hex(smt2),
      overflowWitness: null,
    };
  }

  const witnessInputs = {};
  if (res.counterexample) {
    for (const p of canonicalParams) {
      witnessInputs[p] = Number(res.counterexample[p] ?? 0);
    }
  }

  return {
    ok: false,
    tier: res.tier,
    z3Status: res.z3.status,
    cvc5Status: res.cvc5.status,
    elapsedMs: res.elapsedMs,
    smt2Sha256: sha256Hex(smt2),
    overflowWitness: witnessInputs,
  };
}

/**
 * Stage 1: Prunes any candidate that violates either:
 *   (A) Cross-Runtime Semantic Fidelity (`±(2^53 - 1)` SafeInt overflow / div-by-zero), OR
 *   (B) Orthogonal Domain Safety Axioms (`conservation`, `caps`, `invalid-sentinel`)
 * in parallel via Dual-SMT (`Z3` + `cvc5`).
 */
export async function pruneCandidatesAgainstSafetyAxioms(
  preparedCandidates,
  canonicalParams,
  safetySpec = {},
  { timeoutMs = 3500, solverInfo = null } = {},
) {
  const info = solverInfo || detectSmtSolvers();
  const domainAssert = buildDomainAssertions(canonicalParams, safetySpec);

  const evaluated = await Promise.all(
    preparedCandidates.map(async (cand) => {
      // 1A. Check Cross-Runtime Semantic Fidelity (`Int53` intermediate overflow + div-by-0)
      const fidelity = await verifyCandidateSemanticFidelity(cand, canonicalParams, safetySpec, {
        timeoutMs,
        solverInfo: info,
      });
      if (!fidelity.ok) {
        return {
          safe: false,
          prunedRecord: {
            id: cand.id,
            label: cand.label,
            origin: cand.origin,
            rationale: cand.rationale,
            reasonCode: 'SEMANTIC_FIDELITY_INT53_OVERFLOW_OR_DIV0',
            violation: {
              obligationId: 'cross-runtime-safe-int53-fidelity',
              description:
                'Intermediate arithmetic exceeds IEEE-754 MAX_SAFE_INTEGER (±(2^53-1)) or divides by zero, breaking JS/Wasm/Rust/Python equivalence.',
              tier: fidelity.tier,
              witnessInputs: fidelity.overflowWitness,
              concreteOutput: null,
              smt2Sha256: fidelity.smt2Sha256,
            },
            obligationReceipts: [],
          },
        };
      }

      // 1B. Check Domain Safety Axioms (combined with `(define-fun __res () Int ...)` so `cand.smtTerm` is evaluated ONCE!)
      const obligations = buildSafetyAxiomObligations(canonicalParams, '__res', safetySpec);
      const obligationReceipts = [
        {
          obligationId: 'cross-runtime-safe-int53-fidelity',
          tier: fidelity.tier,
          z3Status: fidelity.z3Status,
          cvc5Status: fidelity.cvc5Status,
          elapsedMs: fidelity.elapsedMs,
          smt2Sha256: fidelity.smt2Sha256,
        },
      ];

      const decls = canonicalParams.map((p) => `(declare-const ${p} Int)`).join('\n');
      for (const ob of obligations) {
        const liftedViolation =
          Array.isArray(cand.smtBranches) && cand.smtBranches.length > 0 && cand.smtBranches.length <= 16
            ? `(or ${cand.smtBranches
                .map((b) => `(and ${b.guard} ${ob.violationSmt.replaceAll('__res', b.value)})`)
                .join(' ')})`
            : null;
        const smt2 = [
          `(set-logic ${cand.smtLogic})`,
          `(set-option :produce-models true)`,
          decls,
          `(assert ${domainAssert})`,
          ...(liftedViolation
            ? [`(assert ${liftedViolation})`]
            : [`(define-fun __res () Int ${cand.smtTerm})`, `(assert ${ob.violationSmt})`]),
          `(check-sat)`,
          `(get-model)`,
          ``,
        ].join('\n');

        const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
        obligationReceipts.push({
          obligationId: ob.id,
          tier: res.tier,
          z3Status: res.z3.status,
          cvc5Status: res.cvc5.status,
          elapsedMs: res.elapsedMs,
          smt2Sha256: sha256Hex(smt2),
        });

        if (res.tier !== 'PROVEN_DUAL_SMT') {
          const witnessInputs = {};
          if (res.counterexample) {
            for (const p of canonicalParams) {
              witnessInputs[p] = Number(res.counterexample[p] ?? 0);
            }
          }
          const concreteOutput =
            Object.keys(witnessInputs).length === canonicalParams.length
              ? cand.evaluate(witnessInputs)
              : null;

          return {
            safe: false,
            prunedRecord: {
              id: cand.id,
              label: cand.label,
              origin: cand.origin,
              rationale: cand.rationale,
              reasonCode: 'SAFETY_AXIOM_PRUNED',
              violation: {
                obligationId: ob.id,
                description: ob.description,
                tier: res.tier,
                solverAgreement: res.solverAgreement,
                witnessInputs,
                concreteOutput,
                smt2Sha256: sha256Hex(smt2),
              },
              obligationReceipts,
            },
          };
        }
      }

      return {
        safe: true,
        candRecord: {
          ...cand,
          semanticFidelityReceipt: fidelity,
          safetyProofReceipts: obligationReceipts,
        },
      };
    }),
  );

  const safeCandidates = [];
  const prunedUnsafeCandidates = [];
  for (const item of evaluated) {
    if (item.safe) safeCandidates.push(item.candRecord);
    else prunedUnsafeCandidates.push(item.prunedRecord);
  }

  return {
    safeCandidates,
    prunedUnsafeCandidates,
    solverInfo: info,
  };
}

/**
 * Stage 2: Dual-SMT Pairwise Equivalence OR Human-Legible Minimal Disagreement Witness Search.
 */
export async function proveEquivalenceOrFindMinimalWitness(
  candA,
  candB,
  canonicalParams,
  safetySpec = {},
  { timeoutMs = 3500, solverInfo = null, excludeWitnesses = [] } = {},
) {
  const info = solverInfo || detectSmtSolvers();
  const logic = candA.smtLogic === 'QF_NIA' || candB.smtLogic === 'QF_NIA' ? 'QF_NIA' : 'QF_LIA';
  const domainAssert = buildDomainAssertions(canonicalParams, safetySpec);
  const decls = canonicalParams.map((p) => `(declare-const ${p} Int)`).join('\n');

  const exclusionClauses = excludeWitnesses.map((w) => {
    const eqs = canonicalParams.map((p) => `(= ${p} ${smtIntLit(w[p])})`);
    return `(not (and ${eqs.join(' ')}))`;
  });
  const exclusionAssert = exclusionClauses.length ? `(assert (and ${exclusionClauses.join(' ')}))` : '';

  const canLiftPair =
    Array.isArray(candA.smtBranches) &&
    Array.isArray(candB.smtBranches) &&
    candA.smtBranches.length > 0 &&
    candB.smtBranches.length > 0 &&
    candA.smtBranches.length * candB.smtBranches.length <= 25;

  const diffBodyLines = canLiftPair
    ? [
        `(assert (or ${candA.smtBranches
          .flatMap((bA) =>
            candB.smtBranches.map((bB) => `(and ${bA.guard} ${bB.guard} (not (= ${bA.value} ${bB.value})))`),
          )
          .join(' ')}))`,
      ]
    : [
        `(define-fun __outA () Int ${candA.smtTerm})`,
        `(define-fun __outB () Int ${candB.smtTerm})`,
        `(assert (not (= __outA __outB)))`,
      ];

  const fullSmt2 = [
    `(set-logic ${logic})`,
    `(set-option :produce-models true)`,
    decls,
    `(assert ${domainAssert})`,
    exclusionAssert,
    ...diffBodyLines,
    `(check-sat)`,
    `(get-model)`,
    ``,
  ]
    .filter(Boolean)
    .join('\n');

  const fullRes = await runDualSmtSolver(fullSmt2, { timeoutMs, solverInfo: info });

  if (fullRes.tier === 'PROVEN_DUAL_SMT') {
    return {
      equivalent: true,
      tier: 'PROVEN_EQUIVALENT_DUAL_SMT',
      solverAgreement: true,
      witness: null,
      smt2Sha256: sha256Hex(fullSmt2),
      elapsedMs: fullRes.elapsedMs,
    };
  }

  if (fullRes.tier !== 'FALSIFIED_SMT' || !fullRes.counterexample) {
    return {
      equivalent: false,
      tier: fullRes.tier,
      solverAgreement: fullRes.solverAgreement,
      witness: null,
      smt2Sha256: sha256Hex(fullSmt2),
      elapsedMs: fullRes.elapsedMs,
    };
  }

  // Refine witness for maximum human legibility (clean boundary numbers like 0, 1, 10, 30, 50, 100, 720, 1000)
  const roundValues = [0, 1, 2, 5, 10, 24, 30, 50, 100, 250, 500, 720, 1000];
  const roundTierConstraint = `(and ${canonicalParams
    .map((p) => `(or ${roundValues.map((v) => `(= ${p} ${smtIntLit(v)})`).join(' ')})`)
    .join(' ')})`;
  const smallTierConstraint = `(and ${canonicalParams
    .map((p) => `(and (>= ${p} 0) (<= ${p} 100))`)
    .join(' ')})`;
  const mediumTierConstraint = `(and ${canonicalParams
    .map((p) => `(and (>= ${p} -10) (<= ${p} 10000))`)
    .join(' ')})`;

  let chosenModel = fullRes.counterexample;
  let chosenSmtSha = sha256Hex(fullSmt2);

  for (const tierConstraint of [roundTierConstraint, smallTierConstraint, mediumTierConstraint]) {
    const tierSmt2 = [
      `(set-logic ${logic})`,
      `(set-option :produce-models true)`,
      decls,
      `(assert ${domainAssert})`,
      exclusionAssert,
      `(assert ${tierConstraint})`,
      ...diffBodyLines,
      `(check-sat)`,
      `(get-model)`,
      ``,
    ]
      .filter(Boolean)
      .join('\n');

    const tierRes = await runDualSmtSolver(tierSmt2, { timeoutMs: 1200, solverInfo: info });
    if (tierRes.tier === 'FALSIFIED_SMT' && tierRes.counterexample) {
      chosenModel = tierRes.counterexample;
      chosenSmtSha = sha256Hex(tierSmt2);
      break;
    }
  }

  const witnessInputs = {};
  for (const p of canonicalParams) {
    witnessInputs[p] = Number(chosenModel[p] ?? 0);
  }
  const outA = candA.evaluate(witnessInputs);
  const outB = candB.evaluate(witnessInputs);

  return {
    equivalent: false,
    tier: 'DISAGREEMENT_WITNESSED_DUAL_SMT',
    solverAgreement: fullRes.solverAgreement,
    witness: {
      inputs: witnessInputs,
      outputA: outA,
      outputB: outB,
      legibilityScore: scoreWitnessLegibility(witnessInputs),
    },
    smt2Sha256: chosenSmtSha,
    elapsedMs: fullRes.elapsedMs,
  };
}

/**
 * Partitions surviving candidates into exact Dual-SMT equivalence classes and ranks
 * Crux Cards by **Severity Weight × Shannon Information Gain** (`Requirement 3`).
 */
export async function partitionAndRankCruxes(
  survivingCandidates,
  canonicalParams,
  safetySpec = {},
  { timeoutMs = 3500, solverInfo = null, pinnedWitnesses = [], domainSeverityHint = null } = {},
) {
  const info = solverInfo || detectSmtSolvers();
  if (survivingCandidates.length === 0) {
    return {
      semanticClasses: [],
      entropyBits: 0,
      converged: false,
      cruxes: [],
    };
  }

  const classes = [];
  const witnessMap = new Map();

  for (const cand of survivingCandidates) {
    let mergedInto = null;
    for (const cls of classes) {
      const check = await proveEquivalenceOrFindMinimalWitness(
        cls.representative,
        cand,
        canonicalParams,
        safetySpec,
        { timeoutMs, solverInfo: info, excludeWitnesses: pinnedWitnesses },
      );
      if (check.equivalent) {
        cls.members.push(cand);
        cls.equivalenceProofs.push({
          candidateA: cls.representative.id,
          candidateB: cand.id,
          smt2Sha256: check.smt2Sha256,
        });
        mergedInto = cls;
        break;
      } else if (check.witness) {
        const key = JSON.stringify(check.witness.inputs);
        if (!witnessMap.has(key)) {
          witnessMap.set(key, {
            inputs: check.witness.inputs,
            legibilityScore: check.witness.legibilityScore,
            smt2Sha256: check.smt2Sha256,
          });
        }
      }
    }
    if (!mergedInto) {
      classes.push({
        classId: `sem-${classes.length + 1}`,
        representative: cand,
        members: [cand],
        equivalenceProofs: [],
      });
    }
  }

  // Pairwise check across remaining class representatives in parallel
  const pairJobs = [];
  for (let i = 0; i < classes.length; i++) {
    for (let j = i + 1; j < classes.length; j++) {
      pairJobs.push(
        proveEquivalenceOrFindMinimalWitness(
          classes[i].representative,
          classes[j].representative,
          canonicalParams,
          safetySpec,
          { timeoutMs, solverInfo: info, excludeWitnesses: pinnedWitnesses },
        ),
      );
    }
  }
  const pairResults = await Promise.all(pairJobs);
  for (const check of pairResults) {
    if (!check.equivalent && check.witness) {
      const key = JSON.stringify(check.witness.inputs);
      if (!witnessMap.has(key)) {
        witnessMap.set(key, {
          inputs: check.witness.inputs,
          legibilityScore: check.witness.legibilityScore,
          smt2Sha256: check.smt2Sha256,
        });
      }
    }
  }

  const currentEntropyBits = shannonEntropyBits(classes.map(() => 1));
  if (classes.length <= 1) {
    return {
      semanticClasses: classes,
      entropyBits: 0,
      converged: classes.length === 1,
      cruxes: [],
    };
  }

  const rankedCruxes = [];
  let cruxIdx = 1;
  for (const w of witnessMap.values()) {
    const outcomeBuckets = new Map();
    for (const cls of classes) {
      const outVal = cls.representative.evaluate(w.inputs);
      if (!outcomeBuckets.has(outVal)) {
        outcomeBuckets.set(outVal, []);
      }
      outcomeBuckets.get(outVal).push(cls);
    }
    if (outcomeBuckets.size <= 1) continue;

    const distinctOutputs = [...outcomeBuckets.keys()];
    const sevMeta = classifyDisagreementSeverity(distinctOutputs, domainSeverityHint);
    const groupSizes = [...outcomeBuckets.values()].map((arr) => arr.length);
    const informationGainBits = shannonEntropyBits(groupSizes);
    const expectedRemainingBits = Math.max(
      0,
      Math.round((currentEntropyBits - informationGainBits) * 10000) / 10000,
    );

    const priorityScore =
      Math.round(
        (sevMeta.severityWeight * informationGainBits + 0.05 * w.legibilityScore) * 10000,
      ) / 10000;

    const options = [...outcomeBuckets.entries()]
      .sort((a, b) => Number(a[0]) - Number(b[0]))
      .map(([outputVal, matchingClasses], optIdx) => {
        const optLetter = String.fromCharCode(65 + optIdx);
        const allMembers = matchingClasses.flatMap((c) => c.members);
        const observedMember = allMembers.find((m) => m.origin === 'observed-repo-code');
        const rep = observedMember || matchingClasses[0].representative;
        return {
          optionId: `option-${optLetter.toLowerCase()}`,
          badge: `Option ${optLetter}`,
          expectedOutput: outputVal,
          matchesObservedRepoCode: Boolean(observedMember),
          epistemicStatus: observedMember ? 'OBSERVED_UNAPPROVED_CODE_BEHAVIOR' : 'CANDIDATE_POLICY',
          summary:
            outputVal === -1
              ? `Reject / Deny (-1) — ${rep.label}`
              : `Return ${outputVal} — ${rep.label}`,
          rationale: rep.rationale || rep.label,
          survivingClassIds: matchingClasses.map((c) => c.classId),
          survivingCandidateIds: allMembers.map((m) => m.id),
        };
      });

    rankedCruxes.push({
      cruxId: `crux-${cruxIdx++}`,
      inputs: w.inputs,
      severity: sevMeta.severity,
      severityWeight: sevMeta.severityWeight,
      severityReason: sevMeta.severityReason,
      informationGainBits,
      expectedRemainingBits,
      legibilityScore: w.legibilityScore,
      priorityScore,
      smt2Sha256: w.smt2Sha256,
      options,
    });
  }

  // Requirement 3: Rank by Severity-Weighted Priority Score (`severityWeight * infoGain + legibility`)!
  rankedCruxes.sort((a, b) => {
    if (Math.abs(b.priorityScore - a.priorityScore) > 0.001) {
      return b.priorityScore - a.priorityScore;
    }
    if (Math.abs(b.informationGainBits - a.informationGainBits) > 0.001) {
      return b.informationGainBits - a.informationGainBits;
    }
    return b.legibilityScore - a.legibilityScore;
  });

  rankedCruxes.forEach((c, idx) => {
    c.cruxId = `crux-${idx + 1}`;
  });

  return {
    semanticClasses: classes,
    entropyBits: currentEntropyBits,
    converged: false,
    cruxes: rankedCruxes,
  };
}

export async function runMutantSufficiencyAudit(
  winnerCandidate,
  canonicalParams,
  pinnedLaws,
  safetySpec = {},
  { solverInfo = null } = {},
) {
  const info = solverInfo || detectSmtSolvers();
  const src = winnerCandidate.code;
  const rawMutantSources = new Set();

  const relPatterns = [
    ['<=', '<'],
    ['>=', '>'],
    ['<', '<='],
    ['>', '>='],
  ];
  for (const [fromOp, toOp] of relPatterns) {
    let idx = src.indexOf(fromOp);
    while (idx !== -1) {
      if ((fromOp === '<' || fromOp === '>') && src[idx + 1] === '=') {
        idx = src.indexOf(fromOp, idx + 2);
        continue;
      }
      rawMutantSources.add(src.slice(0, idx) + toOp + src.slice(idx + fromOp.length));
      idx = src.indexOf(fromOp, idx + fromOp.length);
    }
  }

  if (src.includes('Math.floor')) {
    rawMutantSources.add(src.replace('Math.floor', 'Math.ceil'));
  }
  if (src.includes('Math.ceil')) {
    rawMutantSources.add(src.replace('Math.ceil', 'Math.floor'));
  }

  const lastReturnIdx = src.lastIndexOf('return ');
  if (lastReturnIdx !== -1) {
    const semiIdx = src.indexOf(';', lastReturnIdx);
    const endIdx = semiIdx !== -1 ? semiIdx : src.lastIndexOf('}');
    if (endIdx > lastReturnIdx) {
      const retExpr = src.slice(lastReturnIdx + 7, endIdx).trim();
      rawMutantSources.add(
        `${src.slice(0, lastReturnIdx)}return (${retExpr}) + 1;${src.slice(semiIdx !== -1 ? semiIdx + 1 : endIdx)}`,
      );
      rawMutantSources.add(
        `${src.slice(0, lastReturnIdx)}return (${retExpr}) - 1;${src.slice(semiIdx !== -1 ? semiIdx + 1 : endIdx)}`,
      );
    }
  }

  const candidateMutants = [];
  let mIdx = 0;
  for (const mSrc of rawMutantSources) {
    if (mSrc === src) continue;
    try {
      const parsed = parseCandidateFunction(mSrc);
      const evalr = createSandboxedCandidateEvaluator(mSrc);
      const smt = compileAstToSmtTerm(parsed);
      candidateMutants.push({
        id: `mutant-${++mIdx}`,
        code: mSrc,
        parsed,
        smtTerm: smt.term,
        smtLogic: smt.logic,
        semanticFidelityHazards: smt.semanticFidelityHazards,
        evaluate: evalr.evaluate,
      });
    } catch {
      // Syntactically invalid mutant skipped
    }
  }

  const results = await Promise.all(
    candidateMutants.map(async (mCand) => {
      const eqCheck = await proveEquivalenceOrFindMinimalWitness(
        winnerCandidate,
        mCand,
        canonicalParams,
        safetySpec,
        { solverInfo: info },
      );
      if (eqCheck.equivalent) return null;

      let killedBy = null;
      for (const law of pinnedLaws) {
        const mOut = mCand.evaluate(law.inputs);
        if (mOut !== law.expectedOutput) {
          killedBy = `pinned-law:${law.cruxId}`;
          break;
        }
      }
      if (!killedBy) {
        const safetyCheck = await pruneCandidatesAgainstSafetyAxioms(
          [mCand],
          canonicalParams,
          safetySpec,
          { solverInfo: info },
        );
        if (safetyCheck.prunedUnsafeCandidates.length > 0) {
          killedBy = `safety-axiom:${safetyCheck.prunedUnsafeCandidates[0].violation.obligationId}`;
        }
      }
      return {
        mutantId: mCand.id,
        killed: Boolean(killedBy),
        killedBy,
        disagreementWitness: eqCheck.witness?.inputs || null,
      };
    }),
  );

  const nonEq = results.filter(Boolean);
  const killed = nonEq.filter((r) => r.killed).length;

  return {
    nonEquivalentMutants: nonEq.length,
    killedMutants: killed,
    killRatio: nonEq.length === 0 ? 1 : Math.round((killed / nonEq.length) * 10000) / 10000,
    details: nonEq,
  };
}
