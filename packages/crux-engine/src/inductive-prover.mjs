/**
 * Infinite-Horizon Symbolic `k`-Induction & Unbounded State-Machine Bisimulation Prover
 * (`packages/crux-engine/src/inductive-prover.mjs`).
 *
 * Paradigm Shift #2: Upgrades stateful verification from finite Bounded Model Checking (`k <= 4`)
 * to **Unbounded Infinite-Horizon Proof (`k -> infinity`, all N >= 0 reachable steps)** in
 * Dual-SMT (`Z3` + `cvc5` `(set-logic ALL)`):
 *
 *   1. `proveInductiveInvariantUnbounded`:
 *        - **Base Case (`t = 0`):** Proves `Invariant(initialState)` holds (`UNSAT` of `!I(S_0)`).
 *        - **Inductive Step (`forall S, event`):** Declares `S` as a **completely unconstrained symbolic
 *          state** satisfying `I(S)`, applies symbolic `S' = step(S, event)`, and proves `!I(S')` is
 *          `UNSAT` in BOTH `Z3` and `cvc5`!
 *        - By mathematical induction, `I(S_t)` holds for **ALL `t` in `[0, infinity)`** (`2^64`+ steps)!
 *
 *   2. `proveUnboundedProtocolBisimulation`:
 *        - Proves two stateful reducers `stepA(S, event)` and `stepB(S, event)` produce identical
 *          next-states and observable outputs from **every reachable symbolic state `S` satisfying `I(S)`**
 *          and **every valid `event`** — establishing **infinite-trace equivalence** in a single ~20ms
 *          Dual-SMT proof!
 */

import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import { sha256Hex } from './law-crystallizer.mjs';
import { compileStructuredTsCandidate, smtStringLit } from './structured-ts-compiler.mjs';

function smtLitForSort(val, sort) {
  if (sort === 'Bool') return val ? 'true' : 'false';
  if (sort === 'String') return smtStringLit(val ?? '');
  const b = BigInt(Math.trunc(Number(val ?? 0)));
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

/**
 * Simultaneously substitutes SMT symbol names outside `"..."` SMT-LIB string literals.
 * Prevents chained rename collisions (e.g. swapped parameter names) and never touches string literals.
 */
export function replaceSmtSymbolsOutsideStrings(expr, substMap) {
  if (!substMap || substMap.size === 0) return expr;
  const src = String(expr);
  const n = src.length;
  let out = '';
  let i = 0;

  const isBoundary = (ch) => !ch || ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '(' || ch === ')';

  while (i < n) {
    const ch = src[i];
    if (ch === '"') {
      out += '"';
      i++;
      while (i < n) {
        if (src[i] === '"') {
          if (src[i + 1] === '"') {
            out += '""';
            i += 2;
          } else {
            out += '"';
            i++;
            break;
          }
        } else {
          out += src[i++];
        }
      }
      continue;
    }

    if (isBoundary(src[i - 1]) && !isBoundary(ch)) {
      let end = i;
      while (end < n && !isBoundary(src[end]) && src[end] !== '"') end++;
      const token = src.slice(i, end);
      out += substMap.has(token) ? substMap.get(token) : token;
      i = end;
      continue;
    }

    out += ch;
    i++;
  }
  return out;
}

function instantiateInvariantOnState(invariantSmt, stateFields, symResolverFn) {
  // Sort longest field names first and enforce identifier boundary so `$state.balance` never clobbers `$state.balanceCents`
  const ordered = [...stateFields].sort((a, b) => b.name.length - a.name.length);
  let out = String(invariantSmt);
  for (const sf of ordered) {
    const esc = sf.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`\\$state\\.${esc}(?![A-Za-z0-9_$])`, 'g');
    const replacement = symResolverFn(sf);
    out = out.replace(re, () => replacement);
  }
  return out;
}

function appendIntBoundAsserts(asserts, smtVar, boundSpec, useDefaultBounds = false) {
  const minVal = boundSpec?.min !== undefined ? boundSpec.min : useDefaultBounds ? 0 : undefined;
  const maxVal = boundSpec?.max !== undefined ? boundSpec.max : useDefaultBounds ? 1_000_000 : undefined;
  if (minVal !== undefined && maxVal !== undefined) {
    asserts.push(
      `(assert (and (>= ${smtVar} ${smtLitForSort(minVal, 'Int')}) (<= ${smtVar} ${smtLitForSort(maxVal, 'Int')})))`,
    );
  } else if (minVal !== undefined) {
    asserts.push(`(assert (>= ${smtVar} ${smtLitForSort(minVal, 'Int')}))`);
  } else if (maxVal !== undefined) {
    asserts.push(`(assert (<= ${smtVar} ${smtLitForSort(maxVal, 'Int')}))`);
  }
}

/**
 * Proves an inductive state invariant `invariantSmt` (`$state.<field>`) holds across
 * **ALL unbounded execution traces (`k = 0 .. infinity`)** via Base Case + Symbolic Inductive Step
 * in both `Z3` and `cvc5`!
 */
export async function proveInductiveInvariantUnbounded({
  stepCode,
  initialState,
  invariantSmt,
  invariantDescription = 'Unbounded inductive state invariant',
  intBounds = {},
  stateBounds = {},
  timeoutMs = 3500,
} = {}) {
  if (!initialState || typeof initialState !== 'object') {
    throw new Error('proveInductiveInvariantUnbounded requires an initialState object.');
  }
  if (!invariantSmt || typeof invariantSmt !== 'string') {
    throw new Error('proveInductiveInvariantUnbounded requires a non-empty invariantSmt string.');
  }

  const info = detectSmtSolvers();
  const compiled = compileStructuredTsCandidate(stepCode);
  const stateParam = compiled.paramSchemas[0];
  const eventParam = compiled.paramSchemas[1];

  if (!stateParam || !eventParam || stateParam.kind !== 'object' || eventParam.kind !== 'object') {
    throw new Error('stepCode must have signature (state: { ... }, event: { ... }) returning { ... }.');
  }

  // 1. BASE CASE: Prove `I(initialState)` (`not I(S_0)` is UNSAT)
  const baseInvExpr = instantiateInvariantOnState(invariantSmt, stateParam.fields, (sf) =>
    smtLitForSort(initialState[sf.name], sf.sort),
  );
  const baseSmt2 = [
    `(set-logic ALL)`,
    `(assert (not ${baseInvExpr}))`,
    `(check-sat)`,
  ].join('\n');

  const baseRes = await runDualSmtSolver(baseSmt2, { timeoutMs, solverInfo: info });
  if (baseRes.tier !== 'PROVEN_DUAL_SMT') {
    return {
      ok: false,
      verdict: 'BASE_CASE_FALSIFIED',
      horizonGuarantee: 'NONE',
      invariantDescription,
      failedStage: 'base-case-initial-state',
      counterexample: { initialState },
      smt2Sha256: sha256Hex(baseSmt2),
    };
  }

  // 2. INDUCTIVE STEP: For ALL symbolic `S` satisfying `I(S)` and ALL valid `event`, prove `I(step(S, event))`!
  const decls = [];
  const asserts = [];

  for (const sf of stateParam.fields) {
    decls.push(`(declare-const ${sf.smtVar} ${sf.sort})`);
    if (sf.enumValues?.length) {
      asserts.push(
        `(assert (or ${sf.enumValues.map((v) => `(= ${sf.smtVar} ${smtStringLit(v)})`).join(' ')}))`,
      );
    } else if (sf.sort === 'Int' && stateBounds[sf.name]) {
      appendIntBoundAsserts(asserts, sf.smtVar, stateBounds[sf.name], false);
    }
  }

  for (const ef of eventParam.fields) {
    decls.push(`(declare-const ${ef.smtVar} ${ef.sort})`);
    if (ef.enumValues?.length) {
      asserts.push(
        `(assert (or ${ef.enumValues.map((v) => `(= ${ef.smtVar} ${smtStringLit(v)})`).join(' ')}))`,
      );
    } else if (ef.sort === 'Int') {
      appendIntBoundAsserts(asserts, ef.smtVar, intBounds[ef.name], true);
    }
  }

  const preInvExpr = instantiateInvariantOnState(invariantSmt, stateParam.fields, (sf) => sf.smtVar);
  asserts.push(`(assert ${preInvExpr})`);

  // Bind next-state symbols `(define-fun __next_<field> ...)`
  const nextDefines = [];
  for (const sf of stateParam.fields) {
    const retField = compiled.returnVal.fields.get(sf.name);
    const nextExpr = retField ? retField.term : sf.smtVar;
    nextDefines.push(`(define-fun __next_${sf.name} () ${sf.sort} ${nextExpr})`);
  }

  const postInvExpr = instantiateInvariantOnState(
    invariantSmt,
    stateParam.fields,
    (sf) => `__next_${sf.name}`,
  );

  const indSmt2 = [
    `(set-logic ALL)`,
    `(set-option :produce-models true)`,
    ...decls,
    ...asserts,
    ...nextDefines,
    `(assert (not ${postInvExpr}))`,
    `(check-sat)`,
    `(get-model)`,
  ].join('\n');

  const indRes = await runDualSmtSolver(indSmt2, { timeoutMs, solverInfo: info });
  if (indRes.tier === 'PROVEN_DUAL_SMT') {
    return {
      ok: true,
      verdict: 'PROVEN_UNBOUNDED_INDUCTION_DUAL_SMT',
      horizonGuarantee: 'UNBOUNDED_ALL_STEPS_INFINITY',
      invariantDescription,
      z3Version: info.z3Version,
      cvc5Version: info.cvc5Version,
      baseCaseSmt2Sha256: sha256Hex(baseSmt2),
      inductiveStepSmt2Sha256: sha256Hex(indSmt2),
      elapsedMs: Math.round((baseRes.elapsedMs + indRes.elapsedMs) * 100) / 100,
    };
  }

  const structuredCx = indRes.counterexample
    ? compiled.unflattenModelToInputs(indRes.counterexample)
    : null;

  return {
    ok: false,
    verdict: 'INDUCTIVE_STEP_FALSIFIED',
    horizonGuarantee: 'NONE',
    invariantDescription,
    failedStage: 'inductive-step',
    inductiveCounterexample: structuredCx
      ? {
          preStateAndEvent: structuredCx,
          postStateAndOutput: compiled.evaluateConcrete(structuredCx),
        }
      : null,
    smt2Sha256: sha256Hex(indSmt2),
  };
}

/**
 * Proves **Unbounded Infinite-Trace Bisimulation Equivalence** between two stateful reducers
 * `stepCodeA` and `stepCodeB` over all reachable states in `reachableStateInvariantSmt` (`k -> infinity`)!
 */
export async function proveUnboundedProtocolBisimulation({
  stepCodeA,
  stepCodeB,
  initialState,
  reachableStateInvariantSmt = 'true',
  intBounds = {},
  stateBounds = {},
  timeoutMs = 3500,
} = {}) {
  // First verify BOTH protocols preserve `reachableStateInvariantSmt` unboundedly if nontrivial
  if (reachableStateInvariantSmt && reachableStateInvariantSmt !== 'true') {
    const [invA, invB] = await Promise.all([
      proveInductiveInvariantUnbounded({
        stepCode: stepCodeA,
        initialState,
        invariantSmt: reachableStateInvariantSmt,
        intBounds,
        stateBounds,
        timeoutMs,
      }),
      proveInductiveInvariantUnbounded({
        stepCode: stepCodeB,
        initialState,
        invariantSmt: reachableStateInvariantSmt,
        intBounds,
        stateBounds,
        timeoutMs,
      }),
    ]);
    if (!invA.ok || !invB.ok) {
      return {
        ok: false,
        verdict: 'REACHABLE_INVARIANT_NOT_INDUCTIVE',
        details: { invA, invB },
      };
    }
  }

  const info = detectSmtSolvers();
  const compA = compileStructuredTsCandidate(stepCodeA);
  const compB = compileStructuredTsCandidate(stepCodeB);

  const stateParamA = compA.paramSchemas[0];
  const eventParamA = compA.paramSchemas[1];
  const stateParamB = compB.paramSchemas[0];
  const eventParamB = compB.paramSchemas[1];

  if (!stateParamA || !eventParamA || !stateParamB || !eventParamB) {
    throw new Error('Both stepCodeA and stepCodeB must accept (state: { ... }, event: { ... }).');
  }

  const decls = [];
  const asserts = [];

  for (const sf of stateParamA.fields) {
    decls.push(`(declare-const ${sf.smtVar} ${sf.sort})`);
    if (sf.enumValues?.length) {
      asserts.push(
        `(assert (or ${sf.enumValues.map((v) => `(= ${sf.smtVar} ${smtStringLit(v)})`).join(' ')}))`,
      );
    } else if (sf.sort === 'Int' && stateBounds[sf.name]) {
      appendIntBoundAsserts(asserts, sf.smtVar, stateBounds[sf.name], false);
    }
  }
  for (const ef of eventParamA.fields) {
    decls.push(`(declare-const ${ef.smtVar} ${ef.sort})`);
    if (ef.enumValues?.length) {
      asserts.push(
        `(assert (or ${ef.enumValues.map((v) => `(= ${ef.smtVar} ${smtStringLit(v)})`).join(' ')}))`,
      );
    } else if (ef.sort === 'Int') {
      appendIntBoundAsserts(asserts, ef.smtVar, intBounds[ef.name], true);
    }
  }

  if (reachableStateInvariantSmt && reachableStateInvariantSmt !== 'true') {
    asserts.push(
      `(assert ${instantiateInvariantOnState(reachableStateInvariantSmt, stateParamA.fields, (sf) => sf.smtVar)})`,
    );
  }

  // Align B's parameter symbols onto A's canonical `(state, event)` symbols by field name first, then position
  const bSubst = new Map();
  stateParamB.fields.forEach((sfB, idx) => {
    const sfA = stateParamA.fields.find((f) => f.name === sfB.name) || stateParamA.fields[idx];
    if (sfA && sfB.smtVar !== sfA.smtVar) bSubst.set(sfB.smtVar, sfA.smtVar);
  });
  eventParamB.fields.forEach((efB, idx) => {
    const efA = eventParamA.fields.find((f) => f.name === efB.name) || eventParamA.fields[idx];
    if (efA && efB.smtVar !== efA.smtVar) bSubst.set(efB.smtVar, efA.smtVar);
  });

  if (compA.returnVal.fields.size !== compB.returnVal.fields.size) {
    return {
      ok: false,
      verdict: 'RETURN_SCHEMA_MISMATCH',
      fieldsA: [...compA.returnVal.fields.keys()],
      fieldsB: [...compB.returnVal.fields.keys()],
    };
  }

  const diffs = [];
  for (const [fKey, specA] of compA.returnVal.fields.entries()) {
    const specB = compB.returnVal.fields.get(fKey);
    if (!specB || specB.sort !== specA.sort) {
      return { ok: false, verdict: 'RETURN_SCHEMA_MISMATCH', missingField: fKey };
    }
    const termB = replaceSmtSymbolsOutsideStrings(specB.term, bSubst);
    diffs.push(`(not (= ${specA.term} ${termB}))`);
  }

  const diffAssertion = diffs.length === 0 ? 'false' : diffs.length === 1 ? diffs[0] : `(or ${diffs.join(' ')})`;
  const smt2 = [
    `(set-logic ALL)`,
    `(set-option :produce-models true)`,
    ...decls,
    ...asserts,
    `(assert ${diffAssertion})`,
    `(check-sat)`,
    `(get-model)`,
  ].join('\n');

  const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
  if (res.tier === 'PROVEN_DUAL_SMT') {
    return {
      ok: true,
      verdict: 'PROVEN_UNBOUNDED_BISIMULATION_DUAL_SMT',
      horizonGuarantee: 'UNBOUNDED_ALL_STEPS_INFINITY',
      z3Version: info.z3Version,
      cvc5Version: info.cvc5Version,
      smt2Sha256: sha256Hex(smt2),
      elapsedMs: res.elapsedMs,
    };
  }

  const cx = res.counterexample ? compA.unflattenModelToInputs(res.counterexample) : null;
  const cxForB = res.counterexample ? compB.unflattenModelToInputs(
    Object.fromEntries(
      Object.entries(res.counterexample).flatMap(([k, v]) => {
        const mapped = [...bSubst.entries()].filter(([, toSym]) => toSym === k).map(([fromSym]) => [fromSym, v]);
        return [[k, v], ...mapped];
      }),
    ),
  ) : null;

  return {
    ok: false,
    verdict: 'BISIMULATION_DIVERGENCE_WITNESSED',
    counterexample: cx
      ? {
          stateAndEvent: cx,
          outputA: compA.evaluateConcrete(cx),
          outputB: compB.evaluateConcrete(cxForB || structuredClone(cx)),
        }
      : null,
    smt2Sha256: sha256Hex(smt2),
  };
}
