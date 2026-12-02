/**
 * Stateful Multi-Step Protocol Trace-by-Disagreement via Dual-SMT Bounded Model Checking (BMC)
 * (`packages/crux-engine/src/stateful-protocol-crux.mjs`).
 *
 * Discovers subtle temporal & state-machine disagreements that NO single-call test or static
 * diff can see — where competing implementations behave identically on `k = 1` and `k = 2` calls
 * yet diverge on step `k = 3` (e.g., RFC 6819 OAuth refresh-token replay family revocation,
 * duplicate webhook + partial refund conservation, escrow dispute freeze transitions).
 *
 * Algorithm:
 *   1. Compiles each candidate transition function `step(state, event)` via `compileStructuredTsCandidate`.
 *   2. Unrolls symbolic state transitions `S_0 -> S_1 -> ... -> S_k` for horizon `k = 1 .. maxSteps`
 *      using SMT-LIB `(let ...)` state threading in `Z3` + `cvc5` `(set-logic ALL)`.
 *   3. Prunes candidates that violate temporal state invariants at ANY reachable step `t <= maxSteps`.
 *   4. Iterative Shortest-Trace Search: checks `k = 1`, then `k = 2`, then `k = 3...` so humans ALWAYS
 *      receive the **minimum-length concrete event sequence** (`[event_1, ..., event_k]`) where
 *      surviving state machines produce different observable outputs!
 */

import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import {
  canonicalJson,
  generateCruxSignerKeyPair,
  sha256Hex,
  signCruxPayload,
  verifyCruxSignature,
} from './law-crystallizer.mjs';
import { CRUX_SEVERITY, shannonEntropyBits } from './smt-crux-solver.mjs';
import { compileStructuredTsCandidate, smtStringLit } from './structured-ts-compiler.mjs';

export const PROTOCOL_CRUX_LOCK_SCHEMA = 'islx.crux-protocol-lock/v1';

function smtLitForSort(val, sort) {
  if (sort === 'Bool') return val ? 'true' : 'false';
  if (sort === 'String') return smtStringLit(val);
  const b = BigInt(Math.trunc(Number(val)));
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

function replaceWholeIdentifier(expr, fromSym, toExpr) {
  const esc = fromSym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return expr.replace(new RegExp(`(?<![A-Za-z0-9_$])${esc}(?![A-Za-z0-9_$])`, 'g'), toExpr);
}

/**
 * Unrolls a compiled transition function `step(state, event)` across `horizonK` symbolic events
 * starting from `initialState`.
 *
 * Expects candidate signature:
 *   `export function step(state: { ... }, event: { ... })`
 * returning a flat object whose keys contain next-state fields AND observable output fields
 * (specified via `observableFields`, e.g. `['accepted', 'payoutCents']`; state fields update `state` for step `t+1`).
 */
export function unrollProtocolBmc(
  compiledStep,
  initialState,
  horizonK,
  { intBounds = {}, prefix = 'p' } = {},
) {
  const stateParam = compiledStep.paramSchemas[0];
  const eventParam = compiledStep.paramSchemas[1];
  if (
    !stateParam ||
    !eventParam ||
    stateParam.kind !== 'object' ||
    eventParam.kind !== 'object' ||
    compiledStep.returnVal.kind !== 'record'
  ) {
    throw new Error(
      'Stateful protocol step function must have signature (state: { ... }, event: { ... }) returning { ... }.',
    );
  }

  const declLines = [];
  const boundLines = [];
  const stepBindingsLines = [];
  const stepOutputSymbols = [];

  // Initialize symbolic state at t = 0
  let currentStateSymMap = new Map();
  for (const sf of stateParam.fields) {
    currentStateSymMap.set(sf.name, smtLitForSort(initialState[sf.name], sf.sort));
  }

  for (let stepIdx = 1; stepIdx <= horizonK; stepIdx++) {
    const substMap = new Map();

    // Map `state__<field>` -> current symbolic state at `stepIdx - 1`
    for (const sf of stateParam.fields) {
      substMap.set(sf.smtVar, currentStateSymMap.get(sf.name));
    }

    // Declare fresh `event` variables for `stepIdx`
    for (const ef of eventParam.fields) {
      const evSym = `ev_${stepIdx}__${ef.name}`;
      declLines.push(`(declare-const ${evSym} ${ef.sort})`);
      if (ef.enumValues?.length) {
        boundLines.push(
          `(assert (or ${ef.enumValues.map((v) => `(= ${evSym} ${smtStringLit(v)})`).join(' ')}))`,
        );
      } else if (ef.sort === 'Int') {
        const b = intBounds[ef.name] || { min: 0, max: 1000 };
        boundLines.push(
          `(assert (and (>= ${evSym} ${smtLitForSort(b.min, 'Int')}) (<= ${evSym} ${smtLitForSort(b.max, 'Int')})))`,
        );
      }
      substMap.set(ef.smtVar, evSym);
    }

    // Emit `(define-fun ...)` for each returned field at `stepIdx` so terms stay linear in size (`O(K)` not `O(2^K)`)!
    const nextStateMap = new Map(currentStateSymMap);
    const outSymsAtStep = new Map();

    for (const [retKey, retSpec] of compiledStep.returnVal.fields.entries()) {
      let instantiated = retSpec.term;
      for (const [origSym, targetSym] of substMap.entries()) {
        instantiated = replaceWholeIdentifier(instantiated, origSym, targetSym);
      }
      const stepOutSym = `${prefix}_s${stepIdx}__${retKey}`;
      stepBindingsLines.push(`(define-fun ${stepOutSym} () ${retSpec.sort} ${instantiated})`);
      outSymsAtStep.set(retKey, { sort: retSpec.sort, sym: stepOutSym });

      if (stateParam.fields.some((sf) => sf.name === retKey)) {
        nextStateMap.set(retKey, stepOutSym);
      }
    }

    currentStateSymMap = nextStateMap;
    stepOutputSymbols.push(outSymsAtStep);
  }

  function extractEventTraceFromModel(smtModel) {
    const trace = [];
    for (let stepIdx = 1; stepIdx <= horizonK; stepIdx++) {
      const evObj = {};
      for (const ef of eventParam.fields) {
        const raw = smtModel?.[`ev_${stepIdx}__${ef.name}`];
        if (ef.sort === 'Bool') evObj[ef.name] = Boolean(raw);
        else if (ef.sort === 'Int') evObj[ef.name] = Number(raw ?? 0);
        else evObj[ef.name] = typeof raw === 'string' ? raw : ef.enumValues?.[0] ?? '';
      }
      trace.push(evObj);
    }
    return trace;
  }

  return {
    declLines,
    boundLines,
    stepBindingsLines,
    stepOutputSymbols,
    extractEventTraceFromModel,
  };
}

/**
 * Executes a compiled protocol reducer concretely over an `eventTrace` array from `initialState`.
 */
export function simulateProtocolTrace(compiledStep, initialState, eventTrace, observableFields = null) {
  const stateKeys = compiledStep.paramSchemas[0].fields.map((f) => f.name);
  let curState = { ...initialState };
  const stepOutputs = [];

  for (const ev of eventTrace) {
    const res = compiledStep.evaluateConcrete({
      [compiledStep.paramSchemas[0].name]: curState,
      [compiledStep.paramSchemas[1].name]: ev,
    });
    const nextState = {};
    for (const sk of stateKeys) {
      nextState[sk] = Object.prototype.hasOwnProperty.call(res, sk) ? res[sk] : curState[sk];
    }
    curState = nextState;

    if (Array.isArray(observableFields) && observableFields.length > 0) {
      const obs = {};
      for (const ok of observableFields) obs[ok] = res[ok];
      stepOutputs.push(obs);
    } else {
      stepOutputs.push(res);
    }
  }

  return {
    finalState: curState,
    stepOutputs,
    finalObservable: stepOutputs[stepOutputs.length - 1] ?? null,
  };
}

/**
 * Starts a Stateful Multi-Step Trace-by-Disagreement BMC Session!
 */
export async function startStatefulProtocolCruxSession({
  intent,
  initialState,
  observableFields,
  maxSteps = 4,
  intBounds = {},
  temporalSafetyInvariants = [],
  candidates = [],
  timeoutMs = 3500,
} = {}) {
  const info = detectSmtSolvers();
  const compiledCandidates = candidates.map((c, idx) => ({
    id: c.id || `proto-${idx + 1}`,
    label: c.label || c.id || `Protocol ${idx + 1}`,
    rationale: c.rationale || '',
    code: String(c.code).trim(),
    codeSha256: sha256Hex(String(c.code).trim()),
    compiled: compileStructuredTsCandidate(c.code),
  }));

  const obsFields =
    observableFields ||
    [...compiledCandidates[0].compiled.returnVal.fields.keys()];

  // Stage 1: Temporal Safety Invariant Pruning across all horizons `1..maxSteps`
  const safeCandidates = [];
  const prunedUnsafeCandidates = [];

  for (const cand of compiledCandidates) {
    let violation = null;
    const bmc = unrollProtocolBmc(cand.compiled, initialState, maxSteps, {
      intBounds,
      prefix: 'safe',
    });

    for (const inv of temporalSafetyInvariants) {
      // `inv.stepViolationSmt` can reference `$step.<field>` — checked across every step `t = 1..maxSteps`!
      const stepDisjuncts = bmc.stepOutputSymbols.map((symMap) => {
        let expr = inv.stepViolationSmt;
        for (const [fName, fSpec] of symMap.entries()) {
          expr = expr.replaceAll(`$step.${fName}`, fSpec.sym);
        }
        return expr;
      });

      const smt2 = [
        `(set-logic ALL)`,
        `(set-option :produce-models true)`,
        ...bmc.declLines,
        ...bmc.boundLines,
        ...bmc.stepBindingsLines,
        `(assert (or ${stepDisjuncts.join(' ')}))`,
        `(check-sat)`,
        `(get-model)`,
      ].join('\n');

      const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
      if (res.tier !== 'PROVEN_DUAL_SMT') {
        const trace = res.counterexample ? bmc.extractEventTraceFromModel(res.counterexample) : null;
        violation = {
          reasonCode: 'TEMPORAL_SAFETY_INVARIANT_PRUNED',
          invariantId: inv.id,
          description: inv.description,
          witnessTrace: trace,
        };
        break;
      }
    }

    if (violation) {
      prunedUnsafeCandidates.push({ id: cand.id, label: cand.label, ...violation });
    } else {
      safeCandidates.push(cand);
    }
  }

  let surviving = [...safeCandidates];
  const pinnedTraceLaws = [];

  /**
   * Iterative Shortest-Trace BMC Equivalence (`k = 1`, then `2`, ..., up to `maxSteps`)!
   * Guarantees we ALWAYS surface the shortest possible event sequence where `cA` and `cB` disagree!
   */
  async function findShortestDisagreeingTrace(cA, cB) {
    for (let k = 1; k <= maxSteps; k++) {
      const bmcA = unrollProtocolBmc(cA.compiled, initialState, k, { intBounds, prefix: 'pA' });
      const bmcB = unrollProtocolBmc(cB.compiled, initialState, k, { intBounds, prefix: 'pB' });

      // Observable disagreement at step `k`
      const outA = bmcA.stepOutputSymbols[k - 1];
      const outB = bmcB.stepOutputSymbols[k - 1];
      const diffs = obsFields.map((f) => `(not (= ${outA.get(f).sym} ${outB.get(f).sym}))`);

      const smt2 = [
        `(set-logic ALL)`,
        `(set-option :produce-models true)`,
        ...bmcA.declLines, // identical `ev_1..ev_k` symbols shared by both protocols!
        ...bmcA.boundLines,
        ...bmcA.stepBindingsLines,
        ...bmcB.stepBindingsLines,
        `(assert ${diffs.length === 1 ? diffs[0] : `(or ${diffs.join(' ')})`})`,
        `(check-sat)`,
        `(get-model)`,
      ].join('\n');

      const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
      if (res.tier === 'FALSIFIED_SMT' && res.counterexample) {
        return {
          equivalentUpToMaxSteps: false,
          horizonSteps: k,
          eventTrace: bmcA.extractEventTraceFromModel(res.counterexample),
          smt2Sha256: sha256Hex(smt2),
        };
      }
    }

    return {
      equivalentUpToMaxSteps: true,
      horizonSteps: maxSteps,
      eventTrace: null,
      smt2Sha256: null,
    };
  }

  async function recomputeFrontier() {
    const classes = [];
    const traceWitnesses = new Map();

    for (const c of surviving) {
      let merged = null;
      for (const cls of classes) {
        const d = await findShortestDisagreeingTrace(cls.rep, c);
        if (d.equivalentUpToMaxSteps) {
          cls.members.push(c);
          merged = cls;
          break;
        } else if (d.eventTrace) {
          traceWitnesses.set(canonicalJson(d.eventTrace), d);
        }
      }
      if (!merged) classes.push({ id: `pcls-${classes.length + 1}`, rep: c, members: [c] });
    }

    const entropyBits = shannonEntropyBits(classes.map(() => 1));
    if (classes.length <= 1) {
      return { classes, entropyBits: 0, converged: classes.length === 1, cruxes: [] };
    }

    const cruxes = [];
    for (const tw of traceWitnesses.values()) {
      const buckets = new Map();
      for (const cls of classes) {
        const sim = simulateProtocolTrace(
          cls.rep.compiled,
          initialState,
          tw.eventTrace,
          obsFields,
        );
        const key = canonicalJson(sim.stepOutputs);
        if (!buckets.has(key)) {
          buckets.set(key, {
            stepOutputs: sim.stepOutputs,
            finalObservable: sim.finalObservable,
            classes: [],
          });
        }
        buckets.get(key).classes.push(cls);
      }
      if (buckets.size <= 1) continue;

      const infoGain = shannonEntropyBits([...buckets.values()].map((b) => b.classes.length));
      const options = [...buckets.values()].map((b, idx) => {
        const letter = String.fromCharCode(65 + idx);
        const rep = b.classes[0].rep;
        return {
          optionId: `option-${letter.toLowerCase()}`,
          badge: `Option ${letter}`,
          stepOutputs: b.stepOutputs,
          finalObservable: b.finalObservable,
          rationale: rep.rationale || rep.label,
          survivingCandidateIds: b.classes.flatMap((c) => c.members.map((m) => m.id)),
        };
      });

      cruxes.push({
        cruxId: `trace-crux-0`,
        horizonSteps: tw.horizonSteps,
        eventTrace: tw.eventTrace,
        severity: CRUX_SEVERITY.CRITICAL,
        informationGainBits: infoGain,
        smt2Sha256: tw.smt2Sha256,
        options,
      });
    }

    // Prefer shortest trace first, then highest information gain!
    cruxes.sort((a, b) => {
      if (a.horizonSteps !== b.horizonSteps) return a.horizonSteps - b.horizonSteps;
      return b.informationGainBits - a.informationGainBits;
    });
    cruxes.forEach((c, idx) => {
      c.cruxId = `trace-crux-${idx + 1}`;
    });

    return { classes, entropyBits, converged: false, cruxes };
  }

  let frontier = await recomputeFrontier();

  function getStateSnapshot() {
    return {
      intent,
      initialState,
      maxStepsBoundedModelCheck: maxSteps,
      prunedUnsafeCandidates,
      survivingSemanticClassCount: frontier.classes.length,
      entropyBits: frontier.entropyBits,
      converged: frontier.converged,
      pinnedTraceLaws: [...pinnedTraceLaws],
      cruxes: frontier.cruxes,
      topCrux: frontier.cruxes[0] || null,
    };
  }

  async function choose(cruxId, optionId, { decidedBy } = {}) {
    if (!decidedBy || !String(decidedBy).trim()) {
      throw new Error('HUMAN_AUTHORITY_REQUIRED: decidedBy is required.');
    }
    const crux = frontier.cruxes.find((c) => c.cruxId === cruxId);
    if (!crux) throw new Error(`Trace crux "${cruxId}" not found.`);
    const opt = crux.options.find((o) => o.optionId === optionId || o.badge === optionId);
    if (!opt) throw new Error(`Option "${optionId}" not found.`);

    const expectedKey = canonicalJson(opt.stepOutputs);
    surviving = surviving.filter((c) => {
      const sim = simulateProtocolTrace(c.compiled, initialState, crux.eventTrace, obsFields);
      return canonicalJson(sim.stepOutputs) === expectedKey;
    });

    pinnedTraceLaws.push({
      lawId: `trace-law-${pinnedTraceLaws.length + 1}`,
      cruxId,
      horizonSteps: crux.horizonSteps,
      eventTrace: crux.eventTrace,
      expectedStepOutputs: opt.stepOutputs,
      decidedBy: String(decidedBy).trim(),
    });

    frontier = await recomputeFrontier();
    return getStateSnapshot();
  }

  function crystallize({ approvedBy, requirementVersion = '1.0.0', signerKeyPair = null } = {}) {
    if (!approvedBy || !String(approvedBy).trim()) {
      throw new Error('HUMAN_AUTHORITY_REQUIRED: approvedBy is required.');
    }
    if (!frontier.converged || frontier.classes.length !== 1) {
      throw new Error('AMBIGUITY_REMAINING_FAIL_CLOSED: Protocol traces still disagree.');
    }
    const winner = frontier.classes[0].rep;
    const keys = signerKeyPair || generateCruxSignerKeyPair();
    const payload = {
      schema: PROTOCOL_CRUX_LOCK_SCHEMA,
      requirementVersion,
      intent,
      boundedHorizonSteps: maxSteps,
      boundedProofDisclaimer: `Bounded Model Checking proves equivalence across all event traces up to length k=${maxSteps}; longer traces require inductive invariants.`,
      initialState,
      observableFields: obsFields,
      intBounds,
      authority: {
        approvedBy: String(approvedBy).trim(),
        signerKeyFingerprint: keys.keyFingerprint,
      },
      pinnedTraceLaws,
      crystallizedWinner: {
        candidateId: winner.id,
        label: winner.label,
        canonicalCode: winner.code,
        codeSha256: winner.codeSha256,
      },
    };
    return {
      ok: true,
      lockBundle: {
        payload,
        signature: signCruxPayload(payload, keys),
      },
    };
  }

  return { getStateSnapshot, choose, crystallize };
}

/**
 * Verifies any candidate stateful TypeScript protocol reducer against a signed `islx.crux-protocol-lock/v1`
 * across ALL `1..boundedHorizonSteps` event interleavings in Dual-SMT (`Z3` + `cvc5`)!
 */
export async function verifyStatefulProtocolAgainstLock(
  lockBundle,
  candidateStepCode,
  { timeoutMs = 3500 } = {},
) {
  const sig = verifyCruxSignature(lockBundle.payload, lockBundle.signature);
  if (!sig.valid) {
    return { ok: false, verdict: 'TAMPERED_PROTOCOL_LOCK', reason: sig.reason };
  }

  const {
    initialState,
    observableFields,
    boundedHorizonSteps,
    intBounds,
    pinnedTraceLaws,
    crystallizedWinner,
  } = lockBundle.payload;

  const refComp = compileStructuredTsCandidate(crystallizedWinner.canonicalCode);
  const candComp = compileStructuredTsCandidate(candidateStepCode);

  for (const law of pinnedTraceLaws || []) {
    const sim = simulateProtocolTrace(candComp, initialState, law.eventTrace, observableFields);
    if (canonicalJson(sim.stepOutputs) !== canonicalJson(law.expectedStepOutputs)) {
      return {
        ok: false,
        verdict: 'PINNED_TRACE_LAW_VIOLATED',
        violatedLawId: law.lawId,
        counterexampleTrace: {
          eventTrace: law.eventTrace,
          expectedOutputs: law.expectedStepOutputs,
          actualOutputs: sim.stepOutputs,
        },
      };
    }
  }

  const info = detectSmtSolvers();
  for (let k = 1; k <= boundedHorizonSteps; k++) {
    const bmcRef = unrollProtocolBmc(refComp, initialState, k, { intBounds, prefix: 'ref' });
    const bmcCand = unrollProtocolBmc(candComp, initialState, k, { intBounds, prefix: 'cand' });
    const outR = bmcRef.stepOutputSymbols[k - 1];
    const outC = bmcCand.stepOutputSymbols[k - 1];
    const diffs = observableFields.map((f) => `(not (= ${outR.get(f).sym} ${outC.get(f).sym}))`);

    const smt2 = [
      `(set-logic ALL)`,
      `(set-option :produce-models true)`,
      ...bmcRef.declLines,
      ...bmcRef.boundLines,
      ...bmcRef.stepBindingsLines,
      ...bmcCand.stepBindingsLines,
      `(assert ${diffs.length === 1 ? diffs[0] : `(or ${diffs.join(' ')})`})`,
      `(check-sat)`,
      `(get-model)`,
    ].join('\n');

    const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
    if (res.tier !== 'PROVEN_DUAL_SMT') {
      const trace = res.counterexample ? bmcRef.extractEventTraceFromModel(res.counterexample) : null;
      return {
        ok: false,
        verdict: 'STATEFUL_PROTOCOL_DRIFT_DUAL_SMT',
        divergedAtStep: k,
        counterexampleTrace: trace
          ? {
              eventTrace: trace,
              expectedOutputs: simulateProtocolTrace(refComp, initialState, trace, observableFields).stepOutputs,
              actualOutputs: simulateProtocolTrace(candComp, initialState, trace, observableFields).stepOutputs,
            }
          : null,
      };
    }
  }

  return {
    ok: true,
    verdict: 'PROVEN_BOUNDED_TRACE_EQUIVALENT_DUAL_SMT',
    verifiedHorizonSteps: boundedHorizonSteps,
  };
}
