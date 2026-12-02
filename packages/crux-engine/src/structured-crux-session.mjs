/**
 * Structured TypeScript Dual-SMT Crux Session & Field-Aware Severity Engine
 * (`packages/crux-engine/src/structured-crux-session.mjs`).
 *
 * Solves Spec-by-Disagreement over real TypeScript functions taking/returning structured
 * objects (`{ allowed, approvedCents, reason }`), booleans, strings, and enum unions:
 *   1. Prunes unsafe candidates via Dual-SMT (`Z3` + `cvc5` `(set-logic ALL)`) against
 *      field-level safety invariants (e.g. `status == "suspended" => allowed == false`) AND
 *      `±(2^53 - 1)` SafeInt arithmetic overflow bounds.
 *   2. Computes **Field-Projected Impact Severity**:
 *        - `CRITICAL`: Authorization/decision flip (`allowed`, `approved`, `can*`, `ok` bool flip)
 *          or monetary/numeric spread (`*Cents`, `amount`, `payout`, `charge`, `refund`).
 *        - `LOW`: Purely diagnostic/cosmetic string field difference (`reason`, `message`, `code`)
 *          when all decision booleans and monetary integers are identical!
 *   3. Signs structured `.islx-crux.lock.json` (`islx.crux-structured-lock/v1`) and verifies
 *      future TypeScript implementations field-by-field in Dual-SMT!
 */

import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import {
  canonicalJson,
  generateCruxSignerKeyPair,
  sha256Hex,
  signCruxPayload,
  verifyCruxSignature,
} from './law-crystallizer.mjs';
import { CRUX_SEVERITY, SEVERITY_WEIGHTS, shannonEntropyBits } from './smt-crux-solver.mjs';
import { compileStructuredTsCandidate, smtStringLit } from './structured-ts-compiler.mjs';

export const STRUCTURED_CRUX_LOCK_SCHEMA = 'islx.crux-structured-lock/v1';

const COSMETIC_FIELD_NAMES = new Set([
  'reason',
  'message',
  'label',
  'auditTag',
  'diagnostic',
  'errorCode',
  'code',
  'note',
]);

function smtIntLit(v) {
  const b = BigInt(v);
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

function classifyStructuredFieldDisagreement(outputs) {
  if (outputs.length === 0) {
    return { severity: CRUX_SEVERITY.MEDIUM, severityWeight: SEVERITY_WEIGHTS.MEDIUM, differingFields: [] };
  }
  const first = outputs[0];
  if (first === null || typeof first !== 'object') {
    // Scalar string/bool/int return
    if (typeof first === 'boolean') {
      return {
        severity: CRUX_SEVERITY.CRITICAL,
        severityWeight: SEVERITY_WEIGHTS.CRITICAL,
        differingFields: ['$return'],
        severityReason: 'Boolean authorization/eligibility flip',
      };
    }
    return {
      severity: CRUX_SEVERITY.HIGH,
      severityWeight: SEVERITY_WEIGHTS.HIGH,
      differingFields: ['$return'],
      severityReason: 'Scalar decision value divergence',
    };
  }

  const keys = Object.keys(first);
  const differingFields = keys.filter((k) => outputs.some((o) => o[k] !== first[k]));
  const nonCosmetic = differingFields.filter((k) => !COSMETIC_FIELD_NAMES.has(k));

  if (nonCosmetic.length === 0) {
    return {
      severity: CRUX_SEVERITY.LOW,
      severityWeight: SEVERITY_WEIGHTS.LOW,
      differingFields,
      severityReason: `Diagnostic/cosmetic field divergence only (${differingFields.join(', ')})`,
    };
  }

  const hasCriticalDecisionOrMoney = nonCosmetic.some((k) => {
    const sample = first[k];
    const kl = k.toLowerCase();
    return (
      typeof sample === 'boolean' ||
      kl.includes('allow') ||
      kl.includes('grant') ||
      kl.includes('cent') ||
      kl.includes('amount') ||
      kl.includes('charge') ||
      kl.includes('payout') ||
      kl.includes('refund')
    );
  });

  if (hasCriticalDecisionOrMoney) {
    return {
      severity: CRUX_SEVERITY.CRITICAL,
      severityWeight: SEVERITY_WEIGHTS.CRITICAL,
      differingFields,
      severityReason: `Critical decision/financial field divergence (${nonCosmetic.join(', ')})`,
    };
  }

  return {
    severity: CRUX_SEVERITY.HIGH,
    severityWeight: SEVERITY_WEIGHTS.HIGH,
    differingFields,
    severityReason: `Behavioral field divergence (${nonCosmetic.join(', ')})`,
  };
}

function buildSmtPreludeForCandidate(compiled, safetySpec = {}, extraStringDomain = []) {
  const declLines = compiled.smtDecls.map((d) => `(declare-const ${d.name} ${d.sort})`);
  const assertLines = [...compiled.enumConstraints.map((c) => `(assert ${c})`)];

  const intBounds = safetySpec.intBounds || {};
  for (const d of compiled.smtDecls) {
    if (d.sort === 'Int') {
      const key = d.paramPath.join('.');
      const leafKey = d.paramPath[d.paramPath.length - 1];
      const b = intBounds[key] || intBounds[leafKey] || { min: 0, max: 1_000_000 };
      assertLines.push(`(assert (and (>= ${d.name} ${smtIntLit(b.min)}) (<= ${d.name} ${smtIntLit(b.max)})))`);
    } else if (d.sort === 'String' && !d.enumValues && extraStringDomain.length > 0) {
      // Optionally prioritize clean human-legible string tokens during tiered search
    }
  }

  return {
    declBlock: declLines.join('\n'),
    assertBlock: assertLines.join('\n'),
  };
}

function substituteOutputPlaceholders(smtExpr, returnVal) {
  if (returnVal.kind === 'scalar') {
    return smtExpr.replaceAll('$result', returnVal.term);
  }
  let out = smtExpr;
  for (const [fName, fSpec] of returnVal.fields.entries()) {
    out = out.replaceAll(`$result.${fName}`, fSpec.term);
  }
  return out;
}

function buildReturnInequalitySmt(retA, retB) {
  if (retA.kind === 'scalar' && retB.kind === 'scalar') {
    return `(not (= ${retA.term} ${retB.term}))`;
  }
  if (retA.kind === 'record' && retB.kind === 'record') {
    const diffs = [];
    for (const [k, fA] of retA.fields.entries()) {
      const fB = retB.fields.get(k);
      if (fB) diffs.push(`(not (= ${fA.term} ${fB.term}))`);
    }
    return diffs.length === 1 ? diffs[0] : `(or ${diffs.join(' ')})`;
  }
  throw new Error('Incompatible return shapes across structured candidates.');
}

/**
 * Starts a Spec-by-Disagreement session over rich structured TypeScript candidates!
 */
export async function startStructuredCruxSession({
  intent,
  candidates,
  safetySpec = {},
  unmodeledDimensions = [],
  timeoutMs = 3500,
} = {}) {
  const info = detectSmtSolvers();
  const compiledCandidates = candidates.map((c, idx) => {
    const compiled = compileStructuredTsCandidate(c.code);
    return {
      id: c.id || `struct-cand-${idx + 1}`,
      label: c.label || c.id || `Candidate ${idx + 1}`,
      origin: c.origin || 'synthesized',
      rationale: c.rationale || '',
      code: String(c.code).trim(),
      codeSha256: sha256Hex(String(c.code).trim()),
      compiled,
    };
  });

  // Collect shared string literal vocabulary for readable string witness refinement
  const sharedStrings = [
    ...new Set([
      ...compiledCandidates.flatMap((c) => c.compiled.stringLiteralsSeen),
      'user',
      'guest',
    ]),
  ];

  // Stage 1: Safety Axiom + Int53 Overflow Pruning in Dual-SMT (`Z3` + `cvc5` `ALL`)
  const safeCandidates = [];
  const prunedUnsafeCandidates = [];

  for (const cand of compiledCandidates) {
    const { declBlock, assertBlock } = buildSmtPreludeForCandidate(cand.compiled, safetySpec);
    let failedReason = null;

    // 1A. SafeInt53 check
    if (cand.compiled.overflowHazardSmt !== 'false') {
      const smt2 = [
        `(set-logic ALL)`,
        `(set-option :produce-models true)`,
        declBlock,
        assertBlock,
        `(assert ${cand.compiled.overflowHazardSmt})`,
        `(check-sat)`,
        `(get-model)`,
      ].join('\n');
      const r = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
      if (r.tier !== 'PROVEN_DUAL_SMT') {
        failedReason = {
          reasonCode: 'SEMANTIC_FIDELITY_INT53_OVERFLOW_OR_DIV0',
          obligationId: 'int53-overflow',
          witnessInputs: r.counterexample ? cand.compiled.unflattenModelToInputs(r.counterexample) : null,
        };
      }
    }

    // 1B. Custom structured safety invariants (e.g. `(and (= req__status "suspended") $result.allowed)`)
    if (!failedReason) {
      for (const ax of safetySpec.invariants || []) {
        const vExpr = substituteOutputPlaceholders(ax.violationSmt, cand.compiled.returnVal);
        const smt2 = [
          `(set-logic ALL)`,
          `(set-option :produce-models true)`,
          declBlock,
          assertBlock,
          `(assert ${vExpr})`,
          `(check-sat)`,
          `(get-model)`,
        ].join('\n');
        const r = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
        if (r.tier !== 'PROVEN_DUAL_SMT') {
          const witnessInputs = r.counterexample
            ? cand.compiled.unflattenModelToInputs(r.counterexample)
            : null;
          failedReason = {
            reasonCode: 'SAFETY_AXIOM_PRUNED',
            obligationId: ax.id,
            description: ax.description,
            witnessInputs,
            concreteOutput: witnessInputs ? cand.compiled.evaluateConcrete(witnessInputs) : null,
          };
          break;
        }
      }
    }

    if (failedReason) {
      prunedUnsafeCandidates.push({
        id: cand.id,
        label: cand.label,
        ...failedReason,
      });
    } else {
      safeCandidates.push(cand);
    }
  }

  let surviving = [...safeCandidates];
  const pinnedLaws = [];

  async function diffTwoStructured(cA, cB, excludedInputs = []) {
    const { declBlock, assertBlock } = buildSmtPreludeForCandidate(cA.compiled, safetySpec);
    const ineq = buildReturnInequalitySmt(cA.compiled.returnVal, cB.compiled.returnVal);

    const exclLines = excludedInputs.map((inp) => {
      const eqs = cA.compiled.smtDecls.map((d) => {
        const val = d.paramPath.reduce((acc, k) => acc?.[k], inp);
        if (d.sort === 'Bool') return `(= ${d.name} ${val ? 'true' : 'false'})`;
        if (d.sort === 'String') return `(= ${d.name} ${smtStringLit(val)})`;
        return `(= ${d.name} ${smtIntLit(val)})`;
      });
      return `(assert (not (and ${eqs.join(' ')})))`;
    });

    const fullSmt2 = [
      `(set-logic ALL)`,
      `(set-option :produce-models true)`,
      declBlock,
      assertBlock,
      ...exclLines,
      `(assert ${ineq})`,
      `(check-sat)`,
      `(get-model)`,
    ].join('\n');

    const res = await runDualSmtSolver(fullSmt2, { timeoutMs, solverInfo: info });
    if (res.tier === 'PROVEN_DUAL_SMT') {
      return { equivalent: true, witnessInputs: null, smt2Sha256: sha256Hex(fullSmt2) };
    }
    if (res.tier !== 'FALSIFIED_SMT' || !res.counterexample) {
      return { equivalent: false, witnessInputs: null, smt2Sha256: sha256Hex(fullSmt2) };
    }

    // Refine witness for clean small numbers & readable known strings!
    const cleanConstraints = cA.compiled.smtDecls.map((d) => {
      if (d.sort === 'Int') {
        return `(or (= ${d.name} 0) (= ${d.name} 100) (= ${d.name} 500) (= ${d.name} 1000))`;
      }
      if (d.sort === 'String' && !d.enumValues && sharedStrings.length > 0) {
        return `(or ${sharedStrings.map((s) => `(= ${d.name} ${smtStringLit(s)})`).join(' ')})`;
      }
      return 'true';
    });

    let chosenModel = res.counterexample;
    const tierSmt2 = [
      `(set-logic ALL)`,
      `(set-option :produce-models true)`,
      declBlock,
      assertBlock,
      ...exclLines,
      `(assert (and ${cleanConstraints.join(' ')}))`,
      `(assert ${ineq})`,
      `(check-sat)`,
      `(get-model)`,
    ].join('\n');
    const tierRes = await runDualSmtSolver(tierSmt2, { timeoutMs: 1200, solverInfo: info });
    if (tierRes.tier === 'FALSIFIED_SMT' && tierRes.counterexample) {
      chosenModel = tierRes.counterexample;
    }

    return {
      equivalent: false,
      witnessInputs: cA.compiled.unflattenModelToInputs(chosenModel),
      smt2Sha256: sha256Hex(fullSmt2),
    };
  }

  async function recomputeFrontier() {
    const classes = [];
    const witnesses = new Map();
    const excluded = pinnedLaws.map((l) => l.inputs);

    for (const c of surviving) {
      let merged = null;
      for (const cls of classes) {
        const d = await diffTwoStructured(cls.rep, c, excluded);
        if (d.equivalent) {
          cls.members.push(c);
          merged = cls;
          break;
        } else if (d.witnessInputs) {
          witnesses.set(canonicalJson(d.witnessInputs), d);
        }
      }
      if (!merged) classes.push({ id: `scls-${classes.length + 1}`, rep: c, members: [c] });
    }

    for (let i = 0; i < classes.length; i++) {
      for (let j = i + 1; j < classes.length; j++) {
        const d = await diffTwoStructured(classes[i].rep, classes[j].rep, excluded);
        if (!d.equivalent && d.witnessInputs) {
          witnesses.set(canonicalJson(d.witnessInputs), d);
        }
      }
    }

    const entropyBits = shannonEntropyBits(classes.map(() => 1));
    if (classes.length <= 1) {
      return { classes, entropyBits: 0, converged: classes.length === 1, cruxes: [] };
    }

    const cruxes = [];
    for (const w of witnesses.values()) {
      const buckets = new Map();
      for (const cls of classes) {
        const out = cls.rep.compiled.evaluateConcrete(w.witnessInputs);
        const outKey = canonicalJson(out);
        if (!buckets.has(outKey)) buckets.set(outKey, { output: out, classes: [] });
        buckets.get(outKey).classes.push(cls);
      }
      if (buckets.size <= 1) continue;

      const distinctOutputs = [...buckets.values()].map((b) => b.output);
      const sev = classifyStructuredFieldDisagreement(distinctOutputs);
      const infoGain = shannonEntropyBits([...buckets.values()].map((b) => b.classes.length));
      const priorityScore = Math.round(sev.severityWeight * infoGain * 10000) / 10000;

      const options = [...buckets.values()].map((b, idx) => {
        const letter = String.fromCharCode(65 + idx);
        const rep = b.classes[0].rep;
        return {
          optionId: `option-${letter.toLowerCase()}`,
          badge: `Option ${letter}`,
          expectedOutput: b.output,
          rationale: rep.rationale || rep.label,
          survivingCandidateIds: b.classes.flatMap((c) => c.members.map((m) => m.id)),
        };
      });

      cruxes.push({
        cruxId: `crux-0`,
        inputs: w.witnessInputs,
        severity: sev.severity,
        severityWeight: sev.severityWeight,
        differingFields: sev.differingFields,
        severityReason: sev.severityReason,
        informationGainBits: infoGain,
        priorityScore,
        smt2Sha256: w.smt2Sha256,
        options,
      });
    }

    cruxes.sort((a, b) => b.priorityScore - a.priorityScore);
    cruxes.forEach((c, idx) => {
      c.cruxId = `crux-${idx + 1}`;
    });

    return { classes, entropyBits, converged: false, cruxes };
  }

  let frontier = await recomputeFrontier();

  function getStateSnapshot() {
    return {
      intent,
      prunedUnsafeCandidates,
      survivingSemanticClassCount: frontier.classes.length,
      entropyBits: frontier.entropyBits,
      converged: frontier.converged,
      completenessBoundary: {
        scope: 'MODELED_CANDIDATE_SUBSPACE_ONLY',
        unmodeledDimensions,
      },
      pinnedLaws: [...pinnedLaws],
      cruxes: frontier.cruxes,
      topCrux: frontier.cruxes[0] || null,
    };
  }

  async function choose(cruxId, optionId, { decidedBy } = {}) {
    if (!decidedBy || !String(decidedBy).trim()) {
      throw new Error('HUMAN_AUTHORITY_REQUIRED: decidedBy is required.');
    }
    const crux = frontier.cruxes.find((c) => c.cruxId === cruxId);
    if (!crux) throw new Error(`Crux "${cruxId}" not found.`);
    const opt = crux.options.find((o) => o.optionId === optionId || o.badge === optionId);
    if (!opt) throw new Error(`Option "${optionId}" not found on "${cruxId}".`);

    const targetJson = canonicalJson(opt.expectedOutput);
    surviving = surviving.filter(
      (c) => canonicalJson(c.compiled.evaluateConcrete(crux.inputs)) === targetJson,
    );
    pinnedLaws.push({
      lawId: `law-${pinnedLaws.length + 1}`,
      cruxId,
      severity: crux.severity,
      differingFields: crux.differingFields,
      inputs: crux.inputs,
      expectedOutput: opt.expectedOutput,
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
      throw new Error(`AMBIGUITY_REMAINING_FAIL_CLOSED: ${frontier.entropyBits} bits remain.`);
    }
    const winner = frontier.classes[0].rep;
    const keys = signerKeyPair || generateCruxSignerKeyPair();
    const payload = {
      schema: STRUCTURED_CRUX_LOCK_SCHEMA,
      requirementVersion,
      intent,
      authority: {
        approvedBy: String(approvedBy).trim(),
        signerKeyFingerprint: keys.keyFingerprint,
      },
      safetySpec,
      pinnedLaws,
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
 * Verifies any modified structured TypeScript implementation against a signed `islx.crux-structured-lock/v1`
 * across all `String` + `Bool` + `Int` combinations in Dual-SMT (`Z3` + `cvc5`)!
 */
export async function verifyStructuredTsAgainstLock(lockBundle, candidateTsCode, { timeoutMs = 3500 } = {}) {
  const sig = verifyCruxSignature(lockBundle.payload, lockBundle.signature);
  if (!sig.valid) {
    return { ok: false, verdict: 'TAMPERED_STRUCTURED_LOCK', reason: sig.reason };
  }

  const refComp = compileStructuredTsCandidate(lockBundle.payload.crystallizedWinner.canonicalCode);
  const candComp = compileStructuredTsCandidate(candidateTsCode);

  for (const law of lockBundle.payload.pinnedLaws || []) {
    const actual = candComp.evaluateConcrete(law.inputs);
    if (canonicalJson(actual) !== canonicalJson(law.expectedOutput)) {
      return {
        ok: false,
        verdict: 'PINNED_STRUCTURED_LAW_VIOLATED',
        violatedLawId: law.lawId,
        counterexample: {
          inputs: law.inputs,
          expectedLockedOutput: law.expectedOutput,
          actualCandidateOutput: actual,
        },
      };
    }
  }

  const info = detectSmtSolvers();
  const { declBlock, assertBlock } = buildSmtPreludeForCandidate(refComp, lockBundle.payload.safetySpec);
  const ineq = buildReturnInequalitySmt(refComp.returnVal, candComp.returnVal);

  const smt2 = [
    `(set-logic ALL)`,
    `(set-option :produce-models true)`,
    declBlock,
    assertBlock,
    `(assert ${ineq})`,
    `(check-sat)`,
    `(get-model)`,
  ].join('\n');

  const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
  if (res.tier === 'PROVEN_DUAL_SMT') {
    return {
      ok: true,
      verdict: 'PROVEN_STRUCTURED_EQUIVALENT_DUAL_SMT',
      smt2Sha256: sha256Hex(smt2),
      elapsedMs: res.elapsedMs,
    };
  }

  const inputs = res.counterexample ? refComp.unflattenModelToInputs(res.counterexample) : null;
  return {
    ok: false,
    verdict: 'STRUCTURED_BEHAVIORAL_DRIFT_DUAL_SMT',
    counterexample: inputs
      ? {
          inputs,
          expectedLockedOutput: refComp.evaluateConcrete(inputs),
          actualCandidateOutput: candComp.evaluateConcrete(inputs),
        }
      : null,
  };
}
