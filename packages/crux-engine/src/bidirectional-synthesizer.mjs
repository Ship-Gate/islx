/**
 * Bidirectional Law-to-Code Counterfactual Synthesizer ("Spreadsheets for Software")
 * (`packages/crux-engine/src/bidirectional-synthesizer.mjs`).
 *
 * Paradigm Shift #3: Humans edit **Behavioral Laws**, never raw syntax!
 * When a human toggles an existing decision in `.islx-crux.lock.json` or adds/updates concrete
 * scenario laws (`inputs -> newExpectedOutput`):
 *   1. **Strategy A1 (Idiomatic Semantic Lattice Search):** Searches 1-step and 2-step AST
 *      boundary/rounding/logic variants (`generateSemanticDecisionVariants`) for a clean
 *      structural code update that satisfies ALL updated laws + ALL Dual-SMT safety axioms.
 *   2. **Strategy A2 (Parametric Rate / Percentage / Basis-Point Constant Evolution):** Infers
 *      proportional integer rate/percentage/multiplier perturbations (e.g., `80 -> 75` when a
 *      `20%` discount evolves to `25%`) directly from the concrete law output ratios, synthesizing
 *      a true parametric formula update across all inputs before falling back to point-guards,
 *      and proving Dual-SMT `UNSAT` zero-collateral drift across unaffected branches!
 *   3. **Strategy B (Zero-Blast-Radius Guarded Clause Synthesis):** If the new law introduces
 *      a novel exception rule outside existing AST switches and parametric rates, synthesizes a
 *      typed guard clause inside the executable function body and proves in Dual-SMT (`Z3` + `cvc5`)
 *      that outside the guarded scenario, `newCode(x) == oldCode(x)` (`UNSAT`).
 *   4. Bumps `requirementVersion` (`1.0.0 -> 2.0.0`), lowers to `.wasm` / `.ts` / `.py` / `.rs`
 *      when scalar-compatible, signs the new lockfile, and issues a signed revocation of the old lock!
 */

import { emitRustSource } from '../../codegen-rust/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../../codegen-targets/index.mjs';
import { compileIrToWasm } from '../../codegen-wasm/index.mjs';
import { compileExecutableIslx } from '../../kernel/index.mjs';
import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import { emitIslxFromCandidate, parseCandidateFunction } from './candidate-compiler.mjs';
import {
  CRUX_LOCK_SCHEMA,
  canonicalJson,
  generateCruxSignerKeyPair,
  revokeCruxLock,
  sha256Hex,
  signCruxPayload,
} from './law-crystallizer.mjs';
import { prepareCandidates, pruneCandidatesAgainstSafetyAxioms } from './smt-crux-solver.mjs';
import { STRUCTURED_CRUX_LOCK_SCHEMA, startStructuredCruxSession } from './structured-crux-session.mjs';
import { compileStructuredTsCandidate, smtStringLit } from './structured-ts-compiler.mjs';
import { findFunctionBodyOpenBrace, generateSemanticDecisionVariants } from './universal-boundary-mutator.mjs';

function bumpMajorVersion(ver = '1.0.0') {
  const parts = String(ver)
    .split('.')
    .map((n) => Number(n) || 0);
  return `${(parts[0] || 1) + 1}.0.0`;
}

function formatJsLiteral(val, orderedKeys = null) {
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  if (typeof val === 'string') return JSON.stringify(val);
  if (typeof val === 'number' || typeof val === 'bigint') {
    return BigInt(Math.trunc(Number(val))).toString();
  }
  if (val && typeof val === 'object') {
    const keys = orderedKeys || Object.keys(val);
    const entries = keys.map((k) => `${k}: ${formatJsLiteral(val[k])}`);
    return `{ ${entries.join(', ')} }`;
  }
  return String(val);
}

function buildExactInputGuardJs(paramSchemas, inputsObj) {
  const clauses = [];
  for (const p of paramSchemas) {
    if (p.kind === 'scalar') {
      clauses.push(`${p.name} === ${formatJsLiteral(inputsObj[p.name])}`);
    } else {
      for (const f of p.fields) {
        clauses.push(`${p.name}.${f.name} === ${formatJsLiteral(inputsObj[p.name]?.[f.name])}`);
      }
    }
  }
  return clauses.join(' && ');
}

function smtAtomForDeclValue(decl, rawVal) {
  if (decl.sort === 'Bool') return `(= ${decl.name} ${rawVal ? 'true' : 'false'})`;
  if (decl.sort === 'String') return `(= ${decl.name} ${smtStringLit(rawVal ?? '')})`;
  const b = BigInt(Math.trunc(Number(rawVal ?? 0)));
  return `(= ${decl.name} ${b < 0n ? `(- ${(-b).toString()})` : b.toString()})`;
}

function buildExactInputGuardSmt(smtDecls, inputsObj) {
  const clauses = smtDecls.map((d) => {
    const v = d.paramPath.reduce((acc, k) => acc?.[k], inputsObj);
    return smtAtomForDeclValue(d, v);
  });
  return clauses.length === 1 ? clauses[0] : `(and ${clauses.join(' ')})`;
}

/**
 * Masks comments and string literals with spaces of identical character length so regex
 * token offsets align 1-for-1 with `bodySlice`.
 */
function maskNonCodeRegions(src) {
  const chars = src.split('');
  let i = 0;
  while (i < chars.length) {
    if (chars[i] === '/' && chars[i + 1] === '/') {
      while (i < chars.length && chars[i] !== '\n') {
        chars[i] = ' ';
        i++;
      }
    } else if (chars[i] === '/' && chars[i + 1] === '*') {
      chars[i] = ' ';
      chars[i + 1] = ' ';
      i += 2;
      while (i < chars.length && !(chars[i] === '*' && chars[i + 1] === '/')) {
        if (chars[i] !== '\n') chars[i] = ' ';
        i++;
      }
      if (i < chars.length) {
        chars[i] = ' ';
        chars[i + 1] = ' ';
        i += 2;
      }
    } else if (chars[i] === '"' || chars[i] === "'" || chars[i] === '`') {
      const q = chars[i];
      chars[i] = ' ';
      i++;
      while (i < chars.length && chars[i] !== q) {
        if (chars[i] === '\\' && i + 1 < chars.length) {
          chars[i] = ' ';
          chars[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (chars[i] !== '\n') chars[i] = ' ';
        i++;
      }
      if (i < chars.length) {
        chars[i] = ' ';
        i++;
      }
    } else {
      i++;
    }
  }
  return chars.join('');
}

function extractNumericRatioPairs(origOut, newOut) {
  const pairs = [];
  if (typeof origOut === 'number' && typeof newOut === 'number') {
    if (origOut !== 0 && newOut >= 0 && origOut !== newOut) {
      pairs.push([origOut, newOut]);
    }
  } else if (origOut && newOut && typeof origOut === 'object' && typeof newOut === 'object') {
    for (const k of Object.keys(origOut)) {
      if (
        typeof origOut[k] === 'number' &&
        typeof newOut[k] === 'number' &&
        origOut[k] !== 0 &&
        newOut[k] >= 0 &&
        origOut[k] !== newOut[k]
      ) {
        pairs.push([origOut[k], newOut[k]]);
      }
    }
  }
  return pairs;
}

/**
 * Generates candidate **Parametric Rate / Percentage / Basis-Point Constant Perturbations**
 * from proportional shifts in `effectiveLaws` (e.g., evolving `80 -> 75` across an entire
 * annual-pricing formula when concrete laws shift from a 20% discount to a 25% discount).
 */
export function generateParametricConstantVariants(origCode, effectiveLaws = []) {
  const cleanCode = String(origCode || '').trim();
  let baseComp;
  try {
    baseComp = compileStructuredTsCandidate(cleanCode);
  } catch {
    return [];
  }

  const ratioPairs = [];
  for (const law of effectiveLaws) {
    try {
      const origOut = baseComp.evaluateConcrete(law.inputs);
      if (canonicalJson(origOut) !== canonicalJson(law.expectedOutput)) {
        ratioPairs.push(...extractNumericRatioPairs(origOut, law.expectedOutput));
      }
    } catch {
      // Ignore malformed probe input
    }
  }
  if (ratioPairs.length === 0) return [];

  const bodyStart = findFunctionBodyOpenBrace(cleanCode);
  if (bodyStart < 0) return [];
  const header = cleanCode.slice(0, bodyStart);
  const body = cleanCode.slice(bodyStart);
  const maskedBody = maskNonCodeRegions(body);

  // Collect integer literals participating in arithmetic scaling (`*`, `/`, `-`) or additive/return expressions (`+`, `return`, `?`, `:`) inside the body
  const tokenRegex = /(?<![A-Za-z0-9_$.])(\d+)(?![A-Za-z0-9_$.])/g;
  const occurrencesByValue = new Map(); // number -> Array<{ start, end, isScaling, isAdditive }>
  let m;
  while ((m = tokenRegex.exec(maskedBody)) !== null) {
    const val = Number(m[1]);
    if (!Number.isSafeInteger(val) || val < 1) continue;
    const start = m.index;
    const end = start + m[1].length;
    const beforeRaw = maskedBody.slice(Math.max(0, start - 10), start).trim();
    const afterRaw = maskedBody.slice(end, Math.min(maskedBody.length, end + 10)).trim();
    const isComparison =
      /(===|!==|==|!=|<=|>=|<|>)$/.test(beforeRaw) ||
      /^(===|!==|==|!=|<=|>=|<|>)/.test(afterRaw);
    if (isComparison) continue;

    const isScaling =
      val >= 2 &&
      (beforeRaw.endsWith('*') ||
        afterRaw.startsWith('*') ||
        beforeRaw.endsWith('/') ||
        afterRaw.startsWith('/') ||
        beforeRaw.endsWith('-') ||
        afterRaw.startsWith('-'));
    const isAdditive =
      beforeRaw.endsWith('+') ||
      afterRaw.startsWith('+') ||
      /\breturn$/.test(beforeRaw) ||
      beforeRaw.endsWith('?') ||
      beforeRaw.endsWith(':');
    if (!isScaling && !isAdditive) continue;
    if (!occurrencesByValue.has(val)) occurrencesByValue.set(val, []);
    occurrencesByValue.get(val).push({ start, end, isScaling, isAdditive });
  }

  const variants = [];
  const seenCodes = new Set([cleanCode]);

  function addCandidateVariant(id, mutatedBody, rationale) {
    const candidateCode = (header + mutatedBody).trim();
    if (seenCodes.has(candidateCode)) return;
    try {
      compileStructuredTsCandidate(candidateCode);
      seenCodes.add(candidateCode);
      variants.push({
        id,
        strategy: 'parametric-rate-constant-perturbation',
        rationale,
        code: candidateCode,
      });
    } catch {
      // Ignore syntactically invalid replacement
    }
  }

  for (const [origConst, locs] of occurrencesByValue.entries()) {
    const hasScaling = locs.some((l) => l.isScaling);
    const hasAdditive = locs.some((l) => l.isAdditive);
    const candidateConstants = new Set();
    for (const [origOut, newOut] of ratioPairs) {
      if (hasAdditive) {
        const additiveNext = origConst + (newOut - origOut);
        if (additiveNext >= 0 && additiveNext !== origConst) {
          candidateConstants.add(additiveNext);
        }
      }
      if (hasScaling) {
        const ratio = newOut / origOut;
        const scaled = Math.round(origConst * ratio);
        for (const delta of [0, -1, 1]) {
          const c = scaled + delta;
          if (c >= 0 && c !== origConst) candidateConstants.add(c);
        }
        if (newOut > 0) {
          const invScaled = Math.round(origConst * (origOut / newOut));
          for (const delta of [0, -1, 1]) {
            const c = invScaled + delta;
            if (c >= 1 && c !== origConst) candidateConstants.add(c);
          }
        }
        for (const base of [100, 1000, 10000]) {
          if (origConst > 0 && origConst < base) {
            const comp = Math.round(base - (base - origConst) * ratio);
            for (const delta of [0, -1, 1]) {
              const c = comp + delta;
              if (c >= 0 && c <= base && c !== origConst) candidateConstants.add(c);
            }
          }
        }
      }
    }

    for (const nextConst of candidateConstants) {
      // 1. Uniform parametric constant replacement across all occurrences of `origConst` in the formula
      if (locs.length > 1) {
        let rebuilt = '';
        let cursor = 0;
        for (const loc of locs) {
          rebuilt += body.slice(cursor, loc.start) + String(nextConst);
          cursor = loc.end;
        }
        rebuilt += body.slice(cursor);
        addCandidateVariant(
          `parametric-const-all-${origConst}-to-${nextConst}`,
          rebuilt,
          `Uniform parametric rate constant update: ${origConst} -> ${nextConst} across ${locs.length} formula loci.`,
        );
      }

      // 2. Single-locus constant replacement
      locs.forEach((loc, idx) => {
        const single = body.slice(0, loc.start) + String(nextConst) + body.slice(loc.end);
        addCandidateVariant(
          `parametric-const-locus${idx + 1}-${origConst}-to-${nextConst}`,
          single,
          `Parametric rate constant update at locus ${idx + 1}: ${origConst} -> ${nextConst}.`,
        );
      });
    }
  }

  return variants;
}

/**
 * Attempts to prove in Dual-SMT (`Z3` + `cvc5`) that across unaffected input hyperplanes
 * (e.g. `isYearly != 1` when only yearly laws changed, or `days != 30` when only the Day-30
 * boundary flipped), `winningCode(x) == origCode(x)` holds universally (`UNSAT`).
 */
async function proveStrategyASubdomainBlastRadius({
  origCode,
  winningCode,
  changedLaws,
  timeoutMs = 2500,
}) {
  if (origCode.trim() === winningCode.trim() || changedLaws.length === 0) {
    return null;
  }
  const baseComp = compileStructuredTsCandidate(origCode);
  const winComp = compileStructuredTsCandidate(winningCode);
  const info = detectSmtSolvers();
  const decls = baseComp.smtDecls.map((d) => `(declare-const ${d.name} ${d.sort})`).join('\n');

  let diffExpr;
  if (baseComp.returnVal.kind === 'scalar') {
    diffExpr = `(not (= ${baseComp.returnVal.term} ${winComp.returnVal.term}))`;
  } else {
    const fDiffs = [...baseComp.returnVal.fields.keys()].map(
      (k) => `(not (= ${baseComp.returnVal.fields.get(k).term} ${winComp.returnVal.fields.get(k).term}))`,
    );
    diffExpr = fDiffs.length === 1 ? fDiffs[0] : `(or ${fDiffs.join(' ')})`;
  }

  // Test each parameter hyperplane shared across all `changedLaws` (`d == constVal` -> prove `d != constVal => orig == win`)
  for (const d of baseComp.smtDecls) {
    const vals = changedLaws.map((l) => d.paramPath.reduce((acc, k) => acc?.[k], l.inputs));
    const firstJson = canonicalJson(vals[0]);
    if (!vals.every((v) => canonicalJson(v) === firstJson)) continue;

    const outsideHyperplane = `(not ${smtAtomForDeclValue(d, vals[0])})`;
    const smt2 = [
      '(set-logic ALL)',
      decls,
      ...baseComp.enumConstraints.map((c) => `(assert ${c})`),
      `(assert ${outsideHyperplane})`,
      `(assert ${diffExpr})`,
      '(check-sat)',
    ].join('\n');

    const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
    if (res.tier === 'PROVEN_DUAL_SMT') {
      return sha256Hex(smt2);
    }
  }
  return null;
}

/**
 * Deduplicates laws by canonical `inputs` keeping the last override per scenario input,
 * so callers can either pass a mutated law list OR append an overriding law cleanly.
 */
function deduplicateLawsKeepingLatest(laws) {
  const byInputKey = new Map();
  for (const law of laws) {
    byInputKey.set(canonicalJson(law.inputs), law);
  }
  return [...byInputKey.values()];
}

/**
 * Ensures `safetySpec.intBounds` covers concrete integer values present in `effectiveLaws`
 * so newly appended exception laws cannot silently fall outside SMT domain bounds during safety pruning.
 */
function widenStructuredBoundsForLaws(safetySpec, paramSchemas, effectiveLaws) {
  const baseBounds = { ...(safetySpec?.intBounds || {}) };
  for (const law of effectiveLaws) {
    for (const p of paramSchemas) {
      if (p.kind === 'scalar' && p.sort === 'Int') {
        const val = Number(law.inputs?.[p.name]);
        if (Number.isFinite(val)) {
          const cur = baseBounds[p.name] || { min: 0, max: 1_000_000 };
          baseBounds[p.name] = { min: Math.min(cur.min, val), max: Math.max(cur.max, val) };
        }
      } else if (p.kind === 'object') {
        for (const f of p.fields) {
          if (f.sort !== 'Int') continue;
          const val = Number(law.inputs?.[p.name]?.[f.name]);
          if (Number.isFinite(val)) {
            const dotKey = `${p.name}.${f.name}`;
            const cur = baseBounds[dotKey] || baseBounds[f.name] || { min: 0, max: 1_000_000 };
            const widened = { min: Math.min(cur.min, val), max: Math.max(cur.max, val) };
            if (baseBounds[dotKey]) baseBounds[dotKey] = widened;
            else baseBounds[f.name] = widened;
          }
        }
      }
    }
  }
  return { ...safetySpec, intBounds: baseBounds };
}

/**
 * If a new law introduces a string enum literal on a closed TypeScript union field (e.g. adding `"vip"`
 * to `role: "admin" | "viewer"`), widens the union annotation in `code` so the guarded branch is reachable in SMT.
 */
function widenClosedStringUnionsForLaws(code, paramSchemas, effectiveLaws) {
  const headerEnd = findFunctionBodyOpenBrace(code);
  let header = code.slice(0, headerEnd);
  const rest = code.slice(headerEnd);

  for (const p of paramSchemas) {
    if (p.kind === 'scalar' && p.sort === 'String' && p.enumValues?.length) {
      const extra = new Set();
      for (const l of effectiveLaws) {
        const v = l.inputs?.[p.name];
        if (typeof v === 'string' && !p.enumValues.includes(v)) extra.add(v);
      }
      if (extra.size > 0) {
        const unionAdd = [...extra].map((s) => JSON.stringify(s)).join(' | ');
        const escName = p.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        header = header.replace(
          new RegExp(`(${escName}\\s*:\\s*(?:['"][^'"]*['"]\\s*\\|\\s*)*['"][^'"]*['"])`),
          `$1 | ${unionAdd}`,
        );
      }
    } else if (p.kind === 'object') {
      for (const f of p.fields) {
        if (f.sort === 'String' && f.enumValues?.length) {
          const extra = new Set();
          for (const l of effectiveLaws) {
            const v = l.inputs?.[p.name]?.[f.name];
            if (typeof v === 'string' && !f.enumValues.includes(v)) extra.add(v);
          }
          if (extra.size > 0) {
            const unionAdd = [...extra].map((s) => JSON.stringify(s)).join(' | ');
            const escField = f.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            header = header.replace(
              new RegExp(`(${escField}\\s*:\\s*(?:['"][^'"]*['"]\\s*\\|\\s*)*['"][^'"]*['"])`),
              `$1 | ${unionAdd}`,
            );
          }
        }
      }
    }
  }
  return header + rest;
}

/**
 * Re-synthesizes implementation code + lockfile + optional Wasm/TS/Python/Rust targets when
 * a human toggles or appends concrete behavioral laws!
 */
export async function resynthesizeFromUpdatedLaws({
  previousLockBundle,
  updatedLaws, // Array<{ inputs, expectedOutput, cruxId?, severity? }>
  approvedBy,
  reason = 'Policy updated via bidirectional Crux Law toggle',
  signerKeyPair = null,
  lowerIslxTargets = null,
  timeoutMs = 3500,
} = {}) {
  if (!approvedBy || typeof approvedBy !== 'string' || !approvedBy.trim()) {
    throw new Error('HUMAN_AUTHORITY_REQUIRED: resynthesizeFromUpdatedLaws requires "approvedBy".');
  }
  if (!previousLockBundle?.payload?.crystallizedWinner?.canonicalCode) {
    throw new Error('INVALID_LOCK_BUNDLE: previousLockBundle must contain crystallizedWinner.canonicalCode.');
  }
  if (!Array.isArray(updatedLaws) || updatedLaws.length === 0) {
    throw new Error('UPDATED_LAWS_REQUIRED: updatedLaws must be a non-empty array of concrete scenario laws.');
  }

  const effectiveLaws = deduplicateLawsKeepingLatest(updatedLaws);
  const prevPayload = previousLockBundle.payload;
  const isStructuredLock = prevPayload.schema === STRUCTURED_CRUX_LOCK_SCHEMA;
  const origCode = prevPayload.crystallizedWinner.canonicalCode;
  const origCompForDiff = compileStructuredTsCandidate(origCode);
  const changedLawsForOrig = effectiveLaws.filter(
    (law) => canonicalJson(origCompForDiff.evaluateConcrete(law.inputs)) !== canonicalJson(law.expectedOutput),
  );
  const keys = signerKeyPair || generateCruxSignerKeyPair();
  const nextVersion = bumpMajorVersion(prevPayload.requirementVersion || '1.0.0');

  // Step 1: Build Strategy A lattice (1-edit & 2-edit boundary/logic/rounding switches + Parametric Rate Constant Perturbations)
  const depth1 = generateSemanticDecisionVariants(origCode);
  const latticeMap = new Map();
  latticeMap.set(origCode, { id: 'original', strategy: 'unchanged', code: origCode });
  for (const v1 of depth1) {
    if (!latticeMap.has(v1.code)) {
      latticeMap.set(v1.code, { id: v1.id, strategy: 'idiomatic-ast-switch-1edit', code: v1.code });
    }
  }
  // 2-edit combinations for multi-axis policy toggles (capped for sub-100ms speed)
  for (const v1 of depth1.slice(0, 6)) {
    for (const v2 of generateSemanticDecisionVariants(v1.code).slice(0, 6)) {
      if (!latticeMap.has(v2.code)) {
        latticeMap.set(v2.code, {
          id: `${v1.id}+${v2.id}`,
          strategy: 'idiomatic-ast-switch-2edit',
          code: v2.code,
        });
      }
    }
  }
  // Strategy A2: Parametric Rate / Percentage / Basis-Point Constant Perturbation (`80 -> 75`, etc.)
  for (const pv of generateParametricConstantVariants(origCode, effectiveLaws)) {
    if (!latticeMap.has(pv.code)) {
      latticeMap.set(pv.code, pv);
    }
  }

  let winningCode = null;
  let synthesisStrategy = null;
  let zeroBlastRadiusProofSha256 = null;

  // Test lattice candidates against all `effectiveLaws` + Dual-SMT safety axioms
  for (const cand of latticeMap.values()) {
    const comp = compileStructuredTsCandidate(cand.code);
    const matchesAllLaws = effectiveLaws.every(
      (law) => canonicalJson(comp.evaluateConcrete(law.inputs)) === canonicalJson(law.expectedOutput),
    );
    if (!matchesAllLaws) continue;

    // Verify safety axioms in Dual-SMT!
    if (isStructuredLock) {
      const widenedSafety = widenStructuredBoundsForLaws(
        prevPayload.safetySpec,
        comp.paramSchemas,
        effectiveLaws,
      );
      const checkSess = await startStructuredCruxSession({
        intent: prevPayload.intent,
        candidates: [{ id: cand.id, code: cand.code }],
        safetySpec: widenedSafety,
        timeoutMs,
      });
      if (checkSess.getStateSnapshot().prunedUnsafeCandidates.length === 0) {
        winningCode = cand.code;
        synthesisStrategy = cand.strategy;
        break;
      }
    } else {
      const prep = prepareCandidates([{ id: cand.id, code: cand.code }]);
      const safe = await pruneCandidatesAgainstSafetyAxioms(
        prep.candidates,
        prep.canonicalParams,
        prevPayload.safetySpec,
        { timeoutMs },
      );
      if (safe.prunedUnsafeCandidates.length === 0) {
        winningCode = cand.code;
        synthesisStrategy = cand.strategy;
        break;
      }
    }
  }

  if (winningCode && winningCode !== origCode) {
    zeroBlastRadiusProofSha256 = await proveStrategyASubdomainBlastRadius({
      origCode,
      winningCode,
      changedLaws: changedLawsForOrig,
      timeoutMs,
    });
  }

  // Step 2: Fallback Strategy B — Guarded Exception Clause Synthesis with Dual-SMT Zero-Blast-Radius Proof!
  if (!winningCode) {
    const prelimComp = compileStructuredTsCandidate(origCode);
    const widenedOrigCode = isStructuredLock
      ? widenClosedStringUnionsForLaws(origCode, prelimComp.paramSchemas, effectiveLaws)
      : origCode;
    const baseComp = compileStructuredTsCandidate(widenedOrigCode);

    const changedLaws = effectiveLaws.filter(
      (law) => canonicalJson(baseComp.evaluateConcrete(law.inputs)) !== canonicalJson(law.expectedOutput),
    );

    const orderedReturnKeys =
      baseComp.returnVal.kind === 'record' ? [...baseComp.returnVal.fields.keys()] : null;

    const guardLines = changedLaws.map((law) => {
      const jsCond = buildExactInputGuardJs(baseComp.paramSchemas, law.inputs);
      return `  if (${jsCond}) {\n    return ${formatJsLiteral(law.expectedOutput, orderedReturnKeys)};\n  }`;
    });

    const openBraceIdx = findFunctionBodyOpenBrace(widenedOrigCode);
    const patchedCode =
      guardLines.length > 0
        ? `${widenedOrigCode.slice(0, openBraceIdx + 1)}\n${guardLines.join('\n')}${widenedOrigCode.slice(openBraceIdx + 1)}`
        : widenedOrigCode;

    // Verify safety AND prove Zero Collateral Blast Radius outside `changedLaws` in Dual-SMT (`Z3` + `cvc5`)!
    const patchedComp = compileStructuredTsCandidate(patchedCode);
    if (isStructuredLock) {
      const widenedSafety = widenStructuredBoundsForLaws(
        prevPayload.safetySpec,
        patchedComp.paramSchemas,
        effectiveLaws,
      );
      const sCheck = await startStructuredCruxSession({
        intent: prevPayload.intent,
        candidates: [{ id: 'guarded-patch', code: patchedCode }],
        safetySpec: widenedSafety,
        timeoutMs,
      });
      if (sCheck.getStateSnapshot().prunedUnsafeCandidates.length > 0) {
        const reasonItem = sCheck.getStateSnapshot().prunedUnsafeCandidates[0];
        throw new Error(
          `UNSAFE_LAW_UPDATE_REFUSED: Proposed law violates immutable domain safety axioms in Dual-SMT (${reasonItem.obligationId || reasonItem.reasonCode}).`,
        );
      }
    } else {
      const prep = prepareCandidates([{ id: 'guarded-patch', code: patchedCode }]);
      const safe = await pruneCandidatesAgainstSafetyAxioms(
        prep.candidates,
        prep.canonicalParams,
        prevPayload.safetySpec,
        { timeoutMs },
      );
      if (safe.prunedUnsafeCandidates.length > 0) {
        throw new Error(
          `UNSAFE_LAW_UPDATE_REFUSED: Proposed law violates safety axiom (${safe.prunedUnsafeCandidates[0].violation.obligationId}).`,
        );
      }
    }

    // Dual-SMT Zero Blast-Radius Proof: `!(changedGuard_1 || ...) => patched(x) == orig(x)` is UNSAT when negated!
    const info = detectSmtSolvers();
    const decls = baseComp.smtDecls.map((d) => `(declare-const ${d.name} ${d.sort})`).join('\n');
    const guardDisjuncts = changedLaws.map((l) => buildExactInputGuardSmt(baseComp.smtDecls, l.inputs));
    const outsideGuard =
      guardDisjuncts.length === 0
        ? 'true'
        : `(not ${guardDisjuncts.length === 1 ? guardDisjuncts[0] : `(or ${guardDisjuncts.join(' ')})`})`;

    let diffExpr;
    if (baseComp.returnVal.kind === 'scalar') {
      diffExpr = `(not (= ${baseComp.returnVal.term} ${patchedComp.returnVal.term}))`;
    } else {
      const fDiffs = [...baseComp.returnVal.fields.keys()].map(
        (k) => `(not (= ${baseComp.returnVal.fields.get(k).term} ${patchedComp.returnVal.fields.get(k).term}))`,
      );
      diffExpr = fDiffs.length === 1 ? fDiffs[0] : `(or ${fDiffs.join(' ')})`;
    }

    const blastSmt2 = [
      `(set-logic ALL)`,
      decls,
      ...baseComp.enumConstraints.map((c) => `(assert ${c})`),
      `(assert ${outsideGuard})`,
      `(assert ${diffExpr})`,
      `(check-sat)`,
    ].join('\n');

    const blastRes = await runDualSmtSolver(blastSmt2, { timeoutMs, solverInfo: info });
    if (blastRes.tier !== 'PROVEN_DUAL_SMT') {
      throw new Error('BLAST_RADIUS_PROOF_FAILED: Guarded patch altered behavior outside declared law inputs.');
    }

    winningCode = patchedCode;
    synthesisStrategy = 'guarded-clause-zero-blast-radius-proven';
    zeroBlastRadiusProofSha256 = sha256Hex(blastSmt2);
  }

  // Step 3: Optionally lower to Wasm + TS + Python + Rust if scalar lock!
  const shouldLower =
    lowerIslxTargets !== null
      ? lowerIslxTargets
      : !isStructuredLock && prevPayload.artifacts?.standaloneMode === false;

  let targets = null;
  if (shouldLower && !isStructuredLock) {
    const parsedFn = parseCandidateFunction(winningCode);
    const islxSource = emitIslxFromCandidate({
      domainName: prevPayload.domainName || 'CruxResynthesizedDomain',
      behaviorName: prevPayload.behaviorName || 'ExecuteResynthesizedLaw',
      exportFnName: prevPayload.exportFnName || parsedFn.fnName,
      parsedFn,
      safetySpec: prevPayload.safetySpec,
      pinnedLaws: effectiveLaws,
    });
    const ir = compileExecutableIslx(islxSource);
    if (ir.ok) {
      const wasm = await compileIrToWasm(ir.programIr);
      targets = {
        islxSource,
        irHash: ir.irHash,
        wasmBytes: wasm.wasmBytes,
        wasmExports: wasm.exports,
        tsSource: emitTypeScriptSource(ir.programIr).tsSource,
        pySource: emitPythonSource(ir.programIr).pySource,
        rustSource: emitRustSource(ir.programIr).rustSource,
      };
    }
  }

  const normalizedPinnedLaws = effectiveLaws.map((l, idx) => ({
    lawId: l.lawId || `law-${idx + 1}`,
    cruxId: l.cruxId || `crux-${idx + 1}`,
    severity: l.severity || 'HIGH',
    ...(l.differingFields ? { differingFields: l.differingFields } : {}),
    inputs: l.inputs,
    expectedOutput: l.expectedOutput,
    decidedBy: approvedBy.trim(),
  }));

  const newPayload = {
    ...prevPayload,
    schema: isStructuredLock ? STRUCTURED_CRUX_LOCK_SCHEMA : CRUX_LOCK_SCHEMA,
    requirementVersion: nextVersion,
    authority: {
      ...(prevPayload.authority || {}),
      approvedBy: approvedBy.trim(),
      approvedAtIso: new Date().toISOString(),
      signerKeyFingerprint: keys.keyFingerprint,
      resynthesisStrategy: synthesisStrategy,
      zeroBlastRadiusProofSha256,
    },
    pinnedLaws: normalizedPinnedLaws,
    crystallizedWinner: {
      candidateId: `resynthesized-${nextVersion}`,
      label: `Synthesized from v${nextVersion} Pinned Laws (${synthesisStrategy})`,
      canonicalCode: winningCode,
      codeSha256: sha256Hex(winningCode),
    },
    ...(targets
      ? {
          artifacts: {
            standaloneMode: false,
            irHash: targets.irHash,
            wasmBytesLength: targets.wasmBytes.length,
            wasmSha256: sha256Hex(targets.wasmBytes),
            tsSha256: sha256Hex(targets.tsSource),
            pySha256: sha256Hex(targets.pySource),
            rustSha256: sha256Hex(targets.rustSource),
            targetCodegenLlmTokens: 0,
          },
        }
      : {}),
  };

  const newLockBundle = {
    payload: newPayload,
    signature: signCruxPayload(newPayload, keys),
  };

  const revocationCertificate = revokeCruxLock(previousLockBundle, {
    revokedBy: approvedBy.trim(),
    reason,
    supersededByRequirementVersion: nextVersion,
    signerKeyPair: keys,
  });

  return {
    ok: true,
    synthesisStrategy,
    zeroBlastRadiusProofSha256,
    synthesizedCode: winningCode,
    newRequirementVersion: nextVersion,
    newLockBundle,
    revocationCertificate,
    targets,
  };
}
