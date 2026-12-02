/**
 * Distributed Multi-Service Choreography Verifier (`packages/crux-engine/src/distributed-choreography.mjs`).
 *
 * Paradigm Shift #4: Proves end-to-end semantic invariants across a DAG of independent microservices
 * (`API Gateway -> Auth Service -> Billing/Checkout Service -> Ledger/Webhook Service`) in a single
 * unified Dual-SMT (`Z3` + `cvc5` `(set-logic ALL)`) proof!
 *
 * Catches the #1 cause of distributed enterprise production incidents:
 *   - **Cross-Service Enum / Status Drift:** Service A emits `"partially_refunded"`, while Service B
 *     only checks `status === "settled"` vs `else` (silently treating `"partially_refunded"` as `"failed"`!).
 *   - **Distributed Conservation Leaks:** Money/credits lost across service payload handoffs.
 */

import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import { replaceSmtSymbolsOutsideStrings } from './inductive-prover.mjs';
import { sha256Hex } from './law-crystallizer.mjs';
import { compileStructuredTsCandidate, smtStringLit } from './structured-ts-compiler.mjs';

function smtIntLit(v) {
  const b = BigInt(Math.trunc(Number(v ?? 0)));
  return b < 0n ? `(- ${(-b).toString()})` : b.toString();
}

function appendIntBounds(assertLines, sym, boundSpec) {
  const minVal = boundSpec?.min !== undefined ? boundSpec.min : 0;
  const maxVal = boundSpec?.max !== undefined ? boundSpec.max : 1_000_000;
  assertLines.push(`(assert (and (>= ${sym} ${smtIntLit(minVal)}) (<= ${sym} ${smtIntLit(maxVal)})))`);
}

/**
 * Verifies an ordered topological DAG of microservice TypeScript handlers against global
 * cross-service invariants!
 *
 * @param {{
 *   choreographyName?: string,
 *   services: Array<{
 *     serviceId: string,
 *     code: string,
 *     bindings?: Record<string, string> // maps `<param>.<field>` or `<param>` to `"upstreamServiceId.outputField"` or `"$request.<field>"`
 *   }>,
 *   intBounds?: Record<string, { min: number, max: number }>,
 *   globalInvariants: Array<{ id: string, description: string, violationSmt: string }>,
 *   timeoutMs?: number
 * }} config
 */
export async function verifyDistributedChoreography({
  choreographyName = 'DistributedServiceDAG',
  services = [],
  intBounds = {},
  globalInvariants = [],
  timeoutMs = 3500,
} = {}) {
  if (!Array.isArray(services) || services.length < 2) {
    throw new Error('verifyDistributedChoreography requires at least 2 connected services.');
  }

  const info = detectSmtSolvers();
  const compiledServices = services.map((svc) => ({
    serviceId: svc.serviceId,
    safePrefix: svc.serviceId.replace(/[^A-Za-z0-9_]/g, '_'),
    bindings: svc.bindings || {},
    compiled: compileStructuredTsCandidate(svc.code),
  }));

  const declLines = [];
  const assertLines = [];
  const defineLines = [];
  const serviceOutputSymMap = new Map(); // `"serviceId.field"` -> `{ sort, sym, serviceId, field }`
  const sharedRequestSymMap = new Map(); // `"$request.field"` -> `{ sort, sym, enumValues }`
  const freeInputDescriptors = []; // root external inputs not bound to an upstream service

  for (const svc of compiledServices) {
    const substMap = new Map();

    for (const d of svc.compiled.smtDecls) {
      const dotPath = d.paramPath.join('.');
      const leafName = d.paramPath[d.paramPath.length - 1];
      const bindingSource = svc.bindings[dotPath] || svc.bindings[leafName] || null;

      if (bindingSource && serviceOutputSymMap.has(bindingSource)) {
        const up = serviceOutputSymMap.get(bindingSource);
        substMap.set(d.name, up.sym);
        // Intentionally DO NOT assert downstream's restricted enum assumption on upstream wire values —
        // if upstream emits `"partially_refunded"` and downstream assumed `"settled" | "failed"`,
        // Dual-SMT explores `"partially_refunded"` hitting downstream!
      } else if (bindingSource && bindingSource.startsWith('$request.')) {
        const reqKey = bindingSource.slice('$request.'.length);
        let shared = sharedRequestSymMap.get(bindingSource);
        if (!shared) {
          const reqSym = `ext__request__${reqKey.replace(/[^A-Za-z0-9_]/g, '_')}`;
          declLines.push(`(declare-const ${reqSym} ${d.sort})`);
          if (d.enumValues?.length) {
            assertLines.push(
              `(assert (or ${d.enumValues.map((v) => `(= ${reqSym} ${smtStringLit(v)})`).join(' ')}))`,
            );
          } else if (d.sort === 'Int') {
            const b = intBounds[bindingSource] || intBounds[reqKey] || intBounds[dotPath] || intBounds[leafName];
            appendIntBounds(assertLines, reqSym, b);
          }
          shared = { sort: d.sort, sym: reqSym, enumValues: d.enumValues, reqKey };
          sharedRequestSymMap.set(bindingSource, shared);
        }
        substMap.set(d.name, shared.sym);
      } else if (bindingSource) {
        throw new Error(
          `Unknown upstream binding "${bindingSource}" in service "${svc.serviceId}" (available upstream outputs: ${[...serviceOutputSymMap.keys()].join(', ') || 'none'}).`,
        );
      } else {
        const extSym = `ext__${svc.safePrefix}__${d.name}`;
        declLines.push(`(declare-const ${extSym} ${d.sort})`);
        if (d.enumValues?.length) {
          assertLines.push(
            `(assert (or ${d.enumValues.map((v) => `(= ${extSym} ${smtStringLit(v)})`).join(' ')}))`,
          );
        } else if (d.sort === 'Int') {
          const b = intBounds[`${svc.serviceId}.${dotPath}`] || intBounds[dotPath] || intBounds[leafName];
          appendIntBounds(assertLines, extSym, b);
        }
        substMap.set(d.name, extSym);
        freeInputDescriptors.push({
          extSym,
          serviceId: svc.serviceId,
          paramPath: d.paramPath,
          sort: d.sort,
          enumValues: d.enumValues,
        });
      }
    }

    const rv = svc.compiled.returnVal;
    if (rv.kind === 'record') {
      for (const [fName, fSpec] of rv.fields.entries()) {
        const expr = replaceSmtSymbolsOutsideStrings(fSpec.term, substMap);
        const outSym = `out__${svc.safePrefix}__${fName}`;
        defineLines.push(`(define-fun ${outSym} () ${fSpec.sort} ${expr})`);
        serviceOutputSymMap.set(`${svc.serviceId}.${fName}`, {
          sort: fSpec.sort,
          sym: outSym,
          serviceId: svc.serviceId,
          field: fName,
        });
      }
    } else {
      const expr = replaceSmtSymbolsOutsideStrings(rv.term, substMap);
      const outSym = `out__${svc.safePrefix}__value`;
      defineLines.push(`(define-fun ${outSym} () ${rv.sort} ${expr})`);
      serviceOutputSymMap.set(`${svc.serviceId}.$value`, {
        sort: rv.sort,
        sym: outSym,
        serviceId: svc.serviceId,
        field: '$value',
      });
    }
  }

  /**
   * Concretely replays the entire multi-service DAG on an SMT counterexample model
   * to produce a crystal-clear distributed request/payload trace across every microservice!
   */
  function replayDistributedTrace(smtModel) {
    const externalInputs = {};
    const outputsByService = {};

    for (const svc of compiledServices) {
      const svcInput = {};
      for (const p of svc.compiled.paramSchemas) {
        if (p.kind === 'scalar') {
          const bind = svc.bindings[p.name] || null;
          if (bind && serviceOutputSymMap.has(bind)) {
            const up = serviceOutputSymMap.get(bind);
            const upOut = outputsByService[up.serviceId];
            svcInput[p.name] = up.field === '$value' ? upOut : upOut?.[up.field];
          } else if (bind && sharedRequestSymMap.has(bind)) {
            const reqSpec = sharedRequestSymMap.get(bind);
            const val = coerceVal(smtModel?.[reqSpec.sym], p.sort, p.enumValues);
            svcInput[p.name] = val;
            externalInputs[bind] = val;
          } else {
            const extSym = `ext__${svc.safePrefix}__${p.smtVar}`;
            const val = coerceVal(smtModel?.[extSym], p.sort, p.enumValues);
            svcInput[p.name] = val;
            externalInputs[`${svc.serviceId}.${p.name}`] = val;
          }
        } else {
          const obj = {};
          for (const f of p.fields) {
            const dotKey = `${p.name}.${f.name}`;
            const bind = svc.bindings[dotKey] || svc.bindings[f.name] || null;
            if (bind && serviceOutputSymMap.has(bind)) {
              const up = serviceOutputSymMap.get(bind);
              const upOut = outputsByService[up.serviceId];
              obj[f.name] = up.field === '$value' ? upOut : upOut?.[up.field];
            } else if (bind && sharedRequestSymMap.has(bind)) {
              const reqSpec = sharedRequestSymMap.get(bind);
              const val = coerceVal(smtModel?.[reqSpec.sym], f.sort, f.enumValues);
              obj[f.name] = val;
              externalInputs[bind] = val;
            } else {
              const extSym = `ext__${svc.safePrefix}__${f.smtVar}`;
              const val = coerceVal(smtModel?.[extSym], f.sort, f.enumValues);
              obj[f.name] = val;
              externalInputs[`${svc.serviceId}.${dotKey}`] = val;
            }
          }
          svcInput[p.name] = obj;
        }
      }
      outputsByService[svc.serviceId] = svc.compiled.evaluateConcrete(svcInput);
    }

    return { externalInputs, servicePayloads: outputsByService };
  }

  function coerceVal(raw, sort, enumValues) {
    if (sort === 'Bool') return Boolean(raw);
    if (sort === 'Int') return Number(raw ?? 0);
    return typeof raw === 'string' ? raw : enumValues?.[0] ?? '';
  }

  // Sort placeholders longest-first so `$svc.amountCents` never collides with `$svc.amount`
  const orderedOutRefs = [...serviceOutputSymMap.entries()].sort((a, b) => b[0].length - a[0].length);
  const orderedReqRefs = [...sharedRequestSymMap.entries()].sort((a, b) => b[0].length - a[0].length);
  const orderedInputRefs = [...freeInputDescriptors]
    .map((fd) => [`$input.${fd.serviceId}.${fd.paramPath.join('.')}`, fd.extSym])
    .sort((a, b) => b[0].length - a[0].length);

  const invariantResults = [];
  let firstFailure = null;

  for (const inv of globalInvariants) {
    let vExpr = String(inv.violationSmt);
    for (const [dotRef, spec] of orderedOutRefs) {
      vExpr = vExpr.replaceAll(`$${dotRef}`, spec.sym);
    }
    for (const [reqRef, spec] of orderedReqRefs) {
      vExpr = vExpr.replaceAll(reqRef, spec.sym);
    }
    for (const [inpRef, extSym] of orderedInputRefs) {
      vExpr = vExpr.replaceAll(inpRef, extSym);
    }

    const smt2 = [
      `(set-logic ALL)`,
      `(set-option :produce-models true)`,
      ...declLines,
      ...assertLines,
      ...defineLines,
      `(assert ${vExpr})`,
      `(check-sat)`,
      `(get-model)`,
    ].join('\n');

    const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
    const trace = res.tier === 'FALSIFIED_SMT' && res.counterexample
      ? replayDistributedTrace(res.counterexample)
      : null;

    const record = {
      invariantId: inv.id,
      description: inv.description,
      ok: res.tier === 'PROVEN_DUAL_SMT',
      tier: res.tier,
      elapsedMs: res.elapsedMs,
      smt2Sha256: sha256Hex(smt2),
      distributedCounterexampleTrace: trace,
    };
    invariantResults.push(record);
    if (!record.ok && !firstFailure) firstFailure = record;
  }

  return {
    choreographyName,
    servicesCount: compiledServices.length,
    ok: !firstFailure,
    verdict: firstFailure
      ? 'DISTRIBUTED_CHOREOGRAPHY_INVARIANT_VIOLATED'
      : 'PROVEN_DISTRIBUTED_CHOREOGRAPHY_DUAL_SMT',
    firstViolation: firstFailure,
    invariantResults,
  };
}
