import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_KV_DECISIONS,
  DEFAULT_KV_ISLX_SOURCE,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_TRANSFER_ISLX_SOURCE,
  DEFAULT_VM_DECISIONS,
  compileIslxSpec,
} from '../core/index.mjs';
import {
  buildBoundVerificationEvidence,
  canonicalBehaviorFnKey,
  compileExecutableIrObligations,
  getProverCompilerIdentity,
  smtTruncDiv,
  smtTruncRem,
  verifyBoundVerificationEvidence,
} from './ir-obligations.mjs';
import {
  SMTLIB_I64_MAX,
  SMTLIB_I64_MIN,
  compileGenericDomainObligations,
  compileObligationsForGraph,
  createSmtTranslationContext,
  smtInt,
  translateIslExprToSmt,
} from './smtlib.mjs';
import {
  detectSmtSolvers,
  evaluateDualQuorum,
  parseSexpr,
  parseSmtModel,
  runDualSmtSolver,
  runSingleSolver,
  tokenizeSexpr,
} from './solvers.mjs';
import { generateBodyObligations } from './vcgen.mjs';

function sha256Hex(str) {
  return createHash('sha256').update(String(str), 'utf8').digest('hex');
}

async function executeObligationList(compiledObligations, { timeoutMs = 5000, solverInfo, extraResults = [] }) {
  // Bounded concurrency: each obligation spawns two solver processes.
  const runPool = async (items, limit, fn) => {
    const out = new Array(items.length);
    let next = 0;
    const worker = async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i]);
      }
    };
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
    return out;
  };

  const results = await runPool(
    compiledObligations,
    8,
    async (ob) => {
      const res = await runDualSmtSolver(ob.smt2, { timeoutMs, solverInfo });
      // For `expectSat === true` (precondition non-vacuity), BOTH solvers must agree on `sat`!
      if (ob.expectSat === true) {
        const z3Sat = res.z3.status === 'sat';
        const cvc5Sat = res.cvc5.status === 'sat';
        const agree = res.z3.status === res.cvc5.status && (res.z3.status === 'sat' || res.z3.status === 'unsat');
        let tier = 'UNKNOWN_SMT';
        let verdict = 'UNKNOWN';
        if (!agree && (res.z3.status === 'sat' || res.z3.status === 'unsat') && (res.cvc5.status === 'sat' || res.cvc5.status === 'unsat')) {
          tier = 'SOLVER_DISAGREEMENT_FAIL_CLOSED';
          verdict = 'DISAGREEMENT';
        } else if (z3Sat && cvc5Sat) {
          tier = 'PROVEN_DUAL_SMT';
          verdict = 'NON_VACUOUS_SAT';
        } else if (res.z3.status === 'unsat' && res.cvc5.status === 'unsat') {
          tier = 'FALSIFIED_SMT';
          verdict = 'VACUOUS_CONTRADICTORY_PRECONDITIONS';
        }
        return {
          id: ob.id,
          domain: ob.domain,
          behavior: ob.behavior,
          title: ob.title,
          description: ob.description,
          obligationKind: ob.obligationKind || 'precondition-non-vacuity',
          logic: ob.logic,
          tier,
          verdict,
          solverAgreement: agree,
          z3: {
            status: res.z3.status,
            elapsedMs: res.z3.elapsedMs,
            model: res.z3.model,
            error: res.z3.error,
          },
          cvc5: {
            status: res.cvc5.status,
            elapsedMs: res.cvc5.elapsedMs,
            model: res.cvc5.model,
            error: res.cvc5.error,
          },
          counterexample: tier === 'FALSIFIED_SMT' ? { vacuousPreconditions: true } : null,
          witnessModel: z3Sat ? res.z3.model : null,
          smt2: ob.smt2,
          smt2Sha256: ob.smt2Sha256,
          elapsedMs: res.elapsedMs,
        };
      }

      // A SAT result on an abstracted path (loop invariants / callee contracts / memory)
      // may be spurious: report it as unproven, never as a confirmed bug.
      if (ob.approximated && !ob.structural && res.tier === 'FALSIFIED_SMT') {
        res.tier = 'UNPROVEN_APPROXIMATED';
        res.verdict = 'UNKNOWN';
      }
      return {
        id: ob.id,
        domain: ob.domain,
        behavior: ob.behavior,
        title: ob.title,
        description: ob.description,
        obligationKind: ob.obligationKind || 'contract-consistency',
        ...(ob.source ? { source: ob.source, fn: ob.fn, kind: ob.kind, approximated: ob.approximated, structural: Boolean(ob.structural) } : {}),
        logic: ob.logic,
        tier: res.tier,
        verdict: res.verdict,
        solverAgreement: res.solverAgreement,
        z3: {
          status: res.z3.status,
          elapsedMs: res.z3.elapsedMs,
          model: res.z3.model,
          error: res.z3.error,
        },
        cvc5: {
          status: res.cvc5.status,
          elapsedMs: res.cvc5.elapsedMs,
          model: res.cvc5.model,
          error: res.cvc5.error,
        },
        counterexample: res.counterexample,
        smt2: ob.smt2,
        smt2Sha256: ob.smt2Sha256,
        elapsedMs: res.elapsedMs,
      };
    },
  );

  results.push(...extraResults);

  let provenCount = 0;
  let falsifiedCount = 0;
  let unknownCount = 0;
  let disagreementCount = 0;

  for (const r of results) {
    if (r.tier === 'PROVEN_DUAL_SMT') provenCount += 1;
    else if (r.tier === 'FALSIFIED_SMT') falsifiedCount += 1;
    else if (r.tier === 'SOLVER_DISAGREEMENT_FAIL_CLOSED') disagreementCount += 1;
    else unknownCount += 1;
  }

  const totalObligations = results.length;
  const solverAgreement = totalObligations > 0 && results.every((r) => r.solverAgreement);

  let tier = 'UNKNOWN_SMT';
  if (disagreementCount > 0) {
    tier = 'SOLVER_DISAGREEMENT_FAIL_CLOSED';
  } else if (falsifiedCount > 0) {
    tier = 'FALSIFIED_SMT';
  } else if (totalObligations > 0 && provenCount === totalObligations) {
    tier = 'PROVEN_DUAL_SMT';
  }

  const ok =
    totalObligations > 0 &&
    tier === 'PROVEN_DUAL_SMT' &&
    provenCount === totalObligations &&
    falsifiedCount === 0 &&
    unknownCount === 0 &&
    disagreementCount === 0 &&
    solverAgreement;

  const obligationsDigestSha256 = sha256Hex(
    results.map((r) => `${r.id}:${r.smt2Sha256}:${r.tier}`).join('\n'),
  );

  return {
    ok,
    tier,
    totalObligations,
    provenCount,
    falsifiedCount,
    unknownCount,
    disagreementCount,
    solverAgreement,
    obligations: results,
    obligationsDigestSha256,
  };
}

/**
 * Proves ONLY declarative contract internal consistency (`Preconditions /\ Transitions => Postconditions`),
 * explicitly marked `CONTRACT_CONSISTENCY_ONLY` (`implementationProven: false`, `canGraduateCapability: false`).
 * Never proves or claims that an `implementation { ... }` block conforms to the contract.
 */
export async function proveContractConsistencySmt(canonicalGraphInput, { timeoutMs = 5000 } = {}) {
  const start = performance.now();
  const canonicalGraph = canonicalGraphInput?.canonicalGraph || canonicalGraphInput;

  if (!canonicalGraph || typeof canonicalGraph !== 'object' || !canonicalGraph.semantic) {
    throw new Error('proveContractConsistencySmt requires a compiled ISLX canonicalGraph');
  }

  const solverInfo = detectSmtSolvers();
  const compilerIdentity = getProverCompilerIdentity();
  const contractObligations = compileObligationsForGraph(canonicalGraph);
  const executed = await executeObligationList(contractObligations, { timeoutMs, solverInfo });

  return {
    ok: executed.ok,
    tier: executed.tier,
    verificationClass: 'CONTRACT_CONSISTENCY_ONLY',
    implementationProven: false,
    canGraduateCapability: false,
    domain: canonicalGraph.semantic.domain || 'Unknown',
    graphHash: canonicalGraph.graphHash || null,
    contractsHash: canonicalGraph.normative?.contractsHash || null,
    executableIrHash: canonicalGraph.semantic?.executableIrHash || null,
    compilerIdentity,
    solvers: {
      z3Available: solverInfo.z3Available,
      z3Version: solverInfo.z3Version,
      cvc5Available: solverInfo.cvc5Available,
      cvc5Version: solverInfo.cvc5Version,
    },
    totalObligations: executed.totalObligations,
    provenCount: executed.provenCount,
    falsifiedCount: executed.falsifiedCount,
    unknownCount: executed.unknownCount,
    disagreementCount: executed.disagreementCount,
    solverAgreement: executed.solverAgreement,
    obligationsDigestSha256: executed.obligationsDigestSha256,
    obligations: executed.obligations,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}

/**
 * Prove SMT-LIB 2.6 obligations of a compiled ISLX `canonicalGraph` using independent
 * dual-solver quorum (Z3 4.16 + cvc5 1.3.4):
 *
 *   - If `canonicalGraph` has NO `executableIr` (declarative spec only): proves contract
 *     internal consistency and labels `verificationClass: 'CONTRACT_CONSISTENCY_ONLY'`
 *     (`implementationProven: false`).
 *   - If `canonicalGraph` HAS `executableIr` (`implementation { ... }` present):
 *     generates proof obligations directly from `executableIr` semantics AND normative requirements.
 *     Fails closed (`ok: false, tier: 'IMPLEMENTATION_PROOF_UNSUPPORTED'`) whenever any exported
 *     function, loop, effect, state mutation, or composite value cannot be formally proven.
 */
export async function proveIslxGraphSmt(canonicalGraphInput, { timeoutMs = 5000, implementationSource = null } = {}) {
  const start = performance.now();
  const canonicalGraph = canonicalGraphInput?.canonicalGraph || canonicalGraphInput;

  if (!canonicalGraph || typeof canonicalGraph !== 'object' || !canonicalGraph.semantic) {
    throw new Error('proveIslxGraphSmt requires a compiled ISLX canonicalGraph');
  }

  const solverInfo = detectSmtSolvers();
  const compilerIdentity = getProverCompilerIdentity();
  const hasExecutableIr = Boolean(
    canonicalGraph.semantic?.executableIr && canonicalGraph.semantic.executableIr.kind === 'Program',
  );

  // Case A: Pure declarative specification (no `implementation { ... }` block)
  if (!hasExecutableIr) {
    const contractRes = await proveContractConsistencySmt(canonicalGraph, { timeoutMs });
    return {
      ...contractRes,
      implementationProof: {
        ok: false,
        status: 'NO_IMPLEMENTATION_PRESENT',
        obligationCount: 0,
        provenFunctions: [],
        unsupportedReasons: [],
      },
      elapsedMs: Math.round((performance.now() - start) * 100) / 100,
    };
  }

  // Case B: `implementation { ... }` IS present -> MUST prove implementation satisfies contract or FAIL CLOSED!
  // Function-body VCs (requires/ensures/invariant) derived from the implementation AST.
  // They are ANDed with the executableIr proof. An exported function whose body is verified
  // against its OWN contract needs no behavior binding; every one of its body obligations
  // must still be proven. All other unsupported constructs keep failing closed.
  const domain = canonicalGraph.semantic.domain || 'Unknown';
  const bodies = implementationSource
    ? generateBodyObligations(implementationSource, { domain, behaviors: canonicalGraph.semantic.behaviors || [] })
    : null;
  const implCompiled = compileExecutableIrObligations(canonicalGraph, {
    selfContractedFunctions: bodies?.verified || [],
  });
  const bodyExtras = [
    ...(bodies?.unsupported || []).map((u) => ({
      id: `body.${u.fn}.unsupported`,
      domain,
      behavior: u.fn,
      title: `Function body outside verifiable fragment: ${u.reason}`,
      source: 'function-body',
      tier: 'UNSUPPORTED_BODY',
      verdict: 'UNKNOWN',
      solverAgreement: true,
      counterexample: null,
    })),
    ...(bodies?.linked || []).flatMap((link) =>
      link.unlinked.map((u, i) => ({
        id: `link.${link.behavior}.unlinked.${i}`,
        domain,
        behavior: link.behavior,
        fn: link.fn,
        title: `${link.behavior}: ${u.expression} — not checkable against the implementation (${u.reason})`,
        source: 'behavior-link',
        tier: 'UNLINKED_SPEC',
        verdict: 'UNKNOWN',
        solverAgreement: true,
        counterexample: null,
      })),
    ),
  ];
  const functionBodies = bodies
    ? {
        functionBodies: {
          verified: bodies.verified,
          unsupported: bodies.unsupported,
          skippedUncontracted: bodies.skipped,
          linked: bodies.linked,
          guarantee: 'partial correctness (termination not proved); parameters assumed i64',
        },
      }
    : {};
  const bodyDiagnostics =
    bodies && !implCompiled.supported
      ? await executeObligationList(bodies.obligations, { timeoutMs, solverInfo, extraResults: bodyExtras })
      : null;
  if (!implCompiled.supported) {
    // Still evaluate declarative contract consistency for diagnostic clarity, NEVER substituting it for implementation proof!
    const contractObligations = compileObligationsForGraph(canonicalGraph);
    const contractOnly =
      contractObligations.length > 0
        ? await executeObligationList(contractObligations, { timeoutMs, solverInfo })
        : {
            ok: false,
            tier: 'UNKNOWN_SMT',
            totalObligations: 0,
            provenCount: 0,
            falsifiedCount: 0,
            unknownCount: 0,
            disagreementCount: 0,
            solverAgreement: false,
            obligations: [],
            obligationsDigestSha256: sha256Hex(''),
          };

    return {
      ok: false,
      tier: 'IMPLEMENTATION_PROOF_UNSUPPORTED',
      verificationClass: 'CONTRACT_CONSISTENCY_ONLY_IMPLEMENTATION_UNPROVEN',
      implementationProven: false,
      canGraduateCapability: false,
      contractConsistent: contractOnly.ok,
      domain: canonicalGraph.semantic.domain || 'Unknown',
      graphHash: canonicalGraph.graphHash || null,
      contractsHash: canonicalGraph.normative?.contractsHash || null,
      executableIrHash: canonicalGraph.semantic?.executableIrHash || null,
      compilerIdentity,
      solvers: {
        z3Available: solverInfo.z3Available,
        z3Version: solverInfo.z3Version,
        cvc5Available: solverInfo.cvc5Available,
        cvc5Version: solverInfo.cvc5Version,
      },
      totalObligations:
        contractOnly.totalObligations + implCompiled.unsupportedReasons.length + (bodyDiagnostics?.totalObligations || 0),
      provenCount: contractOnly.provenCount + (bodyDiagnostics?.provenCount || 0),
      falsifiedCount: contractOnly.falsifiedCount + (bodyDiagnostics?.falsifiedCount || 0),
      unknownCount:
        contractOnly.unknownCount + implCompiled.unsupportedReasons.length + (bodyDiagnostics?.unknownCount || 0),
      disagreementCount: contractOnly.disagreementCount + (bodyDiagnostics?.disagreementCount || 0),
      solverAgreement: contractOnly.solverAgreement,
      obligationsDigestSha256: contractOnly.obligationsDigestSha256,
      obligations: [
        ...contractOnly.obligations,
        ...(bodyDiagnostics?.obligations || []),
        ...implCompiled.unsupportedReasons.map((r, i) => ({
          id: `impl.unsupported.${i + 1}.${r.code.toLowerCase()}`,
          domain: canonicalGraph.semantic.domain || 'Unknown',
          behavior: r.behaviorName || null,
          title: r.message,
          description: r.message,
          obligationKind: 'implementation-unsupported-boundary',
          logic: 'UNSUPPORTED',
          tier: 'IMPLEMENTATION_PROOF_UNSUPPORTED',
          verdict: r.code,
          solverAgreement: true,
          z3: { status: 'unsupported', elapsedMs: 0, model: null, error: r.message },
          cvc5: { status: 'unsupported', elapsedMs: 0, model: null, error: r.message },
          counterexample: null,
          smt2: null,
          smt2Sha256: null,
          elapsedMs: 0,
        })),
      ],
      ...functionBodies,
      implementationProof: {
        ok: false,
        status: 'IMPLEMENTATION_PROOF_UNSUPPORTED',
        obligationCount: 0,
        provenFunctions: [],
        unsupportedReasons: implCompiled.unsupportedReasons,
      },
      elapsedMs: Math.round((performance.now() - start) * 100) / 100,
    };
  }

  // Execute implementation-to-contract obligations across Z3 + cvc5 Dual-SMT quorum
  const implExecuted = await executeObligationList([...implCompiled.obligations, ...(bodies?.obligations || [])], {
    timeoutMs,
    solverInfo,
    extraResults: bodyExtras,
  });

  return {
    ok: implExecuted.ok,
    tier: implExecuted.tier,
    verificationClass: implExecuted.ok
      ? 'FORMAL_IMPLEMENTATION_AND_CONTRACT_PROVEN'
      : implExecuted.tier === 'FALSIFIED_SMT'
        ? 'IMPLEMENTATION_FALSIFIED_BY_DUAL_SMT'
        : 'IMPLEMENTATION_PROOF_INCONCLUSIVE',
    implementationProven: implExecuted.ok,
    canGraduateCapability: implExecuted.ok,
    contractConsistent: implExecuted.ok,
    domain: canonicalGraph.semantic.domain || 'Unknown',
    graphHash: canonicalGraph.graphHash || null,
    contractsHash: canonicalGraph.normative?.contractsHash || null,
    executableIrHash: canonicalGraph.semantic?.executableIrHash || null,
    compilerIdentity,
    solvers: {
      z3Available: solverInfo.z3Available,
      z3Version: solverInfo.z3Version,
      cvc5Available: solverInfo.cvc5Available,
      cvc5Version: solverInfo.cvc5Version,
    },
    totalObligations: implExecuted.totalObligations,
    provenCount: implExecuted.provenCount,
    falsifiedCount: implExecuted.falsifiedCount,
    unknownCount: implExecuted.unknownCount,
    disagreementCount: implExecuted.disagreementCount,
    solverAgreement: implExecuted.solverAgreement,
    obligationsDigestSha256: implExecuted.obligationsDigestSha256,
    obligations: implExecuted.obligations,
    ...functionBodies,
    implementationProof: {
      ok: implExecuted.ok,
      status: implExecuted.ok ? 'PROVEN_IMPLEMENTATION_DUAL_SMT' : implExecuted.tier,
      obligationCount: implCompiled.obligations.length,
      provenFunctions: implCompiled.provenFunctions,
      selfContractedFunctions: implCompiled.selfContractedFunctions || [],
      unsupportedReasons: [],
    },
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}

/**
 * Convenience wrapper: compile `.islx` source text and prove it with dual SMT solvers.
 */
export async function proveIslxSourceSmt(
  sourceText,
  { decisions = {}, timeoutMs = 5000, filename = 'spec.islx' } = {},
) {
  const compiled = compileIslxSpec(sourceText, { decisions, filename });
  if (!compiled.canonicalGraph) {
    return {
      ok: false,
      tier: 'COMPILE_ERROR',
      verificationClass: 'COMPILE_ERROR',
      implementationProven: false,
      canGraduateCapability: false,
      errors: compiled.errors || [],
      totalObligations: 0,
      provenCount: 0,
      falsifiedCount: 0,
      unknownCount: 0,
      disagreementCount: 0,
      solverAgreement: false,
      obligations: [],
      elapsedMs: 0,
    };
  }
  return proveIslxGraphSmt(compiled.canonicalGraph, {
    timeoutMs,
    implementationSource: compiled.ast?.implementationSource || null,
  });
}

/**
 * Soundness falsification suite: proves that weakening preconditions or
 * transitions across Ledger, Codec, VM, and KV causes BOTH Z3 and cvc5 to
 * return `sat` with concrete mathematical counterexample models!
 */
export async function verifyDefectiveSpecFalsificationSmt({ timeoutMs = 5000 } = {}) {
  const start = performance.now();
  const solverInfo = detectSmtSolvers();

  // 1. Ledger defect: remove `sender.available >= input.amount` precondition
  const weakLedgerSource = DEFAULT_TRANSFER_ISLX_SOURCE.replace(
    /^\s*sender\.available\s*>=\s*input\.amount\s*$/m,
    '      // DEFECT: removed sender.available >= input.amount',
  );
  const weakLedger = compileIslxSpec(weakLedgerSource, {
    decisions: DEFAULT_TRANSFER_DECISIONS,
    filename: 'defective-ledger.islx',
  });

  // 2. Codec defect: remove the output-budget check from the decode IMPLEMENTATION.
  //    (Codec is verified against its code, so the defect is planted in code, not in the spec.)
  const codecWithImplementation = readFileSync(new URL('../../examples/codec.islx', import.meta.url), 'utf8');
  const weakCodecSource = codecWithImplementation.replace(
    'if (maxOut < 0 || rawLength > maxOut) {',
    'if (maxOut < 0) { // DEFECT: removed rawLength > maxOut budget check',
  );
  if (weakCodecSource === codecWithImplementation) throw new Error('codec defect mutation did not apply');
  const weakCodec = compileIslxSpec(weakCodecSource, {
    decisions: DEFAULT_CODEC_DECISIONS,
    filename: 'defective-codec.islx',
  });

  // 3. VM defect: off-by-one fuel check in the interpreter IMPLEMENTATION (one extra step).
  const vmWithImplementation = readFileSync(new URL('../../examples/vm.islx', import.meta.url), 'utf8');
  const weakVmSource = vmWithImplementation.replace('      if (fuelUsed >= maxFuel) {', '      if (fuelUsed > maxFuel) { // DEFECT');
  if (weakVmSource === vmWithImplementation) throw new Error('vm defect mutation did not apply');
  const weakVm = compileIslxSpec(weakVmSource, {
    decisions: DEFAULT_VM_DECISIONS,
    filename: 'defective-vm.islx',
  });

  // 4. KV defect: reset `maxVersion = 0` on delete (`hard-erase-reset-version`)
  const weakKvDecisions = {
    ...DEFAULT_KV_DECISIONS,
    'delete-tombstone-policy': 'hard-erase-reset-version',
  };
  const weakKv = compileIslxSpec(DEFAULT_KV_ISLX_SOURCE, {
    decisions: weakKvDecisions,
    filename: 'defective-kv.islx',
  });

  const defectSpecs = [
    {
      id: 'ledger-missing-balance-precondition',
      domain: 'IslxLedger',
      mutation: 'Removed precondition `sender.available >= input.amount` from SubmitTransfer',
      targetObligationId: 'ledger.submit.nonnegative-balances',
      graph: weakLedger.canonicalGraph,
    },
    {
      id: 'codec-missing-budget-check',
      domain: 'IslxCodec',
      mutation: 'Removed the `rawLength > maxOut` output-budget check from the decode implementation',
      targetMatch: (o) =>
        o.fn === 'decode' && o.kind === 'behavior-postcondition' &&
        o.title.includes('result.rawBytes <= input.maxOutputBytes') && o.tier !== 'PROVEN_DUAL_SMT',
      graph: weakCodec.canonicalGraph,
      implementationSource: weakCodec.ast?.implementationSource,
    },
    {
      id: 'vm-fuel-off-by-one',
      domain: 'IslxVM',
      mutation: 'Fuel check `fuelUsed >= maxFuel` weakened to `>` in the interpreter implementation',
      targetMatch: (o) =>
        o.fn === 'execute' && o.kind === 'behavior-postcondition' &&
        o.title.includes('result.fuelUsed <= input.maxFuel') && o.tier !== 'PROVEN_DUAL_SMT',
      graph: weakVm.canonicalGraph,
      implementationSource: weakVm.ast?.implementationSource,
    },
    {
      id: 'kv-delete-resets-watermark',
      domain: 'IslxKV',
      mutation: 'Reset `maxVersion = 0` on delete (`hard-erase-reset-version`, ABA bug)',
      targetObligationId: 'kv.delete.monotonic-watermark-preserved',
      graph: weakKv.canonicalGraph,
    },
  ];

  const cases = await Promise.all(
    defectSpecs.map(async (spec) => {
      const report = spec.implementationSource
        ? await proveIslxGraphSmt(spec.graph, { timeoutMs, implementationSource: spec.implementationSource })
        : await proveContractConsistencySmt(spec.graph, { timeoutMs });
      const target = report.obligations.find(spec.targetMatch || ((o) => o.id === spec.targetObligationId)) || null;
      const z3Status = target?.z3?.status || 'error';
      const cvc5Status = target?.cvc5?.status || 'error';
      const z3Counterexample = target?.z3?.model || null;
      const cvc5Counterexample = target?.cvc5?.model || null;
      const hasZ3Model = Boolean(z3Counterexample && Object.keys(z3Counterexample).length > 0);
      const hasCvc5Model = Boolean(cvc5Counterexample && Object.keys(cvc5Counterexample).length > 0);
      const bothSatWithModels =
        z3Status === 'sat' && cvc5Status === 'sat' && hasZ3Model && hasCvc5Model;

      return {
        id: spec.id,
        domain: spec.domain,
        mutation: spec.mutation,
        falsifiedObligationId: target?.id || spec.targetObligationId || null,
        tier: target?.tier || report.tier,
        bothSat: z3Status === 'sat' && cvc5Status === 'sat',
        bothSatWithModels,
        z3Status,
        cvc5Status,
        counterexample: target?.counterexample || z3Counterexample || cvc5Counterexample,
        z3Counterexample,
        cvc5Counterexample,
        smt2: target?.smt2 || null,
        elapsedMs: report.elapsedMs,
      };
    }),
  );

  const falsifiedCases = cases.filter((c) => c.bothSatWithModels).length;
  const allFalsifiedByBothSolvers = falsifiedCases === cases.length;

  return {
    ok: allFalsifiedByBothSolvers,
    allFalsifiedByBothSolvers,
    totalCases: cases.length,
    falsifiedCases,
    solvers: {
      z3Available: solverInfo.z3Available,
      z3Version: solverInfo.z3Version,
      cvc5Available: solverInfo.cvc5Available,
      cvc5Version: solverInfo.cvc5Version,
    },
    cases,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}

export {
  SMTLIB_I64_MAX,
  SMTLIB_I64_MIN,
  buildBoundVerificationEvidence,
  canonicalBehaviorFnKey,
  compileExecutableIrObligations,
  compileGenericDomainObligations,
  compileObligationsForGraph,
  createSmtTranslationContext,
  detectSmtSolvers,
  evaluateDualQuorum,
  getProverCompilerIdentity,
  parseSexpr,
  parseSmtModel,
  runDualSmtSolver,
  runSingleSolver,
  smtInt,
  smtTruncDiv,
  smtTruncRem,
  tokenizeSexpr,
  translateIslExprToSmt,
  verifyBoundVerificationEvidence,
};
