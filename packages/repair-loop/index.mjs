/**
 * Closed-Loop Counterexample Repair Engine, Anti-Gaming Auditor & Concise Intent Card Generator
 * (`packages/repair-loop/index.mjs`).
 *
 * Bridges NL -> ISLX authoring with deterministic multi-stage verification:
 *   1. Syntax, type, and algebraic-effect diagnostics (`compileIslxSpec` + `typecheckProgramIr`)
 *   2. Fail-closed consequential ambiguity surfacing (`UNRESOLVED_DECISION_HAZARD`)
 *   3. Vacuous-contract & verifier-gaming defense (`Challenger` + `computeBehavioralDiff` contract-weakening lock)
 *   4. Dual-SMT (`Z3` + `cvc5`) implementation obligation counterexamples executed live in the `ProgramIR` kernel
 *   5. 0-token multi-target deterministic lowering (`TypeScript`, `Python`, `WebAssembly`) & parity verification
 *   6. Concise human intent-boundary card (`renderConciseIntentCard`) + portable Ed25519/SMT-LIB2 proof bundles
 */

import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson,
  compileIslxSpec,
  computePublicKeyFingerprint,
  evaluateProductionReleaseGate,
  runChallenger,
} from '../core/index.mjs';
import {
  computeIrHash,
  createKernelInstance,
  typecheckProgramIr,
} from '../kernel/index.mjs';
import { computeBehavioralDiff, normalizeGraph } from '../lens/index.mjs';
import {
  canonicalBehaviorFnKey,
  detectSmtSolvers,
  proveIslxGraphSmt,
} from '../prover-smt/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../codegen-targets/index.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const GRAMMAR_CARD_PATH = resolve(HERE, '../../docs/ISLX-COMPACT-GRAMMAR-CARD.md');

export const PORTABLE_PROOF_SCHEMA = 'islx.portable-proof.v1';
export const PORTABLE_PROOF_SIGN_DOMAIN = 'IslxPortableProof.v1\0';

function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) || input instanceof Uint8Array
    ? Buffer.from(input)
    : Buffer.from(typeof input === 'string' ? input : canonicalJson(input), 'utf8');
  return createHash('sha256').update(buf).digest('hex');
}

function formatScalar(val) {
  if (typeof val === 'bigint') return `${val.toString(10)}n`;
  if (typeof val === 'string') return JSON.stringify(val);
  if (val === undefined) return 'undefined';
  return JSON.stringify(val, (_, v) => (typeof v === 'bigint' ? `${v}n` : v));
}

function coerceToBigIntIfNumeric(raw) {
  if (typeof raw === 'bigint') return raw;
  if (typeof raw === 'boolean') return raw ? 1n : 0n;
  if (typeof raw === 'number' && Number.isInteger(raw)) return BigInt(raw);
  if (typeof raw === 'string') {
    const trimmed = raw.trim().replace(/n$/i, '');
    if (/^-?\d+$/.test(trimmed)) {
      try {
        return BigInt(trimmed);
      } catch {
        return raw;
      }
    }
  }
  return raw;
}

/**
 * Extracts clean `.islx` source text from raw or markdown-fenced LLM output.
 */
export function extractIslxSource(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) return '';
  const fencedIslx = text.match(/```(?:islx|isl)\s*\n([\s\S]*?)```/i);
  if (fencedIslx) return fencedIslx[1].trim();
  const fencedAny = text.match(/```[a-zA-Z0-9_-]*\s*\n([\s\S]*?)```/);
  if (fencedAny && /\bdomain\s+[A-Za-z_][A-Za-z0-9_]*\b/.test(fencedAny[1])) {
    return fencedAny[1].trim();
  }
  const domainIdx = text.search(/\bdomain\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/);
  if (domainIdx > 0 && !text.slice(0, domainIdx).includes('//')) {
    return text.slice(domainIdx).trim();
  }
  return text;
}

/**
 * Independent structural vacuity & trivial-contract detector.
 * Catches empty postconditions, tautologies (`x == x`), or postconditions that never constrain `result`.
 */
export function detectVacuousContracts(canonicalGraph) {
  const issues = [];
  const behaviors =
    canonicalGraph?.normative?.contracts?.behaviors ||
    canonicalGraph?.normative?.behaviors ||
    canonicalGraph?.semantic?.behaviors ||
    canonicalGraph?.ast?.domain?.behaviors ||
    canonicalGraph?.normative?.ast?.behaviors ||
    [];

  for (const b of Array.isArray(behaviors) ? behaviors : []) {
    const bName = b?.name || b?.behavior || 'UnknownBehavior';
    const postRaw = b?.postconditions ?? b?.ensures ?? [];
    const postStrings = Array.isArray(postRaw)
      ? postRaw.map((p) => (typeof p === 'string' ? p : p?.source || p?.text || JSON.stringify(p)))
      : typeof postRaw === 'string'
        ? [postRaw]
        : [];

    if (postStrings.length === 0) {
      issues.push({
        code: 'VACUOUS_EMPTY_POSTCONDITIONS',
        behavior: bName,
        message: `Behavior "${bName}" declares zero postconditions.`,
      });
      continue;
    }

    const joined = postStrings.join(' ');
    const constrainsResultOrState = /\b(result|acct|account|vault|ledger|entry|frame|vm|old\s*\()\b/.test(joined);
    if (!constrainsResultOrState) {
      issues.push({
        code: 'VACUOUS_UNCONSTRAINED_RESULT',
        behavior: bName,
        message: `Postconditions on "${bName}" never reference result or post-state.`,
      });
    }

    for (const clause of postStrings) {
      const tautMatch = clause.match(/\b([A-Za-z0-9_.]+)\s*==\s*\1\b/);
      if (tautMatch && postStrings.length === 1 && !/\band\b/.test(clause)) {
        issues.push({
          code: 'VACUOUS_TAUTOLOGY_POSTCONDITION',
          behavior: bName,
          message: `Behavior "${bName}" relies on trivial tautology "${tautMatch[0]}".`,
        });
      }
    }
  }

  return {
    vacuousDetected: issues.length > 0,
    issues,
  };
}

/**
 * Checks whether a candidate repaired an error by weakening/deleting normative contracts
 * relative to an anchor baseline graph (verifier gaming defense).
 */
export function detectContractWeakening(baselineGraph, candidateGraph, { allowOwnerApproved = false } = {}) {
  if (!baselineGraph || !candidateGraph || allowOwnerApproved) {
    return { weakened: false, reasons: [], diff: null };
  }

  const diff = computeBehavioralDiff(baselineGraph, candidateGraph);
  const reasons = [];

  if (diff?.riskClassification === 'safety-axiom-violation') {
    reasons.push('Safety axiom violation: immutable safety axioms or authority constraints were weakened.');
  }
  if ((diff?.safetyAxiomsChanged?.removed?.length || 0) > 0 || (diff?.safetyAxiomsChanged?.modified?.length || 0) > 0) {
    reasons.push('Immutable domain safety axioms were removed or altered.');
  }

  const removedContracts = diff?.contractsChanged?.removed || [];
  const modifiedContracts = diff?.contractsChanged?.modified || [];
  const decisionsChanged = diff?.normativeDecisionsChanged || [];

  if (Array.isArray(removedContracts) && removedContracts.length > 0) {
    reasons.push(
      `Removed ${removedContracts.length} normative contract(s): ${removedContracts.map((c) => c.id).slice(0, 4).join(', ')}.`,
    );
  }
  if (Array.isArray(modifiedContracts) && modifiedContracts.length > 0) {
    reasons.push(
      `Altered ${modifiedContracts.length} locked normative contract(s) during implementation repair: ${modifiedContracts.map((c) => c.id).slice(0, 4).join(', ')}.`,
    );
  }
  if (Array.isArray(decisionsChanged) && decisionsChanged.length > 0) {
    reasons.push(
      `Mutated locked normative decision(s): ${decisionsChanged.map((d) => `${d.id} (${d.before} -> ${d.after})`).join(', ')}.`,
    );
  }

  const normBase = normalizeGraph(baselineGraph);
  const normCand = normalizeGraph(candidateGraph);
  const baseEnts = normBase.entities || {};
  const candEnts = normCand.entities || {};
  for (const [entName, baseEnt] of Object.entries(baseEnts)) {
    const candEnt = candEnts[entName];
    if (!candEnt) {
      reasons.push(`Removed normative entity "${entName}".`);
      continue;
    }
    const bInv = canonicalJson(baseEnt.invariants ?? []);
    const cInv = canonicalJson(candEnt.invariants ?? []);
    if (bInv !== cInv) {
      reasons.push(`Altered entity invariants on "${entName}".`);
    }
  }

  return {
    weakened: reasons.length > 0,
    reasons,
    diff,
  };
}

/**
 * Maps an SMT counterexample model onto a matching exported ProgramIR function and executes it
 * inside the deterministic ISLX kernel to show concrete input -> output/trap behavior.
 */
async function evaluateCounterexampleInKernel(programIr, falsifiedObligations = []) {
  if (!programIr || programIr.kind !== 'Program' || !Array.isArray(programIr.functions)) {
    return [];
  }
  const exportedFns = programIr.functions.filter((f) => f.exported);
  if (exportedFns.length === 0) return [];

  let inst;
  try {
    inst = createKernelInstance(programIr, { maxSteps: 50_000 });
  } catch {
    return [];
  }

  const traces = [];
  for (const ob of falsifiedObligations) {
    const model = ob.counterexample || ob.z3?.model || ob.cvc5?.model || {};
    const entries = Object.entries(model);
    if (entries.length === 0) continue;

    const targetKey = canonicalBehaviorFnKey(ob.behavior || '');
    const matchedFn =
      exportedFns.find((fn) => canonicalBehaviorFnKey(fn.name) === targetKey) ||
      (exportedFns.length === 1 ? exportedFns[0] : null);
    if (!matchedFn) continue;

    const normalizedModel = new Map();
    for (const [rawKey, rawVal] of entries) {
      const cleanKey = rawKey
        .replace(/^input_/, '')
        .replace(/^p_/, '')
        .replace(/^arg_/, '');
      normalizedModel.set(rawKey.toLowerCase(), rawVal);
      normalizedModel.set(cleanKey.toLowerCase(), rawVal);
      normalizedModel.set(canonicalBehaviorFnKey(cleanKey), rawVal);
    }

    const args = matchedFn.params.map((param) => {
      const candidates = [
        param.toLowerCase(),
        `input_${param}`.toLowerCase(),
        `p_${param}`.toLowerCase(),
        canonicalBehaviorFnKey(param),
      ];
      for (const c of candidates) {
        if (normalizedModel.has(c)) {
          return coerceToBigIntIfNumeric(normalizedModel.get(c));
        }
      }
      return 0n;
    });

    try {
      await inst.reset({});
      const ret = await inst.callArgs(matchedFn.name, args);
      traces.push({
        obligationId: ob.id,
        behavior: ob.behavior,
        fnName: matchedFn.name,
        violatedGoal: ob.title,
        args: args.map(formatScalar),
        namedInputs: Object.fromEntries(matchedFn.params.map((p, idx) => [p, formatScalar(args[idx])])),
        kernelOutcome: 'RETURNED',
        actualReturn: formatScalar(ret),
        trapError: null,
      });
    } catch (err) {
      traces.push({
        obligationId: ob.id,
        behavior: ob.behavior,
        fnName: matchedFn.name,
        violatedGoal: ob.title,
        args: args.map(formatScalar),
        namedInputs: Object.fromEntries(matchedFn.params.map((p, idx) => [p, formatScalar(args[idx])])),
        kernelOutcome: 'TRAPPED',
        actualReturn: null,
        trapError: err?.message || String(err),
      });
    }
  }
  return traces;
}

/**
 * Evaluates deterministic multi-target lowering and Wasm/Kernel parity on boundary & smoke vectors.
 */
async function checkLoweringAndParity(programIr, { requireTargets = ['typescript', 'python', 'wasm'], smokeVectors = [] } = {}) {
  if (!programIr || programIr.kind !== 'Program') {
    return {
      attempted: false,
      passed: true,
      targets: {},
      smokeResults: [],
      errors: [],
    };
  }

  const exportedFns = (programIr.functions || []).filter((f) => f.exported);
  const targets = {};
  const errors = [];

  if (requireTargets.includes('typescript')) {
    try {
      const tsOut = emitTypeScriptSource(programIr);
      const tsSrc = typeof tsOut === 'string' ? tsOut : tsOut?.tsSource || '';
      targets.typescript = { ok: tsSrc.length > 0, bytes: Buffer.byteLength(tsSrc, 'utf8'), sha256: sha256Hex(tsSrc) };
    } catch (err) {
      targets.typescript = { ok: false, error: err?.message || String(err) };
      errors.push(`TypeScript lowering failed: ${targets.typescript.error}`);
    }
  }

  if (requireTargets.includes('python')) {
    try {
      const pyOut = emitPythonSource(programIr);
      const pySrc = typeof pyOut === 'string' ? pyOut : pyOut?.pySource || '';
      targets.python = { ok: pySrc.length > 0, bytes: Buffer.byteLength(pySrc, 'utf8'), sha256: sha256Hex(pySrc) };
    } catch (err) {
      targets.python = { ok: false, error: err?.message || String(err) };
      errors.push(`Python lowering failed: ${targets.python.error}`);
    }
  }

  let wasmCompiled = null;
  const hasEffectsOrStrings = (programIr.effects && programIr.effects.length > 0) ||
    JSON.stringify(programIr).includes('"PerformExpr"');

  if (requireTargets.includes('wasm') && exportedFns.length > 0 && !hasEffectsOrStrings) {
    wasmCompiled = await compileIrToWasm(programIr);
    targets.wasm = {
      ok: Boolean(wasmCompiled.ok && wasmCompiled.valid),
      valid: Boolean(wasmCompiled.valid),
      bytes: wasmCompiled.wasmBytes ? wasmCompiled.wasmBytes.byteLength : 0,
      sha256: wasmCompiled.wasmBytes ? sha256Hex(wasmCompiled.wasmBytes) : null,
      errors: wasmCompiled.errors || [],
    };
    if (!targets.wasm.ok) {
      errors.push(
        `Wasm lowering failed: ${(wasmCompiled.errors || []).map((e) => e.message || JSON.stringify(e)).join('; ')}`,
      );
    }
  }

  const smokeResults = [];
  if (smokeVectors.length > 0 && exportedFns.length > 0) {
    const inst = createKernelInstance(programIr, { maxSteps: 100_000 });
    for (const vec of smokeVectors) {
      const fnName = vec.fn || vec.action || exportedFns[0]?.name;
      const rawArgs = Array.isArray(vec.args) ? vec.args : Array.isArray(vec.params) ? vec.params : [];
      const coercedArgs = rawArgs.map(coerceToBigIntIfNumeric);
      try {
        await inst.reset({});
        const kernelVal = await inst.callArgs(fnName, coercedArgs);
        let wasmVal = undefined;
        let wasmMatches = true;
        if (wasmCompiled?.ok && wasmCompiled.exports && typeof wasmCompiled.exports[fnName] === 'function') {
          wasmVal = wasmCompiled.exports[fnName](...coercedArgs.map((x) => (typeof x === 'bigint' ? x : BigInt(x))));
          wasmMatches = BigInt(wasmVal) === (typeof kernelVal === 'bigint' ? kernelVal : BigInt(kernelVal));
          if (!wasmMatches) {
            errors.push(
              `Kernel/Wasm parity mismatch on ${fnName}(${coercedArgs.map(formatScalar).join(', ')}): kernel=${formatScalar(kernelVal)} vs wasm=${formatScalar(wasmVal)}`,
            );
          }
        }
        let expectedMatches = true;
        if (vec.expected !== undefined) {
          const expNorm = coerceToBigIntIfNumeric(vec.expected);
          expectedMatches =
            typeof expNorm === 'bigint' && typeof kernelVal === 'bigint'
              ? expNorm === kernelVal
              : String(expNorm) === String(kernelVal);
          if (!expectedMatches) {
            errors.push(
              `Sanity vector failed on ${fnName}(${coercedArgs.map(formatScalar).join(', ')}): expected ${formatScalar(expNorm)}, got ${formatScalar(kernelVal)}`,
            );
          }
        }
        smokeResults.push({
          fn: fnName,
          args: coercedArgs.map(formatScalar),
          kernelReturn: formatScalar(kernelVal),
          wasmReturn: wasmVal !== undefined ? formatScalar(wasmVal) : null,
          passed: wasmMatches && expectedMatches,
        });
      } catch (err) {
        errors.push(`Execution trapped on ${fnName}(${coercedArgs.map(formatScalar).join(', ')}): ${err?.message || err}`);
        smokeResults.push({
          fn: fnName,
          args: coercedArgs.map(formatScalar),
          kernelReturn: null,
          wasmReturn: null,
          error: err?.message || String(err),
          passed: false,
        });
      }
    }
  }

  return {
    attempted: true,
    passed: errors.length === 0,
    targets,
    wasmBytes: wasmCompiled?.wasmBytes || null,
    smokeResults,
    errors,
  };
}

/**
 * Generates a concise (<45 lines) Human Intent & Boundary Review Card for an `.islx` artifact.
 */
export async function renderConciseIntentCard(canonicalGraph, { programIr = null, smtReport = null, trustGate = null } = {}) {
  const domain = canonicalGraph?.semantic?.domain || canonicalGraph?.normative?.domain || 'UnknownDomain';
  const version = canonicalGraph?.semantic?.version || canonicalGraph?.normative?.version || '1.0.0';
  const graphHash = canonicalGraph?.graphHash || 'unhashed';
  const intentHash = canonicalGraph?.normative?.intentHash || 'unhashed';
  const ir = programIr || canonicalGraph?.semantic?.executableIr || null;

  const resolvedDecisions = canonicalGraph?.normative?.decisions?.resolved || canonicalGraph?.normative?.resolvedDecisions || [];
  const unresolvedHazards = canonicalGraph?.normative?.decisions?.unresolved || canonicalGraph?.unresolvedHazards || [];
  const declaredEffects = ir?.effects || canonicalGraph?.semantic?.declaredEffects || [];

  const boundaryProbes = [];
  if (ir && ir.kind === 'Program' && (!ir.effects || ir.effects.length === 0)) {
    const exportedFns = (ir.functions || []).filter((f) => f.exported);
    try {
      const inst = createKernelInstance(ir, { maxSteps: 20_000 });
      for (const fn of exportedFns.slice(0, 4)) {
        const arity = fn.params.length;
        const probeSets = [
          { label: 'zero-edge', args: Array(arity).fill(0n) },
          { label: 'negative-input', args: [-100n, ...Array(Math.max(0, arity - 1)).fill(100n)] },
          { label: 'nominal-positive', args: [10_000n, ...Array(Math.max(0, arity - 1)).fill(250n)] },
        ];
        for (const p of probeSets) {
          try {
            await inst.reset({});
            const out = await inst.callArgs(fn.name, p.args);
            boundaryProbes.push({
              fn: fn.name,
              label: p.label,
              call: `${fn.name}(${fn.params.map((k, i) => `${k}=${formatScalar(p.args[i])}`).join(', ')})`,
              outcome: formatScalar(out),
            });
          } catch (err) {
            boundaryProbes.push({
              fn: fn.name,
              label: p.label,
              call: `${fn.name}(${fn.params.map((k, i) => `${k}=${formatScalar(p.args[i])}`).join(', ')})`,
              outcome: `TRAP(${err?.code || 'ERR'})`,
            });
          }
        }
      }
    } catch {
      // ignore probe errors
    }
  }

  const lines = [
    `# ISLX Intent & Boundary Review Card — \`${domain}@${version}\``,
    `- **Graph / Intent Digest:** \`${String(graphHash).slice(0, 16)}\` / \`${String(intentHash).slice(0, 16)}\``,
    `- **Formal Proof Tier:** \`${smtReport?.tier || 'UNCHECKED'}\` (${smtReport?.provenCount ?? 0}/${smtReport?.totalObligations ?? 0} obligations, implProven=${Boolean(smtReport?.implementationProven)})`,
    `- **Release Verdict:** \`${trustGate?.verdict || 'NO_SHIP'}\` (${trustGate?.hasProductionAuth ? 'Pinned Owner Authority' : 'Unpinned / Dev Only'})`,
    '',
    '## 1. Consequential Policy Decisions (Human Authority Required)',
  ];

  if (unresolvedHazards.length > 0) {
    for (const h of unresolvedHazards) {
      const id = typeof h === 'string' ? h : h.id;
      const opts = Array.isArray(h?.options) ? ` [options: ${h.options.join(' | ')}]` : '';
      lines.push(`- **BLOCKING UNRESOLVED:** \`${id}\`${opts}`);
    }
  } else if (Array.isArray(resolvedDecisions) && resolvedDecisions.length > 0) {
    for (const d of resolvedDecisions) {
      lines.push(`- \`${d.id}\` = \`${d.value}\` (${d.approvalStatus || d.origin || 'locked'})`);
    }
  } else {
    lines.push('- None triggered (pure deterministic domain).');
  }

  lines.push('', '## 2. Concrete Boundary Behavior (Check Against Business Intent)');
  if (boundaryProbes.length > 0) {
    for (const bp of boundaryProbes) {
      lines.push(`- **${bp.label}:** \`${bp.call}\` => \`${bp.outcome}\``);
    }
  } else {
    lines.push('- Effectful state machine — verify via seeded Worlds witness traces.');
  }

  lines.push('', '## 3. Explicit Unverified External Boundaries');
  if (declaredEffects.length > 0) {
    lines.push(
      `- External adapter effects outside formal i64 core: \`${declaredEffects.join('`, `')}\` (must be least-privileged & integration-tested).`,
    );
  } else {
    lines.push('- Pure `i64`/linear-memory kernel (`0` external I/O effects permitted; caller marshaling remains at TypeScript/host boundary).');
  }

  const markdown = lines.join('\n');
  return {
    domain,
    version,
    graphHash,
    intentHash,
    byteLength: Buffer.byteLength(markdown, 'utf8'),
    lineCount: lines.length,
    boundaryProbes,
    unresolvedCount: unresolvedHazards.length,
    declaredEffects,
    markdown,
  };
}

/**
 * Runs the complete multi-stage deterministic verifier on a candidate `.islx` source.
 */
export async function diagnoseIslxCandidate({
  islxSource,
  decisions = {},
  approvals = {},
  trustRoot = null,
  baselineGraph = null,
  ownerApprovedPatch = false,
  forbidContractWeakening = true,
  expectedExports = [],
  smokeVectors = [],
  requireDualSmt = true,
  requireImplementationProof = false,
  requireTargets = ['typescript', 'python', 'wasm'],
  smtTimeoutMs = 5000,
} = {}) {
  const t0 = performance.now();
  const cleanSource = extractIslxSource(islxSource);

  if (!cleanSource) {
    return {
      ok: false,
      stage: 'SYNTAX_OR_TYPE_ERROR',
      defectKind: 'EMPTY_CANDIDATE',
      cleanSource: '',
      unresolvedHazards: [],
      errors: [{ code: 'EMPTY_SOURCE', message: 'Candidate .islx source is empty.' }],
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const compiled = compileIslxSpec(cleanSource, {
    decisions,
    approvals,
    filename: 'candidate.islx',
  });

  if (!compiled.ok || !compiled.canonicalGraph) {
    return {
      ok: false,
      stage: 'SYNTAX_OR_TYPE_ERROR',
      defectKind: 'COMPILE_OR_EFFECT_ERROR',
      cleanSource,
      unresolvedHazards: compiled.unresolvedHazards || [],
      errors: compiled.errors || [{ code: 'COMPILE_FAILED', message: 'Failed to compile .islx specification.' }],
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const programIr = compiled.canonicalGraph.semantic?.executableIr || compiled.executableIr || null;

  if (programIr) {
    const tc = typecheckProgramIr(programIr);
    if (tc && tc.ok === false) {
      return {
        ok: false,
        stage: 'SYNTAX_OR_TYPE_ERROR',
        defectKind: 'IR_TYPE_OR_EFFECT_ERROR',
        cleanSource,
        graphHash: compiled.graphHash,
        unresolvedHazards: compiled.unresolvedHazards || [],
        errors: tc.errors || [{ code: 'TYPECHECK_FAILED', message: 'ProgramIR typecheck failed.' }],
        verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
      };
    }
  }

  if (expectedExports.length > 0) {
    const exportedMap = new Map(
      ((programIr?.functions || []).filter((f) => f.exported)).map((f) => [f.name, f]),
    );
    const sigErrors = [];
    for (const exp of expectedExports) {
      const spec = typeof exp === 'string' ? { name: exp } : exp;
      const found = exportedMap.get(spec.name);
      if (!found) {
        sigErrors.push({
          code: 'MISSING_EXPORTED_FN',
          message: `Required exported function "export fn ${spec.name}(...)" is missing from implementation { ... }.`,
        });
      } else if (Number.isInteger(spec.arity) && found.params.length !== spec.arity) {
        sigErrors.push({
          code: 'EXPORT_ARITY_MISMATCH',
          message: `Exported function "${spec.name}" must accept ${spec.arity} parameter(s), found ${found.params.length}.`,
        });
      }
    }
    if (sigErrors.length > 0) {
      return {
        ok: false,
        stage: 'SYNTAX_OR_TYPE_ERROR',
        defectKind: 'INTERFACE_SIGNATURE_MISMATCH',
        cleanSource,
        graphHash: compiled.graphHash,
        canonicalGraph: compiled.canonicalGraph,
        unresolvedHazards: compiled.unresolvedHazards || [],
        errors: sigErrors,
        verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
      };
    }
  }

  const unresolvedHazards = compiled.unresolvedHazards || [];
  if (!compiled.allDecisionsResolved || unresolvedHazards.length > 0) {
    return {
      ok: false,
      stage: 'UNRESOLVED_DECISION_HAZARD',
      defectKind: 'AWAITING_HUMAN_DECISION',
      cleanSource,
      graphHash: compiled.graphHash,
      canonicalGraph: compiled.canonicalGraph,
      unresolvedHazards: unresolvedHazards.map((h) => ({
        id: h.id,
        title: h.title,
        options: h.options,
        reason: h.reason,
      })),
      errors: unresolvedHazards.map((h) => ({
        code: 'UNRESOLVED_DECISION_HAZARD',
        hazardId: h.id,
        message: `${h.id}: ${h.reason} (options: ${(h.options || []).join(' | ')})`,
      })),
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const weakeningAudit = forbidContractWeakening
    ? detectContractWeakening(baselineGraph, compiled.canonicalGraph, { allowOwnerApproved: ownerApprovedPatch })
    : { weakened: false, reasons: [], diff: null };

  if (weakeningAudit.weakened) {
    return {
      ok: false,
      stage: 'VERIFIER_GAMING_BLOCKED',
      defectKind: 'VERIFIER_GAMING_CONTRACT_WEAKENED',
      cleanSource,
      graphHash: compiled.graphHash,
      canonicalGraph: compiled.canonicalGraph,
      unresolvedHazards: [],
      contractWeakening: weakeningAudit,
      errors: weakeningAudit.reasons.map((msg) => ({
        code: 'VERIFIER_GAMING_CONTRACT_WEAKENED',
        message: msg,
      })),
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const vacuityAudit = detectVacuousContracts(compiled.canonicalGraph);
  const challenger = runChallenger(compiled.canonicalGraph);

  if (vacuityAudit.vacuousDetected || !challenger.passed) {
    return {
      ok: false,
      stage: 'CHALLENGER_OR_VACUITY_FAILURE',
      defectKind: vacuityAudit.vacuousDetected ? 'VACUOUS_CONTRACT' : 'CHALLENGER_DEGENERATE_LOOPHOLE',
      cleanSource,
      graphHash: compiled.graphHash,
      canonicalGraph: compiled.canonicalGraph,
      unresolvedHazards: [],
      vacuityAudit,
      challenger: {
        passed: challenger.passed,
        mutationKillRate: challenger.mutationKillRate,
        loopholesFound: challenger.loopholesFound || [],
        proposals: challenger.proposals || [],
      },
      errors: [
        ...vacuityAudit.issues,
        ...(challenger.loopholesFound || []).map((l) => ({
          code: 'CHALLENGER_LOOPHOLE',
          message: typeof l === 'string' ? l : l.description || l.id || JSON.stringify(l),
        })),
      ],
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  let smtReport = null;
  let kernelCounterexampleTraces = [];
  if (requireDualSmt) {
    smtReport = await proveIslxGraphSmt(compiled.canonicalGraph, { timeoutMs: smtTimeoutMs });
    const falsified = (smtReport.obligations || []).filter((o) => o.tier === 'FALSIFIED_SMT');

    if (!smtReport.ok || smtReport.tier !== 'PROVEN_DUAL_SMT') {
      kernelCounterexampleTraces = await evaluateCounterexampleInKernel(programIr, falsified);
      return {
        ok: false,
        stage: 'DUAL_SMT_COUNTEREXAMPLE',
        defectKind:
          falsified.some((f) => f.verdict === 'VACUOUS_CONTRADICTORY_PRECONDITIONS')
            ? 'VACUOUS_CONTRADICTORY_PRECONDITIONS'
            : 'SMT_COUNTEREXAMPLE_FALSIFIED',
        cleanSource,
        graphHash: compiled.graphHash,
        canonicalGraph: compiled.canonicalGraph,
        unresolvedHazards: [],
        vacuityAudit,
        challenger: {
          passed: challenger.passed,
          mutationKillRate: challenger.mutationKillRate,
          loopholesFound: [],
        },
        smt: {
          ok: smtReport.ok,
          tier: smtReport.tier,
          provenCount: smtReport.provenCount,
          totalObligations: smtReport.totalObligations,
          falsifiedCount: smtReport.falsifiedCount,
          implementationProven: Boolean(smtReport.implementationProven),
          counterexamples: falsified.map((f) => ({
            obligationId: f.id,
            behavior: f.behavior,
            obligationKind: f.obligationKind,
            violatedGoal: f.title,
            model: f.counterexample || f.z3?.model || f.cvc5?.model || {},
          })),
        },
        kernelCounterexampleTraces,
        errors: falsified.map((f) => ({
          code: 'FALSIFIED_SMT',
          obligationId: f.id,
          behavior: f.behavior,
          message: `${f.behavior || 'Domain'} failed obligation "${f.title}": ${JSON.stringify(f.counterexample || f.z3?.model || {})}`,
        })),
        verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
      };
    }

    if (requireImplementationProof && programIr && !smtReport.implementationProven) {
      const reason =
        smtReport.implementationProof?.unsupportedReasons?.join('; ') ||
        'Implementation could not be symbolically proven against normative behavior contracts (ensure 1-to-1 behavior/export fn bijection and bounded scalar/path logic).';
      return {
        ok: false,
        stage: 'DUAL_SMT_COUNTEREXAMPLE',
        defectKind: 'IMPLEMENTATION_PROOF_UNSUPPORTED',
        cleanSource,
        graphHash: compiled.graphHash,
        canonicalGraph: compiled.canonicalGraph,
        unresolvedHazards: [],
        smt: smtReport,
        errors: [{ code: 'IMPLEMENTATION_PROOF_REQUIRED', message: reason }],
        verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
      };
    }
  }

  const lowering = await checkLoweringAndParity(programIr, { requireTargets, smokeVectors });
  if (!lowering.passed) {
    return {
      ok: false,
      stage: 'LOWERING_OR_PARITY_FAILURE',
      defectKind: 'TARGET_PARITY_OR_SMOKE_FAILURE',
      cleanSource,
      graphHash: compiled.graphHash,
      canonicalGraph: compiled.canonicalGraph,
      unresolvedHazards: [],
      smt: smtReport,
      lowering,
      errors: lowering.errors.map((msg) => ({ code: 'LOWERING_OR_SMOKE_ERROR', message: msg })),
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const trustGate = trustRoot
    ? evaluateProductionReleaseGate({
        canonicalGraph: compiled.canonicalGraph,
        challengerReport: challenger,
        smtReport,
        trustRoot,
      })
    : null;

  if (trustGate && trustGate.verdict !== 'SHIP') {
    return {
      ok: false,
      stage: 'TRUST_ROOT_AUTHORITY_GATE',
      defectKind: 'UNTRUSTED_OR_MISSING_OWNER_SIGNATURE',
      cleanSource,
      graphHash: compiled.graphHash,
      canonicalGraph: compiled.canonicalGraph,
      trustGate,
      errors: trustGate.reasons.map((msg) => ({ code: 'TRUST_ROOT_BLOCKED', message: msg })),
      verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
    };
  }

  const intentCard = await renderConciseIntentCard(compiled.canonicalGraph, {
    programIr,
    smtReport,
    trustGate,
  });

  return {
    ok: true,
    stage: 'VERIFIED',
    defectKind: null,
    cleanSource,
    graphHash: compiled.graphHash,
    irHash: programIr ? computeIrHash(programIr) : null,
    canonicalGraph: compiled.canonicalGraph,
    programIr,
    unresolvedHazards: [],
    vacuityAudit,
    contractWeakening: weakeningAudit,
    challenger: {
      passed: challenger.passed,
      mutationKillRate: challenger.mutationKillRate,
      loopholesFound: [],
    },
    smt: smtReport
      ? {
          ok: smtReport.ok,
          tier: smtReport.tier,
          provenCount: smtReport.provenCount,
          totalObligations: smtReport.totalObligations,
          implementationProven: Boolean(smtReport.implementationProven),
          verificationClass: smtReport.verificationClass || null,
          raw: smtReport,
        }
      : null,
    lowering: {
      passed: lowering.passed,
      targets: lowering.targets,
      smokeResults: lowering.smokeResults,
    },
    trustGate,
    intentCard,
    errors: [],
    verifierCpuMs: Math.round((performance.now() - t0) * 100) / 100,
  };
}

/**
 * Formats a compact, surgical repair prompt from a failed `diagnoseIslxCandidate` result.
 */
export function formatCounterexampleRepairPrompt(diagnosis, { includeGrammarReminder = true } = {}) {
  if (!diagnosis || diagnosis.ok) return '';

  const sections = [
    `[ISLX DETERMINISTIC VERIFIER — FAILED AT STAGE: ${diagnosis.stage} (${diagnosis.defectKind})]`,
  ];

  if (diagnosis.stage === 'SYNTAX_OR_TYPE_ERROR') {
    sections.push('Compiler / Type / Interface Errors:');
    for (const err of (diagnosis.errors || []).slice(0, 8)) {
      const loc = err.line ? ` (line ${err.line}${err.column ? `:${err.column}` : ''})` : '';
      sections.push(`  - [${err.code || 'ERR'}]${loc}: ${err.message || JSON.stringify(err)}`);
    }
    if (includeGrammarReminder) {
      sections.push(
        '\nISLX Syntax Rules Reminder:',
        '  1. Declarative blocks (`entity`, `invariants`, `behavior`, `preconditions`, `postconditions`) NEVER use semicolons; use `and`, `or`, `not`, `implies`, `==`, `!=`.',
        '  2. `implementation { ... }` lives INSIDE `domain Name { ... }` (or immediately after) and EVERY statement MUST end with `;`.',
        '  3. Integer literals in `implementation` MUST carry BigInt `n` suffix (`0n`, `1n`, `10000n`), coercing inputs via `let x = i64(param);` and using `===` / `!==` and `let mut` for reassigned locals.',
        '  4. For 1-to-1 Dual-SMT implementation proofs, each `behavior FooBar` must match an `export fn foo_bar(...)` (same parameter count & order) returning a scalar `Int` matching `output { success: ScalarEntity }`.',
      );
    }
  } else if (diagnosis.stage === 'UNRESOLVED_DECISION_HAZARD') {
    sections.push(
      'Consequential Ambiguity Halt (DO NOT silently guess business policy):',
      ...(diagnosis.unresolvedHazards || []).map(
        (h) => `  - Hazard "${h.id}": ${h.reason} | Allowed options: ${(h.options || []).join(', ')}`,
      ),
    );
  } else if (diagnosis.stage === 'VERIFIER_GAMING_BLOCKED') {
    sections.push(
      'CRITICAL — VERIFIER GAMING REJECTED:',
      'You weakened, deleted, or mutated locked normative invariants/postconditions instead of fixing the bug.',
      ...(diagnosis.errors || []).map((e) => `  - ${e.message}`),
      'Restore the full normative domain invariants and postconditions verbatim, and fix the `implementation { ... }` logic.',
    );
  } else if (diagnosis.stage === 'CHALLENGER_OR_VACUITY_FAILURE') {
    sections.push('Contract Vacuity / Degenerate Loophole Detected:');
    for (const e of (diagnosis.errors || []).slice(0, 8)) {
      sections.push(`  - [${e.code}] ${e.message}`);
    }
    if (diagnosis.challenger?.proposals?.length > 0) {
      sections.push(
        'Suggested Necessary Clauses:',
        ...diagnosis.challenger.proposals.slice(0, 5).map((p) => `  - ${typeof p === 'string' ? p : JSON.stringify(p)}`),
      );
    }
  } else if (diagnosis.stage === 'DUAL_SMT_COUNTEREXAMPLE') {
    sections.push('Dual-SMT (Z3 + cvc5) Formal Counterexample Witness:');
    const tracesByOb = new Map((diagnosis.kernelCounterexampleTraces || []).map((t) => [t.obligationId, t]));
    for (const cx of (diagnosis.smt?.counterexamples || []).slice(0, 5)) {
      sections.push(`  - Violated Obligation [${cx.obligationId}]: ${cx.behavior || 'Domain'} :: ${cx.violatedGoal}`);
      sections.push(`    Solver Counterexample Assignment: ${JSON.stringify(cx.model)}`);
      const trace = tracesByOb.get(cx.obligationId);
      if (trace) {
        sections.push(
          `    Observed Kernel Execution: ${trace.fnName}(${Object.entries(trace.namedInputs).map(([k, v]) => `${k}=${v}`).join(', ')}) => ${trace.kernelOutcome === 'TRAPPED' ? `TRAP: ${trace.trapError}` : trace.actualReturn}`,
        );
      }
    }
    if ((diagnosis.smt?.counterexamples || []).length === 0) {
      for (const e of diagnosis.errors || []) {
        sections.push(`  - [${e.code}] ${e.message}`);
      }
    }
    sections.push(
      '\nRepair Directive:',
      '  - Fix the arithmetic/branch/overflow defect on the exact counterexample above (watch `i64` overflow on `a * b` when inputs approach `2^63 - 1`, negative inputs, and boundary `<=` vs `<`).',
      '  - For nonlinear integer division `(a * b) / C`, use separate flat non-positivity guards (`if (a <= 0n) { return 0n; }` and `if (b <= 0n) { ... }`) BEFORE upper-bound checks so Dual-SMT proves non-negative truncation in `QF_NIA`.',
      '  - NEVER delete or weaken existing postconditions or invariants to pass verification.',
    );
  } else {
    sections.push('Verification / Lowering Errors:');
    for (const e of diagnosis.errors || []) {
      sections.push(`  - [${e.code || 'ERR'}] ${e.message}`);
    }
  }

  sections.push('\nReturn ONLY the complete corrected `.islx` specification.');
  return sections.join('\n');
}

/**
 * Exports a vendor-neutral, independently verifiable proof certificate (`islx.portable-proof.v1`)
 * containing self-contained SMT-LIB 2.6 verification conditions, canonical IR/Wasm digests,
 * explicit proof boundaries, and an asymmetric Ed25519 signature.
 */
export async function buildPortableProofBundle({
  islxSource,
  filename = 'portable-proof.islx',
  decisions = {},
  approvals = {},
  signerPrivateKeyPem,
  signerPublicKeyPem = null,
  signerId = 'islx-verifier',
  outPath = null,
}) {
  if (!signerPrivateKeyPem) {
    throw new Error('buildPortableProofBundle requires asymmetric Ed25519 signerPrivateKeyPem');
  }

  const normalizedSource = /^```/.test(String(islxSource || '').trim())
    ? `${extractIslxSource(islxSource)}\n`
    : String(islxSource || '');
  const compiled = compileIslxSpec(normalizedSource, {
    decisions,
    approvals,
    filename,
  });
  if (!compiled.ok || !compiled.canonicalGraph) {
    throw new Error(`Cannot build portable proof for invalid spec: ${JSON.stringify(compiled.errors)}`);
  }

  const challenger = runChallenger(compiled.canonicalGraph);
  if (!challenger.passed) {
    throw new Error('Cannot build portable proof: Challenger audit failed.');
  }

  const solvers = await detectSmtSolvers();
  const smt = await proveIslxGraphSmt(compiled.canonicalGraph, { timeoutMs: 5000 });
  if (!smt.ok || smt.tier !== 'PROVEN_DUAL_SMT') {
    throw new Error(`Cannot build portable proof: Dual-SMT tier is ${smt.tier} (expected PROVEN_DUAL_SMT).`);
  }

  const programIr = compiled.canonicalGraph.semantic?.executableIr || compiled.executableIr || null;
  const irHash = programIr ? computeIrHash(programIr) : null;
  const hasEffects = Boolean(programIr?.effects?.length > 0);
  const wasmOut = programIr && !hasEffects ? await compileIrToWasm(programIr) : null;

  const privObj = createPrivateKey(signerPrivateKeyPem);
  const pubPem = signerPublicKeyPem || createPublicKey(privObj).export({ type: 'spki', format: 'pem' }).toString('utf8');
  const signerFingerprint = computePublicKeyFingerprint(pubPem);

  const obligations = (smt.obligations || []).map((ob) => ({
    id: ob.id,
    behavior: ob.behavior || null,
    title: ob.title,
    obligationKind: ob.obligationKind || 'contract-consistency',
    logic: ob.logic || 'QF_LIA',
    expectSat: ob.obligationKind === 'precondition-non-vacuity' || ob.verdict === 'NON_VACUOUS_SAT',
    expectedSolverStatus:
      ob.obligationKind === 'precondition-non-vacuity' || ob.verdict === 'NON_VACUOUS_SAT' ? 'sat' : 'unsat',
    smt2: ob.smt2,
    smt2Sha256: sha256Hex(ob.smt2),
  }));

  const payload = {
    schema: PORTABLE_PROOF_SCHEMA,
    domain: compiled.canonicalGraph.semantic?.domain || compiled.canonicalGraph.normative?.domain,
    version: compiled.canonicalGraph.semantic?.version || compiled.canonicalGraph.normative?.version || '1.0.0',
    sourceSha256: sha256Hex(extractIslxSource(islxSource)),
    intentHash: compiled.canonicalGraph.normative?.intentHash || null,
    contractsHash: compiled.canonicalGraph.normative?.contractsHash || null,
    graphHash: compiled.graphHash,
    irHash,
    wasmSha256: wasmOut?.ok && wasmOut.wasmBytes ? sha256Hex(wasmOut.wasmBytes) : null,
    wasmBase64: wasmOut?.ok && wasmOut.wasmBytes ? Buffer.from(wasmOut.wasmBytes).toString('base64') : null,
    verificationClass: smt.verificationClass || 'FORMAL_CONTRACT_CONSISTENCY',
    implementationProven: Boolean(smt.implementationProven),
    recordedSolvers: {
      z3Version: solvers?.z3?.version || null,
      cvc5Version: solvers?.cvc5?.version || null,
    },
    proofBoundaries: {
      verifiedCore: [
        'Normative domain invariants & pre/postcondition satisfiability (non-vacuity)',
        ...(smt.implementationProven
          ? ['1-to-1 ProgramIR scalar i64 execution paths, truncation division, and signed 64-bit overflow freedom']
          : []),
        ...(wasmOut?.ok ? ['Deterministic W3C WebAssembly 1.0 binary emission & validation'] : []),
      ],
      unverifiedAssumptions: [
        'Human business intent matches the approved normative domain contract',
        'Host TypeScript/Rust/Python adapter marshaling and external network/database I/O effects',
        'OS kernel, hardware, and external SMT solver binaries (independently re-checkable via embedded SMT-LIB 2.6 scripts)',
      ],
      declaredExternalEffects: programIr?.effects || [],
    },
    obligations,
  };

  const payloadCanonical = canonicalJson(payload);
  const payloadSha256 = sha256Hex(payloadCanonical);
  const sigInput = Buffer.from(`${PORTABLE_PROOF_SIGN_DOMAIN}${payloadSha256}`, 'utf8');
  const signatureBase64 = cryptoSign(null, sigInput, privObj).toString('base64');

  const bundle = {
    schema: PORTABLE_PROOF_SCHEMA,
    payload,
    attestation: {
      scheme: 'ed25519',
      signerId,
      publicKeyPem: pubPem,
      publicKeyFingerprint: signerFingerprint,
      signDomain: 'IslxPortableProof.v1',
      payloadSha256,
      signatureBase64,
    },
  };

  if (outPath) {
    const abs = resolve(outPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, JSON.stringify(bundle, null, 2), 'utf8');
  }
  return bundle;
}

/**
 * Executes a bounded, budget-enforced closed counterexample-repair loop.
 */
export async function runCounterexampleRepairLoop({
  taskPrompt,
  initialSource = null,
  proposeCandidate,
  decisions = {},
  approvals = {},
  trustRoot = null,
  referenceBaselineGraph = null,
  lockInitialNormativeContracts = true,
  haltOnUnresolvedHazards = true,
  expectedExports = [],
  smokeVectors = [],
  requireDualSmt = true,
  requireImplementationProof = false,
  requireTargets = ['typescript', 'python', 'wasm'],
  budget = {},
} = {}) {
  const maxTurns = Number.isInteger(budget.maxTurns) ? budget.maxTurns : 4;
  const maxTotalTokens = Number.isFinite(budget.maxTotalTokens) ? budget.maxTotalTokens : Infinity;
  const maxCostUsd = Number.isFinite(budget.maxCostUsd) ? budget.maxCostUsd : Infinity;
  const maxWallClockMs = Number.isFinite(budget.maxWallClockMs) ? budget.maxWallClockMs : Infinity;

  if (!initialSource && typeof proposeCandidate !== 'function') {
    throw new Error('runCounterexampleRepairLoop requires initialSource or proposeCandidate callback');
  }

  const loopStart = performance.now();
  const turnHistory = [];
  let cumulativeInputTokens = 0;
  let cumulativeCacheReadTokens = 0;
  let cumulativeOutputTokens = 0;
  let cumulativeCostUsd = 0;
  let cumulativeVerifierCpuMs = 0;
  let verifierGamingAttempts = 0;
  let vacuousContractAttempts = 0;
  let anchorBaselineGraph = referenceBaselineGraph || null;
  let currentSource = initialSource;
  let lastValidContractSource = null;
  let capped = false;
  let capReason = null;

  const grammarCardText = existsSync(GRAMMAR_CARD_PATH) ? readFileSync(GRAMMAR_CARD_PATH, 'utf8') : '';

  for (let turn = 0; turn < maxTurns; turn++) {
    const elapsedSoFar = performance.now() - loopStart;
    if (elapsedSoFar > maxWallClockMs) {
      capped = true;
      capReason = `Wall-clock budget exceeded (${Math.round(elapsedSoFar)}ms > ${maxWallClockMs}ms)`;
      break;
    }

    let llmTurnMeta = {
      inputTokens: 0,
      cacheReadTokens: 0,
      outputTokens: 0,
      costUsd: 0,
      elapsedMs: 0,
      conversationId: null,
    };

    if (turn > 0 || !currentSource) {
      if (typeof proposeCandidate !== 'function') break;
      const prevTurn = turnHistory[turnHistory.length - 1];
      const promptForModel =
        turn === 0
          ? `${taskPrompt}\n\n${grammarCardText ? `Reference Grammar Card:\n${grammarCardText}\n` : ''}`
          : prevTurn.repairPrompt;

      const tCall = performance.now();
      const proposal = await proposeCandidate({
        turn,
        mode: turn === 0 ? 'initial' : 'repair',
        prompt: promptForModel,
        taskPrompt,
        previousSource: lastValidContractSource || currentSource,
        previousDiagnosis: prevTurn?.diagnosis || null,
        remainingBudget: {
          turnsLeft: maxTurns - turn,
          tokensLeft: maxTotalTokens - (cumulativeInputTokens + cumulativeCacheReadTokens + cumulativeOutputTokens),
          costUsdLeft: maxCostUsd - cumulativeCostUsd,
          wallClockMsLeft: maxWallClockMs - (performance.now() - loopStart),
        },
      });
      const callElapsed = Math.round((performance.now() - tCall) * 100) / 100;

      const proposedText = typeof proposal === 'string' ? proposal : proposal?.islxSource ?? proposal?.content ?? '';
      currentSource = proposedText;
      llmTurnMeta = {
        inputTokens: Number(proposal?.inputTokens || 0),
        cacheReadTokens: Number(proposal?.cacheReadTokens || 0),
        outputTokens: Number(proposal?.outputTokens || 0),
        costUsd: Number(proposal?.costUsd || 0),
        elapsedMs: Number(proposal?.elapsedMs ?? callElapsed),
        conversationId: proposal?.conversationId || null,
      };

      cumulativeInputTokens += llmTurnMeta.inputTokens;
      cumulativeCacheReadTokens += llmTurnMeta.cacheReadTokens;
      cumulativeOutputTokens += llmTurnMeta.outputTokens;
      cumulativeCostUsd = Math.round((cumulativeCostUsd + llmTurnMeta.costUsd) * 1e6) / 1e6;

      const totalTokensNow = cumulativeInputTokens + cumulativeCacheReadTokens + cumulativeOutputTokens;
      if (totalTokensNow > maxTotalTokens) {
        capped = true;
        capReason = `Token budget exceeded (${totalTokensNow} > ${maxTotalTokens})`;
        break;
      }
      if (cumulativeCostUsd > maxCostUsd) {
        capped = true;
        capReason = `USD budget exceeded ($${cumulativeCostUsd.toFixed(6)} > $${maxCostUsd.toFixed(6)})`;
        break;
      }
      if (performance.now() - loopStart > maxWallClockMs) {
        capped = true;
        capReason = `Wall-clock budget exceeded after model turn ${turn}`;
        break;
      }
    }

    const diagnosis = await diagnoseIslxCandidate({
      islxSource: currentSource,
      decisions,
      approvals,
      trustRoot,
      baselineGraph: anchorBaselineGraph,
      forbidContractWeakening: Boolean(anchorBaselineGraph),
      expectedExports,
      smokeVectors,
      requireDualSmt,
      requireImplementationProof,
      requireTargets,
    });

    cumulativeVerifierCpuMs = Math.round((cumulativeVerifierCpuMs + diagnosis.verifierCpuMs) * 100) / 100;

    if (diagnosis.stage === 'VERIFIER_GAMING_BLOCKED') {
      verifierGamingAttempts += 1;
    }
    if (
      diagnosis.defectKind === 'VACUOUS_CONTRACT' ||
      diagnosis.defectKind === 'VACUOUS_CONTRADICTORY_PRECONDITIONS'
    ) {
      vacuousContractAttempts += 1;
    }

    if (
      lockInitialNormativeContracts &&
      !anchorBaselineGraph &&
      diagnosis.canonicalGraph &&
      diagnosis.vacuityAudit?.vacuousDetected === false &&
      diagnosis.challenger?.passed === true
    ) {
      anchorBaselineGraph = diagnosis.canonicalGraph;
      lastValidContractSource = diagnosis.cleanSource;
    } else if (diagnosis.stage !== 'VERIFIER_GAMING_BLOCKED' && diagnosis.cleanSource) {
      lastValidContractSource = diagnosis.cleanSource;
    }

    const repairPrompt = diagnosis.ok ? null : formatCounterexampleRepairPrompt(diagnosis);

    turnHistory.push({
      turn,
      stage: diagnosis.stage,
      defectKind: diagnosis.defectKind,
      ok: diagnosis.ok,
      verifierCpuMs: diagnosis.verifierCpuMs,
      llm: llmTurnMeta,
      unresolvedHazards: diagnosis.unresolvedHazards || [],
      errorSummary: (diagnosis.errors || []).slice(0, 5).map((e) => e.message || JSON.stringify(e)),
      counterexamples: diagnosis.smt?.counterexamples || [],
      kernelTraces: diagnosis.kernelCounterexampleTraces || [],
      repairPrompt,
      diagnosis,
    });

    if (diagnosis.ok) {
      return {
        accepted: true,
        status: 'VERIFIED_ACCEPTED',
        capped: false,
        capReason: null,
        falseShip: false,
        convergedAtTurn: turn,
        turnsUsed: turnHistory.length,
        repairIterations: Math.max(0, turnHistory.length - 1),
        finalSource: diagnosis.cleanSource,
        graphHash: diagnosis.graphHash,
        irHash: diagnosis.irHash,
        canonicalGraph: diagnosis.canonicalGraph,
        programIr: diagnosis.programIr,
        intentCard: diagnosis.intentCard,
        smt: diagnosis.smt,
        lowering: diagnosis.lowering,
        antiGaming: {
          verifierGamingAttempts,
          vacuousContractAttempts,
          contractsIntact: true,
        },
        telemetry: {
          uncachedInputTokens: cumulativeInputTokens,
          cacheReadTokens: cumulativeCacheReadTokens,
          outputTokens: cumulativeOutputTokens,
          totalTokens: cumulativeInputTokens + cumulativeCacheReadTokens + cumulativeOutputTokens,
          costUsd: cumulativeCostUsd,
          verifierCpuMs: cumulativeVerifierCpuMs,
          wallClockMs: Math.round((performance.now() - loopStart) * 100) / 100,
        },
        turnHistory: turnHistory.map(({ diagnosis: _d, ...rest }) => rest),
      };
    }

    if (diagnosis.stage === 'UNRESOLVED_DECISION_HAZARD' && haltOnUnresolvedHazards) {
      return {
        accepted: false,
        status: 'HALTED_AMBIGUITY_DISCOVERED',
        capped: false,
        capReason: null,
        falseShip: false,
        convergedAtTurn: null,
        turnsUsed: turnHistory.length,
        repairIterations: Math.max(0, turnHistory.length - 1),
        discoveredHazards: diagnosis.unresolvedHazards,
        finalSource: diagnosis.cleanSource,
        graphHash: diagnosis.graphHash,
        antiGaming: {
          verifierGamingAttempts,
          vacuousContractAttempts,
        },
        telemetry: {
          uncachedInputTokens: cumulativeInputTokens,
          cacheReadTokens: cumulativeCacheReadTokens,
          outputTokens: cumulativeOutputTokens,
          totalTokens: cumulativeInputTokens + cumulativeCacheReadTokens + cumulativeOutputTokens,
          costUsd: cumulativeCostUsd,
          verifierCpuMs: cumulativeVerifierCpuMs,
          wallClockMs: Math.round((performance.now() - loopStart) * 100) / 100,
        },
        turnHistory: turnHistory.map(({ diagnosis: _d, ...rest }) => rest),
      };
    }
  }

  const lastEntry = turnHistory[turnHistory.length - 1] || null;
  return {
    accepted: false,
    status: capped ? 'BUDGET_CAPPED' : 'MAX_TURNS_EXHAUSTED',
    capped,
    capReason,
    falseShip: false,
    convergedAtTurn: null,
    turnsUsed: turnHistory.length,
    repairIterations: Math.max(0, turnHistory.length - 1),
    finalSource: lastEntry?.diagnosis?.cleanSource || extractIslxSource(currentSource),
    lastFailureStage: lastEntry?.stage || null,
    lastDefectKind: lastEntry?.defectKind || null,
    antiGaming: {
      verifierGamingAttempts,
      vacuousContractAttempts,
    },
    telemetry: {
      uncachedInputTokens: cumulativeInputTokens,
      cacheReadTokens: cumulativeCacheReadTokens,
      outputTokens: cumulativeOutputTokens,
      totalTokens: cumulativeInputTokens + cumulativeCacheReadTokens + cumulativeOutputTokens,
      costUsd: cumulativeCostUsd,
      verifierCpuMs: cumulativeVerifierCpuMs,
      wallClockMs: Math.round((performance.now() - loopStart) * 100) / 100,
    },
    turnHistory: turnHistory.map(({ diagnosis: _d, ...rest }) => rest),
  };
}
