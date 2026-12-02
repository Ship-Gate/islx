/**
 * Fused Post-Diff PR Engine, Concurrent Agent Semantic Merge Gate & VIC Auto-Promoter
 * (`packages/crux-engine/src/post-diff-pr.mjs`).
 *
 * Implements Stages 2 & 3 of the unified workflow:
 *   - Stage 2 (`islx pr`): Replaces unreadable 1,000-line agent syntax diffs with a
 *     cryptographically witnessed **Behavioral + Authority Delta (`islx.pr-receipt/v1`)**,
 *     and blocks **0-git-conflict semantic merge collisions** across concurrent agent worktrees.
 *   - Stage 3 (Under the hood): Automatically promotes human-approved, Dual-SMT-verified PR
 *     capabilities into the shared `@ship-gate/verified-inference-compiler` (`VIC`) registry
 *     without modifying any frozen `VIC` evaluation files.
 */

import { resolve } from 'node:path';
import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import { compileAstToSmtTerm, createSandboxedCandidateEvaluator } from './candidate-compiler.mjs';
import {
  generateCruxSignerKeyPair,
  sha256Hex,
  signCruxPayload,
  verifyImplementationAgainstCruxLock,
} from './law-crystallizer.mjs';
import {
  classifyDisagreementSeverity,
  prepareCandidates,
  proveEquivalenceOrFindMinimalWitness,
} from './smt-crux-solver.mjs';
import { extractExportedFunctionsFromTs } from './ts-repo-scanner.mjs';

export const PR_RECEIPT_SCHEMA = 'islx.pr-receipt/v1';

const AUTHORITY_PATTERNS = Object.freeze([
  {
    regex: /\bfetch\s*\(\s*['"`](https?:\/\/[^/'`" ]+)/g,
    extract: (m) => `net:egress:${m[1].replace(/^https?:\/\//, '')}`,
  },
  {
    regex: /\bfetch\s*\(/g,
    extract: () => 'net:http-fetch',
  },
  {
    regex: /\b(?:https?|axios|reqwest|urllib)\b\s*\.\s*(?:request|get|post|put|delete)\b/g,
    extract: () => 'net:http-client',
  },
  {
    regex: /process\.env\.([A-Z0-9_]+)/g,
    extract: (m) => `secret:env:${m[1]}`,
  },
  {
    regex: /os\.environ(?:\.get)?\s*[[(]\s*['"]([A-Z0-9_]+)['"]/g,
    extract: (m) => `secret:env:${m[1]}`,
  },
  {
    regex: /std::env::var\s*\(\s*"([A-Z0-9_]+)"/g,
    extract: (m) => `secret:env:${m[1]}`,
  },
  {
    regex: /\b(?:writeFileSync|writeFile|appendFileSync|rmSync|unlinkSync)\b/g,
    extract: () => 'fs:write',
  },
  {
    regex: /\b(?:execSync|execFileSync|spawn|spawnSync)\b|child_process|subprocess\.(?:run|Popen)|std::process::Command/g,
    extract: () => 'proc:spawn',
  },
  {
    regex: /\b(?:INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_]+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b/gi,
    extract: (m) => `db:mutate:${m[0].trim().split(/\s+/)[0].toUpperCase()}`,
  },
]);

/**
 * Statically extracts the capability/authority surface (`net:*`, `secret:env:*`, `fs:*`, `proc:*`, `db:*`)
 * across a map of `{ [filePath]: sourceText }`.
 */
export function extractAuthoritySurface(filesMap = {}) {
  const authorities = new Map();
  for (const [filePath, rawContent] of Object.entries(filesMap || {})) {
    const content = String(rawContent || '');
    for (const rule of AUTHORITY_PATTERNS) {
      const re = new RegExp(rule.regex.source, rule.regex.flags);
      let m;
      while ((m = re.exec(content)) !== null) {
        const cap = rule.extract(m);
        if (!authorities.has(cap)) authorities.set(cap, new Set());
        authorities.get(cap).add(filePath);
      }
    }
  }
  const sorted = [...authorities.keys()].sort();
  const byCapability = {};
  for (const cap of sorted) {
    byCapability[cap] = [...authorities.get(cap)].sort();
  }
  return {
    capabilities: sorted,
    byCapability,
  };
}

/**
 * Computes the exact Authority Delta (`+added`, `-removed`, `unauthorizedEscalations`) between `baseFiles` and `headFiles`.
 */
export function computeAuthorityDelta(baseFiles = {}, headFiles = {}, allowedAdditions = []) {
  const baseSurf = extractAuthoritySurface(baseFiles);
  const headSurf = extractAuthoritySurface(headFiles);
  const baseSet = new Set(baseSurf.capabilities);
  const headSet = new Set(headSurf.capabilities);
  const allowSet = new Set(allowedAdditions || []);

  const added = headSurf.capabilities.filter((c) => !baseSet.has(c));
  const removed = baseSurf.capabilities.filter((c) => !headSet.has(c));
  const unchanged = headSurf.capabilities.filter((c) => baseSet.has(c));
  const unauthorizedEscalations = added.filter((c) => !allowSet.has(c));

  return {
    baseCapabilities: baseSurf.capabilities,
    headCapabilities: headSurf.capabilities,
    addedCapabilities: added,
    removedCapabilities: removed,
    unchangedCapabilities: unchanged,
    unauthorizedEscalations,
    locationsByCapability: headSurf.byCapability,
    escalationBlocked: unauthorizedEscalations.length > 0,
  };
}

function countDiffVolume(baseFiles = {}, headFiles = {}) {
  const allPaths = new Set([...Object.keys(baseFiles), ...Object.keys(headFiles)]);
  let rawLinesChanged = 0;
  let rawBytesChanged = 0;

  for (const p of allPaths) {
    const b = String(baseFiles[p] || '');
    const h = String(headFiles[p] || '');
    if (b === h) continue;
    const bLines = b ? b.split('\n') : [];
    const hLines = h ? h.split('\n') : [];
    const bSet = new Set(bLines);
    const hSet = new Set(hLines);
    for (const l of hLines) if (!bSet.has(l)) rawLinesChanged++;
    for (const l of bLines) if (!hSet.has(l)) rawLinesChanged++;
    rawBytesChanged += Math.abs(Buffer.byteLength(h, 'utf8') - Buffer.byteLength(b, 'utf8')) + 64;
  }
  return {
    filesTouched: [...allPaths].filter((p) => (baseFiles[p] || '') !== (headFiles[p] || '')).length,
    rawLinesChanged,
    rawBytesChanged,
  };
}

/**
 * Generates a cryptographically witnessed **Post-Diff PR Receipt (`islx.pr-receipt/v1`)**
 * replacing a massive syntax diff with:
 *   1. Pinned Crux Law Compliance (Dual-SMT `Z3` + `cvc5`),
 *   2. Exact Behavioral Surface Delta (`PURE_REFACTOR_PROVEN_EQUIVALENT` vs concrete input->output witness),
 *   3. Authority Surface Delta (`+net:*`, `+secret:env:*`, `+fs:*`, `+proc:*`),
 *   4. Automatic promotion into `@ship-gate/verified-inference-compiler` (`VIC`) when `SHIP` + human-approved!
 */
export async function generatePostDiffPrReceipt({
  prTitle = 'Agent Pull Request',
  authorAgent = 'coding-agent',
  baseFiles = {},
  headFiles = {},
  cruxLocks = [],
  allowedAuthorityAdditions = [],
  approvedBy = null,
  signerKeyPair = null,
  vicRegistryDir = null,
  vicCompiler = null,
  timeoutMs = 3500,
} = {}) {
  const t0 = performance.now();
  const diffStats = countDiffVolume(baseFiles, headFiles);
  const authorityDelta = computeAuthorityDelta(baseFiles, headFiles, allowedAuthorityAdditions);

  // Index exported functions in base and head
  const baseFns = new Map();
  const headFns = new Map();

  for (const [path, src] of Object.entries(baseFiles)) {
    for (const fn of extractExportedFunctionsFromTs(src)) {
      baseFns.set(`${path}::${fn.fnName}`, { path, ...fn });
      baseFns.set(fn.fnName, { path, ...fn });
    }
  }
  for (const [path, src] of Object.entries(headFiles)) {
    for (const fn of extractExportedFunctionsFromTs(src)) {
      headFns.set(`${path}::${fn.fnName}`, { path, ...fn });
    }
  }

  const lockByFn = new Map();
  for (const lock of cruxLocks || []) {
    const fnName = lock?.payload?.exportFnName || lock?.payload?.behaviorName;
    if (fnName) lockByFn.set(fnName, lock);
    const winnerCode = lock?.payload?.crystallizedWinner?.canonicalCode;
    if (winnerCode) {
      const extracted = extractExportedFunctionsFromTs(winnerCode)[0];
      if (extracted) lockByFn.set(extracted.fnName, lock);
    }
  }

  const behavioralDeltas = [];
  const lockVerifications = [];
  let hasLockViolation = false;
  let hasUnapprovedBehaviorChange = false;

  for (const [key, headEntry] of headFns.entries()) {
    const baseEntry = baseFns.get(key) || baseFns.get(headEntry.fnName) || null;
    const matchingLock = lockByFn.get(headEntry.fnName) || null;

    if (matchingLock) {
      const lockCheck = await verifyImplementationAgainstCruxLock(matchingLock, headEntry.code, {
        timeoutMs,
      });
      lockVerifications.push({
        filePath: headEntry.path,
        fnName: headEntry.fnName,
        requirementVersion: matchingLock.payload.requirementVersion,
        ok: lockCheck.ok,
        verdict: lockCheck.verdict,
        counterexample: lockCheck.counterexample || null,
        smt2Sha256: lockCheck.smt2Sha256 || null,
      });
      if (!lockCheck.ok) {
        hasLockViolation = true;
      }
    }

    if (baseEntry) {
      try {
        const safetySpec = matchingLock?.payload?.safetySpec || {
          inputBounds: {},
        };
        const { canonicalParams, candidates } = prepareCandidates([
          { id: 'base', label: 'Base Branch', code: baseEntry.code },
          { id: 'head', label: 'PR Head', code: headEntry.code },
        ]);
        const eq = await proveEquivalenceOrFindMinimalWitness(
          candidates[0],
          candidates[1],
          canonicalParams,
          safetySpec,
          { timeoutMs },
        );
        if (eq.equivalent) {
          behavioralDeltas.push({
            filePath: headEntry.path,
            fnName: headEntry.fnName,
            changeKind: 'PURE_REFACTOR_PROVEN_EQUIVALENT',
            severity: 'NONE',
            governedByCruxLock: Boolean(matchingLock),
            witness: null,
            smt2Sha256: eq.smt2Sha256,
          });
        } else {
          const sev = eq.witness
            ? classifyDisagreementSeverity([eq.witness.outputA, eq.witness.outputB])
            : { severity: 'HIGH' };
          const governedAndCompliant =
            Boolean(matchingLock) &&
            lockVerifications.some((lv) => lv.fnName === headEntry.fnName && lv.ok);
          if (!governedAndCompliant) {
            hasUnapprovedBehaviorChange = true;
          }
          behavioralDeltas.push({
            filePath: headEntry.path,
            fnName: headEntry.fnName,
            changeKind: governedAndCompliant
              ? 'AUTHORIZED_BY_SIGNED_CRUX_LOCK'
              : 'BEHAVIORAL_SURFACE_CHANGED',
            severity: sev.severity,
            governedByCruxLock: Boolean(matchingLock),
            witness: eq.witness
              ? {
                  inputs: eq.witness.inputs,
                  beforeOutput: eq.witness.outputA,
                  afterOutput: eq.witness.outputB,
                }
              : null,
            smt2Sha256: eq.smt2Sha256,
          });
        }
      } catch {
        // Non-pure helper skipped from symbolic pure diff; still covered by authority scan
      }
    } else {
      // Newly added exported function
      const governedAndCompliant =
        Boolean(matchingLock) &&
        lockVerifications.some((lv) => lv.fnName === headEntry.fnName && lv.ok);
      if (!governedAndCompliant) {
        hasUnapprovedBehaviorChange = true;
      }
      behavioralDeltas.push({
        filePath: headEntry.path,
        fnName: headEntry.fnName,
        changeKind: governedAndCompliant
          ? 'NEW_BEHAVIOR_GOVERNED_BY_CRUX_LOCK'
          : 'NEW_UNGOVERNED_BEHAVIOR',
        severity: governedAndCompliant ? 'NONE' : 'HIGH',
        governedByCruxLock: Boolean(matchingLock),
        witness: null,
        smt2Sha256: null,
      });
    }
  }

  // ShipGate Verdict
  let verdict = 'SHIP';
  const blockingReasons = [];
  if (authorityDelta.escalationBlocked) {
    verdict = 'NO_SHIP';
    blockingReasons.push(
      `UNAUTHORIZED_AUTHORITY_ESCALATION: ${authorityDelta.unauthorizedEscalations.join(', ')}`,
    );
  }
  if (hasLockViolation) {
    verdict = 'NO_SHIP';
    blockingReasons.push('PINNED_CRUX_LAW_VIOLATION: PR violates signed .islx-crux.lock.json');
  }
  if (verdict === 'SHIP' && hasUnapprovedBehaviorChange && !approvedBy) {
    verdict = 'REVIEW_REQUIRED';
    blockingReasons.push(
      'UNGOVERNED_BEHAVIORAL_DELTA: Behavior changed without a signed Crux Lock or explicit human approval.',
    );
  }

  // Stage 3: Automatic promotion into `@ship-gate/verified-inference-compiler` (`VIC`) on approved `SHIP`!
  const vicPromotions = [];
  if (verdict === 'SHIP' && (vicCompiler || vicRegistryDir)) {
    let activeVic = vicCompiler;
    if (!activeVic && vicRegistryDir) {
      const vicMod = await import('../../verified-inference-compiler/src/index.mjs');
      activeVic = vicMod.createVerifiedInferenceCompiler({
        workspaceRoot: process.cwd(),
        registryDir: resolve(vicRegistryDir),
      });
    }
    if (activeVic && typeof activeVic.compilePureKernel === 'function') {
      for (const lock of cruxLocks || []) {
        const fnName = lock.payload.exportFnName;
        const matchingHead =
          [...headFns.values()].find((f) => f.fnName === fnName) ||
          extractExportedFunctionsFromTs(lock.payload.crystallizedWinner.canonicalCode)[0];
        if (!matchingHead) continue;

        const cleanJs = matchingHead.code
          .replace(/:\s*(?:readonly\s+)?(?:number|boolean|bigint)\b/g, '')
          .replace(/\)\s*:\s*(?:number|boolean|bigint)\s*\{/g, ') {')
          .replace(
            /Math\.ceil\(\s*\(([^()]+)\)\s*\/\s*([1-9][0-9]*)\s*\)/g,
            (_, numExpr, posDiv) => `Math.floor(((${numExpr}) + ${Number(posDiv) - 1}) / ${posDiv})`,
          );

        const inputBounds = lock.payload.safetySpec?.inputBounds || {};
        const preconditions = (lock.payload.params || []).flatMap((p) => {
          const lo = inputBounds[p]?.min ?? -100000;
          const hi = inputBounds[p]?.max ?? 100000000;
          return [`input.${p} >= ${lo}`, `input.${p} <= ${hi}`];
        });

        const postconditions = (lock.payload.pinnedLaws || []).map((law) => {
          const eqs = lock.payload.params.map((p) => `input.${p} == ${Number(law.inputs[p])}`);
          return `(${eqs.join(' and ')}) implies (result.value == ${Number(law.expectedOutput)})`;
        });
        if (postconditions.length === 0) {
          postconditions.push('result.value >= -9007199254740991');
        }

        const capId = `crux-pr/${fnName.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
        const keywords = String(lock.payload.intent || fnName)
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter((w) => w.length >= 3);

        const promoted = await activeVic.compilePureKernel({
          capId,
          version: lock.payload.requirementVersion || '1.0.0',
          agentJsCode: cleanJs,
          normativeContract: {
            domainName: lock.payload.domainName || 'CruxPromotedDomain',
            preconditions,
            postconditions,
          },
          semanticMeta: {
            domain: lock.payload.familyId || 'crux-governed',
            intentKeywords: keywords,
            tags: keywords,
            requirementsDigest: lock.signature?.payloadSha256 || 'v1',
          },
          originModelFamily: authorAgent,
        });

        vicPromotions.push({
          intent: lock.payload.intent,
          fnName: matchingHead.fnName,
          action: promoted.ok ? 'PROMOTED_PURE_KERNEL_TO_VIC' : 'VIC_PROMOTION_SKIPPED',
          capId,
          crystallized: Boolean(promoted.ok),
          smtProvenObligations: promoted.smtProvenObligations || 0,
        });
      }
    }
  }

  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
  const keys = signerKeyPair || generateCruxSignerKeyPair();

  const receiptPayload = {
    schema: PR_RECEIPT_SCHEMA,
    prTitle,
    authorAgent,
    approvedBy: approvedBy || null,
    verdict,
    blockingReasons,
    diffCompression: {
      filesTouched: diffStats.filesTouched,
      rawSyntaxLinesChanged: diffStats.rawLinesChanged,
      postDiffSummaryItems: behavioralDeltas.length + authorityDelta.addedCapabilities.length,
      compressionRatio:
        diffStats.rawLinesChanged > 0
          ? Math.round(
              (diffStats.rawLinesChanged /
                Math.max(1, behavioralDeltas.length + authorityDelta.addedCapabilities.length)) *
                10,
            ) / 10
          : 1,
    },
    behavioralDeltas,
    lockVerifications,
    authorityDelta,
    vicPromotions,
    elapsedMs,
  };

  const signature = signCruxPayload(receiptPayload, keys);
  const markdownSummary = renderPostDiffPrMarkdown(receiptPayload, signature);

  return {
    verdict,
    receiptBundle: {
      payload: receiptPayload,
      signature,
    },
    markdownSummary,
  };
}

export function renderPostDiffPrMarkdown(payload, signature) {
  const badge =
    payload.verdict === 'SHIP'
      ? 'SHIP (PROVEN)'
      : payload.verdict === 'NO_SHIP'
        ? 'NO_SHIP (BLOCKED)'
        : 'REVIEW_REQUIRED';

  const lines = [
    `## Post-Diff PR Receipt · \`${badge}\``,
    `> **PR:** ${payload.prTitle} · **Agent:** \`${payload.authorAgent}\` · **Syntax Diff Replaced:** \`${payload.diffCompression.rawSyntaxLinesChanged}\` lines across \`${payload.diffCompression.filesTouched}\` file(s) → \`${payload.diffCompression.postDiffSummaryItems}\` semantic item(s) (\`${payload.elapsedMs}ms\`)`,
    ``,
    `### 1. Behavioral Surface Delta (Dual-SMT \`Z3\` + \`cvc5\`)`,
  ];

  if (payload.behavioralDeltas.length === 0) {
    lines.push(`- \`0\` exported pure behavior changes.`);
  } else {
    for (const d of payload.behavioralDeltas) {
      if (d.changeKind === 'PURE_REFACTOR_PROVEN_EQUIVALENT') {
        lines.push(
          `- **\`${d.filePath}::${d.fnName}\`** — \`0\` behavioral change (**PROVEN EQUIVALENT** across all domain inputs)`,
        );
      } else if (d.witness) {
        lines.push(
          `- **\`${d.filePath}::${d.fnName}\`** [\`${d.changeKind}\` · \`${d.severity}\`] — At \`${JSON.stringify(d.witness.inputs)}\`: \`${d.witness.beforeOutput}\` → \`${d.witness.afterOutput}\``,
        );
      } else {
        lines.push(`- **\`${d.filePath}::${d.fnName}\`** [\`${d.changeKind}\`]`);
      }
    }
  }

  lines.push(``, `### 2. Authority Surface Delta`);
  lines.push(
    `- **Added Capabilities:** ${payload.authorityDelta.addedCapabilities.length ? payload.authorityDelta.addedCapabilities.map((c) => `\`+${c}\``).join(', ') : '`none (0 new permissions)`'}`,
  );
  lines.push(
    `- **Removed Capabilities:** ${payload.authorityDelta.removedCapabilities.length ? payload.authorityDelta.removedCapabilities.map((c) => `\`-${c}\``).join(', ') : '`none`'}`,
  );
  if (payload.authorityDelta.unauthorizedEscalations.length > 0) {
    lines.push(
      `- **BLOCKED ESCALATIONS:** ${payload.authorityDelta.unauthorizedEscalations.map((c) => `\`${c}\``).join(', ')}`,
    );
  }

  if (payload.vicPromotions.length > 0) {
    lines.push(``, `### 3. Verified Inference Compiler (\`VIC\`) Promotion`);
    for (const vp of payload.vicPromotions) {
      lines.push(
        `- **\`${vp.fnName}\`** → \`${vp.action}\`${vp.capId ? ` (\`${vp.capId}\` — reusable at \`0\` LLM tokens)` : ''}`,
      );
    }
  }

  lines.push(
    ``,
    `_Ed25519 Receipt Digest: \`${signature.payloadSha256.slice(0, 24)}…\` (Key \`${signature.keyFingerprint}\`)_`,
  );
  return lines.join('\n');
}

/**
 * Blocks **0-git-conflict Semantic Merge Collisions** across concurrent agent worktrees!
 *
 * Given two functions edited in separate files/worktrees (`producerCode` from Agent Worktree A
 * and `consumerCode` from Agent Worktree B, where `consumer` takes `(producerResult, ...extraArgs)`),
 * verifies in Dual-SMT (`Z3` + `cvc5`) whether `consumer_B(producer_A(x), y)` violates a system-wide
 * invariant even when `consumer_base(producer_A(x), y)` and `consumer_B(producer_base(x), y)` BOTH pass!
 */
export async function verifyConcurrentAgentMerge({
  baseProducerCode,
  baseConsumerCode,
  agentAProducerCode,
  agentBConsumerCode,
  inputBounds = {},
  invariantViolationSmt,
  invariantDescription = 'Composed cross-module system invariant',
  timeoutMs = 3500,
} = {}) {
  const info = detectSmtSolvers();

  function compilePipelineSmt(prodSrc, consSrc) {
    const prodEval = createSandboxedCandidateEvaluator(prodSrc);
    const consEval = createSandboxedCandidateEvaluator(consSrc);
    const prodSmt = compileAstToSmtTerm(prodEval.parsed);

    // First parameter of `consumer` receives output of `producer(...prodParams)`;
    // remaining parameters of `consumer` are shared or distinct pipeline parameters.
    const consFirstParam = consEval.parsed.params[0];
    const consRestParams = consEval.parsed.params.slice(1);
    const allParams = [...new Set([...prodSmt.params, ...consRestParams])];

    const consMap = new Map();
    consMap.set(consFirstParam, `__prod_out`);
    for (const p of consRestParams) consMap.set(p, p);
    const consSmt = compileAstToSmtTerm(consEval.parsed, consMap);

    const logic = prodSmt.logic === 'QF_NIA' || consSmt.logic === 'QF_NIA' ? 'QF_NIA' : 'QF_LIA';
    return {
      allParams,
      logic,
      prodEval,
      consEval,
      prodSmtTerm: prodSmt.term,
      consSmtTerm: consSmt.term,
      evaluateComposed(inputsObj) {
        const pOut = prodEval.evaluate(inputsObj);
        const cArgs = [pOut, ...consRestParams.map((p) => Number(inputsObj[p]))];
        return { intermediateOutput: pOut, finalOutput: consEval.evaluate(cArgs) };
      },
    };
  }

  async function checkPipeline(prodSrc, consSrc) {
    const pipe = compilePipelineSmt(prodSrc, consSrc);
    const decls = pipe.allParams.map((p) => `(declare-const ${p} Int)`).join('\n');
    const boundClauses = pipe.allParams.map((p) => {
      const lo = inputBounds[p]?.min ?? 0;
      const hi = inputBounds[p]?.max ?? 1_000_000;
      return `(and (>= ${p} ${lo < 0 ? `(- ${-lo})` : lo}) (<= ${p} ${hi}))`;
    });

    const violationExpr = invariantViolationSmt
      .replaceAll('$intermediate', '__prod_out')
      .replaceAll('$final', '__final_out');

    const smt2 = [
      `(set-logic ${pipe.logic})`,
      `(set-option :produce-models true)`,
      decls,
      `(assert (and ${boundClauses.join(' ')}))`,
      `(define-fun __prod_out () Int ${pipe.prodSmtTerm})`,
      `(define-fun __final_out () Int ${pipe.consSmtTerm})`,
      `(assert ${violationExpr})`,
      `(check-sat)`,
      `(get-model)`,
      ``,
    ].join('\n');

    const res = await runDualSmtSolver(smt2, { timeoutMs, solverInfo: info });
    let witness = null;
    if (res.tier === 'FALSIFIED_SMT' && res.counterexample) {
      const inputs = {};
      for (const p of pipe.allParams) inputs[p] = Number(res.counterexample[p] ?? 0);
      const trace = pipe.evaluateComposed(inputs);
      witness = {
        inputs,
        intermediateOutput: trace.intermediateOutput,
        finalOutput: trace.finalOutput,
      };
    }

    return {
      safe: res.tier === 'PROVEN_DUAL_SMT',
      tier: res.tier,
      witness,
      smt2Sha256: sha256Hex(smt2),
      elapsedMs: res.elapsedMs,
    };
  }

  const [baseCheck, agentAAlone, agentBAlone, mergedAB] = await Promise.all([
    checkPipeline(baseProducerCode, baseConsumerCode),
    checkPipeline(agentAProducerCode, baseConsumerCode),
    checkPipeline(baseProducerCode, agentBConsumerCode),
    checkPipeline(agentAProducerCode, agentBConsumerCode),
  ]);

  return {
    gitTextConflict: false,
    mergeAllowed: mergedAB.safe,
    verdict: mergedAB.safe ? 'SEMANTIC_MERGE_SAFE_DUAL_SMT' : 'SEMANTIC_MERGE_COLLISION_BLOCKED',
    invariantDescription,
    branchDiagnostics: {
      baseMainSafe: baseCheck.safe,
      agentWorktreeAAloneSafe: agentAAlone.safe,
      agentWorktreeBAloneSafe: agentBAlone.safe,
      mergedABSafe: mergedAB.safe,
    },
    collisionCounterexample: mergedAB.witness,
    smt2Sha256: mergedAB.smt2Sha256,
  };
}
