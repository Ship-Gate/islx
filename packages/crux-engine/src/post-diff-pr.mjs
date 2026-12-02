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

import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { buildLineTable, detectLanguage, extractEntrypoints } from '../../absorb/analyzers.mjs';
import { detectSmtSolvers, runDualSmtSolver } from '../../prover-smt/solvers.mjs';
import { compileAstToSmtTerm, createSandboxedCandidateEvaluator } from './candidate-compiler.mjs';
import {
  generateCruxSignerKeyPair,
  sha256Hex,
  signCruxPayload,
  verifyImplementationAgainstCruxLock,
} from './law-crystallizer.mjs';
import { findReviewBoundaryWitness } from './review-boundary.mjs';
import {
  classifyDisagreementSeverity,
  prepareCandidates,
  proveEquivalenceOrFindMinimalWitness,
} from './smt-crux-solver.mjs';
import { extractExportedFunctionsFromTs } from './ts-repo-scanner.mjs';

export const PR_RECEIPT_SCHEMA = 'islx.pr-receipt/v1';
const VIC_REGISTRY_MODULE = new URL('../../verified-inference-compiler/src/index.mjs', import.meta.url);

export function commercialVicAvailable() {
  return existsSync(VIC_REGISTRY_MODULE);
}

const AUTHORITY_PATTERNS = Object.freeze([
  {
    // URL literal handed to fetch/urlopen or any `.post(`/`::get(`-style HTTP call (TS/JS, Python, Rust).
    regex: /(?:\bfetch|\burlopen|(?:\.|::)(?:get|post|put|patch|delete|request))\s*\(\s*['"`](https?:\/\/[^/'`"\s]+)/g,
    extract: (m) => `net:egress:${m[1].replace(/^https?:\/\//, '')}`,
  },
  {
    regex: /\bfetch\s*\(/g,
    extract: () => 'net:http-fetch',
  },
  {
    regex: /\b(?:https?|axios|requests|httpx|urllib\.request)\s*\.\s*(?:request|get|post|put|patch|delete|urlopen)\s*\(|\b(?:reqwest|ureq|hyper)::/g,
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
    regex: /\b(?:writeFileSync|writeFile|appendFileSync|rmSync|unlinkSync)\b|\bopen\s*\([^)]*,\s*['"][wa]|\b(?:os\.remove|os\.unlink|shutil\.rmtree)\b|\bfs::(?:write|remove_file|remove_dir_all)\b|\bFile::create\b/g,
    extract: () => 'fs:write',
  },
  {
    regex: /\b(?:execSync|execFileSync|spawn|spawnSync)\b|child_process|subprocess\.(?:run|Popen)|\bos\.system\s*\(|std::process::Command/g,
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

const CODE_FILE = /\.(?:[cm]?[jt]sx?|py|rs)$/;
const JS_TS_FILE = /\.[cm]?[jt]s$/;
const PROVEN_CHANGE_KINDS = new Set([
  'PURE_REFACTOR_PROVEN_EQUIVALENT',
  'AUTHORIZED_BY_SIGNED_CRUX_LOCK',
  'NEW_BEHAVIOR_GOVERNED_BY_CRUX_LOCK',
]);

// Comment- and whitespace-insensitive view of a source file: each function's body plus the
// top-level remainder (imports, constants, decorators, classes) for TS/JS, Python and Rust.
function codeUnits(path, src) {
  const fns = new Map();
  if (src === undefined) return { fns, module: '' };
  const lang = detectLanguage(path, src);
  const rows = buildLineTable(src, lang);
  const norm = (list) =>
    list
      .map((r) => r.code.trim())
      .filter(Boolean)
      .join('\n');
  const inFn = new Set();
  for (const fn of extractEntrypoints(src, lang)) {
    let key = fn.name;
    for (let n = 2; fns.has(key); n++) key = `${fn.name}#${n}`;
    fns.set(key, norm(rows.slice(fn.line - 1, fn.endLine)));
    for (let i = fn.line - 1; i < fn.endLine; i++) inFn.add(i);
  }
  return { fns, module: norm(rows.filter((_, i) => !inFn.has(i))) };
}

// Every change the Dual-SMT pass cannot prove still has to show up in the receipt.
function unmodeledChanges(path, baseSrc, headSrc) {
  const item = (fnName, changeKind, reason) => ({
    filePath: path,
    fnName,
    changeKind,
    severity: 'UNKNOWN',
    governedByCruxLock: false,
    witness: null,
    smt2Sha256: null,
    reason,
  });
  if (!CODE_FILE.test(path)) {
    const what = baseSrc === undefined ? 'added' : headSrc === undefined ? 'deleted' : 'changed';
    return [item(null, 'UNMODELED_FILE_CHANGE', `non-code file ${what}`)];
  }
  const base = codeUnits(path, baseSrc);
  const head = codeUnits(path, headSrc);
  const out = [];
  for (const name of new Set([...base.fns.keys(), ...head.fns.keys()])) {
    const before = base.fns.get(name);
    const after = head.fns.get(name);
    if (before === after) continue;
    if (before === undefined) {
      out.push(item(name, 'NEW_UNGOVERNED_BEHAVIOR', 'new function, not Dual-SMT modeled'));
    } else if (after === undefined) {
      out.push(item(name, 'REMOVED_BEHAVIOR', 'function removed'));
    } else {
      out.push(item(name, 'UNMODELED_CHANGE', 'body changed outside the Dual-SMT pure-integer subset'));
    }
  }
  if (base.module !== head.module) {
    out.push(item(null, 'MODULE_LEVEL_CHANGE', 'top-level code changed (imports, constants, decorators, classes)'));
  }
  return out;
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
  concurrentMergeChecks = [],
  comparison = null,
  runSmt = true,
  timeoutMs = 3500,
} = {}) {
  if (vicRegistryDir && !vicCompiler && !commercialVicAvailable()) {
    throw new Error('VIC registry promotion requires the commercial edition. Run "islx pr" for a review receipt.');
  }
  const t0 = performance.now();
  const diffStats = countDiffVolume(baseFiles, headFiles);
  const authorityDelta = computeAuthorityDelta(baseFiles, headFiles, allowedAuthorityAdditions);

  const indexFunctions = (files) => {
    const functions = new Map();
    for (const [path, source] of Object.entries(files)) {
      if (!JS_TS_FILE.test(path)) continue;
      for (const fn of extractExportedFunctionsFromTs(source)) {
        functions.set(`${path}::${fn.fnName}`, { path, ...fn });
      }
    }
    return functions;
  };
  const baseFns = indexFunctions(baseFiles);
  const headFns = indexFunctions(headFiles);
  let solverInfo = runSmt ? null : { z3Path: null, cvc5Path: null };
  const solvers = () => (solverInfo ??= detectSmtSolvers());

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
  const inconclusiveBoundarySearches = new Set();
  const lockVerifications = [];
  const provenCapabilities = [];
  let hasLockViolation = false;
  let hasUnapprovedBehaviorChange = false;

  for (const [key, headEntry] of headFns.entries()) {
    const baseEntry = baseFns.get(key);
    const matchingLock = lockByFn.get(headEntry.fnName) || null;
    if (baseEntry?.code === headEntry.code && !matchingLock) continue;

    let lockCheck = null;
    if (matchingLock) {
      try {
        lockCheck = await verifyImplementationAgainstCruxLock(matchingLock, headEntry.code, {
          timeoutMs, solverInfo: solvers(),
        });
      } catch {
        lockCheck = { ok: false, verdict: 'LOCK_VERIFICATION_UNAVAILABLE' };
      }
      lockVerifications.push({
        filePath: headEntry.path,
        fnName: headEntry.fnName,
        requirementVersion: matchingLock.payload.requirementVersion,
        ok: lockCheck.ok,
        verdict: lockCheck.verdict,
        counterexample: lockCheck.counterexample || null,
        smt2Sha256: lockCheck.smt2Sha256 || null,
      });
      const lockApprover = matchingLock.payload.authority?.approvedBy;
      if (lockCheck.ok && lockCheck.verdict === 'PROVEN_LOCK_COMPLIANT_DUAL_SMT' && lockCheck.smt2Sha256 &&
          typeof lockApprover === 'string' && lockApprover.trim()) {
        provenCapabilities.push({ headEntry, lock: matchingLock });
      }
      if (!lockCheck.ok) {
        hasLockViolation = true;
      }
    }

    const governedAndCompliant = Boolean(lockCheck?.ok);
    if (baseEntry) {
      if (!matchingLock) {
        const { modeled, witness } = findReviewBoundaryWitness(baseEntry.code, headEntry.code);
        if (witness) {
          const outputs = [witness.beforeOutput, witness.afterOutput];
          const severity = outputs.every((value) => typeof value === 'number' || typeof value === 'boolean')
            ? classifyDisagreementSeverity(outputs).severity
            : 'UNKNOWN';
          behavioralDeltas.push({
            filePath: headEntry.path,
            line: headEntry.line,
            fnName: headEntry.fnName,
            changeKind: 'BEHAVIORAL_SURFACE_CHANGED',
            severity,
            governedByCruxLock: false,
            evidence: 'BOUNDARY_REPLAY',
            witness,
            smt2Sha256: null,
          });
          hasUnapprovedBehaviorChange = true;
          continue;
        }
        if (modeled) inconclusiveBoundarySearches.add(key);
      }
      const availableSolvers = solvers();
      if (!availableSolvers.z3Path || !availableSolvers.cvc5Path) continue;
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
          { timeoutMs, solverInfo: availableSolvers },
        );
        if (eq.equivalent) {
          behavioralDeltas.push({
            filePath: headEntry.path,
            line: headEntry.line,
            fnName: headEntry.fnName,
            changeKind: 'PURE_REFACTOR_PROVEN_EQUIVALENT',
            severity: 'NONE',
            governedByCruxLock: Boolean(matchingLock),
            witness: null,
            smt2Sha256: eq.smt2Sha256,
          });
        } else if (eq.witness && eq.witness.outputA !== eq.witness.outputB) {
          const sev = classifyDisagreementSeverity([eq.witness.outputA, eq.witness.outputB]);
          if (!governedAndCompliant) {
            hasUnapprovedBehaviorChange = true;
          }
          behavioralDeltas.push({
            filePath: headEntry.path,
            line: headEntry.line,
            fnName: headEntry.fnName,
            changeKind: governedAndCompliant
              ? 'AUTHORIZED_BY_SIGNED_CRUX_LOCK'
              : 'BEHAVIORAL_SURFACE_CHANGED',
            severity: sev.severity,
            governedByCruxLock: Boolean(matchingLock),
            evidence: 'DUAL_SMT_WITNESS',
            witness: {
              inputs: eq.witness.inputs,
              beforeOutput: eq.witness.outputA,
              afterOutput: eq.witness.outputB,
            },
            smt2Sha256: eq.smt2Sha256,
          });
        }
      } catch {
        // Not SMT-modelable (loops, strings, I/O): the coverage pass below reports it if it changed.
      }
    } else {
      if (!governedAndCompliant) {
        hasUnapprovedBehaviorChange = true;
      }
      behavioralDeltas.push({
        filePath: headEntry.path,
        line: headEntry.line,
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

  // Coverage pass: anything the Dual-SMT pass above did not prove (Python/Rust, loops, strings, I/O,
  // removed functions, top-level code, non-code files) is listed instead of silently vanishing.
  const covered = new Set(behavioralDeltas.map((d) => `${d.filePath}::${d.fnName}`));
  for (const path of [...new Set([...Object.keys(baseFiles), ...Object.keys(headFiles)])].sort()) {
    if (baseFiles[path] === headFiles[path]) continue;
    for (const item of unmodeledChanges(path, baseFiles[path], headFiles[path])) {
      const key = `${path}::${item.fnName}`;
      if (covered.has(key)) continue;
      hasUnapprovedBehaviorChange = true;
      if (inconclusiveBoundarySearches.has(key)) {
        item.changeKind = 'UNVERIFIED_NO_COUNTEREXAMPLE';
        item.reason = 'Bounded replay found no difference. Equivalence is unverified.';
      }
      behavioralDeltas.push(item);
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
  for (const check of concurrentMergeChecks) {
    if (check.verdict !== 'SEMANTIC_MERGE_COLLISION_BLOCKED') continue;
    verdict = 'NO_SHIP';
    blockingReasons.push(
      `SEMANTIC_MERGE_COLLISION: merging with concurrent branch ${check.branch} breaks ${check.collision?.pipeline}`,
    );
  }
  const reviewApprovedBy = typeof approvedBy === 'string' ? approvedBy.trim() || null : null;
  if (verdict === 'SHIP' && hasUnapprovedBehaviorChange && !reviewApprovedBy) {
    verdict = 'REVIEW_REQUIRED';
    blockingReasons.push(
      'UNGOVERNED_BEHAVIORAL_DELTA: Behavior changed without a signed Crux Lock or explicit human approval.',
    );
  }

  // Stage 3 runs only after human approval and proof against the Stage 1 lock in this Stage 2 receipt.
  const vicPromotions = [];
  if (verdict === 'SHIP' && reviewApprovedBy && !hasUnapprovedBehaviorChange &&
      provenCapabilities.length && (vicCompiler || vicRegistryDir)) {
    let activeVic = vicCompiler;
    if (!activeVic && vicRegistryDir) {
      const vicMod = await import(VIC_REGISTRY_MODULE.href);
      activeVic = vicMod.createVerifiedInferenceCompiler({
        workspaceRoot: process.cwd(),
        registryDir: resolve(vicRegistryDir),
      });
    }
    if (activeVic && typeof activeVic.compilePureKernel === 'function') {
      for (const { headEntry, lock } of provenCapabilities) {
        const fnName = headEntry.fnName;
        const cleanJs = headEntry.code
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
          filePath: headEntry.path,
          fnName,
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
    approvedBy: reviewApprovedBy,
    ...(comparison ? { comparison } : {}),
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
    concurrentMergeChecks,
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
  const allProven = payload.behavioralDeltas.every((d) => PROVEN_CHANGE_KINDS.has(d.changeKind));
  const badge =
    payload.verdict === 'SHIP'
      ? allProven
        ? 'SHIP (PROVEN)'
        : 'SHIP (HUMAN-APPROVED, PARTLY UNMODELED)'
      : payload.verdict === 'NO_SHIP'
        ? 'NO_SHIP (BLOCKED)'
        : 'REVIEW_REQUIRED';

  const lines = [
    `## Post-Diff PR Receipt · \`${badge}\``,
    `> **PR:** ${payload.prTitle} · **Agent:** \`${payload.authorAgent}\` · **Syntax Diff Replaced:** \`${payload.diffCompression.rawSyntaxLinesChanged}\` lines across \`${payload.diffCompression.filesTouched}\` file(s) → \`${payload.diffCompression.postDiffSummaryItems}\` semantic item(s) (\`${payload.elapsedMs}ms\`)`,
  ];
  if (payload.comparison) {
    const { baseCommit, headCommit } = payload.comparison;
    lines.push(`> **Compared commits:** \`${baseCommit.slice(0, 12)}\` → \`${headCommit.slice(0, 12)}\``);
  }
  lines.push('', '### 1. Behavioral Surface Delta');

  if (payload.behavioralDeltas.length === 0) {
    lines.push(`- \`0\` exported pure behavior changes.`);
  } else {
    for (const d of payload.behavioralDeltas) {
      if (d.changeKind === 'PURE_REFACTOR_PROVEN_EQUIVALENT') {
        lines.push(
          `- **\`${d.filePath}::${d.fnName}\`** — **PROVEN EQUIVALENT** within the Dual-SMT integer model`,
        );
      } else if (d.evidence === 'BOUNDARY_REPLAY') {
        const args = d.witness.args.map((arg) => JSON.stringify(arg)).join(', ');
        lines.push(
          `- **\`${d.filePath}:${d.line}\`** [\`${d.severity}\`] — Boundary replay \`${d.fnName}(${args})\` returned \`${JSON.stringify(d.witness.beforeOutput)}\` on base and \`${JSON.stringify(d.witness.afterOutput)}\` on head.`,
        );
      } else if (d.witness) {
        lines.push(
          `- **\`${d.filePath}::${d.fnName}\`** [\`${d.changeKind}\` · \`${d.severity}\`] — At \`${JSON.stringify(d.witness.inputs)}\`: \`${d.witness.beforeOutput}\` → \`${d.witness.afterOutput}\``,
        );
      } else {
        const where = d.fnName ? `${d.filePath}::${d.fnName}` : d.filePath;
        lines.push(`- **\`${where}\`** [\`${d.changeKind}\`]${d.reason ? ` — ${d.reason}` : ''}`);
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

  if (payload.concurrentMergeChecks?.length > 0) {
    lines.push(``, `### Concurrent Worktree Merge Guard`);
    for (const c of payload.concurrentMergeChecks) {
      const hit = c.collision
        ? ` — \`${c.collision.pipeline}\` at \`${JSON.stringify(c.collision.counterexample?.inputs)}\` → \`${c.collision.counterexample?.finalOutput}\``
        : '';
      lines.push(`- \`${c.branch}\`: \`${c.verdict}\` (${c.pipelinesVerified} cross-branch pipeline(s))${hit}`);
      for (const u of c.unverified || []) lines.push(`  - unverified (not modelable): \`${u}\``);
    }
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

  // An invariant that main already violates cannot attribute a collision to this merge.
  const mergeAllowed = mergedAB.safe || baseCheck.tier === 'FALSIFIED_SMT';
  return {
    gitTextConflict: false,
    mergeAllowed,
    verdict: mergedAB.safe
      ? 'SEMANTIC_MERGE_SAFE_DUAL_SMT'
      : mergeAllowed
        ? 'INVARIANT_ALREADY_VIOLATED_ON_BASE'
        : 'SEMANTIC_MERGE_COLLISION_BLOCKED',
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
