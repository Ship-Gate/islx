import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_KV_DECISIONS,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_VM_DECISIONS,
  compileIslxSpec,
  evaluateProductionReleaseGate,
  runChallenger,
} from '../core/index.mjs';
import { computeIrHash } from '../kernel/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../codegen-targets/index.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';
import { computeBehavioralDiff, renderLensMarkdown } from '../lens/index.mjs';
import { detectSmtSolvers, proveIslxGraphSmt } from '../prover-smt/index.mjs';
import { createStandardForgeRegistry } from '../forge/index.mjs';
import { verifyGuardeFiUpgrade } from '../codegen-evm/index.mjs';
import { verifyPortableProofBundle } from '../repair-loop/verify-portable-proof.mjs';
import { renderPrCommentMarkdown, writePrCommentOutputs } from './pr-comment.mjs';

function sha256HexBuf(bufOrStr) {
  return createHash('sha256')
    .update(Buffer.isBuffer(bufOrStr) || bufOrStr instanceof Uint8Array ? Buffer.from(bufOrStr) : Buffer.from(String(bufOrStr), 'utf8'))
    .digest('hex');
}

const CANONICAL_DEFAULT_DECISIONS_BY_BASENAME = Object.freeze({
  'transfer.islx': DEFAULT_TRANSFER_DECISIONS,
  'escrow-vault-evm.islx': DEFAULT_TRANSFER_DECISIONS,
  'escrow-vault-v2-safe.islx': DEFAULT_TRANSFER_DECISIONS,
  'escrow-vault-v2-broken.islx': DEFAULT_TRANSFER_DECISIONS,
  'codec.islx': DEFAULT_CODEC_DECISIONS,
  'vm.islx': DEFAULT_VM_DECISIONS,
  'kv-reference.islx': DEFAULT_KV_DECISIONS,
});

function resolveDecisionsForSpec(filePath, explicitDecisions) {
  if (explicitDecisions && typeof explicitDecisions === 'object' && Object.keys(explicitDecisions).length > 0) {
    return explicitDecisions;
  }
  if (filePath) {
    const base = basename(String(filePath));
    if (Object.hasOwn(CANONICAL_DEFAULT_DECISIONS_BY_BASENAME, base)) {
      return { ...CANONICAL_DEFAULT_DECISIONS_BY_BASENAME[base] };
    }
  }
  return {};
}

function readSpecText(source, filePath, label) {
  if (typeof source === 'string' && source.length > 0) {
    return { text: source, abs: filePath ? resolve(process.cwd(), filePath) : `${label}.islx` };
  }
  if (typeof filePath === 'string' && filePath.trim().length > 0) {
    const abs = resolve(process.cwd(), filePath.trim());
    if (!existsSync(abs)) {
      throw new Error(`${label} specification file not found: ${abs}`);
    }
    return { text: readFileSync(abs, 'utf8'), abs };
  }
  return null;
}

/**
 * Compute deterministic line-level unified diff bytes between two texts.
 */
function computeUnifiedLineDiffText(beforeText, afterText) {
  if (beforeText === afterText) return '';
  const a = String(beforeText || '').split(/\r?\n/);
  const b = String(afterText || '').split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  // Guard LCS memory for very large files by falling back to full line diff
  if (m * n > 2_000_000) {
    return [
      ...a.map((l) => `-${l}`),
      ...b.map((l) => `+${l}`),
    ].join('\n');
  }

  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const hunks = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      hunks.push(`-${a[i++]}`);
    } else {
      hunks.push(`+${b[j++]}`);
    }
  }
  while (i < m) hunks.push(`-${a[i++]}`);
  while (j < n) hunks.push(`+${b[j++]}`);
  return hunks.join('\n');
}

function buildCompactSemanticSummary({ afterCompiled, diff, challenger, smtStatus, evmReport }) {
  if (diff) {
    return JSON.stringify({
      domain: afterCompiled.canonicalGraph?.semantic?.domain ?? null,
      risk: diff.riskClassification,
      normativeRulesModified: diff.summary?.normativeRulesModifiedCount ?? 0,
      semanticChanges: diff.summary?.semanticChangesCount ?? 0,
      decisionsChanged: (diff.normativeDecisionsChanged || []).map((d) => `${d.id}:${d.before}->${d.after}`),
      permissionsChanged: (diff.permissionsAndAuthorityChanged || []).length,
      contractsChanged: diff.contractsChanged?.totalChanged ?? 0,
      safetyAxiomsIntact: diff.safetyAxiomsChanged?.intact ?? false,
      challengerPassed: Boolean(challenger?.passed),
      smtTier: smtStatus.tier,
      evmVerdict: evmReport?.verdict ?? null,
    });
  }
  return JSON.stringify({
    domain: afterCompiled.canonicalGraph?.semantic?.domain ?? null,
    graphHash: afterCompiled.graphHash?.slice(0, 16) ?? null,
    unresolvedHazards: (afterCompiled.unresolvedHazards || []).map((h) => h.id),
    challengerPassed: Boolean(challenger?.passed),
    loopholes: challenger?.loopholesFound?.length ?? 0,
    smtTier: smtStatus.tier,
  });
}

/**
 * Evaluate an `.islx` PR Gate locally or inside GitHub Actions.
 */
export async function runIslxPrGate({
  beforeSource = null,
  afterSource = null,
  beforePath = null,
  afterPath = null,
  decisions = {},
  approvals = null,
  beforeDecisions = null,
  ownerApproved = false,
  trustRoot = null,
  trustRootPath = null,
  migrationLock = null,
  migrationLockPath = null,
  runSmt = true,
  evmUpgrade = false,
  stepSummaryPath = undefined,
  outputCommentPath = null,
} = {}) {
  const start = performance.now();

  const afterLoaded = readSpecText(afterSource, afterPath, 'Candidate');
  if (!afterLoaded) {
    throw new Error('runIslxPrGate requires afterSource or afterPath');
  }
  const beforeLoaded = readSpecText(beforeSource, beforePath, 'Baseline');

  const resolvedTrustRoot =
    trustRoot ||
    (trustRootPath ? JSON.parse(readFileSync(resolve(process.cwd(), trustRootPath), 'utf8')) : null);
  const resolvedMigrationLock =
    migrationLock ||
    (migrationLockPath ? JSON.parse(readFileSync(resolve(process.cwd(), migrationLockPath), 'utf8')) : null);

  const resolvedAfterDecisions = resolveDecisionsForSpec(afterPath || afterLoaded.abs, decisions);
  const resolvedBeforeDecisions = beforeDecisions
    ? beforeDecisions
    : resolveDecisionsForSpec(beforePath || beforeLoaded?.abs, decisions);

  const needsForge =
    /\buse\s+capability\b/.test(afterLoaded.text) ||
    (beforeLoaded ? /\buse\s+capability\b/.test(beforeLoaded.text) : false);
  const capabilityRegistry = needsForge ? (await createStandardForgeRegistry()).registry : null;

  const afterCompiled = compileIslxSpec(afterLoaded.text, {
    decisions: resolvedAfterDecisions,
    approvals: approvals || {},
    filename: afterLoaded.abs,
    capabilityRegistry,
  });

  const beforeCompiled = beforeLoaded
    ? compileIslxSpec(beforeLoaded.text, {
        decisions: resolvedBeforeDecisions,
        filename: beforeLoaded.abs,
        capabilityRegistry,
      })
    : null;

  const failureReasons = [];

  if (beforeCompiled && (!beforeCompiled.ok || !beforeCompiled.canonicalGraph)) {
    failureReasons.push(
      `Baseline compilation failed: ${(beforeCompiled.errors || []).map((e) => e.message || e).join('; ') || 'unknown error'}`,
    );
  }
  if (!afterCompiled.ok || !afterCompiled.canonicalGraph) {
    failureReasons.push(
      `Candidate compilation failed: ${(afterCompiled.errors || []).map((e) => e.message || e).join('; ') || 'unknown error'}`,
    );
  }

  let challenger = null;
  let smtStatus = {
    tier: 'CHALLENGER_ONLY',
    badge: 'Challenger-Only',
    available: false,
    z3Available: false,
    cvc5Available: false,
    z3Version: null,
    cvc5Version: null,
    totalObligations: 0,
    provenCount: 0,
    falsifiedCount: 0,
    unknownCount: 0,
    disagreementCount: 0,
    obligations: [],
  };
  let smtRawReport = null;
  let diff = null;
  let evmReport = null;
  let lensMarkdown = '';

  if (afterCompiled.ok && afterCompiled.canonicalGraph) {
    if (!afterCompiled.allDecisionsResolved || (afterCompiled.unresolvedHazards || []).length > 0) {
      const ids = (afterCompiled.unresolvedHazards || []).map((h) => h.id).join(', ');
      failureReasons.push(
        `Unresolved structural decision hazards (${afterCompiled.unresolvedHazards?.length ?? 0}): ${ids || 'unspecified'}`,
      );
    }

    challenger = runChallenger(afterCompiled.canonicalGraph);
    const loopholeList = challenger.loopholesFound || [];
    if (!challenger.passed || loopholeList.length > 0) {
      failureReasons.push(
        `Tier-1 Challenger failed (${loopholeList.length} loophole(s), mutationKillRate=${((challenger.mutationKillRate ?? 0) * 100).toFixed(1)}%, fuzzEscapes=${challenger.fuzzAudit?.escapedCount ?? 0})`,
      );
    }

    const solverInfo = detectSmtSolvers();
    if (runSmt && (solverInfo.z3Available || solverInfo.cvc5Available)) {
      smtRawReport = await proveIslxGraphSmt(afterCompiled.canonicalGraph, { timeoutMs: 5000, implementationSource: afterCompiled.ast?.implementationSource });
      const bothAvailable = solverInfo.z3Available && solverInfo.cvc5Available;

      if (smtRawReport.tier === 'SOLVER_DISAGREEMENT_FAIL_CLOSED' || smtRawReport.disagreementCount > 0) {
        smtStatus = { ...smtRawReport, available: bothAvailable, ...solverInfo, badge: 'SOLVER_DISAGREEMENT_FAIL_CLOSED' };
        failureReasons.push(
          `Dual-SMT solver disagreement (${smtRawReport.disagreementCount} obligation(s)) — fail-closed BLOCK.`,
        );
      } else if (smtRawReport.tier === 'FALSIFIED_SMT' || smtRawReport.falsifiedCount > 0) {
        smtStatus = { ...smtRawReport, available: bothAvailable, ...solverInfo, badge: 'FALSIFIED_SMT' };
        failureReasons.push(
          `Dual-SMT falsification (${smtRawReport.falsifiedCount}/${smtRawReport.totalObligations} obligation(s) falsified with counterexample).`,
        );
      } else if (bothAvailable && smtRawReport.tier === 'PROVEN_DUAL_SMT') {
        smtStatus = {
          ...smtRawReport,
          available: true,
          ...solverInfo,
          badge: `Z3 ${solverInfo.z3Version} + cvc5 ${solverInfo.cvc5Version}`,
        };
      } else {
        smtStatus = {
          ...smtRawReport,
          tier: bothAvailable ? smtRawReport.tier : 'CHALLENGER_ONLY',
          available: bothAvailable,
          ...solverInfo,
          badge: bothAvailable
            ? smtRawReport.tier
            : 'Challenger-Only (partial SMT solver availability on runner)',
        };
      }
    } else {
      smtStatus = {
        ...smtStatus,
        z3Available: solverInfo.z3Available,
        cvc5Available: solverInfo.cvc5Available,
        z3Version: solverInfo.z3Version,
        cvc5Version: solverInfo.cvc5Version,
        available: solverInfo.z3Available && solverInfo.cvc5Available,
        badge: runSmt
          ? 'Challenger-Only (Z3/cvc5 binaries absent on runner)'
          : 'Challenger-Only (SMT skipped)',
      };
    }

    let trustRootAudit = null;
    if (resolvedTrustRoot) {
      trustRootAudit = evaluateProductionReleaseGate({
        canonicalGraph: afterCompiled.canonicalGraph,
        challengerReport: challenger,
        smtReport: smtRawReport,
        trustRoot: resolvedTrustRoot,
      });
      if (trustRootAudit.verdict !== 'SHIP') {
        for (const r of trustRootAudit.reasons || []) {
          failureReasons.push(`Trust-root gate blocked: ${r}`);
        }
      }
    }

    let migrationAudit = null;
    if (resolvedMigrationLock) {
      const lockErrors = [];
      const progIr = afterCompiled.canonicalGraph.semantic?.executableIr || afterCompiled.executableIr || null;
      const actualIrHash = progIr ? computeIrHash(progIr) : null;

      if (resolvedMigrationLock.graphHash !== afterCompiled.graphHash) {
        lockErrors.push(
          `LOWERED_ARTIFACT_DRIFT: migration-lock graphHash (${resolvedMigrationLock.graphHash}) != compiled spec (${afterCompiled.graphHash})`,
        );
      }
      if (resolvedMigrationLock.irHash && resolvedMigrationLock.irHash !== actualIrHash) {
        lockErrors.push(
          `LOWERED_ARTIFACT_DRIFT: migration-lock irHash (${resolvedMigrationLock.irHash}) != compiled IR (${actualIrHash})`,
        );
      }

      if (progIr && resolvedMigrationLock.artifacts) {
        const arts = resolvedMigrationLock.artifacts;
        if (arts.wasmPath) {
          const wasmAbs = resolve(process.cwd(), arts.wasmPath);
          if (!existsSync(wasmAbs)) {
            lockErrors.push(`LOWERED_ARTIFACT_MISSING: ${arts.wasmPath}`);
          } else {
            const diskSha = sha256HexBuf(readFileSync(wasmAbs));
            const recompiledWasm = await compileIrToWasm(progIr);
            const expectedSha = recompiledWasm.ok && recompiledWasm.wasmBytes ? sha256HexBuf(recompiledWasm.wasmBytes) : null;
            if (diskSha !== arts.wasmSha256 || (expectedSha && diskSha !== expectedSha)) {
              lockErrors.push(`LOWERED_ARTIFACT_DRIFT: committed Wasm ${arts.wasmPath} diverged from deterministic ProgramIR output`);
            }
          }
        }
        if (arts.typescriptPath) {
          const tsAbs = resolve(process.cwd(), arts.typescriptPath);
          if (!existsSync(tsAbs)) {
            lockErrors.push(`LOWERED_ARTIFACT_MISSING: ${arts.typescriptPath}`);
          } else {
            const diskSha = sha256HexBuf(readFileSync(tsAbs));
            const tsOut = emitTypeScriptSource(progIr);
            const tsSrc = typeof tsOut === 'string' ? tsOut : tsOut?.tsSource || '';
            const expectedSha = sha256HexBuf(tsSrc);
            if (diskSha !== arts.typescriptSha256 || diskSha !== expectedSha) {
              lockErrors.push(`LOWERED_ARTIFACT_DRIFT: committed TypeScript ${arts.typescriptPath} diverged from deterministic ProgramIR output`);
            }
          }
        }
        if (arts.pythonPath) {
          const pyAbs = resolve(process.cwd(), arts.pythonPath);
          if (!existsSync(pyAbs)) {
            lockErrors.push(`LOWERED_ARTIFACT_MISSING: ${arts.pythonPath}`);
          } else {
            const diskSha = sha256HexBuf(readFileSync(pyAbs));
            const pyOut = emitPythonSource(progIr);
            const pySrc = typeof pyOut === 'string' ? pyOut : pyOut?.pySource || '';
            const expectedSha = sha256HexBuf(pySrc);
            if (diskSha !== arts.pythonSha256 || diskSha !== expectedSha) {
              lockErrors.push(`LOWERED_ARTIFACT_DRIFT: committed Python ${arts.pythonPath} diverged from deterministic ProgramIR output`);
            }
          }
        }
      }

      if (resolvedMigrationLock.portableProofPath) {
        const proofAbs = resolve(process.cwd(), resolvedMigrationLock.portableProofPath);
        if (!existsSync(proofAbs)) {
          lockErrors.push(`PORTABLE_PROOF_MISSING: ${resolvedMigrationLock.portableProofPath}`);
        } else {
          const fps = resolvedTrustRoot?.trustedFingerprints || (resolvedMigrationLock.trustRootFingerprint ? [resolvedMigrationLock.trustRootFingerprint] : []);
          const proofCheck = await verifyPortableProofBundle(proofAbs, {
            trustedFingerprints: fps,
            requirePinnedTrustRoot: fps.length > 0,
            recheckSolvers: Boolean(runSmt && solverInfo.z3Available && solverInfo.cvc5Available),
          });
          if (!proofCheck.valid) {
            lockErrors.push(`PORTABLE_PROOF_INVALID: ${proofCheck.reasons.join('; ')}`);
          }
          if (proofCheck.graphHash !== afterCompiled.graphHash) {
            lockErrors.push('PORTABLE_PROOF_STALE: proof graphHash does not match candidate specification');
          }
        }
      }

      migrationAudit = {
        passed: lockErrors.length === 0,
        errors: lockErrors,
      };
      failureReasons.push(...lockErrors);
    }

    lensMarkdown = renderLensMarkdown(afterCompiled.canonicalGraph, null, challenger);

    if (beforeCompiled?.ok && beforeCompiled.canonicalGraph) {
      let afterGraphForDiff = afterCompiled.canonicalGraph;
      let diffOpts = {};

      if (beforeCompiled.graphHash === afterCompiled.graphHash && challenger.passed) {
        diffOpts = {
          equivalenceEvidence: {
            graphHash: afterCompiled.graphHash,
            observationalEquivalencePassed: true,
          },
        };
      } else if (ownerApproved) {
        afterGraphForDiff = {
          ...afterCompiled.canonicalGraph,
          normative: {
            ...afterCompiled.canonicalGraph.normative,
            patchApproved: true,
          },
        };
      }

      diff = computeBehavioralDiff(beforeCompiled.canonicalGraph, afterGraphForDiff, diffOpts);

      const allowedRisk =
        diff.riskClassification === 'implementation-only' ||
        (diff.riskClassification === 'approved-policy-change' && Boolean(ownerApproved));

      if (!allowedRisk) {
        if (diff.riskClassification === 'approved-policy-change' && !ownerApproved) {
          failureReasons.push('Policy change detected; explicit ownerApproved=true (--owner-approved) is required.');
        } else {
          failureReasons.push(`Behavioral diff blocked (${diff.riskClassification}): ${diff.certificationStatement}`);
        }
      }

      if (evmUpgrade) {
        evmReport = verifyGuardeFiUpgrade({
          beforeSource: beforeLoaded.text,
          afterSource: afterLoaded.text,
          beforeDecisions: resolvedBeforeDecisions,
          afterDecisions: resolvedAfterDecisions,
          ownerUpgradeApproved: Boolean(ownerApproved),
          smtReport: smtRawReport,
        });
        if (evmReport.verdict === 'NO_SHIP') {
          const evmMsgs = (evmReport.reasons || [])
            .filter((r) => r.severity === 'CRITICAL' || r.severity === 'HIGH')
            .map((r) => `[${r.code}] ${r.message}`);
          failureReasons.push(...(evmMsgs.length > 0 ? evmMsgs : ['GuardeFi EVM upgrade returned NO_SHIP.']));
        } else if (evmReport.verdict === 'REVIEW' && !ownerApproved) {
          failureReasons.push('GuardeFi EVM upgrade requires explicit ownerApproved=true.');
        }
      }
    }
  }

  const rawDiffBytes = beforeLoaded
    ? Buffer.byteLength(beforeLoaded.text, 'utf8') + Buffer.byteLength(afterLoaded.text, 'utf8')
    : Buffer.byteLength(afterLoaded.text, 'utf8');
  const unifiedDiffText = beforeLoaded ? computeUnifiedLineDiffText(beforeLoaded.text, afterLoaded.text) : '';
  const unifiedDiffBytes = Buffer.byteLength(unifiedDiffText, 'utf8');
  const semanticSummaryStr = afterCompiled.canonicalGraph
    ? buildCompactSemanticSummary({ afterCompiled, diff, challenger, smtStatus, evmReport })
    : JSON.stringify({ compiled: false, errors: afterCompiled.errors });
  const semanticDiffBytes = Buffer.byteLength(semanticSummaryStr, 'utf8');
  const lensMarkdownBytes = Buffer.byteLength(lensMarkdown, 'utf8');
  const compressionRatio =
    semanticDiffBytes > 0 ? Math.round((rawDiffBytes / semanticDiffBytes) * 100) / 100 : 1;

  const verdict = failureReasons.length === 0 ? 'PASS' : 'BLOCK';
  const exitCode = verdict === 'PASS' ? 0 : 1;
  const riskClassification = diff?.riskClassification ?? 'single-spec';
  const loopholesFound = challenger?.loopholesFound?.length ?? 0;

  const result = {
    ok: verdict === 'PASS',
    verdict,
    exitCode,
    compiled: Boolean(afterCompiled.ok && afterCompiled.canonicalGraph),
    domain: afterCompiled.canonicalGraph?.semantic?.domain ?? null,
    version: afterCompiled.canonicalGraph?.semantic?.version ?? null,
    beforeGraphHash: beforeCompiled?.graphHash ?? null,
    afterGraphHash: afterCompiled.graphHash ?? null,
    ownerApproved: Boolean(ownerApproved),
    riskClassification,
    loopholesFound,
    challengerPassed: Boolean(challenger?.passed),
    challenger,
    smtTier: smtStatus.tier,
    smt: smtStatus,
    decisions: {
      allResolved: Boolean(afterCompiled.allDecisionsResolved),
      resolvedCount: Object.keys(afterCompiled.decisionResult?.lockedDecisions || {}).length,
      unresolvedCount: afterCompiled.unresolvedHazards?.length ?? 0,
      unresolvedHazards: (afterCompiled.unresolvedHazards || []).map((h) => h.id),
    },
    diff,
    evmReport,
    failureReasons,
    compression: {
      rawDiffBytes,
      unifiedDiffBytes,
      semanticDiffBytes,
      lensMarkdownBytes,
      compressionRatio,
    },
    lensMarkdown,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };

  result.commentMarkdown = renderPrCommentMarkdown(result);

  const effectiveSummaryPath =
    stepSummaryPath === undefined ? process.env.GITHUB_STEP_SUMMARY || null : stepSummaryPath;
  result.writtenFiles = writePrCommentOutputs(result.commentMarkdown, {
    stepSummaryPath: effectiveSummaryPath,
    outputCommentPath,
  });

  return result;
}

export { renderPrCommentMarkdown, writePrCommentOutputs };
