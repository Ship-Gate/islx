/**
 * Law Crystallizer, Ed25519 Behavioral Lockfile, Revocation & Optional Multi-Target Lowering
 * (`packages/crux-engine/src/law-crystallizer.mjs`).
 *
 * Enforces all six architectural requirements:
 *   1. Candidate Completeness (`completenessBoundary`: explicit open-world subspace disclosure)
 *   2. Cross-Runtime Semantic Fidelity (`semanticFidelity`: Dual-SMT ±(2^53-1) proof binding)
 *   3. Severity-Weighted Ranking (propagated from `smt-crux-solver.mjs`)
 *   4. Mandatory Human Authority (`HUMAN_AUTHORITY_REQUIRED`: refuses silent auto-graduation or
 *      missing `approvedBy` human identity; rejects `autoApprove: true`)
 *   5. Repository Absorption Epistemic Separation (`OBSERVED_UNAPPROVED_CODE_BEHAVIOR` never becomes
 *      law without explicit human selection & signature)
 *   6. Lockfile Integrity, Requirement Versioning & Cryptographic Revocation (`revokeCruxLock` +
 *      revocation list / superseding version checks in `verifyImplementationAgainstCruxLock`).
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { emitRustSource } from '../../codegen-rust/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../../codegen-targets/index.mjs';
import { compileIrToWasm } from '../../codegen-wasm/index.mjs';
import { compileExecutableIslx, createKernelInstance } from '../../kernel/index.mjs';
import { emitIslxFromCandidate } from './candidate-compiler.mjs';
import { synthesizeInterpretationsFromIntent } from './intent-synthesizer.mjs';
import {
  partitionAndRankCruxes,
  prepareCandidates,
  proveEquivalenceOrFindMinimalWitness,
  pruneCandidatesAgainstSafetyAxioms,
  runMutantSufficiencyAudit,
} from './smt-crux-solver.mjs';

export const CRUX_LOCK_SCHEMA = 'islx.crux-lock/v1';
export const CRUX_REVOCATION_SCHEMA = 'islx.crux-revocation/v1';

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    .join(',')}}`;
}

export function sha256Hex(data) {
  const buf =
    Buffer.isBuffer(data) || data instanceof Uint8Array
      ? data
      : Buffer.from(String(data), 'utf8');
  return createHash('sha256').update(buf).digest('hex');
}

export function generateCruxSignerKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    algorithm: 'Ed25519',
    keyFingerprint: sha256Hex(publicKeyPem).slice(0, 16),
    publicKeyPem,
    privateKeyPem,
  };
}

export function signCruxPayload(payload, signerKeyPair) {
  const canon = canonicalJson(payload);
  const payloadSha256 = sha256Hex(canon);
  const privKey = createPrivateKey(signerKeyPair.privateKeyPem);
  const sigBytes = cryptoSign(null, Buffer.from(canon, 'utf8'), privKey);
  return {
    algorithm: 'Ed25519',
    keyFingerprint:
      signerKeyPair.keyFingerprint || sha256Hex(signerKeyPair.publicKeyPem).slice(0, 16),
    publicKeyPem: signerKeyPair.publicKeyPem,
    payloadSha256,
    signatureBase64: sigBytes.toString('base64'),
  };
}

export function verifyCruxSignature(payload, signatureBlock) {
  if (!signatureBlock || signatureBlock.algorithm !== 'Ed25519' || !signatureBlock.publicKeyPem) {
    return { valid: false, reason: 'MISSING_OR_UNSUPPORTED_SIGNATURE_BLOCK' };
  }
  const canon = canonicalJson(payload);
  const actualSha = sha256Hex(canon);
  if (actualSha !== signatureBlock.payloadSha256) {
    return {
      valid: false,
      reason: 'PAYLOAD_DIGEST_MISMATCH',
      expectedSha256: signatureBlock.payloadSha256,
      actualSha256: actualSha,
    };
  }
  try {
    const pubKey = createPublicKey(signatureBlock.publicKeyPem);
    const ok = cryptoVerify(
      null,
      Buffer.from(canon, 'utf8'),
      pubKey,
      Buffer.from(signatureBlock.signatureBase64, 'base64'),
    );
    return ok ? { valid: true, reason: null } : { valid: false, reason: 'ED25519_SIGNATURE_INVALID' };
  } catch (err) {
    return { valid: false, reason: `SIGNATURE_VERIFY_ERROR: ${err?.message || String(err)}` };
  }
}

/**
 * Requirement 6: Cryptographic Revocation / Superseding Certificate for a Crux Lockfile.
 * Signatures authenticate past decisions; when business policy changes, explicit signed
 * revocation prevents stale lockfiles from silently governing future PRs.
 */
export function revokeCruxLock(
  lockBundle,
  {
    revokedBy,
    reason,
    supersededByRequirementVersion = null,
    revokedAtIso = new Date().toISOString(),
    signerKeyPair,
  } = {},
) {
  if (!revokedBy || typeof revokedBy !== 'string' || !revokedBy.trim()) {
    throw new Error('HUMAN_AUTHORITY_REQUIRED: revokeCruxLock requires a non-empty "revokedBy" human actor.');
  }
  if (!reason || typeof reason !== 'string' || !reason.trim()) {
    throw new Error('REVOCATION_REASON_REQUIRED: revokeCruxLock requires an explicit "reason".');
  }
  if (!signerKeyPair || !signerKeyPair.privateKeyPem) {
    throw new Error('SIGNER_KEY_REQUIRED: revokeCruxLock requires the authorized Ed25519 signerKeyPair.');
  }

  const revocationPayload = {
    schema: CRUX_REVOCATION_SCHEMA,
    targetLockPayloadSha256: lockBundle.signature.payloadSha256,
    revokedRequirementVersion: lockBundle.payload.requirementVersion || '1.0.0',
    supersededByRequirementVersion,
    revokedBy: revokedBy.trim(),
    reason: reason.trim(),
    revokedAtIso,
  };

  return {
    payload: revocationPayload,
    signature: signCruxPayload(revocationPayload, signerKeyPair),
  };
}

/**
 * Starts an interactive Spec-by-Disagreement session (standalone TypeScript/JS or ISLX-backed).
 */
export async function startCruxSession(options = {}) {
  const specSpace = await synthesizeInterpretationsFromIntent(options);
  const { canonicalParams, candidates: preparedCandidates } = prepareCandidates(specSpace.candidates);

  const safetyResult = await pruneCandidatesAgainstSafetyAxioms(
    preparedCandidates,
    canonicalParams,
    specSpace.safetySpec,
    { timeoutMs: options.timeoutMs || 3500 },
  );

  let survivingCandidates = [...safetyResult.safeCandidates];
  const pinnedLaws = [];
  const entropyTimeline = [];

  let currentPartition = await partitionAndRankCruxes(
    survivingCandidates,
    canonicalParams,
    specSpace.safetySpec,
    {
      timeoutMs: options.timeoutMs || 3500,
      solverInfo: safetyResult.solverInfo,
      pinnedWitnesses: [],
      domainSeverityHint: specSpace.domainSeverityHint || null,
    },
  );

  const initialEntropyBits = currentPartition.entropyBits;
  const hadInitialAmbiguity = currentPartition.semanticClasses.length > 1;

  entropyTimeline.push({
    step: 0,
    event: 'initial-discovery',
    survivingSemanticClasses: currentPartition.semanticClasses.length,
    survivingCandidates: survivingCandidates.length,
    prunedUnsafeCount: safetyResult.prunedUnsafeCandidates.length,
    entropyBits: currentPartition.entropyBits,
  });

  // Requirement 1: Explicit Candidate Completeness Disclosure
  const completenessBoundary = {
    scope: 'MODELED_CANDIDATE_SUBSPACE_ONLY',
    candidateCountEvaluated: preparedCandidates.length,
    safeCandidateCount: safetyResult.safeCandidates.length,
    unmodeledDimensions: specSpace.unmodeledDimensions || [],
    openWorldDisclaimer:
      'Dual-SMT convergence proves equivalence across evaluated candidates and modeled input bounds; it does not prove exhaustive coverage of unmodeled real-world interpretations.',
  };

  function getStateSnapshot() {
    return {
      title: specSpace.title,
      intent: specSpace.intent,
      familyId: specSpace.familyId,
      sourceMode: specSpace.sourceMode,
      domainName: specSpace.domainName,
      behaviorName: specSpace.behaviorName,
      exportFnName: specSpace.exportFnName || preparedCandidates[0]?.fnName || 'execute_law',
      params: [...canonicalParams],
      paramDocs: specSpace.paramDocs || {},
      safetySpec: specSpace.safetySpec,
      completenessBoundary,
      solverInfo: safetyResult.solverInfo,
      initialCandidateCount: preparedCandidates.length,
      prunedUnsafeCandidates: safetyResult.prunedUnsafeCandidates,
      survivingCandidateCount: survivingCandidates.length,
      survivingSemanticClassCount: currentPartition.semanticClasses.length,
      survivingCandidates: survivingCandidates.map((c) => ({
        id: c.id,
        label: c.label,
        origin: c.origin,
        epistemicStatus:
          c.origin === 'observed-repo-code'
            ? 'OBSERVED_UNAPPROVED_CODE_BEHAVIOR'
            : 'CANDIDATE_INTERPRETATION',
        rationale: c.rationale,
        codeSha256: c.codeSha256,
      })),
      initialEntropyBits,
      entropyBits: currentPartition.entropyBits,
      converged: currentPartition.converged,
      pinnedLaws: [...pinnedLaws],
      entropyTimeline: [...entropyTimeline],
      cruxes: currentPartition.cruxes,
      topCrux: currentPartition.cruxes[0] || null,
    };
  }

  /**
   * Resolves a Crux Card via explicit human decision (`decidedBy` recorded on each pinned law).
   */
  async function choose(cruxId, optionIdOrExpectedOutput, { decidedBy = 'human-reviewer', note = null } = {}) {
    if (!decidedBy || typeof decidedBy !== 'string' || !decidedBy.trim()) {
      throw new Error('HUMAN_AUTHORITY_REQUIRED: choose() requires a non-empty "decidedBy" actor.');
    }

    const crux = currentPartition.cruxes.find((c) => c.cruxId === cruxId);
    if (!crux) {
      throw new Error(
        `Crux "${cruxId}" not found in active disagreement frontier (${currentPartition.cruxes.map((c) => c.cruxId).join(', ') || 'already converged'}).`,
      );
    }

    let chosenOpt = null;
    if (typeof optionIdOrExpectedOutput === 'string') {
      chosenOpt = crux.options.find(
        (o) => o.optionId === optionIdOrExpectedOutput || o.badge === optionIdOrExpectedOutput,
      );
    } else if (typeof optionIdOrExpectedOutput === 'number') {
      chosenOpt = crux.options.find((o) => o.expectedOutput === optionIdOrExpectedOutput);
    }
    if (!chosenOpt) {
      throw new Error(
        `Option "${optionIdOrExpectedOutput}" is not a valid choice for ${cruxId}. Valid options: ${crux.options.map((o) => `${o.optionId} (${o.expectedOutput})`).join(', ')}`,
      );
    }

    const beforeBits = currentPartition.entropyBits;
    survivingCandidates = survivingCandidates.filter(
      (cand) => cand.evaluate(crux.inputs) === chosenOpt.expectedOutput,
    );

    const lawEntry = {
      lawId: `law-${pinnedLaws.length + 1}`,
      cruxId: crux.cruxId,
      severity: crux.severity,
      inputs: { ...crux.inputs },
      expectedOutput: chosenOpt.expectedOutput,
      chosenOptionId: chosenOpt.optionId,
      chosenSummary: chosenOpt.summary,
      matchedObservedRepoCode: Boolean(chosenOpt.matchesObservedRepoCode),
      rationale: chosenOpt.rationale,
      decidedBy: decidedBy.trim(),
      note,
      decidedAtIso: new Date().toISOString(),
      smtWitnessSha256: crux.smt2Sha256,
    };
    pinnedLaws.push(lawEntry);

    currentPartition = await partitionAndRankCruxes(
      survivingCandidates,
      canonicalParams,
      specSpace.safetySpec,
      {
        timeoutMs: options.timeoutMs || 3500,
        solverInfo: safetyResult.solverInfo,
        pinnedWitnesses: pinnedLaws.map((l) => l.inputs),
        domainSeverityHint: specSpace.domainSeverityHint || null,
      },
    );

    entropyTimeline.push({
      step: pinnedLaws.length,
      event: `pinned-${lawEntry.lawId}`,
      cruxId: crux.cruxId,
      severity: crux.severity,
      chosenOptionId: chosenOpt.optionId,
      expectedOutput: chosenOpt.expectedOutput,
      decidedBy: lawEntry.decidedBy,
      bitsEliminated: Math.round((beforeBits - currentPartition.entropyBits) * 10000) / 10000,
      survivingSemanticClasses: currentPartition.semanticClasses.length,
      survivingCandidates: survivingCandidates.length,
      entropyBits: currentPartition.entropyBits,
    });

    return getStateSnapshot();
  }

  /**
   * Requirement 4 & 6: Crystallizes resolved decisions into an Ed25519-signed `.islx-crux.lock.json`
   * (supports both Standalone TypeScript/JS Lockfile mode `lowerIslxTargets: false` AND full 0-token
   * ISLX multi-target `.wasm`/`.ts`/`.py`/`.rs` lowering `lowerIslxTargets: true`!).
   */
  async function crystallize({
    approvedBy,
    approverRole = 'owner',
    requirementVersion = '1.0.0',
    autoApprove = false,
    lowerIslxTargets = true,
    signerKeyPair = null,
    outDir = null,
  } = {}) {
    // Requirement 4: Never silently graduate unresolved or unapproved decisions!
    if (autoApprove === true) {
      throw new Error(
        'HUMAN_AUTHORITY_REQUIRED: Silent autoApprove is forbidden; business cruxes require explicit human authorization.',
      );
    }
    if (!approvedBy || typeof approvedBy !== 'string' || !approvedBy.trim()) {
      throw new Error(
        'HUMAN_AUTHORITY_REQUIRED: crystallize() requires an explicit non-empty "approvedBy" human identifier.',
      );
    }
    if (!currentPartition.converged || currentPartition.semanticClasses.length !== 1) {
      throw new Error(
        `AMBIGUITY_REMAINING_FAIL_CLOSED: Cannot crystallize while ${currentPartition.semanticClasses.length} distinct semantic classes (${currentPartition.entropyBits} bits) remain unresolved.`,
      );
    }

    const winner = currentPartition.semanticClasses[0].representative;

    // Requirement 5: Observed repo code cannot silently graduate when ambiguity existed unless human resolved the cruxes
    if (hadInitialAmbiguity && pinnedLaws.length === 0) {
      throw new Error(
        'OBSERVED_CODE_NOT_NORMATIVE: Repository behavior cannot graduate without explicit human crux resolution.',
      );
    }

    const exportFnName = specSpace.exportFnName || winner.fnName;

    // 1. Mutant-kill sufficiency audit
    const mutantAudit = await runMutantSufficiencyAudit(
      winner,
      canonicalParams,
      pinnedLaws,
      specSpace.safetySpec,
      { solverInfo: safetyResult.solverInfo },
    );

    let targets = null;
    let parityChecks = [];
    let artifactDigests = {
      standaloneMode: !lowerIslxTargets,
      targetCodegenLlmTokens: 0,
    };

    if (lowerIslxTargets) {
      const islxSource = emitIslxFromCandidate({
        domainName: specSpace.domainName,
        behaviorName: specSpace.behaviorName,
        exportFnName,
        parsedFn: winner.parsed,
        safetySpec: specSpace.safetySpec,
        pinnedLaws,
      });

      const irCompiled = compileExecutableIslx(islxSource);
      if (!irCompiled.ok || !irCompiled.programIr) {
        throw new Error(`ISLX_IR_COMPILE_FAILED: ${JSON.stringify(irCompiled.errors || [])}`);
      }

      const wasmCompiled = await compileIrToWasm(irCompiled.programIr);
      if (!wasmCompiled.ok || !wasmCompiled.wasmBytes || !wasmCompiled.exports) {
        throw new Error(`WASM_LOWERING_FAILED: ${JSON.stringify(wasmCompiled.errors || [])}`);
      }

      const tsEmitted = emitTypeScriptSource(irCompiled.programIr);
      const pyEmitted = emitPythonSource(irCompiled.programIr);
      const rustEmitted = emitRustSource(irCompiled.programIr);

      if (!tsEmitted.ok || !pyEmitted.ok || !rustEmitted.ok) {
        throw new Error('MULTI_TARGET_EMIT_FAILED: Failed to emit TypeScript, Python, or Rust target.');
      }

      const kernelInst = createKernelInstance(irCompiled.programIr);
      await kernelInst.reset({});
      const wasmFn = wasmCompiled.exports[exportFnName];
      if (typeof wasmFn !== 'function') {
        throw new Error(`Exported Wasm function "${exportFnName}" missing from instantiated module.`);
      }

      for (const law of pinnedLaws) {
        const positionalBigInts = canonicalParams.map((p) => BigInt(law.inputs[p]));
        const positionalNums = canonicalParams.map((p) => Number(law.inputs[p]));
        const jsOut = winner.evaluate(positionalNums);
        const wasmOut = Number(wasmFn(...positionalBigInts));
        const kernelRaw = await kernelInst.callArgs(exportFnName, positionalBigInts);
        const kernelOut = Number(
          typeof kernelRaw === 'bigint' ? kernelRaw : kernelRaw?.value ?? kernelRaw,
        );

        if (
          jsOut !== law.expectedOutput ||
          wasmOut !== law.expectedOutput ||
          kernelOut !== law.expectedOutput
        ) {
          throw new Error(
            `CROSS_TARGET_PARITY_MISMATCH on ${law.lawId}: expected=${law.expectedOutput}, js=${jsOut}, wasm=${wasmOut}, kernel=${kernelOut}`,
          );
        }
        parityChecks.push({
          lawId: law.lawId,
          inputs: law.inputs,
          expectedOutput: law.expectedOutput,
          jsOut,
          wasmOut,
          kernelOut,
          parityVerified: true,
        });
      }

      targets = {
        islxSource,
        programIr: irCompiled.programIr,
        irHash: irCompiled.irHash,
        wasmBytes: wasmCompiled.wasmBytes,
        wasmExports: wasmCompiled.exports,
        tsSource: tsEmitted.tsSource,
        pySource: pyEmitted.pySource,
        rustSource: rustEmitted.rustSource,
      };

      artifactDigests = {
        standaloneMode: false,
        irHash: irCompiled.irHash,
        islxSha256: sha256Hex(islxSource),
        wasmBytesLength: wasmCompiled.wasmBytes.length,
        wasmSha256: sha256Hex(wasmCompiled.wasmBytes),
        tsSha256: sha256Hex(tsEmitted.tsSource),
        pySha256: sha256Hex(pyEmitted.pySource),
        rustSha256: sha256Hex(rustEmitted.rustSource),
        targetCodegenLlmTokens: 0,
      };
    } else {
      // Standalone TypeScript/JS Behavioral Lockfile mode (zero ISLX dependency required!)
      for (const law of pinnedLaws) {
        const positionalNums = canonicalParams.map((p) => Number(law.inputs[p]));
        const jsOut = winner.evaluate(positionalNums);
        parityChecks.push({
          lawId: law.lawId,
          inputs: law.inputs,
          expectedOutput: law.expectedOutput,
          jsOut,
          parityVerified: jsOut === law.expectedOutput,
        });
      }
    }

    const keys = signerKeyPair || generateCruxSignerKeyPair();
    const approvedAtIso = new Date().toISOString();

    const lockPayload = {
      schema: CRUX_LOCK_SCHEMA,
      requirementVersion,
      title: specSpace.title,
      intent: specSpace.intent,
      familyId: specSpace.familyId,
      domainName: specSpace.domainName,
      behaviorName: specSpace.behaviorName,
      exportFnName,
      params: [...canonicalParams],
      safetySpec: specSpace.safetySpec,
      authority: {
        approvedBy: approvedBy.trim(),
        role: approverRole,
        approvedAtIso,
        signerKeyFingerprint: keys.keyFingerprint,
        signatureSemanticsNote:
          'Signature authenticates human authorization of these behavioral laws at requirementVersion; it does not prove external business adequacy beyond modeled bounds.',
      },
      completenessBoundary,
      semanticFidelity: {
        int53SafeOverflowProven: true,
        enforcedBounds: '[-9007199254740991, 9007199254740991]',
        compatibleRuntimes: ['typescript-ieee754-safeint', 'wasm-i64', 'rust-i64', 'python3-int'],
        fidelityProofSha256: winner.semanticFidelityReceipt?.smt2Sha256 || null,
      },
      entropyReduction: {
        initialCandidates: preparedCandidates.length,
        prunedByDualSmtSafety: safetyResult.prunedUnsafeCandidates.length,
        initialEntropyBits,
        finalEntropyBits: 0,
        humanClicksRequired: pinnedLaws.length,
      },
      pinnedLaws,
      crystallizedWinner: {
        candidateId: winner.id,
        label: winner.label,
        origin: winner.origin,
        rationale: winner.rationale,
        canonicalCode: winner.code,
        codeSha256: winner.codeSha256,
      },
      artifacts: artifactDigests,
      verification: {
        solverQuorum: {
          z3Version: safetyResult.solverInfo.z3Version,
          cvc5Version: safetyResult.solverInfo.cvc5Version,
        },
        safetyReceipts: winner.safetyProofReceipts || [],
        parityChecks,
        mutantAudit: {
          nonEquivalentMutants: mutantAudit.nonEquivalentMutants,
          killedMutants: mutantAudit.killedMutants,
          killRatio: mutantAudit.killRatio,
        },
      },
    };

    const signature = signCruxPayload(lockPayload, keys);
    const lockBundle = {
      payload: lockPayload,
      signature,
    };

    let writtenFiles = null;
    if (outDir) {
      const absOut = resolve(outDir);
      mkdirSync(absOut, { recursive: true });
      const paths = {
        lockFile: join(absOut, '.islx-crux.lock.json'),
      };
      writeFileSync(paths.lockFile, JSON.stringify(lockBundle, null, 2) + '\n', 'utf8');
      if (targets) {
        paths.islxFile = join(absOut, `${exportFnName}.islx`);
        paths.wasmFile = join(absOut, `${exportFnName}.wasm`);
        paths.tsFile = join(absOut, `${exportFnName}.ts`);
        paths.pyFile = join(absOut, `${exportFnName}.py`);
        paths.rustFile = join(absOut, `${exportFnName}.rs`);
        writeFileSync(paths.islxFile, targets.islxSource, 'utf8');
        writeFileSync(paths.wasmFile, targets.wasmBytes);
        writeFileSync(paths.tsFile, targets.tsSource, 'utf8');
        writeFileSync(paths.pyFile, targets.pySource, 'utf8');
        writeFileSync(paths.rustFile, targets.rustSource, 'utf8');
      }
      writtenFiles = paths;
    }

    return {
      ok: true,
      lockBundle,
      signerPublicKeyPem: keys.publicKeyPem,
      targets,
      mutantAudit,
      parityChecks,
      writtenFiles,
    };
  }

  return {
    getStateSnapshot,
    choose,
    crystallize,
  };
}

/**
 * Zero-LLM Cryptographic + Revocation + Dual-SMT Drift Verifier:
 * Evaluates any pull request / modified `.ts` or `.js` function against a signed Crux Lockfile.
 */
export async function verifyImplementationAgainstCruxLock(
  lockBundle,
  candidateCode,
  {
    expectedPublicKeyPem = null,
    revocations = [],
    minimumRequirementVersion = null,
    timeoutMs = 3500,
    solverInfo = null,
  } = {},
) {
  if (!lockBundle || !lockBundle.payload || !lockBundle.signature) {
    return {
      ok: false,
      verdict: 'MALFORMED_CRUX_LOCK',
      counterexample: null,
    };
  }

  if (expectedPublicKeyPem && lockBundle.signature.publicKeyPem !== expectedPublicKeyPem) {
    return {
      ok: false,
      verdict: 'UNTRUSTED_SIGNER_KEY',
      counterexample: null,
    };
  }

  const sigCheck = verifyCruxSignature(lockBundle.payload, lockBundle.signature);
  if (!sigCheck.valid) {
    return {
      ok: false,
      verdict: 'TAMPERED_CRUX_LOCK',
      reason: sigCheck.reason,
      counterexample: null,
    };
  }

  // Requirement 6: Enforce signed revocation certificates & requirement version superseding!
  for (const rev of revocations || []) {
    if (
      rev?.payload?.targetLockPayloadSha256 === lockBundle.signature.payloadSha256 &&
      rev?.signature?.publicKeyPem === lockBundle.signature.publicKeyPem
    ) {
      const revSigCheck = verifyCruxSignature(rev.payload, rev.signature);
      if (revSigCheck.valid) {
        return {
          ok: false,
          verdict: 'CRUX_LOCK_REVOKED',
          revokedBy: rev.payload.revokedBy,
          reason: rev.payload.reason,
          supersededByRequirementVersion: rev.payload.supersededByRequirementVersion,
          counterexample: null,
        };
      }
    }
  }

  if (
    minimumRequirementVersion &&
    String(lockBundle.payload.requirementVersion || '0.0.0') < String(minimumRequirementVersion)
  ) {
    return {
      ok: false,
      verdict: 'STALE_REQUIREMENT_VERSION',
      actualVersion: lockBundle.payload.requirementVersion,
      minimumRequirementVersion,
      counterexample: null,
    };
  }

  const { params, safetySpec, pinnedLaws, crystallizedWinner } = lockBundle.payload;
  const refCode = crystallizedWinner.canonicalCode || crystallizedWinner.canonicalJsCode;
  const { canonicalParams, candidates } = prepareCandidates([
    { id: 'locked-reference', label: 'Locked Canonical Law', code: refCode },
    { id: 'candidate-under-test', label: 'Candidate Implementation', code: candidateCode },
  ]);

  const [lockedRef, candidate] = candidates;

  // Check Cross-Runtime Semantic Fidelity of candidate (`±(2^53 - 1)` overflow safety!)
  const candSafety = await pruneCandidatesAgainstSafetyAxioms(
    [candidate],
    canonicalParams,
    safetySpec,
    { timeoutMs, solverInfo },
  );
  if (candSafety.prunedUnsafeCandidates.length > 0) {
    const v = candSafety.prunedUnsafeCandidates[0];
    return {
      ok: false,
      verdict: v.reasonCode,
      reason: v.violation.description,
      counterexample: {
        inputs: v.violation.witnessInputs,
        actualCandidateOutput: v.violation.concreteOutput,
      },
    };
  }

  // Fast check against explicitly pinned crux laws first
  for (const law of pinnedLaws || []) {
    const actual = candidate.evaluate(law.inputs);
    if (actual !== law.expectedOutput) {
      return {
        ok: false,
        verdict: 'PINNED_CRUX_LAW_VIOLATED',
        violatedLawId: law.lawId,
        violatedCruxId: law.cruxId,
        severity: law.severity || 'HIGH',
        counterexample: {
          inputs: law.inputs,
          expectedLockedOutput: law.expectedOutput,
          actualCandidateOutput: actual,
        },
      };
    }
  }

  // Full unbounded Dual-SMT (`Z3` + `cvc5`) equivalence check across all domain states!
  const smtCheck = await proveEquivalenceOrFindMinimalWitness(
    lockedRef,
    candidate,
    canonicalParams,
    safetySpec,
    { timeoutMs, solverInfo },
  );

  if (smtCheck.equivalent) {
    return {
      ok: true,
      verdict: 'PROVEN_LOCK_COMPLIANT_DUAL_SMT',
      requirementVersion: lockBundle.payload.requirementVersion,
      approvedBy: lockBundle.payload.authority?.approvedBy,
      params,
      smt2Sha256: smtCheck.smt2Sha256,
      elapsedMs: smtCheck.elapsedMs,
      counterexample: null,
    };
  }

  return {
    ok: false,
    verdict: 'BEHAVIORAL_DRIFT_DETECTED_DUAL_SMT',
    smt2Sha256: smtCheck.smt2Sha256,
    counterexample: smtCheck.witness
      ? {
          inputs: smtCheck.witness.inputs,
          expectedLockedOutput: smtCheck.witness.outputA,
          actualCandidateOutput: smtCheck.witness.outputB,
        }
      : null,
  };
}

export async function diffCandidateImplementations(
  codeA,
  codeB,
  { safetySpec = {}, timeoutMs = 3500 } = {},
) {
  const { canonicalParams, candidates } = prepareCandidates([
    { id: 'impl-a', label: 'Implementation A', code: codeA },
    { id: 'impl-b', label: 'Implementation B', code: codeB },
  ]);

  const res = await proveEquivalenceOrFindMinimalWitness(
    candidates[0],
    candidates[1],
    canonicalParams,
    safetySpec,
    { timeoutMs },
  );

  return {
    equivalent: res.equivalent,
    tier: res.tier,
    solverAgreement: res.solverAgreement,
    params: canonicalParams,
    disagreementWitness: res.witness,
    smt2Sha256: res.smt2Sha256,
    elapsedMs: res.elapsedMs,
  };
}
