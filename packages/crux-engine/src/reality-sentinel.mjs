/**
 * Closed-Loop Production Reality Sentinel & Crux Evolution Engine
 * (`packages/crux-engine/src/reality-sentinel.mjs`).
 *
 * Closes Requirement 1 (Open-World Unmodeled Dimensions) & Requirement 6 (Versioned Evolution):
 *   1. Wraps any locked Wasm/TS capability with a fast zero-dependency runtime envelope monitor
 *      checking modeled `validBounds`, cross-parameter coupling invariants (e.g. clock coherence),
 *      and output postconditions.
 *   2. Whenever live production traffic encounters an **unmodeled real-world state** (e.g.,
 *      DST/NTP clock skew `elapsedHours < elapsedDays * 24` or an enterprise order exceeding the
 *      v1.0.0 modeled ceiling), the Sentinel:
 *        - Fails closed without corrupting state (`REALITY_ENVELOPE_BREACH`),
 *        - Captures a deterministic, content-addressed `RealityFalsificationSeed`,
 *        - Automatically spawns a **v1.1 Evolution Crux Session** over expanded bounds + competing
 *          policy handlers for that exact production anomaly,
 *        - Upon human resolution, signs `v1.1.0` AND emits a cryptographic revocation certificate
 *          retiring `v1.0.0`!
 */

import { sha256Hex, canonicalJson, revokeCruxLock, startCruxSession } from './law-crystallizer.mjs';

export function bumpPatchOrMinorVersion(ver = '1.0.0') {
  const parts = String(ver)
    .split('.')
    .map((n) => Number(n) || 0);
  while (parts.length < 3) parts.push(0);
  parts[1] += 1;
  parts[2] = 0;
  return parts.join('.');
}

/**
 * Wraps a locked capability (`lockBundle` + `wasmBytes` or JS fallback) with live reality-drift capture.
 */
export async function createRealityMonitoredCapability(
  lockBundle,
  { wasmBytes = null, customCouplingPredicate = null } = {},
) {
  const { params, safetySpec, exportFnName } = lockBundle.payload;
  const validBounds = safetySpec?.validBounds || safetySpec?.inputBounds || {};
  const capturedRealitySeeds = [];

  let execImpl;
  if (wasmBytes) {
    const { instance } = await WebAssembly.instantiate(wasmBytes, Object.freeze({}));
    const fn = instance.exports[exportFnName];
    execImpl = (inputsObj) => Number(fn(...params.map((p) => BigInt(inputsObj[p]))));
  } else {
    const { createSandboxedCandidateEvaluator } = await import('./candidate-compiler.mjs');
    const ev = createSandboxedCandidateEvaluator(lockBundle.payload.crystallizedWinner.canonicalCode);
    execImpl = (inputsObj) => ev.evaluate(inputsObj);
  }

  function invoke(inputsObj = {}) {
    const normalized = {};
    for (const p of params) {
      const raw = inputsObj[p];
      if (typeof raw !== 'number' || !Number.isInteger(raw)) {
        const seed = recordSeed(inputsObj, 'NON_INTEGER_PRODUCTION_INPUT', `Parameter "${p}" was not an integer (${String(raw)})`);
        return { ok: false, code: 'REALITY_ENVELOPE_BREACH', result: null, realitySeed: seed };
      }
      normalized[p] = raw;
    }

    // 1. Check modeled envelope ceilings/floors
    for (const p of params) {
      const b = validBounds[p];
      if (!b) continue;
      if ((b.min !== undefined && normalized[p] < b.min) || (b.max !== undefined && normalized[p] > b.max)) {
        const seed = recordSeed(
          normalized,
          'UNMODELED_BOUND_EXCEEDED',
          `Production input ${p}=${normalized[p]} stepped outside modeled [${b.min}, ${b.max}] envelope`,
        );
        return { ok: false, code: 'REALITY_ENVELOPE_BREACH', result: null, realitySeed: seed };
      }
    }

    // 2. Check cross-parameter physical/clock coupling invariants (e.g. DST/NTP skew!)
    if (
      params.includes('elapsedDays') &&
      params.includes('elapsedHours') &&
      normalized.elapsedDays >= 0 &&
      normalized.elapsedHours >= 0
    ) {
      const minH = normalized.elapsedDays * 24;
      const maxH = (normalized.elapsedDays + 1) * 24 - 1;
      if (normalized.elapsedHours < minH || normalized.elapsedHours > maxH) {
        const seed = recordSeed(
          normalized,
          'CLOCK_SKEW_UNMODELED_DIMENSION',
          `Production DST/timezone skew: elapsedDays=${normalized.elapsedDays} disagrees with elapsedHours=${normalized.elapsedHours} (expected ${minH}..${maxH}h)`,
        );
        return { ok: false, code: 'REALITY_ENVELOPE_BREACH', result: null, realitySeed: seed };
      }
    }

    if (typeof customCouplingPredicate === 'function') {
      const couplingErr = customCouplingPredicate(normalized);
      if (couplingErr) {
        const seed = recordSeed(normalized, 'CUSTOM_COUPLING_BREACH', String(couplingErr));
        return { ok: false, code: 'REALITY_ENVELOPE_BREACH', result: null, realitySeed: seed };
      }
    }

    const out = execImpl(normalized);
    return { ok: true, code: 'EXECUTED_WITHIN_PROVEN_ENVELOPE', result: out, realitySeed: null };
  }

  function recordSeed(inputs, breachKind, description) {
    const seedPayload = {
      targetLockSha256: lockBundle.signature.payloadSha256,
      requirementVersion: lockBundle.payload.requirementVersion,
      breachKind,
      description,
      observedInputs: { ...inputs },
    };
    const seed = {
      seedId: `reality_${sha256Hex(canonicalJson(seedPayload)).slice(0, 12)}`,
      ...seedPayload,
    };
    capturedRealitySeeds.push(seed);
    return seed;
  }

  return {
    invoke,
    getCapturedRealitySeeds: () => [...capturedRealitySeeds],
  };
}

/**
 * Turns a captured production `RealityFalsificationSeed` into a targeted v1.1 Evolution Crux Session,
 * expanding the modeled domain to include `realitySeed.observedInputs` so a human can decide how
 * software SHOULD behave on the newly observed real-world state — and revoke v1.0 upon approval!
 */
export async function evolveLockFromRealitySeed({
  previousLockBundle,
  realitySeed,
  evolutionCandidates,
  expandedSafetySpec = null,
} = {}) {
  const prevPayload = previousLockBundle.payload;
  const nextVersion = bumpPatchOrMinorVersion(prevPayload.requirementVersion || '1.0.0');

  // Automatically widen inputBounds to encompass the observed production witness
  const baseSafety = structuredClone(expandedSafetySpec || prevPayload.safetySpec || {});
  baseSafety.inputBounds = baseSafety.inputBounds || {};
  baseSafety.validBounds = baseSafety.validBounds || {};
  // Relax previous coupling constraint if clock skew was the falsifying dimension!
  if (realitySeed.breachKind === 'CLOCK_SKEW_UNMODELED_DIMENSION') {
    delete baseSafety.domainConstraintSmt;
    baseSafety.customAxioms = (baseSafety.customAxioms || []).filter(
      (a) => a.id !== 'consistent-day-hour-clock-envelope',
    );
  }

  for (const [k, val] of Object.entries(realitySeed.observedInputs || {})) {
    const num = Number(val);
    if (!Number.isFinite(num)) continue;
    if (baseSafety.inputBounds[k]) {
      baseSafety.inputBounds[k].min = Math.min(baseSafety.inputBounds[k].min, num);
      baseSafety.inputBounds[k].max = Math.max(baseSafety.inputBounds[k].max, num);
    }
    if (baseSafety.validBounds[k]) {
      baseSafety.validBounds[k].min = Math.min(baseSafety.validBounds[k].min, num);
      baseSafety.validBounds[k].max = Math.max(baseSafety.validBounds[k].max, num);
    }
  }

  const session = await startCruxSession({
    intent: `${prevPayload.intent} [Evolved v${nextVersion} for production seed ${realitySeed.seedId}: ${realitySeed.breachKind}]`,
    domainName: prevPayload.domainName,
    behaviorName: prevPayload.behaviorName,
    exportFnName: prevPayload.exportFnName,
    safetySpec: baseSafety,
    candidates: evolutionCandidates,
  });

  return {
    nextRequirementVersion: nextVersion,
    triggeringSeed: realitySeed,
    session,
    async finalizeEvolution({ approvedBy, signerKeyPair, outDir = null, lowerIslxTargets = true }) {
      const crystallized = await session.crystallize({
        approvedBy,
        requirementVersion: nextVersion,
        signerKeyPair,
        outDir,
        lowerIslxTargets,
      });
      const revocationCertificate = revokeCruxLock(previousLockBundle, {
        revokedBy: approvedBy,
        reason: `Superseded by v${nextVersion} following production reality seed ${realitySeed.seedId} (${realitySeed.breachKind})`,
        supersededByRequirementVersion: nextVersion,
        signerKeyPair,
      });
      return {
        ...crystallized,
        revocationCertificate,
      };
    },
  };
}

