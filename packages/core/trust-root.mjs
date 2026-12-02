// @ts-check
import { createHash, createPublicKey } from 'node:crypto';
import { verifyDecisionApproval } from './decisions.mjs';

/**
 * Compute the deterministic SHA-256 fingerprint over DER SubjectPublicKeyInfo (SPKI) bytes.
 * This establishes an immutable cryptographic trust anchor independent of PEM whitespace or headers.
 *
 * @param {string | Buffer | import('node:crypto').KeyObject} pemOrKey
 * @returns {string} 64-character lowercase hex string
 */
export function computePublicKeyFingerprint(pemOrKey) {
  if (!pemOrKey) {
    throw new TypeError('computePublicKeyFingerprint requires a public key (PEM string, Buffer, or KeyObject)');
  }
  try {
    const keyObj =
      typeof pemOrKey === 'string' || Buffer.isBuffer(pemOrKey)
        ? createPublicKey(pemOrKey)
        : pemOrKey;
    const der = keyObj.export({ type: 'spki', format: 'der' });
    return createHash('sha256').update(der).digest('hex');
  } catch (err) {
    const e = /** @type {any} */ (err);
    throw new Error(`Failed to compute public key fingerprint: ${e?.message || e}`);
  }
}

/**
 * Verify an Ed25519 public key against an authored trust root anchor set.
 * Matches by exact DER SPKI fingerprint or by public key PEM equivalence.
 *
 * @param {string | Buffer | import('node:crypto').KeyObject} publicKeyPem
 * @param {{ trustedPublicKeys?: Array<string | Buffer | import('node:crypto').KeyObject>, trustedFingerprints?: string[] }} [options]
 * @returns {{ trusted: boolean, fingerprint: string | null, matchedBy: 'publicKey' | 'fingerprint' | null, reason: string | null }}
 */
export function verifyAgainstTrustRoot(
  publicKeyPem,
  { trustedPublicKeys = [], trustedFingerprints = [] } = {},
) {
  if (!publicKeyPem) {
    return {
      trusted: false,
      fingerprint: null,
      matchedBy: null,
      reason: 'Missing public key for trust-root verification',
    };
  }

  let fingerprint;
  let normPem;
  try {
    const keyObj =
      typeof publicKeyPem === 'string' || Buffer.isBuffer(publicKeyPem)
        ? createPublicKey(publicKeyPem)
        : publicKeyPem;
    const der = keyObj.export({ type: 'spki', format: 'der' });
    fingerprint = createHash('sha256').update(der).digest('hex');
    normPem = keyObj.export({ type: 'spki', format: 'pem' }).toString('utf8').trim();
  } catch (err) {
    const e = /** @type {any} */ (err);
    return {
      trusted: false,
      fingerprint: null,
      matchedBy: null,
      reason: `Invalid public key format: ${e?.message || e}`,
    };
  }

  // 1. Check explicit trusted fingerprints (lowercase hex)
  if (Array.isArray(trustedFingerprints) && trustedFingerprints.length > 0) {
    const targetFp = fingerprint.toLowerCase();
    for (const fp of trustedFingerprints) {
      if (typeof fp === 'string' && fp.trim().toLowerCase() === targetFp) {
        return {
          trusted: true,
          fingerprint,
          matchedBy: 'fingerprint',
          reason: null,
        };
      }
    }
  }

  // 2. Check explicit trusted public keys
  if (Array.isArray(trustedPublicKeys) && trustedPublicKeys.length > 0) {
    for (const trustedKey of trustedPublicKeys) {
      if (!trustedKey) continue;
      try {
        const tKeyObj =
          typeof trustedKey === 'string' || Buffer.isBuffer(trustedKey)
            ? createPublicKey(trustedKey)
            : trustedKey;
        const tDer = tKeyObj.export({ type: 'spki', format: 'der' });
        const tFp = createHash('sha256').update(tDer).digest('hex');
        if (tFp === fingerprint) {
          return {
            trusted: true,
            fingerprint,
            matchedBy: 'publicKey',
            reason: null,
          };
        }
      } catch {
        if (typeof trustedKey === 'string' && trustedKey.trim() === normPem) {
          return {
            trusted: true,
            fingerprint,
            matchedBy: 'publicKey',
            reason: null,
          };
        }
      }
    }
  }

  return {
    trusted: false,
    fingerprint,
    matchedBy: null,
    reason: `Public key fingerprint "${fingerprint}" is not recognized by trust root`,
  };
}

/**
 * Evaluates the production release gate for an ISLX canonical graph against explicit trust-root anchors.
 *
 * Implements strict defense against CWE-347 (Improper Verification of Cryptographic Signature):
 * - Rejects self-signed unpinned approvals with UNTRUSTED_SIGNER_KEY (verdict: 'NO_SHIP', hasProductionAuth: false).
 * - Distinguishes mathematical signature validity from pinned trust-root authority.
 * - Rejects v1 approval downgrade (islx.decision.approval.v1 / xyqos.decision.approval.v1).
 * - Enforces intentHash binding on all approvals.
 * - Verifies Challenger loophole audit, Worlds behavioral equivalence, and Dual-SMT proofs when provided.
 *
 * @param {object} [params]
 * @param {Record<string, any> | null} [params.canonicalGraph] Compiled ISLX canonical graph
 * @param {Record<string, any> | null} [params.graph] Alias for canonicalGraph
 * @param {Record<string, any> | null} [params.challengerReport] Loophole audit report from runChallenger
 * @param {Record<string, any> | null} [params.worldsReport] Behavioral simulation report from runWorldSuite
 * @param {Record<string, any> | null} [params.suiteReport] Alias for worldsReport
 * @param {Record<string, any> | null} [params.smtReport] Mathematical proof report from proveIslxGraphSmt
 * @param {Record<string, any> | string | null} [params.trustRoot] Pinned trust root ({ trustedPublicKeys, trustedFingerprints, publicKey, secret })
 * @returns {{
 *   verdict: 'SHIP' | 'NO_SHIP',
 *   status: string,
 *   badge: string,
 *   hasProductionAuth: boolean,
 *   allDecisionsPinned: boolean,
 *   signatureCount: number,
 *   untrustedKeys: string[],
 *   reasons: string[],
 *   graphHash: string | null
 * }}
 */
export function evaluateProductionReleaseGate({
  canonicalGraph = null,
  graph = null,
  challengerReport = null,
  worldsReport = null,
  suiteReport = null,
  smtReport = null,
  trustRoot = null,
} = {}) {
  const targetGraph = canonicalGraph || graph;
  const reasons = [];
  const untrustedKeys = [];
  let signatureCount = 0;
  let allDecisionsPinned = false;

  if (!targetGraph || typeof targetGraph !== 'object') {
    return {
      verdict: 'NO_SHIP',
      status: 'NO_SHIP',
      badge: 'DEVELOPMENT ONLY / NO_SHIP',
      hasProductionAuth: false,
      allDecisionsPinned: false,
      signatureCount: 0,
      untrustedKeys: [],
      reasons: ['Missing canonical normative graph'],
      graphHash: null,
    };
  }

  const graphHash =
    targetGraph.graphHash ||
    targetGraph.hash ||
    targetGraph.canonicalGraph?.graphHash ||
    'missing-hash';

  // 1. Check unresolved hazards
  const unresolved =
    targetGraph.normative?.decisions?.unresolved ||
    targetGraph.normative?.unresolvedHazards ||
    targetGraph.unresolvedHazards ||
    [];

  if (Array.isArray(unresolved) && unresolved.length > 0) {
    const list = unresolved.map((h) => (typeof h === 'string' ? h : h?.id || String(h))).join(', ');
    reasons.push(`Unresolved normative hazards block release: ${list}`);
  }

  if (
    targetGraph.allDecisionsResolved === false ||
    targetGraph.normative?.decisions?.allResolved === false
  ) {
    reasons.push('Not all normative decisions are resolved');
  }

  // 2. Normalize trust root specification
  /** @type {{ publicKey?: string | null, secret?: string | null, trustedPublicKeys: any[], trustedFingerprints: string[] } | null} */
  const normTrustRoot =
    typeof trustRoot === 'string'
      ? { publicKey: null, secret: null, trustedPublicKeys: [trustRoot], trustedFingerprints: [] }
      : trustRoot && typeof trustRoot === 'object'
        ? {
            publicKey: trustRoot.publicKey || null,
            secret: trustRoot.secret || null,
            trustedPublicKeys: Array.isArray(trustRoot.trustedPublicKeys)
              ? [...trustRoot.trustedPublicKeys]
              : trustRoot.publicKey
                ? [trustRoot.publicKey]
                : [],
            trustedFingerprints: Array.isArray(trustRoot.trustedFingerprints)
              ? [...trustRoot.trustedFingerprints]
              : [],
          }
        : null;

  if (!normTrustRoot) {
    reasons.push(
      'UNTRUSTED_SIGNER_KEY: Missing explicit cryptographic trust root (trustedPublicKeys / trustedFingerprints)',
    );
  }

  // 3. Verify all decision approvals against the pinned trust root
  const rawApprovals =
    targetGraph.normative?.decisionApprovals?.approvals ||
    targetGraph.normative?.decisionApprovals ||
    targetGraph.decisionApprovals?.approvals ||
    {};

  const resolvedDecisions =
    targetGraph.normative?.decisions?.resolved ||
    targetGraph.normative?.resolvedDecisions ||
    [];

  const resolvedEntries = Array.isArray(resolvedDecisions)
    ? resolvedDecisions
    : Object.entries(resolvedDecisions).map(([id, value]) => ({ id, value }));

  if (resolvedEntries.length === 0) {
    // If no hazards exist in the domain, graph is trivially resolved
    if (unresolved.length === 0) {
      allDecisionsPinned = true;
    }
  } else {
    let pinnedCount = 0;

    for (const d of resolvedEntries) {
      const decisionId = d.id;
      const decisionValue = d.value;
      const approval = rawApprovals[decisionId];

      if (!approval || typeof approval !== 'object' || !approval.signature) {
        reasons.push(`Missing cryptographic owner approval for decision "${decisionId}"`);
        continue;
      }

      if (!normTrustRoot) {
        continue;
      }

      const check = verifyDecisionApproval(
        approval,
        /** @type {any} */ ({
          secret: normTrustRoot.secret ?? null,
          publicKey: normTrustRoot.publicKey ?? null,
          trustedPublicKeys: normTrustRoot.trustedPublicKeys,
          trustedFingerprints: normTrustRoot.trustedFingerprints,
          requirePinnedTrustRoot: true,
          expectedDecisionId: decisionId,
          expectedValue: decisionValue,
          expectedDomain: targetGraph.semantic?.domain || targetGraph.normative?.domain,
          expectedVersion: targetGraph.semantic?.version || targetGraph.normative?.version,
          expectedIntentHash: targetGraph.normative?.intentHash,
          expectedRevision: targetGraph.revision ?? 1,
          requireIntentHash: true,
        }),
      );

      signatureCount += 1;

      if (!check.verified || !check.isPinned) {
        const errCode = check.code || 'UNTRUSTED_SIGNER_KEY';
        const fp = check.fingerprint || approval.publicKey || 'unknown-key';
        untrustedKeys.push(fp);
        reasons.push(
          `UNTRUSTED_SIGNER_KEY: Decision "${decisionId}" approval failed trust-root validation: ${check.reason} (${errCode})`,
        );
      } else {
        pinnedCount += 1;
      }
    }

    if (pinnedCount === resolvedEntries.length && resolvedEntries.length > 0) {
      allDecisionsPinned = true;
    }
  }

  // 4. Check Challenger Report (if provided)
  if (challengerReport) {
    const loopholeCount = Array.isArray(challengerReport.loopholesFound)
      ? challengerReport.loopholesFound.length
      : typeof challengerReport.loopholesFound === 'number'
        ? challengerReport.loopholesFound
        : 0;
    if (!challengerReport.passed || loopholeCount > 0) {
      reasons.push(`Challenger audit failed (${loopholeCount} loophole(s) detected)`);
    }
  }

  // 5. Check Worlds Simulation Suite Report (if provided)
  const worlds = worldsReport || suiteReport;
  if (worlds) {
    if (worlds.passedAll === false) {
      reasons.push('Worlds simulation suite reported failures');
    }
    if (worlds.observationalEquivalencePassed === false) {
      reasons.push('Observational equivalence failed across realizations');
    }
    if (worlds.replayDeterminismPassed === false) {
      reasons.push('Witness replay determinism check failed');
    }
  }

  // 6. Check Dual-SMT Proof Report (if provided)
  if (smtReport) {
    if (smtReport.tier !== 'PROVEN_DUAL_SMT' && smtReport.ok !== true) {
      reasons.push(
        `Dual-SMT verification failed: tier is ${smtReport.tier || 'UNPROVEN'} (PROVEN_DUAL_SMT required)`,
      );
    }
  }

  const hasProductionAuth = Boolean(normTrustRoot && allDecisionsPinned && untrustedKeys.length === 0);
  const verdict = reasons.length === 0 && hasProductionAuth ? 'SHIP' : 'NO_SHIP';

  return {
    verdict,
    status: verdict,
    badge: verdict === 'SHIP' ? 'SHIP' : 'DEVELOPMENT ONLY / NO_SHIP',
    hasProductionAuth,
    allDecisionsPinned,
    signatureCount,
    untrustedKeys,
    reasons,
    graphHash,
  };
}
