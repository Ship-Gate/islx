/**
 * ISLX production-ship capability (opt-in, fail-closed).
 *
 * Adds honest production authorization on top of the existing, unchanged
 * `evaluateReleaseGate`. The built-in callers keep `hasProductionAuth: false`
 * and always report `DEVELOPMENT ONLY / NO_SHIP`; nothing here flips that.
 *
 * Production `SHIP` requires ALL of:
 *   1. a real Ed25519 "production deployment authorization" artifact, signed by
 *      an owner key the caller explicitly allowlists (embedded keys are ignored);
 *   2. the artifact names clause `production-deployment-authorization`;
 *   3. the artifact is bound to this exact `graphHash`, is unexpired;
 *   4. `evaluateReleaseGate` itself returns `SHIP` (resolved decisions,
 *      owner-signed approvals, Challenger clean, Worlds suite passed,
 *      observational equivalence + replay determinism, ...).
 *
 * Fail-closed: any error/unverified artifact => hasProductionAuth=false.
 *
 * This module does not generate keys, does not sign, and does not deploy.
 */
import { verify, createPublicKey } from 'node:crypto';
import { evaluateReleaseGate } from './authority.mjs';
import { canonicalJson, sha256 } from './journal.mjs';

export const PRODUCTION_AUTHORIZATION_KIND = 'islx-production-authorization/v1';
export const PRODUCTION_CLAUSE = 'production-deployment-authorization';

function payloadForSigning(artifact) {
  const { signature, ...rest } = artifact ?? {};
  return Buffer.from(canonicalJson(rest), 'utf8');
}

function normalizePem(key) {
  if (typeof key === 'string') return key.trim();
  if (key && typeof key === 'object') {
    // allow { publicKey: pem } or { pem }
    if (typeof key.publicKey === 'string') return key.publicKey.trim();
    if (typeof key.pem === 'string') return key.pem.trim();
  }
  return null;
}

/**
 * Verify a production-authorization artifact, fail-closed.
 * @returns {{ ok: boolean, reasons: string[], owner: string|null }}
 */
export function verifyProductionAuthorization(
  artifact,
  { ownerPublicKeys = [], graphHash = null, now = Date.now() } = {}
) {
  const reasons = [];
  let owner = null;

  if (!artifact || typeof artifact !== 'object') {
    return { ok: false, reasons: ['missing production authorization artifact'], owner: null };
  }
  if (artifact.kind !== PRODUCTION_AUTHORIZATION_KIND) {
    reasons.push(`unsupported kind (expected ${PRODUCTION_AUTHORIZATION_KIND})`);
  }
  const clauses = Array.isArray(artifact.clauses) ? artifact.clauses : [];
  if (!clauses.includes(PRODUCTION_CLAUSE)) {
    reasons.push(`missing clause ${PRODUCTION_CLAUSE}`);
  }
  if (graphHash != null && artifact.graphHash !== graphHash) {
    reasons.push('graphHash mismatch (artifact not bound to this graph)');
  }
  if (artifact.expiresAt != null) {
    const exp = Date.parse(artifact.expiresAt);
    if (!Number.isFinite(exp)) reasons.push('invalid expiresAt');
    else if (now > exp) reasons.push('production authorization expired');
  }
  if (artifact.owner != null && typeof artifact.owner !== 'string') {
    reasons.push('owner must be a string');
  } else {
    owner = artifact.owner ?? null;
  }
  if (typeof artifact.signature !== 'string' || artifact.signature.length === 0) {
    reasons.push('missing Ed25519 signature');
  }

  // Only verify against caller-allowlisted owner keys; never trust embedded keys.
  const allowlist = (Array.isArray(ownerPublicKeys) ? ownerPublicKeys : [])
    .map(normalizePem)
    .filter(Boolean);
  if (allowlist.length === 0) {
    reasons.push('no owner public keys allowlisted');
  }

  let signatureValid = false;
  if (typeof artifact.signature === 'string' && artifact.signature.length > 0 && allowlist.length > 0) {
    const sig = Buffer.from(artifact.signature, 'base64');
    const payload = payloadForSigning(artifact);
    for (const pem of allowlist) {
      try {
        if (verify(null, payload, createPublicKey(pem), sig)) {
          signatureValid = true;
          break;
        }
      } catch {
        // try next key; fail-closed
      }
    }
  }
  if (!signatureValid) reasons.push('Ed25519 signature not verified against any allowlisted owner key');

  return { ok: reasons.length === 0, reasons, owner };
}

/**
 * Run the unchanged release gate with honest production authorization.
 * @returns release-gate result + `productionAuthorization`
 */
export function evaluateProductionReleaseGate({
  graph = null,
  challengerReport = null,
  suiteReport = null,
  authorization = null,
  ownerPublicKeys = [],
  now = Date.now(),
} = {}) {
  const graphHash = graph?.graphHash ?? graph?.hash ?? (graph ? sha256(graph) : null);
  const auth = verifyProductionAuthorization(authorization, { ownerPublicKeys, graphHash, now });

  const base = evaluateReleaseGate({
    graph,
    challengerReport,
    suiteReport,
    hasProductionAuth: auth.ok,
  });

  const reasons = [...auth.reasons, ...base.reasons];
  const status = base.status === 'SHIP' && auth.ok ? 'SHIP' : 'NO_SHIP';

  return {
    ...base,
    status,
    badge: status === 'SHIP' ? 'SHIP' : 'DEVELOPMENT ONLY / NO_SHIP',
    reasons,
    productionAuthorization: { ok: auth.ok, owner: auth.owner, reasons: auth.reasons },
  };
}
