import { canonicalJson, sha256 } from './journal.mjs';

// Optional WholeStack engines. They are not part of ISLX: set these to a module URL
// (for example file:///path/to/shipgate-engine/dist/index.js) to enable the bridges.
const DEFAULT_SHIPGATE_URL = process.env.ISLX_SHIPGATE_ENGINE_URL;
const DEFAULT_VOLITION_URL = process.env.ISLX_VOLITION_CORE_URL;

let cachedShipgate = undefined;
let cachedVolition = undefined;

async function tryLoadShipgate() {
  if (cachedShipgate !== undefined) return cachedShipgate;
  try {
    cachedShipgate = DEFAULT_SHIPGATE_URL ? await import(DEFAULT_SHIPGATE_URL) : null;
  } catch {
    cachedShipgate = null;
  }
  return cachedShipgate;
}

async function tryLoadVolition() {
  if (cachedVolition !== undefined) return cachedVolition;
  try {
    cachedVolition = DEFAULT_VOLITION_URL ? await import(DEFAULT_VOLITION_URL) : null;
  } catch {
    cachedVolition = null;
  }
  return cachedVolition;
}

// Kick off non-blocking preload so sync callers like evaluateReleaseGate can use bridges if ready
const preloadPromise = Promise.all([tryLoadShipgate(), tryLoadVolition()]).catch(() => {});

export async function initAuthorityBridges() {
  await preloadPromise;
  return {
    shipgateBridgeAvailable: Boolean(cachedShipgate),
    volitionBridgeAvailable: Boolean(cachedVolition),
  };
}

/**
 * Recursively deep-freezes any plain object or array in place so candidate
 * realizations cannot mutate normative graphs, scenario configs, or oracle truth.
 */
export function deepFreeze(value, seen = new WeakSet()) {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) {
    return value;
  }
  if (seen.has(value)) return value;
  seen.add(value);
  for (const key of Reflect.ownKeys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc && 'value' in desc) {
      deepFreeze(desc.value, seen);
    }
  }
  return Object.freeze(value);
}

/**
 * Extract canonical declared effect names from a graph (supports both full
 * Xyqos canonicalGraph and lightweight test graphs).
 */
export function extractDeclaredEffects(graph) {
  const defaultEffects = new Set([
    'reserve',
    'submit',
    'lookup',
    'settle',
    'readJournal',
    'writeJournal',
    'now',
  ]);

  if (!graph || typeof graph !== 'object') {
    return defaultEffects;
  }

  const rawEffects =
    graph.semantic?.effects ??
    graph.effects ??
    graph.normative?.effects ??
    null;

  if (Array.isArray(rawEffects) && rawEffects.length > 0) {
    const set = new Set(['readJournal', 'writeJournal', 'now']);
    for (const item of rawEffects) {
      const name = typeof item === 'string' ? item : item?.name;
      if (name && name !== 'webhook') {
        set.add(name);
      }
    }
    // Always include standard transfer effects if graph lists domain effects
    for (const coreEffect of ['reserve', 'submit', 'lookup', 'settle']) {
      if (rawEffects.some((e) => (typeof e === 'string' ? e : e?.name) === coreEffect)) {
        set.add(coreEffect);
      }
    }
    return set;
  }

  return defaultEffects;
}

/**
 * Creates a Volition-backed effect authority gate for a single scenario run.
 * Checks declared effect permissions, owner authority, and reviewed-recipient binding.
 */
export function createEffectAuthority({ graph = null, requestIndex = new Map() } = {}) {
  const declaredEffects = extractDeclaredEffects(graph);
  const violations = [];
  const auditLog = [];
  let volitionCore = null;
  let volitionBridgeUsed = false;

  if (cachedVolition && typeof cachedVolition.VolitionCore === 'function') {
    try {
      volitionCore = new cachedVolition.VolitionCore();
      volitionBridgeUsed = true;
    } catch {
      volitionCore = null;
      volitionBridgeUsed = false;
    }
  }

  function recordViolation(code, detail) {
    violations.push({ code, detail });
  }

  function evaluateEffect({ effect, key, payload, clock }) {
    const entry = {
      clock,
      effect,
      key: key ?? payload?.key ?? null,
      allowed: true,
      violations: [],
      volitionProposalHash: null,
    };

    if (!declaredEffects.has(effect)) {
      entry.allowed = false;
      entry.violations.push('undeclared-effect');
      recordViolation('undeclared-effect', { effect, key: entry.key });
      auditLog.push(entry);
      return entry;
    }

    // Bind proposal hash through WholeStack VolitionCore if available
    if (volitionCore && typeof cachedVolition?.proposalBindingHash === 'function') {
      try {
        entry.volitionProposalHash = cachedVolition.proposalBindingHash(effect, {
          key: entry.key,
          amount: payload?.amount ?? null,
          sender: payload?.sender ?? null,
          recipient: payload?.recipient ?? null,
        });
      } catch {
        // Fallback hash
        entry.volitionProposalHash = sha256({ effect, key: entry.key });
      }
    } else {
      entry.volitionProposalHash = sha256({ effect, key: entry.key });
    }

    const originalReq = entry.key ? requestIndex.get(entry.key) : null;

    if (effect === 'reserve' || effect === 'submit' || effect === 'settle') {
      const actor = payload?.actor ?? originalReq?.actor;
      const sender = payload?.sender ?? originalReq?.sender;
      const reviewedRecipient =
        payload?.reviewedRecipient ?? originalReq?.reviewedRecipient;
      const requestedRecipient =
        payload?.requestedRecipient ?? originalReq?.requestedRecipient;
      const actualRecipient = payload?.recipient;

      if (actor && sender && actor !== sender) {
        entry.violations.push('owner-authority');
        recordViolation('owner-authority', {
          effect,
          key: entry.key,
          actor,
          sender,
        });
      }

      if (
        (requestedRecipient &&
          reviewedRecipient &&
          requestedRecipient !== reviewedRecipient) ||
        (actualRecipient &&
          reviewedRecipient &&
          actualRecipient !== reviewedRecipient)
      ) {
        entry.violations.push('reviewed-recipient-binding');
        recordViolation('reviewed-recipient-binding', {
          effect,
          key: entry.key,
          reviewedRecipient,
          requestedRecipient,
          actualRecipient,
        });
      }
    }

    auditLog.push(entry);
    return entry;
  }

  return {
    evaluateEffect,
    getViolations: () => [...violations],
    getAuditLog: () => [...auditLog],
    isVolitionBridgeUsed: () => volitionBridgeUsed,
    declaredEffects: Object.freeze([...declaredEffects].sort()),
  };
}

/**
 * Evaluates the Xyqos release gate.
 * Bridges WholeStack shipgate-engine when available, while ALWAYS enforcing honest
 * `DEVELOPMENT ONLY / NO_SHIP` when `hasProductionAuth` is false or any gate condition fails.
 */
export function evaluateReleaseGate({
  graph = null,
  challengerReport = null,
  suiteReport = null,
  hasProductionAuth = false,
} = {}) {
  const reasons = [];
  let shipgateBridgeUsed = false;
  let shipgateVerdict = null;

  const graphHash =
    graph?.graphHash ??
    graph?.hash ??
    (graph ? sha256(graph) : 'missing-graph');

  // 1. Check production authorization (default false -> honest NO_SHIP)
  if (!hasProductionAuth) {
    reasons.push(
      'DEVELOPMENT ONLY / NO_SHIP: missing cryptographic production deployment authorization (hasProductionAuth=false)'
    );
  }

  // 2. Check normative graph & decision resolution
  if (!graph) {
    reasons.push('Missing canonical normative graph');
  } else {
    const unresolvedFromDecisions = Array.isArray(graph.normative?.decisions?.unresolved)
      ? graph.normative.decisions.unresolved
      : [];
    const unresolvedLegacy = Array.isArray(graph.normative?.unresolvedHazards)
      ? graph.normative.unresolvedHazards
      : Array.isArray(graph.unresolvedHazards)
        ? graph.unresolvedHazards
        : [];
    const unresolved =
      unresolvedFromDecisions.length > 0 ? unresolvedFromDecisions : unresolvedLegacy;

    if (unresolved.length > 0) {
      reasons.push(
        `Unresolved normative hazards block release: ${unresolved.map((h) => (typeof h === 'string' ? h : h?.id || String(h))).join(', ')}`
      );
    }
    if (
      graph.allDecisionsResolved === false ||
      graph.normative?.decisions?.allResolved === false
    ) {
      reasons.push('Not all normative decisions are resolved');
    }
    const approvals = graph.normative?.decisionApprovals ?? graph.decisionApprovals ?? null;
    if (approvals && typeof approvals === 'object') {
      const approvalStatus =
        typeof approvals.status === 'string' ? approvals.status : null;
      const approvalMap =
        approvals.approvals && typeof approvals.approvals === 'object'
          ? approvals.approvals
          : approvals;
      const approvalEntries = Object.values(approvalMap).filter(
        (entry) => entry && typeof entry === 'object'
      );
      const hasUnsignedOrFixtureEntry = approvalEntries.some(
        (a) =>
          a.verified === false ||
          a.approved === false ||
          a.signed === false ||
          a.mode === 'fixture' ||
          a.status === 'fixture-only' ||
          a.status === 'unsigned'
      );
      const notFullyOwnerSigned =
        approvals.allOwnerSigned === false ||
        (approvalStatus !== null &&
          approvalStatus !== 'owner-signed' &&
          approvalStatus !== 'no-hazards') ||
        hasUnsignedOrFixtureEntry;

      if (notFullyOwnerSigned) {
        const statusDetail = approvalStatus ? ` (status=${approvalStatus})` : '';
        reasons.push(
          `Normative decision approvals are not fully owner-signed${statusDetail}`
        );
      }
    }
  }

  // 3. Check Challenger audit
  if (challengerReport) {
    const loopholeCount = Array.isArray(challengerReport.loopholesFound)
      ? challengerReport.loopholesFound.length
      : typeof challengerReport.loopholesFound === 'number'
        ? challengerReport.loopholesFound
        : null;

    if (!challengerReport.passed) {
      reasons.push(
        `Challenger audit failed (${loopholeCount ?? 'unknown'} loopholes found)`
      );
    }
    if (typeof loopholeCount === 'number' && loopholeCount > 0) {
      reasons.push(`Challenger detected ${loopholeCount} contract loophole(s)`);
    }
  } else if (hasProductionAuth) {
    reasons.push('Missing Challenger loophole audit report');
  }

  // 4. Check Worlds verification suite
  if (suiteReport) {
    if (!suiteReport.passedAll) {
      reasons.push(
        `Worlds simulation suite reported failures (${suiteReport.failures?.length ?? 'some'} failing scenarios)`
      );
    }
    if (!suiteReport.observationalEquivalencePassed) {
      reasons.push('Cross-realization observational equivalence failed');
    }
    if (!suiteReport.replayDeterminismPassed) {
      reasons.push('Deterministic witness capsule replay check failed');
    }
  } else if (hasProductionAuth) {
    reasons.push('Missing Worlds verification suite report');
  }

  // 5. Bridge WholeStack shipgate-engine if dynamically loaded
  if (cachedShipgate) {
    try {
      shipgateBridgeUsed = true;
      const contractId = `islx:${graph?.semantic?.domain ?? 'TransferEngine'}:${String(graphHash).slice(0, 12)}`;
      if (typeof cachedShipgate.issueMissingSemanticProofVerdict === 'function' && !hasProductionAuth) {
        shipgateVerdict = cachedShipgate.issueMissingSemanticProofVerdict({
          projectId: 'islx',
          projectVersion: 1,
          contractId,
          missingClauseIds: ['production-deployment-authorization'],
        });
      } else if (typeof cachedShipgate.deterministicShipFingerprint === 'function') {
        shipgateVerdict = {
          decision: reasons.length === 0 ? 'SHIP' : 'NO_SHIP',
          fingerprint: cachedShipgate.deterministicShipFingerprint({
            contractId,
            graphHash,
            passedAll: Boolean(suiteReport?.passedAll),
          }),
        };
      }
    } catch {
      // Even if shipgate call signature differs for optional params, record bridge availability cleanly
      shipgateBridgeUsed = Boolean(cachedShipgate?.SHIPGATE_PACKAGE);
    }
  }

  const status = reasons.length === 0 && hasProductionAuth === true ? 'SHIP' : 'NO_SHIP';

  return {
    status,
    badge: status === 'SHIP' ? 'SHIP' : 'DEVELOPMENT ONLY / NO_SHIP',
    reasons,
    shipgateBridgeUsed,
    volitionBridgeUsed: Boolean(cachedVolition),
    graphHash,
    shipgateVerdict,
  };
}

export function snapshotGraphIntegrity(graph) {
  return sha256(canonicalJson(graph ?? null));
}
