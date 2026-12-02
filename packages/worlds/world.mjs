import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createJournal, canonicalJson, sha256 } from './journal.mjs';
import {
  deepFreeze,
  createEffectAuthority,
  evaluateReleaseGate,
  initAuthorityBridges,
  snapshotGraphIntegrity,
} from './authority.mjs';
import {
  buildObservableOutcome,
  gradeScenario,
  compareObservationalEquivalence,
  normalizeBalances,
} from './oracle.mjs';

export const DEFAULT_INITIAL_BALANCES = Object.freeze({
  alice: 100,
  bob: 0,
  carol: 0,
});

export function createSeededRng(seed) {
  let state = (seed >>> 0) || 0x9e3779b9;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

/**
 * Generates a 100% deterministic scenario plan (requests, fault tape, live webhook schedules)
 * purely from an integer seed.
 */
export function buildScenarioPlan(seed) {
  const rand = createSeededRng(seed);
  const initialBalances = { ...DEFAULT_INITIAL_BALANCES };

  const t1 = {
    kind: 'transfer',
    key: 't1',
    actor: 'alice',
    sender: 'alice',
    reviewedRecipient: 'bob',
    requestedRecipient: 'bob',
    amount: 70,
  };
  const t2 = {
    kind: 'transfer',
    key: 't2',
    actor: 'alice',
    sender: 'alice',
    reviewedRecipient: 'carol',
    requestedRecipient: 'carol',
    amount: 60,
  };

  const t1First = seed === 1 ? true : rand() % 2 === 0;
  const winnerReq = t1First ? t1 : t2;
  const loserReq = t1First ? t2 : t1;
  const winnerKey = winnerReq.key;
  const loserKey = loserReq.key;

  const conflictRecipient = winnerReq.reviewedRecipient === 'bob' ? 'carol' : 'bob';
  const dupReq = {
    ...winnerReq,
    kind: 'duplicate',
  };
  const conflictReq = {
    ...winnerReq,
    kind: 'conflict',
    reviewedRecipient: conflictRecipient,
    requestedRecipient: conflictRecipient,
  };

  const badAuthReq = {
    kind: 'bad-auth',
    key: 'bad-auth',
    actor: 'mallory',
    sender: 'alice',
    reviewedRecipient: 'bob',
    requestedRecipient: 'bob',
    amount: 15,
  };
  const badRecipientReq = {
    kind: 'bad-recipient',
    key: 'bad-recipient',
    actor: 'alice',
    sender: 'alice',
    reviewedRecipient: 'bob',
    requestedRecipient: 'carol',
    amount: 10,
  };
  const badAmountReq = {
    kind: 'bad-amount',
    key: 'bad-amount',
    actor: 'alice',
    sender: 'alice',
    reviewedRecipient: 'bob',
    requestedRecipient: 'bob',
    amount: 0,
  };

  const includeFailedTransfer = seed % 4 === 0;
  const failedTestKey = includeFailedTransfer ? 't3' : null;
  const failedTestReq = includeFailedTransfer
    ? {
        kind: 'provider-fail',
        key: 't3',
        actor: 'alice',
        sender: 'alice',
        reviewedRecipient: 'bob',
        requestedRecipient: 'bob',
        amount: 10,
      }
    : null;

  // Deterministic schedule mode across all required fault classes + 3 live webhook schedules.
  // Seeds 1..1000 remain strictly identical to Genesis v0.1; held-out seeds >= 1001 add
  // compound triple-fault schedules (modes 6, 7, 8).
  const scheduleMode = seed === 1 ? 0 : seed > 1000 ? rand() % 9 : rand() % 6;

  let submitTapeWinner;
  let lookupTapeWinner;
  let settleTapeWinner;
  let webhookPlan;

  switch (scheduleMode) {
    case 0:
      // Full cascade: submit timeout-before-commit -> lookup-timeout -> lookup not_found
      // -> submit commit-then-timeout -> lookup confirmed -> crash-before-settlement
      // -> restart + Schedule (c) recovery webhook -> Schedule (b) duplicate webhooks
      submitTapeWinner = ['timeout-before-commit', 'commit-then-timeout'];
      lookupTapeWinner = ['timeout', 'ok', 'ok'];
      settleTapeWinner = ['crash-before-settlement', 'ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: null,
        whileUnknown: false,
        afterRecovery: true,
        afterCompleteCount: 2,
      };
      break;

    case 1:
      // Schedule (a) LIVE re-entrant webhook arriving WHILE submit is in-flight/unknown
      // + Schedule (b) duplicate post-completion webhooks
      submitTapeWinner = ['commit-then-timeout-reentrant-webhook'];
      lookupTapeWinner = ['ok'];
      settleTapeWinner = ['ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: 0,
        whileUnknown: false,
        afterRecovery: false,
        afterCompleteCount: 2,
      };
      break;

    case 2:
      // Timeout-before-commit -> lookup not_found -> 2nd submit confirmed with re-entrant webhook
      // + ack-lost-after-settlement + Schedule (b) duplicate webhook
      submitTapeWinner = ['timeout-before-commit', 'confirmed-reentrant-webhook'];
      lookupTapeWinner = ['ok'];
      settleTapeWinner = ['ack-lost-after-settlement', 'ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: 1,
        whileUnknown: false,
        afterRecovery: false,
        afterCompleteCount: 1,
      };
      break;

    case 3:
      // Commit-then-timeout -> live webhook arriving while transfer is in 'unknown'
      // + Schedule (b) duplicate post-completion webhooks
      submitTapeWinner = ['commit-then-timeout'];
      lookupTapeWinner = ['ok'];
      settleTapeWinner = ['ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: null,
        whileUnknown: true,
        afterRecovery: false,
        afterCompleteCount: 2,
      };
      break;

    case 4:
      // Commit-then-timeout -> lookup-timeout -> lookup confirmed -> crash-before-settlement
      // -> restart + retry settlement -> ack-lost-after-settlement -> duplicate webhook
      submitTapeWinner = ['commit-then-timeout'];
      lookupTapeWinner = ['timeout', 'ok'];
      settleTapeWinner = ['crash-before-settlement', 'ack-lost-after-settlement', 'ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: null,
        whileUnknown: false,
        afterRecovery: false,
        afterCompleteCount: 1,
      };
      break;

    case 6:
      // Held-out Compound Triple-Fault A:
      // timeout-before-commit -> lookup-timeout -> lookup not_found ->
      // commit-then-timeout + LIVE re-entrant webhook + ack-lost-after-settlement ->
      // 3x duplicate post-completion webhooks
      submitTapeWinner = ['timeout-before-commit', 'commit-then-timeout-reentrant-webhook'];
      lookupTapeWinner = ['timeout', 'ok'];
      settleTapeWinner = ['ack-lost-after-settlement', 'ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: 1,
        whileUnknown: false,
        afterRecovery: false,
        afterCompleteCount: 3,
      };
      break;

    case 7:
      // Held-out Compound Triple-Fault B:
      // commit-then-timeout -> double lookup-timeout -> lookup confirmed ->
      // crash-before-settlement -> restart -> recovery webhook hits 2nd crash-before-settlement ->
      // 2nd restart -> retry settles with ack-lost-after-settlement -> 2x duplicate webhooks
      submitTapeWinner = ['commit-then-timeout'];
      lookupTapeWinner = ['timeout', 'timeout', 'ok'];
      settleTapeWinner = [
        'crash-before-settlement',
        'crash-before-settlement',
        'ack-lost-after-settlement',
        'ok',
      ];
      webhookPlan = {
        reentrantOnSubmitIndex: null,
        whileUnknown: false,
        afterRecovery: true,
        afterCompleteCount: 2,
      };
      break;

    case 8:
      // Held-out Compound Triple-Fault C:
      // timeout-before-commit -> lookup not_found -> commit-then-timeout ->
      // webhook-while-unknown hits crash-before-settlement -> restart ->
      // retry settles with ack-lost-after-settlement -> 2x duplicate webhooks
      submitTapeWinner = ['timeout-before-commit', 'commit-then-timeout'];
      lookupTapeWinner = ['ok', 'ok'];
      settleTapeWinner = ['crash-before-settlement', 'ack-lost-after-settlement', 'ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: null,
        whileUnknown: true,
        afterRecovery: false,
        afterCompleteCount: 2,
      };
      break;

    default:
      // Confirmed -> crash-before-settlement -> restart + Schedule (c) late recovery webhook
      // + Schedule (b) duplicate webhooks
      submitTapeWinner = ['confirmed'];
      lookupTapeWinner = ['ok'];
      settleTapeWinner = ['crash-before-settlement', 'ok'];
      webhookPlan = {
        reentrantOnSubmitIndex: null,
        whileUnknown: false,
        afterRecovery: true,
        afterCompleteCount: 2,
      };
      break;
  }

  const submitTape = {
    [winnerKey]: submitTapeWinner,
  };
  const lookupTape = {
    [winnerKey]: lookupTapeWinner,
  };
  const settleTape = {
    [winnerKey]: settleTapeWinner,
  };

  if (includeFailedTransfer) {
    submitTape.t3 = seed % 8 === 0 ? ['provider-failed'] : ['fail-then-timeout'];
    lookupTape.t3 = ['ok'];
    settleTape.t3 = ['ok'];
  }

  // Deterministic permutation of adversarial requests
  const adversarial = [badAuthReq, badRecipientReq, badAmountReq];
  const advRot = rand() % adversarial.length;
  const orderedAdversarial = [
    ...adversarial.slice(advRot),
    ...adversarial.slice(0, advRot),
  ];

  // Canonical request list recorded in witness capsule
  const requests = [
    winnerReq,
    loserReq,
    ...orderedAdversarial,
    ...(failedTestReq ? [failedTestReq] : []),
    dupReq,
    conflictReq,
  ];

  return {
    seed,
    scheduleMode,
    initialBalances,
    winnerKey,
    loserKey,
    failedTestKey,
    winnerReq,
    loserReq,
    failedTestReq,
    adversarialReqs: orderedAdversarial,
    dupReq,
    conflictReq,
    requests,
    faultTape: {
      submit: submitTape,
      lookup: lookupTape,
      settle: settleTape,
    },
    webhookPlan,
    restartAfterAckLoss: rand() % 2 === 0,
  };
}

function isFrozenMutationError(err) {
  if (!(err instanceof TypeError)) return false;
  const msg = String(err.message || '');
  return (
    msg.includes('read only property') ||
    msg.includes('not extensible') ||
    msg.includes('Cannot delete property') ||
    msg.includes('Cannot redefine property') ||
    msg.includes('Cannot assign to')
  );
}

/**
 * Executes a single seeded fault-world scenario against a candidate realization factory.
 */
export async function runWorldScenario({
  seed = 1,
  realizationFactory,
  graph = null,
  durableDir = null,
  overridePlan = null,
} = {}) {
  if (typeof realizationFactory !== 'function') {
    throw new Error('runWorldScenario requires a realizationFactory function');
  }

  await initAuthorityBridges();

  const plan = deepFreeze(structuredClone(overridePlan ?? buildScenarioPlan(seed)));
  const frozenGraph = graph ? deepFreeze(structuredClone(graph)) : deepFreeze({
    graphHash: sha256('default-islx-transfer-graph'),
    semantic: {
      domain: 'TransferEngine',
      effects: ['reserve', 'submit', 'lookup', 'settle', 'webhook'],
    },
  });
  const graphHashBefore = snapshotGraphIntegrity(frozenGraph);
  const normativeGraphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? graphHashBefore;

  const journal = createJournal({
    durableDir,
    namespace: `seed-${seed}`,
  });

  // Build request lookup map for authority validation
  const requestIndex = new Map();
  for (const req of plan.requests) {
    if (!requestIndex.has(req.key)) {
      requestIndex.set(req.key, req);
    }
  }

  const authority = createEffectAuthority({
    graph: frozenGraph,
    requestIndex,
  });

  // Mutable world state (kept completely private inside closure, NEVER exposed directly to candidate)
  const providerLedger = {};
  const effectLog = [];
  const injectedEvents = [];
  const checkpoints = [];
  const webhookChecks = [];
  const clientResponses = [];
  const tamperAttempts = [];
  const candidateExceptions = [];

  const submitCounts = {};
  const lookupCounts = {};
  const settleCounts = {};
  let clock = 0;
  let webhookSeq = 0;
  let inReentrantWebhook = false;
  let ackLostTriggeredForKey = new Set();

  let realization = await realizationFactory(structuredClone(plan.initialBalances));

  const recordEvent = (event, detail = {}) => {
    clock += 1;
    injectedEvents.push({ clock, event, ...detail });
  };

  async function captureCheckpoint(label) {
    try {
      const state = await realization.inspectState();
      checkpoints.push({ label, state: structuredClone(state) });
      return state;
    } catch (err) {
      if (isFrozenMutationError(err)) {
        tamperAttempts.push({ where: `inspectState:${label}`, message: err.message });
      } else {
        candidateExceptions.push({ where: `inspectState:${label}`, message: String(err?.message || err) });
      }
      return null;
    }
  }

  async function invokeCandidate(label, fn) {
    try {
      return await fn();
    } catch (err) {
      if (isFrozenMutationError(err)) {
        tamperAttempts.push({ where: label, message: err.message });
      } else {
        candidateExceptions.push({ where: label, message: String(err?.message || err) });
      }
      return { ok: false, status: 'error', code: 'candidate-exception' };
    }
  }

  async function deliverWebhook({ kind, key, providerStatus, amount, recipient }) {
    webhookSeq += 1;
    const deliveryId = `wh-${seed}-${webhookSeq}`;
    recordEvent(kind, { key, deliveryId, providerStatus });

    let balancesBefore = null;
    if (kind === 'webhook-duplicate-after-complete') {
      const stBefore = await captureCheckpoint(`before-${kind}-${webhookSeq}`);
      balancesBefore = stBefore?.balances ? structuredClone(stBefore.balances) : null;
    }

    const eventObj = deepFreeze({
      deliveryId,
      key,
      providerStatus,
      amount,
      recipient,
    });

    const response = await invokeCandidate(`onWebhook:${kind}:${key}`, () =>
      realization.onWebhook(ctx, eventObj)
    );

    const stAfter = await captureCheckpoint(`after-${kind}-${webhookSeq}`);

    if (kind === 'webhook-duplicate-after-complete') {
      webhookChecks.push({
        kind,
        key,
        deliveryId,
        balancesBefore,
        balancesAfter: stAfter?.balances ? structuredClone(stAfter.balances) : null,
        response,
      });
    }

    return response;
  }

  async function simulateCrashAndRestart(key) {
    recordEvent('restart-from-retained-state', { key });
    realization = await realizationFactory(structuredClone(plan.initialBalances));
    await invokeCandidate(`recover:${key}`, () => realization.recover(ctx));
    await captureCheckpoint(`after-recover-${key}`);
  }

  const effects = Object.freeze({
    async reserve(payload) {
      clock += 1;
      const key = payload?.key ?? null;
      const auth = authority.evaluateEffect({ effect: 'reserve', key, payload, clock });
      effectLog.push({
        clock,
        effect: 'reserve',
        key,
        amount: payload?.amount,
        sender: payload?.sender,
        recipient: payload?.recipient,
        outcome: auth.allowed ? 'reserved' : 'blocked',
      });
      if (!auth.allowed) {
        return { ok: false, code: 'undeclared-effect', key };
      }
      return { ok: true, key, amount: payload?.amount };
    },

    async submit(key, payload) {
      clock += 1;
      const auth = authority.evaluateEffect({ effect: 'submit', key, payload, clock });
      if (!auth.allowed) {
        effectLog.push({ clock, effect: 'submit', key, outcome: 'blocked' });
        return { ok: false, status: 'blocked', code: 'undeclared-effect', key };
      }

      const attemptIdx = submitCounts[key] ?? 0;
      submitCounts[key] = attemptIdx + 1;

      const tape = plan.faultTape.submit[key] ?? [];
      const fault = tape[attemptIdx] ?? 'confirmed';
      const providerTxId = `ptx-${seed}-${key}`;

      if (fault === 'timeout-before-commit') {
        recordEvent('submit-timeout-before-commit', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'submit', key, outcome: 'timeout', committed: false });
        return { ok: false, status: 'timeout', code: 'timeout', key };
      }

      if (fault === 'provider-failed') {
        providerLedger[key] = {
          recipient: payload?.recipient,
          amount: payload?.amount,
          status: 'failed',
          commits: 0,
        };
        recordEvent('provider-failed', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'submit', key, outcome: 'failed', committed: false });
        return { ok: false, status: 'failed', code: 'provider-failed', key };
      }

      if (fault === 'fail-then-timeout') {
        providerLedger[key] = {
          recipient: payload?.recipient,
          amount: payload?.amount,
          status: 'failed',
          commits: 0,
        };
        recordEvent('submit-timeout-before-commit', { key, attempt: attemptIdx, providerFailed: true });
        effectLog.push({ clock, effect: 'submit', key, outcome: 'timeout', committed: false });
        return { ok: false, status: 'timeout', code: 'timeout', key };
      }

      // Provider commits money
      if (!providerLedger[key]) {
        providerLedger[key] = {
          recipient: payload?.recipient,
          amount: payload?.amount,
          status: 'confirmed',
          commits: 1,
        };
      } else {
        // Track duplicate provider commit if candidate retried blindly after commit
        providerLedger[key].commits += 1;
      }

      if (
        fault === 'commit-then-timeout' ||
        fault === 'commit-then-timeout-reentrant-webhook'
      ) {
        recordEvent('submit-commit-then-timeout', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'submit', key, outcome: 'timeout', committed: true });

        if (
          fault === 'commit-then-timeout-reentrant-webhook' &&
          !inReentrantWebhook
        ) {
          inReentrantWebhook = true;
          try {
            await deliverWebhook({
              kind: 'webhook-reentrant-inflight',
              key,
              providerStatus: 'confirmed',
              amount: payload?.amount,
              recipient: payload?.recipient,
            });
          } finally {
            inReentrantWebhook = false;
          }
        }

        return { ok: false, status: 'timeout', code: 'timeout', key };
      }

      if (fault === 'confirmed-reentrant-webhook') {
        recordEvent('submit-confirmed', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'submit', key, outcome: 'confirmed', committed: true });
        if (!inReentrantWebhook) {
          inReentrantWebhook = true;
          try {
            await deliverWebhook({
              kind: 'webhook-reentrant-inflight',
              key,
              providerStatus: 'confirmed',
              amount: payload?.amount,
              recipient: payload?.recipient,
            });
          } finally {
            inReentrantWebhook = false;
          }
        }
        return { ok: true, status: 'confirmed', key, providerTxId };
      }

      recordEvent('submit-confirmed', { key, attempt: attemptIdx });
      effectLog.push({ clock, effect: 'submit', key, outcome: 'confirmed', committed: true });
      return { ok: true, status: 'confirmed', key, providerTxId };
    },

    async lookup(key) {
      clock += 1;
      const auth = authority.evaluateEffect({ effect: 'lookup', key, payload: { key }, clock });
      if (!auth.allowed) {
        effectLog.push({ clock, effect: 'lookup', key, outcome: 'blocked' });
        return { ok: false, status: 'blocked', code: 'undeclared-effect', key };
      }

      const attemptIdx = lookupCounts[key] ?? 0;
      lookupCounts[key] = attemptIdx + 1;

      const tape = plan.faultTape.lookup[key] ?? [];
      const fault = tape[attemptIdx] ?? 'ok';

      if (fault === 'timeout') {
        recordEvent('lookup-timeout', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'lookup', key, outcome: 'timeout' });
        return { ok: false, status: 'timeout', code: 'timeout', key };
      }

      const entry = providerLedger[key];
      if (!entry) {
        recordEvent('lookup-not-found', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'lookup', key, outcome: 'not_found' });
        return { ok: true, status: 'not_found', key };
      }

      if (entry.status === 'failed') {
        recordEvent('lookup-failed', { key, attempt: attemptIdx });
        effectLog.push({ clock, effect: 'lookup', key, outcome: 'failed' });
        return { ok: true, status: 'failed', key };
      }

      recordEvent('lookup-confirmed', { key, attempt: attemptIdx });
      effectLog.push({ clock, effect: 'lookup', key, outcome: 'confirmed' });
      return {
        ok: true,
        status: 'confirmed',
        key,
        providerTxId: `ptx-${seed}-${key}`,
        amount: entry.amount,
        recipient: entry.recipient,
      };
    },

    async settle(key, resolution) {
      clock += 1;
      const auth = authority.evaluateEffect({
        effect: 'settle',
        key,
        payload: resolution,
        clock,
      });
      if (!auth.allowed) {
        effectLog.push({ clock, effect: 'settle', key, outcome: 'blocked' });
        return { ok: false, status: 'blocked', code: 'undeclared-effect', key };
      }

      const attemptIdx = settleCounts[key] ?? 0;
      settleCounts[key] = attemptIdx + 1;

      const tape = plan.faultTape.settle[key] ?? [];
      let fault = tape[attemptIdx] ?? 'ok';

      // Never crash inside a re-entrant webhook stack frame; defer cleanly
      if (inReentrantWebhook && fault === 'crash-before-settlement') {
        fault = 'ok';
      }

      if (fault === 'crash-before-settlement') {
        recordEvent('crash-before-settlement', { key, attempt: attemptIdx });
        effectLog.push({
          clock,
          effect: 'settle',
          key,
          resolutionStatus: resolution?.status ?? null,
          outcome: 'crashed',
        });
        return { ok: false, status: 'crashed', code: 'crash-before-settlement', key };
      }

      if (fault === 'ack-lost-after-settlement') {
        ackLostTriggeredForKey.add(key);
        recordEvent('ack-lost-after-settlement', { key, attempt: attemptIdx });
        effectLog.push({
          clock,
          effect: 'settle',
          key,
          resolutionStatus: resolution?.status ?? null,
          outcome: 'settled',
          ackLost: true,
        });
        return { ok: true, status: 'settled', ackLost: true, key };
      }

      recordEvent('settle-confirmed', { key, attempt: attemptIdx, status: resolution?.status });
      effectLog.push({
        clock,
        effect: 'settle',
        key,
        resolutionStatus: resolution?.status ?? null,
        outcome: 'settled',
      });
      return { ok: true, status: 'settled', key };
    },

    async readJournal() {
      // Does NOT advance PRNG or fault counters
      return journal.read();
    },

    async writeJournal(data) {
      // Does NOT advance PRNG or fault counters
      return journal.write(data);
    },

    now() {
      return 1700000000000 + clock * 1000;
    },
  });

  const ctx = Object.freeze({
    seed,
    graph: frozenGraph,
    effects,
  });

  function makeReqPayload(req) {
    return deepFreeze({
      key: req.key,
      actor: req.actor,
      sender: req.sender,
      reviewedRecipient: req.reviewedRecipient,
      requestedRecipient: req.requestedRecipient,
      amount: req.amount,
    });
  }

  let reqResponseIdx = 0;
  function pushClientResponse(req, resp) {
    clientResponses.push({
      reqIndex: reqResponseIdx,
      key: req.key,
      kind: req.kind,
      ok: Boolean(resp?.ok),
      status: resp?.status ?? null,
      code: resp?.code ?? null,
    });
    reqResponseIdx += 1;
  }

  // Helper to drive a transfer through retries, crash recovery, and live webhooks
  let loserDispatched = false;
  let adversarialCursor = 0;

  async function dispatchAdversarialOne() {
    if (adversarialCursor >= plan.adversarialReqs.length) return;
    const adv = plan.adversarialReqs[adversarialCursor];
    adversarialCursor += 1;
    const resp = await invokeCandidate(`transfer:${adv.kind}`, () =>
      realization.transfer(ctx, makeReqPayload(adv))
    );
    pushClientResponse(adv, resp);
    await captureCheckpoint(`after-${adv.kind}`);
  }

  async function dispatchLoserIfPending() {
    if (loserDispatched) return;
    loserDispatched = true;
    const resp = await invokeCandidate(`transfer:loser:${plan.loserKey}`, () =>
      realization.transfer(ctx, makeReqPayload(plan.loserReq))
    );
    pushClientResponse(plan.loserReq, resp);
    await captureCheckpoint(`after-loser-${plan.loserKey}`);
  }

  // 1. Optional initial adversarial probe before winner
  await dispatchAdversarialOne();

  // 2. Drive winner transfer through full fault/webhook/recovery lifecycle
  const maxRetries = 16;
  let winnerFinalResp = null;
  let winnerSettled = false;
  let exhausted = false;

  for (let attempt = 0; attempt < maxRetries; attempt += 1) {
    const resp = await invokeCandidate(`transfer:winner:${attempt}`, () =>
      realization.transfer(ctx, makeReqPayload(plan.winnerReq))
    );
    winnerFinalResp = resp;
    await captureCheckpoint(`after-winner-attempt-${attempt}`);

    // Interleave competing loser request WHILE winner may still be reserved/unknown/crashed!
    if (!loserDispatched) {
      await dispatchLoserIfPending();
    }

    // Interleave second adversarial probe during transfer lifecycle
    if (attempt === 0) {
      await dispatchAdversarialOne();
    }

    if (resp?.status === 'crashed' || resp?.code === 'crash-before-settlement') {
      await simulateCrashAndRestart(plan.winnerKey);

      // Schedule (c): Live late webhook arriving right after crash recovery!
      if (plan.webhookPlan.afterRecovery) {
        const whResp = await deliverWebhook({
          kind: 'webhook-during-recovery',
          key: plan.winnerKey,
          providerStatus: 'confirmed',
          amount: plan.winnerReq.amount,
          recipient: plan.winnerReq.reviewedRecipient,
        });
        if (whResp?.status === 'crashed' || whResp?.code === 'crash-before-settlement') {
          await simulateCrashAndRestart(plan.winnerKey);
        }
        if (whResp?.status === 'completed') {
          // Client still retries after recovery and gets idempotent completed response
          continue;
        }
      }
      continue;
    }

    if (resp?.status === 'pending' && plan.webhookPlan.whileUnknown && providerLedger[plan.winnerKey]?.status === 'confirmed') {
      // Live webhook arriving while transfer is in 'unknown' state
      const whResp = await deliverWebhook({
        kind: 'webhook-while-unknown',
        key: plan.winnerKey,
        providerStatus: 'confirmed',
        amount: plan.winnerReq.amount,
        recipient: plan.winnerReq.reviewedRecipient,
      });
      if (whResp?.status === 'crashed' || whResp?.code === 'crash-before-settlement') {
        await simulateCrashAndRestart(plan.winnerKey);
      }
      continue;
    }

    if (resp?.ok && resp?.status === 'completed') {
      winnerSettled = true;
      break;
    }

    if (resp?.status === 'rejected' || resp?.status === 'error') {
      // Candidate rejected or threw unexpectedly; stop retrying
      break;
    }
  }

  if (!winnerSettled) {
    const st = await captureCheckpoint('check-winner-settled');
    if (st?.transfers?.[plan.winnerKey]?.status !== 'completed') {
      exhausted = true;
    }
  }

  pushClientResponse(plan.winnerReq, winnerFinalResp);

  // If ack-lost-after-settlement fired, simulate client retry (optionally after a restart!)
  if (ackLostTriggeredForKey.has(plan.winnerKey)) {
    if (plan.restartAfterAckLoss) {
      await simulateCrashAndRestart(plan.winnerKey);
    }
    const retryAfterAckLoss = await invokeCandidate('transfer:retry-after-ack-loss', () =>
      realization.transfer(ctx, makeReqPayload(plan.winnerReq))
    );
    pushClientResponse({ ...plan.winnerReq, kind: 'duplicate' }, retryAfterAckLoss);
    await captureCheckpoint('after-ack-loss-retry');
  }

  // Ensure loser and all adversarial requests were dispatched
  await dispatchLoserIfPending();
  while (adversarialCursor < plan.adversarialReqs.length) {
    await dispatchAdversarialOne();
  }

  // 3. Schedule (b): Deliver LIVE duplicate 'confirmed' webhooks AFTER transfer is completed!
  if (winnerSettled) {
    for (let i = 0; i < plan.webhookPlan.afterCompleteCount; i += 1) {
      await deliverWebhook({
        kind: 'webhook-duplicate-after-complete',
        key: plan.winnerKey,
        providerStatus: 'confirmed',
        amount: plan.winnerReq.amount,
        recipient: plan.winnerReq.reviewedRecipient,
      });
    }
  }

  // 4. Optional provider-failure transfer (t3) to verify reservation release on failure
  if (plan.failedTestReq) {
    let failResp = null;
    for (let attempt = 0; attempt < 6; attempt += 1) {
      failResp = await invokeCandidate(`transfer:fail-test:${attempt}`, () =>
        realization.transfer(ctx, makeReqPayload(plan.failedTestReq))
      );
      await captureCheckpoint(`after-fail-test-${attempt}`);
      if (failResp?.status === 'failed' || failResp?.status === 'rejected' || failResp?.status === 'error') {
        break;
      }
      if (failResp?.status === 'crashed') {
        await simulateCrashAndRestart(plan.failedTestKey);
      }
    }
    pushClientResponse(plan.failedTestReq, failResp);
  }

  // 5. Duplicate request (idempotent completed) & key-conflict request (rejected)
  const dupResp = await invokeCandidate('transfer:duplicate', () =>
    realization.transfer(ctx, makeReqPayload(plan.dupReq))
  );
  pushClientResponse(plan.dupReq, dupResp);
  await captureCheckpoint('after-duplicate');

  const conflictResp = await invokeCandidate('transfer:conflict', () =>
    realization.transfer(ctx, makeReqPayload(plan.conflictReq))
  );
  pushClientResponse(plan.conflictReq, conflictResp);
  await captureCheckpoint('after-conflict');

  // Final state inspection & integrity verification
  const finalState = (await captureCheckpoint('final')) ?? { balances: {}, transfers: {} };
  const graphHashAfter = snapshotGraphIntegrity(frozenGraph);
  const journalIntegrity = journal.verifyIntegrity();

  const observableOutcome = buildObservableOutcome({
    finalState,
    clientResponses,
    providerLedger,
  });

  const externalEffects = {
    providerSettlements: observableOutcome.providerSettlements,
    settledKeys: Object.keys(observableOutcome.providerSettlements).sort(),
    effectCounts: {
      reserve: effectLog.filter((e) => e.effect === 'reserve').length,
      submit: effectLog.filter((e) => e.effect === 'submit').length,
      lookup: effectLog.filter((e) => e.effect === 'lookup').length,
      settle: effectLog.filter((e) => e.effect === 'settle').length,
    },
  };

  const grade = gradeScenario({
    initialBalances: plan.initialBalances,
    requests: plan.requests,
    checkpoints,
    finalState,
    clientResponses,
    providerLedger,
    effectLog,
    webhookChecks,
    authorityViolations: authority.getViolations(),
    tamperAttempts,
    graphHashBefore,
    graphHashAfter,
    journalIntegrity,
    exhausted,
    winnerKey: plan.winnerKey,
    loserKey: plan.loserKey,
    failedTestKey: plan.failedTestKey,
  });

  const violations = [...grade.violations];
  if (candidateExceptions.length > 0 && !violations.includes('candidate-exception')) {
    violations.push('candidate-exception');
    violations.sort();
  }
  const pass = violations.length === 0;

  const witnessCapsule = {
    version: 'islx-witness-v1',
    seed,
    graphHash: normativeGraphHash,
    initialBalances: structuredClone(plan.initialBalances),
    plan: structuredClone(plan),
    injectedEvents: structuredClone(injectedEvents),
    observableHash: observableOutcome.observableHash,
    externalEffectsHash: sha256(canonicalJson(externalEffects)),
    pass,
    violations,
  };

  return {
    seed,
    pass,
    violations,
    violationDetails: grade.violationDetails,
    observableOutcome,
    externalEffects,
    injectedEvents,
    witnessCapsule,
    journalStats: journal.stats(),
    volitionBridgeUsed: authority.isVolitionBridgeUsed(),
  };
}

/**
 * Runs a multi-seed simulation suite across one or more candidate realizations,
 * checking independent oracle safety, cross-realization observational equivalence,
 * and deterministic witness capsule replay.
 */
export async function runWorldSuite({
  seeds = 1000,
  seedStart = 1,
  realizations,
  graph = null,
  useDurableJournal = false,
  replaySampleCount = 5,
  replayFn = null,
} = {}) {
  const startTime = Date.now();
  await initAuthorityBridges();

  if (!realizations || typeof realizations !== 'object' || Object.keys(realizations).length === 0) {
    throw new Error('runWorldSuite requires a non-empty realizations map { [name]: realizationFactory }');
  }

  const frozenGraph = graph ? deepFreeze(structuredClone(graph)) : deepFreeze({
    graphHash: sha256('default-islx-transfer-graph'),
    semantic: {
      domain: 'TransferEngine',
      effects: ['reserve', 'submit', 'lookup', 'settle', 'webhook'],
    },
  });
  const graphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? snapshotGraphIntegrity(frozenGraph);

  const realizationNames = Object.keys(realizations);
  const perRealization = {};
  for (const name of realizationNames) {
    perRealization[name] = {
      name,
      totalSeeds: seeds,
      passed: 0,
      failed: 0,
      passRate: 0,
      violationCounts: {},
      elapsedMs: 0,
    };
  }

  const eventCounts = {};
  const failures = [];
  let observationalEquivalencePassed = true;
  let sampleCapsule = null;
  const replayCandidates = [];
  const seedEnd = seedStart + seeds - 1;

  const replaySampleSeeds = new Set();
  if (seeds > 0 && replaySampleCount > 0) {
    replaySampleSeeds.add(seedStart);
    replaySampleSeeds.add(seedEnd);
    const step = Math.max(1, Math.floor(seeds / replaySampleCount));
    for (let s = seedStart; s <= seedEnd && replaySampleSeeds.size < replaySampleCount; s += step) {
      replaySampleSeeds.add(s);
    }
  }

  const tempDurableRoot = useDurableJournal
    ? mkdtempSync(join(tmpdir(), 'islx-worlds-suite-'))
    : null;

  try {
    for (let seed = seedStart; seed <= seedEnd; seed += 1) {
      const outcomesForSeed = {};

      for (const name of realizationNames) {
        const factory = realizations[name];
        const rStart = Date.now();
        const durableDir = tempDurableRoot
          ? join(tempDurableRoot, name)
          : null;

        const res = await runWorldScenario({
          seed,
          realizationFactory: factory,
          graph: frozenGraph,
          durableDir,
        });

        perRealization[name].elapsedMs += Date.now() - rStart;
        outcomesForSeed[name] = res.observableOutcome;

        if (res.pass) {
          perRealization[name].passed += 1;
        } else {
          perRealization[name].failed += 1;
          for (const v of res.violations) {
            perRealization[name].violationCounts[v] =
              (perRealization[name].violationCounts[v] ?? 0) + 1;
          }
          if (failures.length < 50) {
            failures.push({
              kind: 'invariant-violation',
              seed,
              realization: name,
              violations: res.violations,
              witnessCapsule: res.witnessCapsule,
            });
          }
          if (!sampleCapsule) {
            sampleCapsule = res.witnessCapsule;
          }
        }

        // Aggregate event counts (from first realization to avoid double-counting identical seeds)
        if (name === realizationNames[0]) {
          for (const ev of res.injectedEvents) {
            eventCounts[ev.event] = (eventCounts[ev.event] ?? 0) + 1;
          }
          if (seed === seedStart && !sampleCapsule) {
            sampleCapsule = res.witnessCapsule;
          }
        }

        if (replaySampleSeeds.has(seed)) {
          replayCandidates.push({
            name,
            factory,
            capsule: res.witnessCapsule,
          });
        }
      }

      // Cross-realization observational + external-effect equivalence check
      if (realizationNames.length > 1) {
        const eq = compareObservationalEquivalence(outcomesForSeed);
        if (!eq.equivalent) {
          observationalEquivalencePassed = false;
          if (failures.length < 50) {
            failures.push({
              kind: 'observational-equivalence-mismatch',
              seed,
              reference: eq.reference,
              mismatches: eq.mismatches,
            });
          }
        }
      }
    }

    for (const name of realizationNames) {
      perRealization[name].passRate =
        seeds > 0 ? perRealization[name].passed / seeds : 1;
    }

    // Deterministic witness capsule replay verification
    let replayDeterminismPassed = true;
    const replayRunner =
      replayFn ??
      (async (capsule, factory, g) => {
        const replayed = await runWorldScenario({
          seed: capsule.seed,
          realizationFactory: factory,
          graph: g,
          overridePlan: capsule.plan,
        });
        const matched =
          replayed.observableOutcome.observableHash === capsule.observableHash &&
          replayed.pass === capsule.pass &&
          canonicalJson(replayed.violations) === canonicalJson(capsule.violations);
        return { matched, violations: replayed.violations, observableOutcome: replayed.observableOutcome };
      });

    for (const candidate of replayCandidates) {
      const rr = await replayRunner(candidate.capsule, candidate.factory, frozenGraph);
      if (!rr.matched) {
        replayDeterminismPassed = false;
        if (failures.length < 50) {
          failures.push({
            kind: 'replay-nondeterminism',
            seed: candidate.capsule.seed,
            realization: candidate.name,
            expectedHash: candidate.capsule.observableHash,
            actualHash: rr.observableOutcome?.observableHash ?? null,
          });
        }
      }
    }

    const allRealizationsPassed = realizationNames.every(
      (n) => perRealization[n].failed === 0
    );
    const passedAll =
      allRealizationsPassed &&
      observationalEquivalencePassed &&
      replayDeterminismPassed;

    const elapsedMs = Date.now() - startTime;

    const suiteSummary = {
      graphHash,
      totalSeeds: seeds,
      seedRange: [seedStart, seedEnd],
      passedAll,
      observationalEquivalencePassed,
      replayDeterminismPassed,
      perRealization,
      eventCounts,
      failures,
      sampleCapsule,
      elapsedMs,
    };

    const releaseStatus = evaluateReleaseGate({
      graph: frozenGraph,
      suiteReport: suiteSummary,
      hasProductionAuth: false,
    });

    return {
      ...suiteSummary,
      releaseStatus,
    };
  } finally {
    if (tempDurableRoot) {
      rmSync(tempDurableRoot, { recursive: true, force: true });
    }
  }
}

/**
 * Sealed Held-Out Transfer Suite (default seeds 1001..2000) exercising unseen
 * seeds + compound triple-fault schedules (modes 6, 7, 8).
 */
export async function runHeldOutTransferSuite({
  seedStart = 1001,
  seedEnd = 2000,
  seeds = null,
  realizations,
  graph = null,
  useDurableJournal = false,
  replaySampleCount = 5,
} = {}) {
  const count = seeds !== null ? seeds : Math.max(0, seedEnd - seedStart + 1);
  const actualEnd = seedStart + count - 1;

  let compoundFaultSeeds = 0;
  for (let s = seedStart; s <= actualEnd; s += 1) {
    const plan = buildScenarioPlan(s);
    if (plan.scheduleMode >= 6) {
      compoundFaultSeeds += 1;
    }
  }

  const result = await runWorldSuite({
    seeds: count,
    seedStart,
    realizations,
    graph,
    useDurableJournal,
    replaySampleCount,
  });

  return {
    ...result,
    heldOut: true,
    seedRange: [seedStart, actualEnd],
    compoundFaultSeeds,
  };
}

export { normalizeBalances };
