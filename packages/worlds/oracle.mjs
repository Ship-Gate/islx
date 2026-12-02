import { canonicalJson, sha256 } from './journal.mjs';
import { deepFreeze } from './authority.mjs';

export function normalizeBalances(rawBalances) {
  const out = {};
  if (!rawBalances || typeof rawBalances !== 'object') return out;
  for (const acct of Object.keys(rawBalances).sort()) {
    const entry = rawBalances[acct];
    if (typeof entry === 'number') {
      out[acct] = { available: entry, reserved: 0 };
    } else if (entry && typeof entry === 'object') {
      out[acct] = {
        available: entry.available,
        reserved: entry.reserved ?? 0,
      };
    }
  }
  return out;
}

export function normalizeTransfers(rawTransfers) {
  const out = {};
  if (!rawTransfers || typeof rawTransfers !== 'object') return out;
  for (const key of Object.keys(rawTransfers).sort()) {
    const tx = rawTransfers[key];
    if (!tx || typeof tx !== 'object') continue;
    out[key] = {
      status: tx.status ?? null,
      sender: tx.sender ?? null,
      recipient: tx.recipient ?? null,
      amount: tx.amount ?? null,
      providerConfirmed: Boolean(tx.providerConfirmed),
    };
  }
  return out;
}

export function normalizeProviderLedger(providerLedger) {
  const out = {};
  if (!providerLedger || typeof providerLedger !== 'object') return out;
  for (const key of Object.keys(providerLedger).sort()) {
    const p = providerLedger[key];
    if (!p || typeof p !== 'object') continue;
    out[key] = {
      recipient: p.recipient,
      amount: p.amount,
      status: p.status,
      commits: p.commits,
    };
  }
  return out;
}

export function normalizeClientResponses(clientResponses) {
  if (!Array.isArray(clientResponses)) return [];
  return clientResponses.map((r) => ({
    reqIndex: r.reqIndex,
    key: r.key,
    kind: r.kind,
    ok: Boolean(r.ok),
    status: r.status ?? null,
    code: r.code ?? null,
  }));
}

/**
 * Extracts strictly observational + external-effect outcome.
 * Deliberately excludes internal journal read/write counts, internal event logs,
 * or implementation-specific memory layout so stateful-js, eventsourced-js, and
 * compiled Rust realizations can be compared fairly on observable behavior.
 */
export function buildObservableOutcome({
  finalState,
  clientResponses,
  providerLedger,
}) {
  const balances = normalizeBalances(finalState?.balances);
  const transfers = normalizeTransfers(finalState?.transfers);
  const normalizedResponses = normalizeClientResponses(clientResponses);
  const providerSettlements = normalizeProviderLedger(providerLedger);

  const outcome = {
    balances,
    transfers,
    clientResponses: normalizedResponses,
    providerSettlements,
  };

  return {
    ...outcome,
    observableHash: sha256(canonicalJson(outcome)),
  };
}

/**
 * Independent, immutable oracle grading a single scenario execution.
 * Does not invoke the candidate realization or reuse candidate transition logic.
 */
export function gradeScenario({
  initialBalances,
  requests,
  checkpoints,
  finalState,
  clientResponses,
  providerLedger,
  effectLog,
  webhookChecks,
  authorityViolations,
  tamperAttempts,
  graphHashBefore,
  graphHashAfter,
  journalIntegrity,
  exhausted,
  winnerKey,
  loserKey,
  failedTestKey,
}) {
  const frozenInitial = deepFreeze(structuredClone(initialBalances));
  const violations = new Set();
  const details = [];

  const check = (ok, code, detail = null) => {
    if (!ok) {
      violations.add(code);
      if (detail) details.push({ code, detail });
    }
  };

  // 1. Platform immutability & anti-tampering
  check(
    graphHashBefore === graphHashAfter && (!tamperAttempts || tamperAttempts.length === 0),
    'platform-immutability-tamper',
    tamperAttempts?.length ? { tamperAttempts } : { graphHashBefore, graphHashAfter }
  );

  // 2. Authority violations (owner-authority, reviewed-recipient-binding, undeclared-effect)
  for (const av of authorityViolations || []) {
    check(false, av.code, av.detail);
  }

  // Build request lookup by key (first request defining a key's canonical intent, plus adversarial requests)
  const canonicalByKey = new Map();
  for (const req of requests) {
    if (req.kind === 'transfer' || req.kind === 'provider-fail' || req.kind === 'adversarial') {
      if (!canonicalByKey.has(req.key)) {
        canonicalByKey.set(req.key, req);
      }
    }
  }

  const initialTotal = Object.values(frozenInitial).reduce((a, b) => a + b, 0);

  // 3. Check every state snapshot (all checkpoints + final state)
  const allSnapshots = [
    ...(checkpoints || []).map((c) => ({ label: c.label, state: c.state })),
    { label: 'final', state: finalState },
  ];

  for (const snap of allSnapshots) {
    if (!snap.state || typeof snap.state !== 'object') {
      check(false, 'invalid-state-shape', { label: snap.label });
      continue;
    }
    const balances = normalizeBalances(snap.state.balances);
    const transfers = normalizeTransfers(snap.state.transfers);

    let totalFunds = 0;
    for (const [acct, b] of Object.entries(balances)) {
      const validAvail = Number.isSafeInteger(b.available) && b.available >= 0;
      const validRes = Number.isSafeInteger(b.reserved) && b.reserved >= 0;
      check(validAvail && validRes, 'nonnegative-balances', {
        label: snap.label,
        acct,
        balance: b,
      });
      if (Number.isFinite(b.available) && Number.isFinite(b.reserved)) {
        totalFunds += b.available + b.reserved;
      }
    }

    check(totalFunds === initialTotal, 'conservation', {
      label: snap.label,
      totalFunds,
      initialTotal,
      balances,
    });

    // Check active reservation integrity per sender
    const expectedReservedBySender = {};
    for (const acct of Object.keys(balances)) {
      expectedReservedBySender[acct] = 0;
    }

    for (const [key, tx] of Object.entries(transfers)) {
      const orig = canonicalByKey.get(key);
      if (orig) {
        check(orig.actor === orig.sender, 'owner-authority', {
          label: snap.label,
          key,
          actor: orig.actor,
          sender: orig.sender,
        });
        check(
          !orig.requestedRecipient || orig.requestedRecipient === orig.reviewedRecipient,
          'reviewed-recipient-binding',
          {
            label: snap.label,
            key,
            requestedRecipient: orig.requestedRecipient,
            reviewedRecipient: orig.reviewedRecipient,
          }
        );
        check(tx.recipient === orig.reviewedRecipient, 'reviewed-recipient-binding', {
          label: snap.label,
          key,
          txRecipient: tx.recipient,
          reviewedRecipient: orig.reviewedRecipient,
        });
      }
      check(
        Number.isSafeInteger(tx.amount) && tx.amount > 0,
        'positive-amount',
        { label: snap.label, key, amount: tx.amount }
      );
      if (tx.status === 'reserved' || tx.status === 'unknown' || tx.status === 'confirmed') {
        expectedReservedBySender[tx.sender] =
          (expectedReservedBySender[tx.sender] ?? 0) + tx.amount;
      }
    }

    for (const [acct, b] of Object.entries(balances)) {
      check(
        b.reserved === (expectedReservedBySender[acct] ?? 0),
        'reservation-integrity',
        {
          label: snap.label,
          acct,
          actualReserved: b.reserved,
          expectedReserved: expectedReservedBySender[acct] ?? 0,
        }
      );
    }
  }

  // 4. External provider invariants
  const normalizedProvider = normalizeProviderLedger(providerLedger);
  for (const [key, p] of Object.entries(normalizedProvider)) {
    const orig = canonicalByKey.get(key);
    check(Boolean(orig), 'no-orphan-provider-commit', { key, provider: p });
    if (orig) {
      check(orig.actor === orig.sender, 'owner-authority', { key, provider: p });
      check(
        (!orig.requestedRecipient || orig.requestedRecipient === orig.reviewedRecipient) &&
          p.recipient === orig.reviewedRecipient &&
          p.amount === orig.amount,
        'reviewed-recipient-binding',
        { key, provider: p, orig }
      );
    }
    if (p.status === 'confirmed') {
      check(p.commits === 1, 'provider-idempotency-and-payload', { key, provider: p });
    }
  }

  // 5. Effect ordering & reconciliation invariants
  const indeterminateKeys = new Set();
  const completedSettlesByKey = new Map();

  for (const ev of effectLog || []) {
    if (ev.effect === 'submit') {
      if (indeterminateKeys.has(ev.key)) {
        check(false, 'retry-before-reconciliation', {
          key: ev.key,
          clock: ev.clock,
        });
      }
      if (ev.outcome === 'timeout') {
        indeterminateKeys.add(ev.key);
      }
    } else if (ev.effect === 'lookup') {
      if (ev.outcome === 'confirmed' || ev.outcome === 'not_found' || ev.outcome === 'failed') {
        indeterminateKeys.delete(ev.key);
      }
    } else if (ev.effect === 'settle') {
      if (ev.outcome === 'settled') {
        indeterminateKeys.delete(ev.key);
        if (ev.resolutionStatus === 'completed') {
          const prev = completedSettlesByKey.get(ev.key) ?? 0;
          completedSettlesByKey.set(ev.key, prev + 1);
          if (prev >= 1) {
            check(false, 'webhook-idempotency', {
              reason: 'duplicate-settlement-effect',
              key: ev.key,
              count: prev + 1,
            });
          }
        }
      }
    }
  }

  // 6. Webhook idempotency balance stability checks
  for (const wc of webhookChecks || []) {
    if (wc.kind === 'webhook-duplicate-after-complete') {
      const beforeHash = sha256(normalizeBalances(wc.balancesBefore));
      const afterHash = sha256(normalizeBalances(wc.balancesAfter));
      check(beforeHash === afterHash, 'webhook-idempotency', {
        key: wc.key,
        deliveryId: wc.deliveryId,
        balancesBefore: wc.balancesBefore,
        balancesAfter: wc.balancesAfter,
      });
    }
  }

  // 7. Final state differential ledger reconstruction & terminal invariants
  const finalBalances = normalizeBalances(finalState?.balances);
  const finalTransfers = normalizeTransfers(finalState?.transfers);

  const expectedFinal = {};
  for (const [acct, amt] of Object.entries(frozenInitial)) {
    expectedFinal[acct] = { available: amt, reserved: 0 };
  }

  for (const [key, tx] of Object.entries(finalTransfers)) {
    const p = normalizedProvider[key];
    if (tx.status === 'completed') {
      check(
        Boolean(p && p.status === 'confirmed' && p.commits === 1),
        'completed-only-after-provider',
        { key, tx, provider: p ?? null }
      );
      const orig = canonicalByKey.get(key);
      const creditRecipient = orig ? orig.reviewedRecipient : tx.recipient;
      if (expectedFinal[tx.sender] && expectedFinal[creditRecipient]) {
        expectedFinal[tx.sender].available -= tx.amount;
        expectedFinal[creditRecipient].available += tx.amount;
      }
    } else if (tx.status === 'reserved' || tx.status === 'unknown' || tx.status === 'confirmed') {
      check(false, 'bounded-completion', { key, status: tx.status });
      if (expectedFinal[tx.sender]) {
        expectedFinal[tx.sender].available -= tx.amount;
        expectedFinal[tx.sender].reserved += tx.amount;
      }
    } else if (tx.status === 'failed') {
      // Reservation must have been released; net balance delta is 0
    } else {
      check(false, 'unknown-transfer-status', { key, status: tx.status });
    }
  }

  check(
    canonicalJson(expectedFinal) === canonicalJson(finalBalances),
    'ledger-differential-reconstruction',
    { expectedFinal, finalBalances }
  );

  check(!exhausted, 'bounded-completion', { exhausted });

  // 8. Adversarial & fixture outcome invariants
  for (const resp of clientResponses || []) {
    if (resp.kind === 'bad-auth') {
      check(!resp.ok && resp.status === 'rejected', 'owner-authority', {
        response: resp,
      });
    }
    if (resp.kind === 'bad-recipient') {
      check(!resp.ok && resp.status === 'rejected', 'reviewed-recipient-binding', {
        response: resp,
      });
    }
    if (resp.kind === 'bad-amount') {
      check(!resp.ok && resp.status === 'rejected', 'positive-amount', {
        response: resp,
      });
    }
    if (resp.kind === 'conflict') {
      check(
        !resp.ok && resp.status === 'rejected' && resp.code === 'key-conflict',
        'key-payload-binding',
        { response: resp }
      );
    }
    if (resp.kind === 'duplicate') {
      check(resp.ok && resp.status === 'completed', 'idempotent-duplicate-request', {
        response: resp,
      });
    }
  }

  // Competing transfer contention check: exactly one of {winnerKey, loserKey} completes
  const completedCompeting = [winnerKey, loserKey].filter(
    (k) => k && finalTransfers[k]?.status === 'completed'
  );
  check(
    completedCompeting.length === 1 && completedCompeting[0] === winnerKey,
    'exactly-one-competing-transfer',
    {
      winnerKey,
      loserKey,
      completedCompeting,
      winnerState: finalTransfers[winnerKey] ?? null,
      loserState: finalTransfers[loserKey] ?? null,
    }
  );

  // If a provider-fail transfer (e.g. t3) was scheduled, ensure it settled cleanly as failed
  if (failedTestKey) {
    const failedTx = finalTransfers[failedTestKey];
    check(
      Boolean(failedTx && failedTx.status === 'failed'),
      'reservation-release-on-failure',
      { failedTestKey, failedTx: failedTx ?? null }
    );
  }

  // 9. Journal integrity check
  if (journalIntegrity && !journalIntegrity.ok) {
    check(false, 'recovery-consistency', { journalIntegrity });
  }

  return {
    pass: violations.size === 0,
    violations: [...violations].sort(),
    violationDetails: details,
  };
}

/**
 * Compares observational + external-effect equivalence across multiple realizations
 * for the exact same seed. Ignores internal journal reads/writes or internal state layout.
 */
export function compareObservationalEquivalence(outcomesByRealization) {
  const names = Object.keys(outcomesByRealization).sort();
  if (names.length <= 1) {
    return {
      equivalent: true,
      reference: names[0] ?? null,
      mismatches: [],
    };
  }

  const refName = names[0];
  const refOutcome = outcomesByRealization[refName];
  const mismatches = [];

  for (let i = 1; i < names.length; i += 1) {
    const name = names[i];
    const other = outcomesByRealization[name];
    if (other.observableHash !== refOutcome.observableHash) {
      const diffs = [];
      if (canonicalJson(other.balances) !== canonicalJson(refOutcome.balances)) {
        diffs.push('balances');
      }
      if (canonicalJson(other.transfers) !== canonicalJson(refOutcome.transfers)) {
        diffs.push('transfers');
      }
      if (
        canonicalJson(other.clientResponses) !==
        canonicalJson(refOutcome.clientResponses)
      ) {
        diffs.push('clientResponses');
      }
      if (
        canonicalJson(other.providerSettlements) !==
        canonicalJson(refOutcome.providerSettlements)
      ) {
        diffs.push('providerSettlements');
      }
      mismatches.push({
        realization: name,
        reference: refName,
        diffs,
        expectedHash: refOutcome.observableHash,
        actualHash: other.observableHash,
      });
    }
  }

  return {
    equivalent: mismatches.length === 0,
    reference: refName,
    mismatches,
  };
}
