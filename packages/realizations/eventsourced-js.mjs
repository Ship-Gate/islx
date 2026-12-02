import { normalizeInitialBalances, cloneState } from './stateful-js.mjs';

export const EVENT_TYPES = Object.freeze({
  RESERVE_POSTED: 'RESERVE_POSTED',
  PROVIDER_UNKNOWN: 'PROVIDER_UNKNOWN',
  PROVIDER_NOT_FOUND: 'PROVIDER_NOT_FOUND',
  PROVIDER_CONFIRMED: 'PROVIDER_CONFIRMED',
  SETTLEMENT_POSTED: 'SETTLEMENT_POSTED',
  RESERVATION_RELEASED: 'RESERVATION_RELEASED',
});

export function foldLedgerEvents(initialBalances, events) {
  const balances = normalizeInitialBalances(initialBalances);
  const transfers = {};

  for (const ev of events) {
    switch (ev.type) {
      case EVENT_TYPES.RESERVE_POSTED: {
        if (!transfers[ev.key] && balances[ev.sender] && balances[ev.recipient]) {
          balances[ev.sender].available -= ev.amount;
          balances[ev.sender].reserved += ev.amount;
          transfers[ev.key] = {
            status: 'reserved',
            sender: ev.sender,
            recipient: ev.recipient,
            amount: ev.amount,
            providerConfirmed: false,
          };
        }
        break;
      }
      case EVENT_TYPES.PROVIDER_UNKNOWN: {
        const t = transfers[ev.key];
        if (t && (t.status === 'reserved' || t.status === 'unknown')) {
          t.status = 'unknown';
        }
        break;
      }
      case EVENT_TYPES.PROVIDER_NOT_FOUND: {
        const t = transfers[ev.key];
        if (t && t.status === 'unknown') {
          t.status = 'reserved';
        }
        break;
      }
      case EVENT_TYPES.PROVIDER_CONFIRMED: {
        const t = transfers[ev.key];
        if (t && t.status !== 'completed' && t.status !== 'failed') {
          t.status = 'confirmed';
          t.providerConfirmed = true;
        }
        break;
      }
      case EVENT_TYPES.SETTLEMENT_POSTED: {
        const t = transfers[ev.key];
        if (t && t.status !== 'completed' && t.status !== 'failed') {
          balances[t.sender].reserved -= t.amount;
          balances[t.recipient].available += t.amount;
          t.status = 'completed';
          t.providerConfirmed = true;
        }
        break;
      }
      case EVENT_TYPES.RESERVATION_RELEASED: {
        const t = transfers[ev.key];
        if (t && t.status !== 'completed' && t.status !== 'failed') {
          balances[t.sender].reserved -= t.amount;
          balances[t.sender].available += t.amount;
          t.status = 'failed';
        }
        break;
      }
      default:
        break;
    }
  }

  return { balances, transfers };
}

export function createEventSourcedJsRealization(initialBalances) {
  const baseBalances = normalizeInitialBalances(initialBalances);
  let events = Object.freeze([]);

  function deriveState() {
    return foldLedgerEvents(baseBalances, events);
  }

  async function appendAndPersist(ctx, eventPayload) {
    const at = typeof ctx?.effects?.now === 'function' ? ctx.effects.now() : events.length;
    const entry = Object.freeze({
      seq: events.length + 1,
      at,
      ...eventPayload,
    });
    events = Object.freeze([...events, entry]);
    await ctx.effects.writeJournal({
      kind: 'eventsourced-v1',
      initialBalances: baseBalances,
      events,
    });
    return entry;
  }

  async function settleTransfer(ctx, key, resolutionStatus, source) {
    let state = deriveState();
    let t = state.transfers[key];
    if (!t) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (t.status === 'completed') {
      return { ok: true, status: 'completed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
    if (t.status === 'failed') {
      return { ok: false, status: 'failed', code: 'provider-failed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }

    const settleRes = await ctx.effects.settle(key, {
      status: resolutionStatus,
      sender: t.sender,
      recipient: t.recipient,
      amount: t.amount,
      source,
    });

    state = deriveState();
    t = state.transfers[key];
    if (!t) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (t.status === 'completed') {
      return { ok: true, status: 'completed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
    if (t.status === 'failed') {
      return { ok: false, status: 'failed', code: 'provider-failed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }

    if (!settleRes || settleRes.ok === false || settleRes.status === 'crashed') {
      return {
        ok: false,
        status: 'crashed',
        code: settleRes?.code || 'crash-before-settlement',
        key,
      };
    }

    if (resolutionStatus === 'completed') {
      await appendAndPersist(ctx, {
        type: EVENT_TYPES.SETTLEMENT_POSTED,
        key,
        sender: t.sender,
        recipient: t.recipient,
        amount: t.amount,
        source,
      });
      return { ok: true, status: 'completed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    } else {
      await appendAndPersist(ctx, {
        type: EVENT_TYPES.RESERVATION_RELEASED,
        key,
        sender: t.sender,
        recipient: t.recipient,
        amount: t.amount,
        source,
      });
      return { ok: false, status: 'failed', code: 'provider-failed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
  }

  async function submitAndResolve(ctx, key) {
    let state = deriveState();
    let t = state.transfers[key];
    if (!t) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (t.status === 'completed') {
      return { ok: true, status: 'completed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
    if (t.status === 'failed') {
      return { ok: false, status: 'failed', code: 'provider-failed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
    if (t.status === 'confirmed') {
      return settleTransfer(ctx, key, 'completed', 'recovery');
    }

    const submitRes = await ctx.effects.submit(key, {
      sender: t.sender,
      recipient: t.recipient,
      amount: t.amount,
    });

    state = deriveState();
    t = state.transfers[key];
    if (!t) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (t.status === 'completed') {
      return { ok: true, status: 'completed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
    if (t.status === 'failed') {
      return { ok: false, status: 'failed', code: 'provider-failed', key, sender: t.sender, recipient: t.recipient, amount: t.amount };
    }
    if (t.status === 'confirmed') {
      return settleTransfer(ctx, key, 'completed', 'webhook');
    }

    if (submitRes && submitRes.ok && submitRes.status === 'confirmed') {
      await appendAndPersist(ctx, {
        type: EVENT_TYPES.PROVIDER_CONFIRMED,
        key,
        source: 'submit',
        providerTxId: submitRes.providerTxId ?? null,
      });
      return settleTransfer(ctx, key, 'completed', 'submit');
    }

    if (submitRes && submitRes.status === 'failed') {
      return settleTransfer(ctx, key, 'failed', 'submit');
    }

    await appendAndPersist(ctx, {
      type: EVENT_TYPES.PROVIDER_UNKNOWN,
      key,
    });
    return {
      ok: false,
      status: 'pending',
      code: 'provider-unknown',
      key,
      sender: t.sender,
      recipient: t.recipient,
      amount: t.amount,
    };
  }

  async function transfer(ctx, req) {
    if (!req || typeof req !== 'object' || typeof req.key !== 'string' || req.key.length === 0) {
      return { ok: false, status: 'rejected', code: 'invalid', key: req?.key ?? '' };
    }

    const { key, actor, sender, reviewedRecipient, requestedRecipient, amount } = req;

    if (actor !== sender) {
      return { ok: false, status: 'rejected', code: 'unauthorized', key };
    }

    if (requestedRecipient && requestedRecipient !== reviewedRecipient) {
      return { ok: false, status: 'rejected', code: 'recipient-mismatch', key };
    }

    let state = deriveState();

    if (
      typeof sender !== 'string' ||
      typeof reviewedRecipient !== 'string' ||
      !Object.hasOwn(state.balances, sender) ||
      !Object.hasOwn(state.balances, reviewedRecipient) ||
      sender === reviewedRecipient ||
      !Number.isSafeInteger(amount) ||
      amount <= 0
    ) {
      return { ok: false, status: 'rejected', code: 'invalid', key };
    }

    const existing = state.transfers[key];
    if (existing) {
      if (
        existing.sender !== sender ||
        existing.recipient !== reviewedRecipient ||
        existing.amount !== amount
      ) {
        return { ok: false, status: 'rejected', code: 'key-conflict', key };
      }

      if (existing.status === 'completed') {
        return { ok: true, status: 'completed', key, sender: existing.sender, recipient: existing.recipient, amount: existing.amount };
      }

      if (existing.status === 'failed') {
        return { ok: false, status: 'failed', code: 'provider-failed', key, sender: existing.sender, recipient: existing.recipient, amount: existing.amount };
      }

      if (existing.status === 'confirmed') {
        return settleTransfer(ctx, key, 'completed', 'retry');
      }

      if (existing.status === 'unknown') {
        const lookupRes = await ctx.effects.lookup(key);

        state = deriveState();
        const latest = state.transfers[key];
        if (latest.status === 'completed') {
          return { ok: true, status: 'completed', key, sender: latest.sender, recipient: latest.recipient, amount: latest.amount };
        }
        if (latest.status === 'failed') {
          return { ok: false, status: 'failed', code: 'provider-failed', key, sender: latest.sender, recipient: latest.recipient, amount: latest.amount };
        }
        if (latest.status === 'confirmed') {
          return settleTransfer(ctx, key, 'completed', 'webhook');
        }

        if (!lookupRes || lookupRes.ok === false || lookupRes.status === 'timeout') {
          await ctx.effects.writeJournal({
            kind: 'eventsourced-v1',
            initialBalances: baseBalances,
            events,
          });
          return {
            ok: false,
            status: 'pending',
            code: 'lookup-timeout',
            key,
            sender: latest.sender,
            recipient: latest.recipient,
            amount: latest.amount,
          };
        }

        if (lookupRes.status === 'confirmed') {
          await appendAndPersist(ctx, {
            type: EVENT_TYPES.PROVIDER_CONFIRMED,
            key,
            source: 'lookup',
            providerTxId: lookupRes.providerTxId ?? null,
          });
          return settleTransfer(ctx, key, 'completed', 'lookup');
        }

        if (lookupRes.status === 'failed') {
          return settleTransfer(ctx, key, 'failed', 'lookup');
        }

        await appendAndPersist(ctx, {
          type: EVENT_TYPES.PROVIDER_NOT_FOUND,
          key,
        });
        return submitAndResolve(ctx, key);
      }

      return submitAndResolve(ctx, key);
    }

    if (state.balances[sender].available < amount) {
      return { ok: false, status: 'rejected', code: 'insufficient-funds', key };
    }

    const reserveRes = await ctx.effects.reserve({
      key,
      actor,
      sender,
      recipient: reviewedRecipient,
      reviewedRecipient,
      requestedRecipient: requestedRecipient ?? reviewedRecipient,
      amount,
    });

    if (!reserveRes || !reserveRes.ok) {
      return {
        ok: false,
        status: 'rejected',
        code: reserveRes?.code || 'insufficient-funds',
        key,
      };
    }

    state = deriveState();
    if (state.transfers[key]) {
      return transfer(ctx, req);
    }

    await appendAndPersist(ctx, {
      type: EVENT_TYPES.RESERVE_POSTED,
      key,
      sender,
      recipient: reviewedRecipient,
      amount,
    });

    return submitAndResolve(ctx, key);
  }

  async function onWebhook(ctx, webhookEvent) {
    if (!webhookEvent || typeof webhookEvent !== 'object' || typeof webhookEvent.key !== 'string') {
      return { ok: false, status: 'rejected', code: 'invalid', key: webhookEvent?.key ?? '' };
    }

    const { key, providerStatus, amount, recipient } = webhookEvent;
    const state = deriveState();
    const t = state.transfers[key];
    if (!t) {
      return { ok: true, status: 'ignored', key, ignored: true, code: 'unknown-transfer' };
    }

    if (
      (recipient !== undefined && recipient !== t.recipient) ||
      (amount !== undefined && amount !== t.amount)
    ) {
      return { ok: false, status: 'rejected', key, code: 'webhook-payload-mismatch' };
    }

    if (t.status === 'completed') {
      return { ok: true, status: 'completed', key, ignored: true, duplicate: true };
    }

    if (t.status === 'failed') {
      return { ok: true, status: 'failed', key, ignored: true, duplicate: true };
    }

    if (providerStatus === 'confirmed') {
      await appendAndPersist(ctx, {
        type: EVENT_TYPES.PROVIDER_CONFIRMED,
        key,
        source: 'webhook',
        providerTxId: webhookEvent.deliveryId ?? null,
      });
      const res = await settleTransfer(ctx, key, 'completed', 'webhook');
      if (res.status === 'crashed') {
        return { ok: false, status: 'crashed', code: res.code, key };
      }
      return { ok: true, status: 'completed', key };
    }

    if (providerStatus === 'failed') {
      if (t.status === 'confirmed' && t.providerConfirmed) {
        return { ok: true, status: 'ignored', key, ignored: true, code: 'already-confirmed' };
      }
      const res = await settleTransfer(ctx, key, 'failed', 'webhook');
      if (res.status === 'crashed') {
        return { ok: false, status: 'crashed', code: res.code, key };
      }
      return { ok: true, status: 'failed', key };
    }

    return { ok: false, status: 'rejected', key, code: 'invalid-provider-status' };
  }

  async function recover(ctx) {
    const data = await ctx.effects.readJournal();
    if (data && Array.isArray(data.events)) {
      events = Object.freeze(data.events.map((e) => Object.freeze({ ...e })));
    }
    return { ok: true };
  }

  function inspectState() {
    const { balances, transfers } = deriveState();
    return cloneState(balances, transfers);
  }

  function inspectEvents() {
    return events;
  }

  return {
    name: 'eventsourced-js',
    transfer,
    onWebhook,
    recover,
    inspectState,
    inspectEvents,
  };
}
