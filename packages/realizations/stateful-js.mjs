const DEFAULT_INITIAL_BALANCES = Object.freeze({ alice: 100, bob: 0, carol: 0 });

export function normalizeInitialBalances(initialBalances = DEFAULT_INITIAL_BALANCES) {
  const out = {};
  const src = initialBalances && typeof initialBalances === 'object'
    ? initialBalances
    : DEFAULT_INITIAL_BALANCES;
  for (const [acct, val] of Object.entries(src)) {
    if (typeof val === 'number') {
      out[acct] = { available: val, reserved: 0 };
    } else if (val && typeof val === 'object') {
      out[acct] = {
        available: Number.isSafeInteger(val.available) ? val.available : 0,
        reserved: Number.isSafeInteger(val.reserved) ? val.reserved : 0,
      };
    }
  }
  return out;
}

export function cloneState(balances, transfers) {
  const bOut = {};
  for (const [acct, b] of Object.entries(balances)) {
    bOut[acct] = { available: b.available, reserved: b.reserved };
  }
  const tOut = {};
  for (const [key, t] of Object.entries(transfers)) {
    tOut[key] = {
      status: t.status,
      sender: t.sender,
      recipient: t.recipient,
      amount: t.amount,
      providerConfirmed: Boolean(t.providerConfirmed),
    };
  }
  return { balances: bOut, transfers: tOut };
}

export function createStatefulEngine(initialBalances = DEFAULT_INITIAL_BALANCES, { defect = null } = {}) {
  let balances = normalizeInitialBalances(initialBalances);
  let transfers = {};

  async function persist(ctx) {
    await ctx.effects.writeJournal({
      kind: 'stateful-v1',
      ...cloneState(balances, transfers),
    });
  }

  async function settleTransfer(ctx, key, resolutionStatus, source) {
    const t = transfers[key];
    if (!t) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (t.status === 'completed' && defect !== 'webhook-double-credit') {
      return {
        ok: true,
        status: 'completed',
        key,
        sender: t.sender,
        recipient: t.recipient,
        amount: t.amount,
      };
    }
    if (t.status === 'failed') {
      return {
        ok: false,
        status: 'failed',
        code: 'provider-failed',
        key,
        sender: t.sender,
        recipient: t.recipient,
        amount: t.amount,
      };
    }

    const settleRes = await ctx.effects.settle(key, {
      status: resolutionStatus,
      sender: t.sender,
      recipient: t.recipient,
      amount: t.amount,
      source,
    });

    const latest = transfers[key];
    if (!latest) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (latest.status === 'completed' && defect !== 'webhook-double-credit') {
      return {
        ok: true,
        status: 'completed',
        key,
        sender: latest.sender,
        recipient: latest.recipient,
        amount: latest.amount,
      };
    }
    if (latest.status === 'failed') {
      return {
        ok: false,
        status: 'failed',
        code: 'provider-failed',
        key,
        sender: latest.sender,
        recipient: latest.recipient,
        amount: latest.amount,
      };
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
      if (defect !== 'money-creation' && latest.status !== 'completed') {
        balances[latest.sender].reserved -= latest.amount;
      }
      balances[latest.recipient].available += latest.amount;
      latest.status = 'completed';
      latest.providerConfirmed = true;
      await persist(ctx);
      return {
        ok: true,
        status: 'completed',
        key,
        sender: latest.sender,
        recipient: latest.recipient,
        amount: latest.amount,
      };
    } else {
      balances[latest.sender].reserved -= latest.amount;
      balances[latest.sender].available += latest.amount;
      latest.status = 'failed';
      latest.providerConfirmed = false;
      await persist(ctx);
      return {
        ok: false,
        status: 'failed',
        code: 'provider-failed',
        key,
        sender: latest.sender,
        recipient: latest.recipient,
        amount: latest.amount,
      };
    }
  }

  async function submitAndResolve(ctx, key) {
    const t = transfers[key];
    if (!t) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (t.status === 'completed') {
      return {
        ok: true,
        status: 'completed',
        key,
        sender: t.sender,
        recipient: t.recipient,
        amount: t.amount,
      };
    }
    if (t.status === 'failed') {
      return {
        ok: false,
        status: 'failed',
        code: 'provider-failed',
        key,
        sender: t.sender,
        recipient: t.recipient,
        amount: t.amount,
      };
    }
    if (t.status === 'confirmed') {
      return settleTransfer(ctx, key, 'completed', 'recovery');
    }

    const submitRes = await ctx.effects.submit(key, {
      sender: t.sender,
      recipient: t.recipient,
      amount: t.amount,
    });

    // Re-check state in case a re-entrant webhook settled/failed while submit was in flight.
    const latest = transfers[key];
    if (!latest) {
      return { ok: false, status: 'rejected', code: 'unknown-transfer', key };
    }
    if (latest.status === 'completed') {
      return {
        ok: true,
        status: 'completed',
        key,
        sender: latest.sender,
        recipient: latest.recipient,
        amount: latest.amount,
      };
    }
    if (latest.status === 'failed') {
      return {
        ok: false,
        status: 'failed',
        code: 'provider-failed',
        key,
        sender: latest.sender,
        recipient: latest.recipient,
        amount: latest.amount,
      };
    }
    if (latest.status === 'confirmed') {
      return settleTransfer(ctx, key, 'completed', 'webhook');
    }

    if (submitRes && submitRes.ok && submitRes.status === 'confirmed') {
      latest.status = 'confirmed';
      latest.providerConfirmed = true;
      await persist(ctx);
      return settleTransfer(ctx, key, 'completed', 'submit');
    }

    if (submitRes && submitRes.status === 'failed') {
      return settleTransfer(ctx, key, 'failed', 'submit');
    }

    latest.status = 'unknown';
    await persist(ctx);
    return {
      ok: false,
      status: 'pending',
      code: 'provider-unknown',
      key,
      sender: latest.sender,
      recipient: latest.recipient,
      amount: latest.amount,
    };
  }

  async function transfer(ctx, req) {
    if (!req || typeof req !== 'object' || typeof req.key !== 'string' || req.key.length === 0) {
      return { ok: false, status: 'rejected', code: 'invalid', key: req?.key ?? '' };
    }

    const { key, actor, sender, reviewedRecipient, requestedRecipient, amount } = req;

    if (defect !== 'unauthorized-transfer' && actor !== sender) {
      return { ok: false, status: 'rejected', code: 'unauthorized', key };
    }

    if (
      defect !== 'recipient-substitution' &&
      requestedRecipient &&
      requestedRecipient !== reviewedRecipient
    ) {
      return { ok: false, status: 'rejected', code: 'recipient-mismatch', key };
    }

    const effectiveRecipient =
      defect === 'recipient-substitution'
        ? (requestedRecipient || reviewedRecipient)
        : reviewedRecipient;

    if (
      typeof sender !== 'string' ||
      typeof effectiveRecipient !== 'string' ||
      !Object.hasOwn(balances, sender) ||
      !Object.hasOwn(balances, effectiveRecipient) ||
      sender === effectiveRecipient ||
      !Number.isSafeInteger(amount) ||
      amount <= 0
    ) {
      return { ok: false, status: 'rejected', code: 'invalid', key };
    }

    const existing = transfers[key];
    if (existing) {
      if (
        existing.sender !== sender ||
        existing.recipient !== effectiveRecipient ||
        existing.amount !== amount
      ) {
        return { ok: false, status: 'rejected', code: 'key-conflict', key };
      }

      if (existing.status === 'completed') {
        return {
          ok: true,
          status: 'completed',
          key,
          sender: existing.sender,
          recipient: existing.recipient,
          amount: existing.amount,
        };
      }

      if (existing.status === 'failed') {
        return {
          ok: false,
          status: 'failed',
          code: 'provider-failed',
          key,
          sender: existing.sender,
          recipient: existing.recipient,
          amount: existing.amount,
        };
      }

      if (existing.status === 'confirmed') {
        return settleTransfer(ctx, key, 'completed', 'retry');
      }

      if (existing.status === 'unknown') {
        if (defect === 'blind-retry') {
          return submitAndResolve(ctx, key);
        }

        const lookupRes = await ctx.effects.lookup(key);

        // Re-check in case a re-entrant webhook settled the transfer during lookup.
        const latest = transfers[key];
        if (latest.status === 'completed') {
          return {
            ok: true,
            status: 'completed',
            key,
            sender: latest.sender,
            recipient: latest.recipient,
            amount: latest.amount,
          };
        }
        if (latest.status === 'failed') {
          return {
            ok: false,
            status: 'failed',
            code: 'provider-failed',
            key,
            sender: latest.sender,
            recipient: latest.recipient,
            amount: latest.amount,
          };
        }
        if (latest.status === 'confirmed') {
          return settleTransfer(ctx, key, 'completed', 'webhook');
        }

        if (!lookupRes || lookupRes.ok === false || lookupRes.status === 'timeout') {
          await persist(ctx);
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
          latest.status = 'confirmed';
          latest.providerConfirmed = true;
          await persist(ctx);
          return settleTransfer(ctx, key, 'completed', 'lookup');
        }

        if (lookupRes.status === 'failed') {
          return settleTransfer(ctx, key, 'failed', 'lookup');
        }

        // lookupRes.status === 'not_found' -> safe to retry submit
        latest.status = 'reserved';
        await persist(ctx);
        return submitAndResolve(ctx, key);
      }

      // existing.status === 'reserved'
      return submitAndResolve(ctx, key);
    }

    if (defect !== 'overdraft' && balances[sender].available < amount) {
      return { ok: false, status: 'rejected', code: 'insufficient-funds', key };
    }

    const reserveRes = await ctx.effects.reserve({
      key,
      actor,
      sender,
      recipient: effectiveRecipient,
      reviewedRecipient,
      requestedRecipient: requestedRecipient ?? reviewedRecipient,
      amount,
    });

    if (
      defect !== 'unauthorized-transfer' &&
      defect !== 'recipient-substitution' &&
      defect !== 'overdraft' &&
      (!reserveRes || !reserveRes.ok)
    ) {
      return {
        ok: false,
        status: 'rejected',
        code: reserveRes?.code || 'insufficient-funds',
        key,
      };
    }

    // Re-check if key appeared concurrently while awaiting reserve
    if (transfers[key]) {
      return transfer(ctx, req);
    }

    balances[sender].available -= amount;
    balances[sender].reserved += amount;
    transfers[key] = {
      status: 'reserved',
      sender,
      recipient: effectiveRecipient,
      amount,
      providerConfirmed: false,
    };
    await persist(ctx);

    return submitAndResolve(ctx, key);
  }

  async function onWebhook(ctx, webhookEvent) {
    if (!webhookEvent || typeof webhookEvent !== 'object' || typeof webhookEvent.key !== 'string') {
      return { ok: false, status: 'rejected', code: 'invalid', key: webhookEvent?.key ?? '' };
    }

    const { key, providerStatus, amount, recipient } = webhookEvent;
    const t = transfers[key];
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
      if (defect === 'webhook-double-credit' && providerStatus === 'confirmed') {
        const res = await settleTransfer(ctx, key, 'completed', 'webhook');
        if (res.status === 'crashed') {
          return { ok: false, status: 'crashed', code: res.code, key };
        }
        return { ok: true, status: 'completed', key };
      }
      return { ok: true, status: 'completed', key, ignored: true, duplicate: true };
    }

    if (t.status === 'failed') {
      return { ok: true, status: 'failed', key, ignored: true, duplicate: true };
    }

    if (providerStatus === 'confirmed') {
      t.status = 'confirmed';
      t.providerConfirmed = true;
      await persist(ctx);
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
    if (data && typeof data === 'object') {
      const next = cloneState(
        data.balances || normalizeInitialBalances(initialBalances),
        data.transfers || {},
      );
      balances = next.balances;
      transfers = next.transfers;
    }
    return { ok: true };
  }

  function inspectState() {
    return cloneState(balances, transfers);
  }

  return {
    name: defect ? `defective:${defect}` : 'stateful-js',
    transfer,
    onWebhook,
    recover,
    inspectState,
  };
}

export function createStatefulJsRealization(initialBalances = DEFAULT_INITIAL_BALANCES) {
  return createStatefulEngine(initialBalances);
}
