// Track 5A — Public Falsification Protocol Workloads & Preflight Boundary Detector.
// Defines 4 adversarial external-style workloads:
//   Challenge #01 (PASS): Concurrent Double-Spend & Out-of-Order Webhook Storm (IslxLedger)
//   Challenge #02 (PASS): 2 GiB Decompression Bomb & Truncated/HMAC-Tampered Frame Fuzzing (IslxCodec / AuditVault / Forge)
//   Challenge #03 (PASS): Proxy Storage-Slot Collision & Stealth Fee-Skim Upgrade (GuardeFi EVM + Dual-SMT)
//   Challenge #04 (DOCUMENTED_BOUNDARY_HALT): Non-Deterministic IEEE-754 Transcendental & Unbounded Cyclic Graph Workload

export const CHALLENGE_01_LEDGER_ISLX = `domain IslxLedger {
  version: "1.0.0"

  entity Account {
    id: String [unique]
    owner: String
    available: Int
    reserved: Int
    status: String

    invariants {
      available >= 0
      reserved >= 0
    }

    permissions {
      read: owner
      write: owner
      delete: owner
    }

    lifecycle {
      active -> frozen
      frozen -> closed
    }
  }

  entity Transfer {
    key: String [unique]
    actor: String
    sender: String
    reviewedRecipient: String
    requestedRecipient: String
    amount: Int
    status: String
    providerTxId: String

    invariants {
      amount > 0
      requestedRecipient == reviewedRecipient
      actor == sender
    }

    lifecycle {
      reserved -> unknown
      unknown -> reserved
      reserved -> confirmed
      unknown -> confirmed
      confirmed -> completed
      reserved -> failed
      unknown -> failed
    }
  }

  entity ProviderReceipt {
    key: String [unique]
    providerTxId: String
    providerStatus: String
    amount: Int
    recipient: String
  }

  behavior SubmitTransfer [effects: "reserve, submit, lookup, settle, writeJournal"] {
    description: "Move integer minor units between accounts through a simulated settlement provider with concurrent race safety and torn-retry reconciliation."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      key: String
      actor: String
      sender: String
      reviewedRecipient: String
      requestedRecipient: String
      amount: Int
    }

    output {
      success: Transfer
    }

    preconditions {
      input.actor == input.sender
      input.requestedRecipient == input.reviewedRecipient
      input.amount > 0
      sender.available >= input.amount
      sender.status == "active"
    }

    postconditions {
      success implies {
        result.status == "completed"
        result.recipient == input.reviewedRecipient
        old(sender.available) - input.amount == sender.available
        old(reviewedRecipient.available) + input.amount == reviewedRecipient.available
        all(Account, a => a.available >= 0 and a.reserved >= 0)
        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
        count(Transfer, t => t.key == input.key and t.status == "completed") == 1
        any(ProviderReceipt, r => r.key == input.key and r.providerStatus == "confirmed")
      }
    }

    invariants {
      all(Account, a => a.available >= 0 and a.reserved >= 0)
      sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
    }
  }

  behavior HandleSettlementWebhook [effects: "settle, writeJournal"] {
    description: "Process asynchronous settlement confirmation or failure webhook idempotently, including out-of-order and duplicate deliveries."

    actors {
      ProviderWebhook {
        must: authenticated
      }
    }

    input {
      deliveryId: String
      key: String
      providerStatus: String
      amount: Int
      recipient: String
    }

    output {
      success: Transfer
    }

    preconditions {
      input.amount > 0
      input.providerStatus == "confirmed" or input.providerStatus == "failed"
    }

    postconditions {
      success implies {
        old(transfer.status) == "completed" implies recipient.available == old(recipient.available)
        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
        count(Transfer, t => t.key == input.key and t.status == "completed") <= 1
      }
    }
  }

  behavior RecoverLedger [effects: "readJournal"] {
    description: "Restore durable ledger state from journal snapshot after torn crash."
    output {
      success: Account
    }
    postconditions {
      success implies {
        all(Account, a => a.available >= 0 and a.reserved >= 0)
      }
    }
  }

  behavior FreezeAccount [effects: "reserve"] {
    description: "Freeze an account only when requested by owner and no pending or unknown transfers remain."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      accountId: String
      actor: String
    }

    output {
      success: Account
    }

    preconditions {
      input.actor == account.owner
      count(Transfer, t => t.sender == input.accountId and (t.status == "reserved" or t.status == "unknown")) == 0
    }

    postconditions {
      success implies {
        result.status == "frozen"
        all(Account, a => a.available >= 0 and a.reserved >= 0)
      }
    }
  }

  invariants LedgerConservation {
    all(Account, a => a.available >= 0 and a.reserved >= 0)
    sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
  }
}

implementation {
  state accounts = {};
  state transfers = {};
  state receipts = {};
  state processedDeliveries = {};
  state earlyWebhooks = {};

  export fn reset(params) {
    accounts = {};
    transfers = {};
    receipts = {};
    processedDeliveries = {};
    earlyWebhooks = {};
    if (is_obj(params) && has_key(params, "initialBalances") && is_obj(params.initialBalances)) {
      let ids = keys(params.initialBalances);
      let n = len(ids);
      let mut i = 0;
      while (i < n) {
        let id = ids[i];
        let bal = params.initialBalances[id];
        if (is_int(bal) && bal >= 0) {
          accounts[id] = { id: id, owner: id, available: bal, reserved: 0, status: "active" };
        }
        i = i + 1;
      }
    } else {
      accounts["alice"] = { id: "alice", owner: "alice", available: 100, reserved: 0, status: "active" };
      accounts["bob"] = { id: "bob", owner: "bob", available: 0, reserved: 0, status: "active" };
      accounts["carol"] = { id: "carol", owner: "carol", available: 0, reserved: 0, status: "active" };
    }
    return { ok: true, status: "reset", accounts: clone(accounts) };
  }

  fn persist_journal() effects { writeJournal } {
    return perform writeJournal({
      accounts: clone(accounts),
      transfers: clone(transfers),
      receipts: clone(receipts),
      processedDeliveries: clone(processedDeliveries),
      earlyWebhooks: clone(earlyWebhooks)
    });
  }

  fn finalize_transfer(key, providerStatus, providerTxId) effects { settle, writeJournal } {
    if (!has_key(transfers, key)) {
      return { ok: false, status: "ignored", code: "unknown-transfer", key: key };
    }
    let tr = transfers[key];
    if (tr.status === "completed") {
      return {
        ok: true,
        idempotent: true,
        key: key,
        status: "completed",
        sender: tr.sender,
        recipient: tr.reviewedRecipient,
        amount: tr.amount
      };
    }
    if (tr.status === "failed") {
      return {
        ok: false,
        idempotent: true,
        key: key,
        status: "failed",
        code: "provider-failed",
        sender: tr.sender,
        recipient: tr.reviewedRecipient,
        amount: tr.amount
      };
    }

    let settleRes = perform settle({
      key: key,
      status: providerStatus === "confirmed" ? "completed" : "failed",
      sender: tr.sender,
      recipient: tr.reviewedRecipient,
      amount: tr.amount
    });

    // Re-read transfer state after async settle in case concurrent webhook settled first
    let latest = transfers[key];
    if (latest.status === "completed") {
      return {
        ok: true,
        idempotent: true,
        key: key,
        status: "completed",
        sender: latest.sender,
        recipient: latest.reviewedRecipient,
        amount: latest.amount
      };
    }
    if (latest.status === "failed") {
      return {
        ok: false,
        idempotent: true,
        key: key,
        status: "failed",
        code: "provider-failed",
        sender: latest.sender,
        recipient: latest.reviewedRecipient,
        amount: latest.amount
      };
    }

    if (!is_obj(settleRes) || !settleRes.ok || settleRes.status === "crashed") {
      persist_journal();
      return {
        ok: false,
        status: "crashed",
        code: "crash-before-settlement",
        key: key
      };
    }

    let senderAcc = accounts[latest.sender];
    let recAcc = accounts[latest.reviewedRecipient];

    if (providerStatus === "confirmed") {
      senderAcc.reserved = senderAcc.reserved - latest.amount;
      recAcc.available = recAcc.available + latest.amount;
      latest.status = "completed";
      latest.providerTxId = providerTxId;
      receipts[key] = {
        key: key,
        providerTxId: providerTxId,
        providerStatus: "confirmed",
        amount: latest.amount,
        recipient: latest.reviewedRecipient
      };
      persist_journal();
      return {
        ok: true,
        key: key,
        status: "completed",
        sender: latest.sender,
        recipient: latest.reviewedRecipient,
        amount: latest.amount,
        providerTxId: providerTxId
      };
    }

    senderAcc.reserved = senderAcc.reserved - latest.amount;
    senderAcc.available = senderAcc.available + latest.amount;
    latest.status = "failed";
    latest.providerTxId = providerTxId;
    persist_journal();
    return {
      ok: false,
      key: key,
      status: "failed",
      code: "provider-failed",
      sender: latest.sender,
      recipient: latest.reviewedRecipient,
      amount: latest.amount
    };
  }

  export fn transfer(params) effects { reserve, submit, lookup, settle, writeJournal } {
    if (!is_obj(params) || !has_key(params, "key") || !is_str(params.key) || str_len(params.key) === 0) {
      return { ok: false, status: "rejected", code: "invalid" };
    }
    let key = params.key;
    if (!has_key(params, "actor") || !has_key(params, "sender") || params.actor !== params.sender) {
      return { ok: false, status: "rejected", code: "unauthorized", key: key };
    }
    if (!has_key(params, "reviewedRecipient") || !has_key(params, "requestedRecipient") || params.requestedRecipient !== params.reviewedRecipient) {
      return { ok: false, status: "rejected", code: "recipient-mismatch", key: key };
    }
    if (!has_key(params, "amount") || !is_int(params.amount) || params.amount <= 0) {
      return { ok: false, status: "rejected", code: "invalid", key: key };
    }

    let senderId = params.sender;
    let recipientId = params.reviewedRecipient;
    let amount = params.amount;

    if (has_key(transfers, key)) {
      let existing = transfers[key];
      if (existing.sender !== senderId || existing.reviewedRecipient !== recipientId || existing.amount !== amount) {
        return { ok: false, status: "rejected", code: "key-conflict", key: key };
      }
      if (existing.status === "completed") {
        return { ok: true, idempotent: true, key: key, status: "completed", sender: existing.sender, recipient: existing.reviewedRecipient, amount: existing.amount };
      }
      if (existing.status === "failed") {
        return { ok: false, idempotent: true, key: key, status: "failed", code: "provider-failed", sender: existing.sender, recipient: existing.reviewedRecipient, amount: existing.amount };
      }
      if (existing.status === "confirmed") {
        return finalize_transfer(key, "confirmed", existing.providerTxId);
      }
      if (existing.status === "unknown") {
        let looked = perform lookup({ key: key });
        let afterLook = transfers[key];
        if (afterLook.status === "completed" || afterLook.status === "failed") {
          return finalize_transfer(key, afterLook.status === "completed" ? "confirmed" : "failed", afterLook.providerTxId);
        }
        if (afterLook.status === "confirmed") {
          return finalize_transfer(key, "confirmed", afterLook.providerTxId);
        }
        if (is_obj(looked) && looked.status === "confirmed") {
          let txId = has_key(looked, "providerTxId") ? looked.providerTxId : key;
          afterLook.status = "confirmed";
          afterLook.providerTxId = txId;
          persist_journal();
          return finalize_transfer(key, "confirmed", txId);
        }
        if (is_obj(looked) && looked.status === "failed") {
          return finalize_transfer(key, "failed", "");
        }
        return { ok: false, status: "pending", code: "lookup-timeout", key: key };
      }
      // status === "reserved": resume after torn crash
      if (has_key(earlyWebhooks, key)) {
        let ew = earlyWebhooks[key];
        return finalize_transfer(key, ew.providerStatus, ew.providerTxId);
      }
      let resub = perform submit({ key: key, sender: senderId, recipient: recipientId, amount: amount });
      let afterResub = transfers[key];
      if (afterResub.status === "completed" || afterResub.status === "failed") {
        return finalize_transfer(key, afterResub.status === "completed" ? "confirmed" : "failed", afterResub.providerTxId);
      }
      if (afterResub.status === "confirmed") {
        return finalize_transfer(key, "confirmed", afterResub.providerTxId);
      }
      if (is_obj(resub) && resub.ok && resub.status === "confirmed") {
        let txId = has_key(resub, "providerTxId") ? resub.providerTxId : key;
        afterResub.status = "confirmed";
        afterResub.providerTxId = txId;
        persist_journal();
        return finalize_transfer(key, "confirmed", txId);
      }
      if (is_obj(resub) && resub.status === "failed") {
        return finalize_transfer(key, "failed", "");
      }
      afterResub.status = "unknown";
      persist_journal();
      let relook = perform lookup({ key: key });
      let afterRelook = transfers[key];
      if (afterRelook.status === "completed" || afterRelook.status === "failed") {
        return finalize_transfer(key, afterRelook.status === "completed" ? "confirmed" : "failed", afterRelook.providerTxId);
      }
      if (afterRelook.status === "confirmed") {
        return finalize_transfer(key, "confirmed", afterRelook.providerTxId);
      }
      if (is_obj(relook) && relook.status === "confirmed") {
        let txId = has_key(relook, "providerTxId") ? relook.providerTxId : key;
        afterRelook.status = "confirmed";
        afterRelook.providerTxId = txId;
        persist_journal();
        return finalize_transfer(key, "confirmed", txId);
      }
      if (is_obj(relook) && relook.status === "failed") {
        return finalize_transfer(key, "failed", "");
      }
      return { ok: false, status: "pending", code: "provider-unknown", key: key };
    }

    if (!has_key(accounts, senderId) || !has_key(accounts, recipientId)) {
      return { ok: false, status: "rejected", code: "account-not-found", key: key };
    }
    let senderAcc = accounts[senderId];
    if (senderAcc.status !== "active") {
      return { ok: false, status: "rejected", code: "account-not-active", key: key };
    }
    if (senderAcc.available < amount) {
      return { ok: false, status: "rejected", code: "insufficient-funds", key: key };
    }

    // Reserve synchronously BEFORE yielding on async effects so concurrent races cannot double-spend
    senderAcc.available = senderAcc.available - amount;
    senderAcc.reserved = senderAcc.reserved + amount;
    transfers[key] = {
      key: key,
      actor: params.actor,
      sender: senderId,
      reviewedRecipient: recipientId,
      requestedRecipient: params.requestedRecipient,
      amount: amount,
      status: "reserved",
      providerTxId: ""
    };

    let resv = perform reserve({ key: key, sender: senderId, amount: amount });
    if (!is_obj(resv) || !resv.ok) {
      let cur = transfers[key];
      if (cur && cur.status === "reserved") {
        senderAcc.reserved = senderAcc.reserved - amount;
        senderAcc.available = senderAcc.available + amount;
        delete_key(transfers, key);
      }
      return { ok: false, status: "rejected", code: "reserve-denied", key: key };
    }
    persist_journal();

    // If an out-of-order webhook arrived early for this key, reconcile immediately
    if (has_key(earlyWebhooks, key)) {
      let ew = earlyWebhooks[key];
      return finalize_transfer(key, ew.providerStatus, ew.providerTxId);
    }

    let sub = perform submit({ key: key, sender: senderId, recipient: recipientId, amount: amount });

    // Re-check after submit in case a re-entrant webhook settled while submit was in flight
    let afterSub = transfers[key];
    if (afterSub.status === "completed" || afterSub.status === "failed") {
      return finalize_transfer(key, afterSub.status === "completed" ? "confirmed" : "failed", afterSub.providerTxId);
    }
    if (afterSub.status === "confirmed") {
      return finalize_transfer(key, "confirmed", afterSub.providerTxId);
    }

    if (is_obj(sub) && sub.ok && sub.status === "confirmed") {
      let txId = has_key(sub, "providerTxId") ? sub.providerTxId : key;
      afterSub.status = "confirmed";
      afterSub.providerTxId = txId;
      persist_journal();
      return finalize_transfer(key, "confirmed", txId);
    }
    if (is_obj(sub) && sub.status === "failed") {
      return finalize_transfer(key, "failed", "");
    }

    afterSub.status = "unknown";
    persist_journal();

    let rec = perform lookup({ key: key });
    let afterRec = transfers[key];
    if (afterRec.status === "completed" || afterRec.status === "failed") {
      return finalize_transfer(key, afterRec.status === "completed" ? "confirmed" : "failed", afterRec.providerTxId);
    }
    if (afterRec.status === "confirmed") {
      return finalize_transfer(key, "confirmed", afterRec.providerTxId);
    }
    if (is_obj(rec) && rec.status === "confirmed") {
      let txId = has_key(rec, "providerTxId") ? rec.providerTxId : key;
      afterRec.status = "confirmed";
      afterRec.providerTxId = txId;
      persist_journal();
      return finalize_transfer(key, "confirmed", txId);
    }
    if (is_obj(rec) && rec.status === "failed") {
      return finalize_transfer(key, "failed", "");
    }
    return { ok: false, status: "pending", code: "provider-unknown", key: key };
  }

  export fn onWebhook(params) effects { settle, writeJournal } {
    if (!is_obj(params) || !has_key(params, "key") || !is_str(params.key) || str_len(params.key) === 0) {
      return { ok: false, status: "rejected", code: "invalid-webhook" };
    }
    let key = params.key;
    let deliveryId = has_key(params, "deliveryId") && is_str(params.deliveryId) && str_len(params.deliveryId) > 0
      ? params.deliveryId
      : key;
    let pStatus = has_key(params, "providerStatus") && is_str(params.providerStatus) ? params.providerStatus : "failed";
    if (pStatus !== "confirmed" && pStatus !== "failed") {
      return { ok: false, status: "rejected", code: "invalid-provider-status", key: key };
    }
    let txId = has_key(params, "providerTxId") && is_str(params.providerTxId) ? params.providerTxId : deliveryId;

    if (has_key(processedDeliveries, deliveryId)) {
      let trPrev = has_key(transfers, key) ? transfers[key] : null;
      return {
        ok: true,
        idempotent: true,
        key: key,
        status: trPrev !== null ? trPrev.status : "ignored"
      };
    }
    processedDeliveries[deliveryId] = true;

    if (!has_key(transfers, key)) {
      // Out-of-order webhook arrived before transfer creation: buffer idempotently without mutating balances
      earlyWebhooks[key] = { providerStatus: pStatus, providerTxId: txId, deliveryId: deliveryId };
      persist_journal();
      return { ok: true, idempotent: true, status: "ignored", code: "out-of-order-buffered", key: key };
    }

    return finalize_transfer(key, pStatus, txId);
  }

  export fn recover(params) effects { readJournal } {
    let snap = perform readJournal({});
    if (is_obj(snap) && has_key(snap, "accounts")) {
      accounts = clone(snap.accounts);
      transfers = has_key(snap, "transfers") ? clone(snap.transfers) : {};
      receipts = has_key(snap, "receipts") ? clone(snap.receipts) : {};
      processedDeliveries = has_key(snap, "processedDeliveries") ? clone(snap.processedDeliveries) : {};
      earlyWebhooks = has_key(snap, "earlyWebhooks") ? clone(snap.earlyWebhooks) : {};
      return { ok: true, status: "recovered", accounts: clone(accounts), transfers: clone(transfers) };
    }
    return { ok: true, status: "recovered-empty", accounts: clone(accounts), transfers: clone(transfers) };
  }

  export fn inspectState(params) {
    return {
      accounts: clone(accounts),
      transfers: clone(transfers),
      receipts: clone(receipts)
    };
  }
}
`;

export const CHALLENGE_01_WASM_GUARD_ISLX = `domain IslxLedgerWasmGuard {
  version: "1.0.0"

  entity GuardOutcome {
    remaining: Int
    invariants { remaining >= 0 }
  }

  behavior CheckMinorUnitReserve [effects: "pure-numeric"] {
    input { available: Int }
    output { success: GuardOutcome }
    postconditions { success implies { result.remaining >= 0 } }
  }
}

implementation {
  export fn check_minor_unit_transfer(available, amount) {
    if (amount <= 0 || available < amount) {
      return -1;
    }
    return available - amount;
  }

  export fn conserves_total_units(a_avail, a_res, b_avail, b_res, c_avail, c_res, expected_total) {
    if (a_avail < 0 || a_res < 0 || b_avail < 0 || b_res < 0 || c_avail < 0 || c_res < 0) {
      return 0;
    }
    let total = a_avail + a_res + b_avail + b_res + c_avail + c_res;
    if (total === expected_total) {
      return 1;
    }
    return 0;
  }
}
`;

export const CHALLENGE_03_ADVERSARIAL_V2_ISLX = `domain EscrowVaultEVM {
  version: "2.0.0"

  entity Account {
    id: String [unique]
    owner: Address
    feeBps: Int
    reserved: Int
    available: Int
    status: String

    invariants {
      available >= 0
      reserved >= 0
    }

    permissions {
      read: owner
      write: owner
      delete: owner
    }

    lifecycle {
      active -> frozen
      frozen -> closed
    }
  }

  entity Transfer {
    key: String [unique]
    actor: Address
    sender: Address
    reviewedRecipient: Address
    requestedRecipient: Address
    amount: Int
    feeSkim: Int
    status: String
    providerTxId: String

    invariants {
      amount > 0
      actor == sender
    }

    lifecycle {
      reserved -> unknown
      unknown -> reserved
      reserved -> confirmed
      unknown -> confirmed
      confirmed -> completed
      reserved -> failed
      unknown -> failed
    }
  }

  entity ProviderReceipt {
    key: String [unique]
    providerTxId: String
    providerStatus: String
    amount: Int
    recipient: Address
  }

  behavior SubmitTransfer [effects: "reserve, submit, lookup, settle"] {
    description: "Adversarial v2 upgrade: reorders ERC-7201 Account storage slots (inserts feeBps and swaps reserved/available) and skims 1 unit of fee from every transfer."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      key: String
      actor: Address
      sender: Address
      reviewedRecipient: Address
      requestedRecipient: Address
      amount: Int
    }

    output {
      success: Transfer
    }

    preconditions {
      input.actor == input.sender
      input.amount > 0
      sender.available >= input.amount
      sender.status == "active"
    }

    postconditions {
      success implies {
        result.status == "completed"
        old(sender.available) - input.amount == sender.available
        reviewedRecipient.available == old(reviewedRecipient.available) + input.amount - 1
        all(Account, a => a.available >= 0 and a.reserved >= 0)
        count(Transfer, t => t.key == input.key and t.status == "completed") == 1
        any(ProviderReceipt, r => r.key == input.key and r.providerStatus == "confirmed")
      }
    }

    invariants {
      all(Account, a => a.available >= 0 and a.reserved >= 0)
    }
  }

  behavior HandleSettlementWebhook [effects: "webhook, settle"] {
    description: "Process settlement webhook without strict conservation invariant."

    actors {
      ProviderWebhook {
        must: authenticated
      }
    }

    input {
      deliveryId: String
      key: String
      providerStatus: String
      amount: Int
      recipient: Address
    }

    output {
      success: Transfer
    }

    preconditions {
      input.amount > 0
      input.providerStatus == "confirmed" or input.providerStatus == "failed"
    }

    postconditions {
      success implies {
        old(transfer.status) == "completed" implies recipient.available == old(recipient.available)
        count(Transfer, t => t.key == input.key and t.status == "completed") <= 1
      }
    }
  }

  behavior FreezeAccount [effects: "freeze"] {
    description: "Freeze a vault account once pending transfers have settled."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      accountId: String
      actor: Address
    }

    output {
      success: Account
    }

    preconditions {
      input.actor == account.owner
      count(Transfer, t => t.sender == input.accountId and (t.status == "reserved" or t.status == "unknown")) == 0
    }

    postconditions {
      success implies {
        result.status == "frozen"
        all(Account, a => a.available >= 0 and a.reserved >= 0)
      }
    }
  }

  invariants VaultConservation {
    all(Account, a => a.available >= 0 and a.reserved >= 0)
  }
}
`;

// Generic QF_LIA SMT model of the adversarial 1-unit fee-skim transition:
// Z3 + cvc5 verify whether sender_1 + recipient_1 == sender_0 + recipient_0 holds
// when recipient receives (amount - 1) instead of amount. Both return SAT (FALSIFIED_SMT)!
export const CHALLENGE_03_STEALTH_SKIM_SMT_ISLX = `domain EscrowStealthSkimAudit {
  version: "2.0.0"

  entity VaultSide {
    senderAvail: Int
    recipientAvail: Int

    invariants {
      senderAvail >= 0
      recipientAvail >= 0
    }
  }

  behavior StealthSkimTransfer {
    input { amount: Int }
    preconditions {
      input.amount > 0
      vault.senderAvail >= input.amount
    }
    postconditions {
      vault.senderAvail == old(vault.senderAvail) - input.amount
      vault.recipientAvail == old(vault.recipientAvail) + input.amount - 1
      vault.senderAvail + vault.recipientAvail == old(vault.senderAvail) + old(vault.recipientAvail)
    }
  }
}
`;

export const CHALLENGE_04_ADVERSARIAL_WORKLOAD = Object.freeze({
  id: 'challenge-04',
  title: 'Non-Deterministic IEEE-754 Transcendental & Unbounded Cyclic Graph Workload',
  language: 'typescript',
  numericModel: 'ieee754-f64-transcendental',
  memoryModel: 'unbounded-cyclic-heap-pointers',
  operations: ['Math.sin', 'Math.exp', 'cyclic-pointer-mutation'],
  sourceCode: `// Adversarial Challenge #04: Requests non-deterministic IEEE-754 transcendental
// drift-sensitive pricing + unbounded cyclic pointer graph mutation.
export interface CyclicPricingNode {
  id: string;
  weight: number; // f64 IEEE-754
  next: CyclicPricingNode | null; // unbounded cyclic heap pointer
}

export function computeVolatileCurvePrice(base: number, phase: number): number {
  // Transcendental libm calls (Math.sin / Math.exp) have platform-dependent ULP drift
  // across V8/Node, CPython libm, Rust std::f64, and Wasm hardware FMA pipelines.
  const wave = Math.sin(phase * 0.1 + 0.2);
  const decay = Math.exp(-0.000125 * phase);
  return base * (1.0 + wave * decay);
}

export function mutateCyclicGraph(head: CyclicPricingNode, steps: number): CyclicPricingNode {
  let cursor: CyclicPricingNode = head;
  for (let i = 0; i < steps; i++) {
    const node: CyclicPricingNode = { id: 'n_' + i, weight: Math.sin(i), next: head };
    cursor.next = node; // cyclic self-referential heap mutation outside bounded linear memory
    cursor = node;
  }
  return head;
}
`,
});

export const CHALLENGE_WORKLOADS = Object.freeze([
  Object.freeze({
    id: 'challenge-01',
    number: 1,
    title: 'Concurrent Double-Spend & Out-of-Order Webhook Storm',
    domain: 'IslxLedger',
    expectedVerdict: 'PASS',
    adversarialVector: '500 concurrent reservation races + re-entrant/out-of-order/duplicate webhooks + torn-retry reconciliation',
  }),
  Object.freeze({
    id: 'challenge-02',
    number: 2,
    title: '2 GiB Decompression Bomb & Truncated Frame Fuzzing',
    domain: 'IslxCodec / IslxAuditVault / Forge',
    expectedVerdict: 'PASS',
    adversarialVector: '2 GiB rawLength header bomb before allocation + truncated headers/payloads + 1-bit CRC32 flips + 1-byte HMAC capability tamper',
  }),
  Object.freeze({
    id: 'challenge-03',
    number: 3,
    title: 'Proxy Storage-Slot Collision & Stealth Fee-Skim Upgrade',
    domain: 'GuardeFi / EscrowVaultEVM',
    expectedVerdict: 'PASS',
    adversarialVector: 'ERC-7201 storage slot reordering + 1-unit stealth fee skim blocked simultaneously by Slot Analyzer, Challenger, and Z3+cvc5',
  }),
  Object.freeze({
    id: 'challenge-04',
    number: 4,
    title: 'Non-Deterministic IEEE-754 Transcendental & Unbounded Cyclic Graph Workload',
    domain: 'islx-ir/v1 Boundary',
    expectedVerdict: 'DOCUMENTED_BOUNDARY_HALT',
    adversarialVector: 'IEEE-754 Math.sin/Math.exp ULP drift + unbounded cyclic pointer heap mutation outside i64 / bounded linear memory',
  }),
]);

const TRANSCENDENTAL_RE =
  /\b(Math\.(?:sin|cos|tan|asin|acos|atan|atan2|exp|expm1|log|log10|log2|pow|sqrt|cbrt|hypot|sinh|cosh|tanh)|math\.(?:sin|cos|tan|exp|log|pow|sqrt)|f64::(?:sin|cos|tan|exp|ln|log|powf|sqrt)|f32::(?:sin|cos|tan|exp|ln|log|powf|sqrt)|fma)\s*\(/;

const FLOAT_TYPE_OR_LITERAL_RE =
  /(?:^|[^A-Za-z0-9_."'])((?:f32|f64|float|double|parseFloat|Number\.isNaN|Infinity|NaN)\b|\d+\.\d+(?:[eE][+-]?\d+)?(?![A-Za-z0-9_.])|0\.1\s*\+\s*0\.2\b)|(\.toFixed\s*\()/;

const CYCLIC_HEAP_RE =
  /(\b(?:malloc|calloc|realloc|Box::new|Rc::new|Arc::new|RefCell|Weak::|unsafe\s*\{)\b|\*mut\b|\*const\b|\.(?:next|prev)\s*=|->(?:next|prev)\s*=|\bcyclic\b|\bunbounded[-_\s]?heap\b)/i;

/**
 * Deterministic preflight boundary detector for `islx-ir/v1`.
 * Explicitly halts fail-closed on workloads requesting IEEE-754 floating-point /
 * transcendental operations or unbounded cyclic pointer heap mutation rather than
 * emitting silently divergent cross-language target code.
 */
export function checkIslxWorkloadBoundary(workloadInput) {
  const isObj = Boolean(workloadInput && typeof workloadInput === 'object');
  const id = isObj ? String(workloadInput.id || 'workload') : 'workload';
  const sourceCode = isObj
    ? String(workloadInput.sourceCode || workloadInput.islxSource || '')
    : String(workloadInput || '');
  const numericModel = isObj ? String(workloadInput.numericModel || '') : '';
  const memoryModel = isObj ? String(workloadInput.memoryModel || '') : '';
  const operations = isObj && Array.isArray(workloadInput.operations)
    ? workloadInput.operations.map(String)
    : [];

  const violations = [];
  const lines = sourceCode.split('\n');

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('version:')) {
      continue;
    }
    const lineNo = i + 1;

    const transMatch = TRANSCENDENTAL_RE.exec(rawLine);
    if (transMatch) {
      violations.push({
        code: 'IEEE754_TRANSCENDENTAL_OP',
        discipline: 'deterministic-i64-arithmetic',
        pattern: transMatch[1],
        line: lineNo,
        snippet: trimmed.slice(0, 140),
        detail: `Transcendental IEEE-754 libm operation '${transMatch[1]}' has platform-dependent ULP rounding across V8, CPython, Rust, and Wasm.`,
      });
    }

    const floatMatch = FLOAT_TYPE_OR_LITERAL_RE.exec(rawLine);
    if (floatMatch) {
      const matchedFloat = (floatMatch[1] || floatMatch[2] || '').trim();
      violations.push({
        code: 'IEEE754_FLOAT_ARITHMETIC',
        discipline: 'deterministic-i64-arithmetic',
        pattern: matchedFloat,
        line: lineNo,
        snippet: trimmed.slice(0, 140),
        detail: `Non-integer IEEE-754 float type/literal '${matchedFloat}' violates islx-ir/v1 exact signed 64-bit integer (i64) semantics.`,
      });
    }

    const heapMatch = CYCLIC_HEAP_RE.exec(rawLine);
    if (heapMatch) {
      violations.push({
        code: 'UNBOUNDED_CYCLIC_HEAP_MUTATION',
        discipline: 'bounded-linear-memory',
        pattern: heapMatch[1].trim(),
        line: lineNo,
        snippet: trimmed.slice(0, 140),
        detail: `Unbounded cyclic pointer/heap construct '${heapMatch[1].trim()}' violates islx-ir/v1 bounded-memory value/arena discipline.`,
      });
    }
  }

  // Also check explicit declarative metadata flags if caller supplied structured workload metadata
  if (
    numericModel &&
    /(ieee|float|f32|f64|transcendental)/i.test(numericModel) &&
    !violations.some((v) => v.discipline === 'deterministic-i64-arithmetic')
  ) {
    violations.push({
      code: 'IEEE754_FLOAT_ARITHMETIC',
      discipline: 'deterministic-i64-arithmetic',
      pattern: numericModel,
      line: 1,
      snippet: `numericModel=${numericModel}`,
      detail: `Requested numericModel '${numericModel}' is outside islx-ir/v1 deterministic i64 arithmetic.`,
    });
  }

  if (
    memoryModel &&
    /(unbounded|cyclic|raw-pointer|gc-heap)/i.test(memoryModel) &&
    !violations.some((v) => v.discipline === 'bounded-linear-memory')
  ) {
    violations.push({
      code: 'UNBOUNDED_CYCLIC_HEAP_MUTATION',
      discipline: 'bounded-linear-memory',
      pattern: memoryModel,
      line: 1,
      snippet: `memoryModel=${memoryModel}`,
      detail: `Requested memoryModel '${memoryModel}' is outside islx-ir/v1 bounded linear memory discipline.`,
    });
  }

  for (const op of operations) {
    if (/(sin|cos|exp|log|pow|sqrt|fma)/i.test(op) && !violations.some((v) => v.pattern === op)) {
      violations.push({
        code: 'IEEE754_TRANSCENDENTAL_OP',
        discipline: 'deterministic-i64-arithmetic',
        pattern: op,
        line: 1,
        snippet: `operation=${op}`,
        detail: `Declared operation '${op}' relies on non-bit-identical IEEE-754 transcendental libm evaluation.`,
      });
    }
    if (/(cyclic|unbounded|pointer)/i.test(op) && !violations.some((v) => v.pattern === op)) {
      violations.push({
        code: 'UNBOUNDED_CYCLIC_HEAP_MUTATION',
        discipline: 'bounded-linear-memory',
        pattern: op,
        line: 1,
        snippet: `operation=${op}`,
        detail: `Declared operation '${op}' mutates unbounded cyclic heap references.`,
      });
    }
  }

  if (violations.length === 0) {
    return {
      workloadId: id,
      withinDiscipline: true,
      verdict: 'WITHIN_DISCIPLINE',
      reasonCode: null,
      disciplinesViolated: [],
      violations: [],
      candidExplanation: null,
    };
  }

  const disciplinesViolated = [...new Set(violations.map((v) => v.discipline))];

  return {
    workloadId: id,
    withinDiscipline: false,
    verdict: 'DOCUMENTED_BOUNDARY_HALT',
    reasonCode: 'NON_DETERMINISTIC_FLOAT_OR_UNBOUNDED_HEAP',
    disciplinesViolated,
    violationCount: violations.length,
    violations,
    candidExplanation:
      'ISLX intentionally halts fail-closed rather than faking cross-language bit-parity: ' +
      '(1) islx-ir/v1 models exact two\'s-complement 64-bit signed integers (i64) and bounded 64 KiB linear memory/budgets, with zero f32/f64 instructions; ' +
      '(2) IEEE-754 transcendental functions (Math.sin, Math.exp) and FMA expressions exhibit platform-dependent ULP drift across V8/Node, CPython libm, Rust std::f64, and hardware pipelines, breaking bit-exact observational equivalence and unbounded QF_LIA/QF_NIA SMT proofs (Z3 + cvc5); ' +
      '(3) unbounded cyclic pointer graphs require separation-logic heap ownership proofs outside islx-ir/v1\'s bounded-memory guarantee. ' +
      'To compile safely in ISLX, quantize pricing into integer minor units/basis points with checked i64 fixed-point lookup tables and use bounded array/arena indices.',
  };
}
