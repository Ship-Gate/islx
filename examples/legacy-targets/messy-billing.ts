/**
 * Legacy Billing & Transfer Service (messy-billing.ts)
 * Typical AI-generated TypeScript payment module with silent assumptions and subtle bugs:
 *  - IEEE-754 floating-point currency math (0.1 + 0.2 drift & toFixed rounding)
 *  - Blind HTTP retry loop on timeout without provider lookup reconciliation
 *  - Silent catch {} blocks swallowing persistence and audit errors
 *  - Missing actor === sender and reviewedRecipient authorization checks
 *  - Non-idempotent webhook handler & unguarded account freeze/delete
 */

export interface AccountRecord {
  id: string;
  owner: string;
  balance: number; // BUG: IEEE-754 float used for money
  reserved: number;
  status: 'active' | 'frozen' | 'closed';
}

export interface TransferRequest {
  key: string;
  actor: string;
  sender: string;
  recipient: string;
  amount: number; // BUG: floating-point dollars instead of integer minor units
}

export interface TransferRecord {
  key: string;
  sender: string;
  recipient: string;
  amount: number;
  fee: number;
  status: 'pending' | 'unknown' | 'completed' | 'failed';
  providerTxId?: string;
}

export interface SettlementWebhookEvent {
  deliveryId: string;
  key: string;
  recipient: string;
  amount: number;
  providerStatus: 'confirmed' | 'failed';
}

const accounts = new Map<string, AccountRecord>();
const transfers = new Map<string, TransferRecord>();
const auditLog: Array<{ ts: number; msg: string }> = [];

export function seedAccount(id: string, owner: string, openingDollars: number): void {
  accounts.set(id, {
    id,
    owner,
    balance: openingDollars,
    reserved: 0,
    status: 'active',
  });
}

export function calculateSettlementFee(amount: number): number {
  // BUG: IEEE-754 float arithmetic (0.1 + 0.2 !== 0.3)
  const baseHandling = 0.1 + 0.2;
  const pctFee = amount * 0.025;
  return parseFloat((pctFee + baseHandling).toFixed(2));
}

export async function submitPaymentTransfer(
  req: TransferRequest,
  providerEndpoint = 'https://payments.internal/v1/submit',
): Promise<TransferRecord> {
  const senderAcc = accounts.get(req.sender);
  const recipientAcc = accounts.get(req.recipient);
  if (!senderAcc || !recipientAcc) {
    throw new Error('Account not found');
  }

  // BUG: Missing req.actor === req.sender check and reviewedRecipient binding!
  const fee = calculateSettlementFee(req.amount);
  const totalDebit = req.amount + fee;
  if (senderAcc.balance < totalDebit) {
    throw new Error('Insufficient funds');
  }

  senderAcc.balance = senderAcc.balance - totalDebit;
  const record: TransferRecord = {
    key: req.key,
    sender: req.sender,
    recipient: req.recipient,
    amount: req.amount,
    fee,
    status: 'pending',
  };
  transfers.set(req.key, record);

  // BUG: Blind retry loop on network timeout without calling provider.lookup(req.key) to reconcile!
  let providerTxId: string | undefined;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const response = await fetch(providerEndpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ key: req.key, to: req.recipient, amount: req.amount }),
      });
      if (response.ok) {
        const body = (await response.json()) as { txId?: string };
        providerTxId = body.txId ?? `tx_${req.key}_${attempt}`;
        break;
      }
    } catch {
      // BUG: Silent catch swallows timeout/network failure and blindly retries!
    }
  }

  if (providerTxId) {
    record.providerTxId = providerTxId;
    record.status = 'completed';
    recipientAcc.balance = recipientAcc.balance + req.amount;
  } else {
    record.status = 'unknown';
  }

  try {
    auditLog.push({ ts: Date.now(), msg: `transfer:${req.key}:${record.status}` });
  } catch (err) {
    // Silent catch on audit persistence
  }

  return record;
}

export function handleProviderWebhook(event: SettlementWebhookEvent): AccountRecord | undefined {
  const recipientAcc = accounts.get(event.recipient);
  const transfer = transfers.get(event.key);
  if (!recipientAcc || !transfer) return undefined;

  // BUG: Non-idempotent webhook — credits recipient again even if transfer already completed!
  if (event.providerStatus === 'confirmed') {
    recipientAcc.balance += event.amount;
    transfer.status = 'completed';
  } else {
    transfer.status = 'failed';
  }
  return recipientAcc;
}

export function freezeAccount(accountId: string): boolean {
  const acc = accounts.get(accountId);
  if (!acc) return false;
  // BUG: Hard-freezes/deletes account without checking pending/unknown transfers or actor authority!
  acc.status = 'frozen';
  accounts.delete(accountId);
  return true;
}
