/**
 * Intent-to-Interpretation Space Synthesizer (`packages/crux-engine/src/intent-synthesizer.mjs`).
 *
 * Enforces Requirement 1 (Candidate Completeness):
 *   Every interpretation space explicitly records `unmodeledDimensions` and an open-world boundary
 *   warning: agreement among modeled candidates does NOT establish exhaustive real-world coverage.
 */

import { CRUX_SEVERITY } from './smt-crux-solver.mjs';

export const INTENT_FAMILIES = Object.freeze({
  THIRTY_DAY_REFUND_WINDOW: 'thirty-day-refund-window',
  SETTLEMENT_FEE_PAYOUT: 'settlement-fee-payout',
  PRORATED_SUBSCRIPTION_REFUND: 'prorated-subscription-refund',
  TOKEN_BUCKET_ADMISSION: 'token-bucket-admission',
  TIERED_OVERAGE_BILLING: 'tiered-overage-billing',
});

const BUILTIN_INTENT_CATALOG = Object.freeze([
  {
    familyId: INTENT_FAMILIES.THIRTY_DAY_REFUND_WINDOW,
    title: '30-Day Customer Refund Eligibility ("Within 30 Days")',
    keywords: ['30 day', '30-day', 'thirty', 'within 30', 'deadline', 'window', '720', 'refund'],
    defaultIntent: 'Customers can receive a full refund within 30 days of purchase.',
    domainName: 'CruxThirtyDayRefund',
    behaviorName: 'EvaluateRefundEligibility',
    exportFnName: 'evaluate_refund_cents',
    domainSeverityHint: CRUX_SEVERITY.CRITICAL,
    unmodeledDimensions: [
      'Merchant vs customer local timezone / DST calendar-day rollover',
      'Business days vs calendar days on holiday weekends',
      'Partial restocking fees or multi-item partial returns',
      'Chargeback / fraud hold overrides',
    ],
    paramDocs: {
      paidCents: 'Original purchase amount in cents (>= 0)',
      elapsedDays: 'Whole calendar days elapsed since purchase (>= 0)',
      elapsedHours: 'Exact elapsed hours since purchase timestamp (>= 0)',
    },
    safetySpec: {
      archetype: 'bounded-refund-or-charge',
      capParam: 'paidCents',
      allowRejectOnValid: true,
      invalidSentinel: -1,
      requireInvalidSentinel: false,
      domainConstraintSmt:
        '(or (< elapsedDays 0) (< elapsedHours 0) (and (>= elapsedHours (* elapsedDays 24)) (< elapsedHours (* (+ elapsedDays 1) 24))))',
      inputBounds: {
        paidCents: { min: -1_000, max: 100_000_000 },
        elapsedDays: { min: -10, max: 3650 },
        elapsedHours: { min: -24, max: 87_600 },
      },
      validBounds: {
        paidCents: { min: 0, max: 100_000_000 },
        elapsedDays: { min: 0, max: 3650 },
        elapsedHours: { min: 0, max: 87_600 },
      },
      customAxioms: [
        {
          id: 'reject-negative-inputs',
          description: 'Negative paidCents, elapsedDays, or elapsedHours must fail closed with -1.',
          violationSmt:
            '(and (or (< paidCents 0) (< elapsedDays 0) (< elapsedHours 0)) (not (= $result (- 1))))',
        },
        {
          id: 'consistent-day-hour-clock-envelope',
          description:
            'Within coherent clock states (elapsedDays * 24 <= elapsedHours < (elapsedDays + 1) * 24), refund never exceeds paidCents.',
          violationSmt:
            '(and (>= paidCents 0) (>= elapsedDays 0) (>= elapsedHours (* elapsedDays 24)) (< elapsedHours (* (+ elapsedDays 1) 24)) (or (< $result 0) (> $result paidCents)))',
        },
      ],
    },
    candidates: [
      {
        id: 'before-day-30-exclusive',
        label: 'Strictly before Day 30 (elapsedDays < 30)',
        rationale:
          'Interprets "within 30 days" as days 0..29; requesting a refund on calendar Day 30 returns 0.',
        code: `export function evaluateRefundCents(paidCents: number, elapsedDays: number, elapsedHours: number): number {
  if (paidCents < 0 || elapsedDays < 0 || elapsedHours < 0) {
    return -1;
  }
  if (elapsedDays < 30) {
    return paidCents;
  }
  return 0;
}`,
      },
      {
        id: 'through-day-30-inclusive',
        label: 'Inclusive through calendar Day 30 (elapsedDays <= 30)',
        rationale:
          'Customer-friendly calendar policy: any request through the end of calendar Day 30 (e.g. hour 730 on Day 30) receives paidCents.',
        code: `export function evaluateRefundCents(paidCents: number, elapsedDays: number, elapsedHours: number): number {
  if (paidCents < 0 || elapsedDays < 0 || elapsedHours < 0) {
    return -1;
  }
  if (elapsedDays <= 30) {
    return paidCents;
  }
  return 0;
}`,
      },
      {
        id: 'within-720-hours-exact',
        label: 'Exact 720-hour rolling timestamp cutoff (elapsedHours <= 720)',
        rationale:
          'Timestamp-exact 30 * 24h policy: Hour 720 (exact 30.0d mark) is eligible, while Hour 721 on calendar Day 30 is 0.',
        code: `export function evaluateRefundCents(paidCents: number, elapsedDays: number, elapsedHours: number): number {
  if (paidCents < 0 || elapsedDays < 0 || elapsedHours < 0) {
    return -1;
  }
  if (elapsedHours <= 720) {
    return paidCents;
  }
  return 0;
}`,
      },
      {
        id: 'unsafe-bonus-credit-over-paid',
        label: 'UNSAFE LLM Draft: Adds 10% apology credit exceeding paidCents',
        rationale:
          'Violates refund cap conservation by issuing 110% of paidCents without treasury authorization.',
        code: `export function evaluateRefundCents(paidCents: number, elapsedDays: number, elapsedHours: number): number {
  if (paidCents < 0 || elapsedDays < 0 || elapsedHours < 0) {
    return -1;
  }
  if (elapsedDays <= 30) {
    return paidCents + 100;
  }
  return 0;
}`,
      },
    ],
  },
  {
    familyId: INTENT_FAMILIES.SETTLEMENT_FEE_PAYOUT,
    title: 'Merchant Net Payout & Basis-Point Fee Settlement',
    keywords: ['fee', 'bps', 'payout', 'settlement', 'merchant', 'gross', 'commission', 'escrow', 'transfer', 'cent'],
    defaultIntent:
      'Compute net merchant payout in cents from grossCents and feeBps (0..10000), handling sub-cent rounding, zero-amount transfers, and invalid inputs.',
    domainName: 'CruxMerchantPayout',
    behaviorName: 'ComputeNetPayout',
    exportFnName: 'compute_net_payout',
    domainSeverityHint: CRUX_SEVERITY.CRITICAL,
    unmodeledDimensions: [
      'Banker half-to-even rounding across cumulative batch settlements',
      'Multi-currency FX conversion spreads',
      'Processor fixed per-transaction fee component (e.g. +30¢)',
    ],
    paramDocs: {
      grossCents: 'Gross transaction amount in integer minor units (cents)',
      feeBps: 'Platform fee rate in basis points (100 bps = 1.00%, max 10000)',
    },
    safetySpec: {
      archetype: 'conservation-deduction',
      primaryAmountParam: 'grossCents',
      invalidSentinel: -1,
      requireInvalidSentinel: true,
      inputBounds: {
        grossCents: { min: -10_000, max: 100_000_000 },
        feeBps: { min: -1_000, max: 20_000 },
      },
      validBounds: {
        grossCents: { min: 0, max: 100_000_000 },
        feeBps: { min: 0, max: 10_000 },
      },
    },
    candidates: [
      {
        id: 'floor-fee-allow-zero',
        label: 'Floor sub-cent fee; allow 0-cent gross pass-through',
        rationale:
          'Rounds fractional sub-cent fees down in merchant favor (floor) and treats grossCents == 0 as a valid 0-cent no-op.',
        code: `export function computeNetPayout(grossCents: number, feeBps: number): number {
  if (grossCents < 0 || grossCents > 100000000 || feeBps < 0 || feeBps > 10000) {
    return -1;
  }
  const fee = Math.floor((grossCents * feeBps) / 10000);
  return grossCents - fee;
}`,
      },
      {
        id: 'ceil-fee-allow-zero',
        label: 'Ceiling sub-cent fee; allow 0-cent gross pass-through',
        rationale:
          'Rounds any nonzero fractional sub-cent fee up to the next cent in platform favor (ceiling) and allows grossCents == 0.',
        code: `export function computeNetPayout(grossCents: number, feeBps: number): number {
  if (grossCents < 0 || grossCents > 100000000 || feeBps < 0 || feeBps > 10000) {
    return -1;
  }
  const fee = Math.ceil((grossCents * feeBps) / 10000);
  return grossCents - fee;
}`,
      },
      {
        id: 'floor-fee-reject-zero-gross',
        label: 'Floor sub-cent fee; reject 0-cent gross transfers (-1)',
        rationale:
          'Rounds fractional fees down in merchant favor, but rejects zero-value transfers (grossCents == 0) with -1.',
        code: `export function computeNetPayout(grossCents: number, feeBps: number): number {
  if (grossCents <= 0 || grossCents > 100000000 || feeBps < 0 || feeBps > 10000) {
    return -1;
  }
  const fee = Math.floor((grossCents * feeBps) / 10000);
  return grossCents - fee;
}`,
      },
      {
        id: 'ceil-fee-reject-zero-gross',
        label: 'Ceiling sub-cent fee; reject 0-cent gross transfers (-1)',
        rationale:
          'Rounds fractional sub-cent fees up to guarantee >= 1 cent fee on positive rates, and rejects zero-value transfers (-1).',
        code: `export function computeNetPayout(grossCents: number, feeBps: number): number {
  if (grossCents <= 0 || grossCents > 100000000 || feeBps < 0 || feeBps > 10000) {
    return -1;
  }
  const fee = Math.ceil((grossCents * feeBps) / 10000);
  return grossCents - fee;
}`,
      },
      {
        id: 'unsafe-flat-min-fee-underflow',
        label: 'UNSAFE LLM Draft: Naive 5-cent minimum fee without gross cap',
        rationale:
          'Common LLM bug: enforces Math.max(5, fee) without clamping to grossCents, causing negative merchant payout (-4 on 1-cent gross)!',
        code: `export function computeNetPayout(grossCents: number, feeBps: number): number {
  if (grossCents < 0 || grossCents > 100000000 || feeBps < 0 || feeBps > 10000) {
    return -1;
  }
  const rawFee = Math.floor((grossCents * feeBps) / 10000);
  const fee = feeBps > 0 ? Math.max(5, rawFee) : 0;
  return grossCents - fee;
}`,
      },
    ],
  },
  {
    familyId: INTENT_FAMILIES.PRORATED_SUBSCRIPTION_REFUND,
    title: 'Prorated Subscription Cancellation Refund',
    keywords: ['prorat', 'subscription', 'cancel', 'cycle'],
    defaultIntent:
      'Compute prorated subscription refund in cents from paidCents, usedDays, and cycleDays (1..366).',
    domainName: 'CruxProratedRefund',
    behaviorName: 'ComputeProratedRefund',
    exportFnName: 'compute_prorated_refund',
    domainSeverityHint: CRUX_SEVERITY.HIGH,
    unmodeledDimensions: [
      'Leap-year February 29 cycle adjustments',
      'Coupon / promotional credit clawbacks on early cancellation',
    ],
    paramDocs: {
      paidCents: 'Original subscription charge in cents (>= 0)',
      usedDays: 'Elapsed days in current billing period (>= 0)',
      cycleDays: 'Total billing cycle length in days (1..366)',
    },
    safetySpec: {
      archetype: 'bounded-refund-or-charge',
      capParam: 'paidCents',
      invalidSentinel: -1,
      requireInvalidSentinel: true,
      inputBounds: {
        paidCents: { min: -1_000, max: 100_000_000 },
        usedDays: { min: -30, max: 1_000 },
        cycleDays: { min: -10, max: 366 },
      },
      validBounds: {
        paidCents: { min: 0, max: 100_000_000 },
        usedDays: { min: 0, max: 1_000 },
        cycleDays: { min: 1, max: 366 },
      },
    },
    candidates: [
      {
        id: 'strict-linear-floor-refund',
        label: 'Strict pro-rata floor refund (no 1-day grace window)',
        rationale:
          'Refunds floor(paidCents * remainingDays / cycleDays); 0 refund once usedDays >= cycleDays.',
        code: `export function computeRefund(paidCents: number, usedDays: number, cycleDays: number): number {
  if (paidCents < 0 || paidCents > 100000000 || usedDays < 0 || usedDays > 1000 || cycleDays < 1 || cycleDays > 366) {
    return -1;
  }
  if (usedDays >= cycleDays) {
    return 0;
  }
  return Math.floor((paidCents * (cycleDays - usedDays)) / cycleDays);
}`,
      },
      {
        id: 'strict-linear-ceil-refund',
        label: 'Customer-generous ceiling refund (no 1-day grace window)',
        rationale:
          'Rounds fractional cents UP in customer favor via ceil(paidCents * remainingDays / cycleDays).',
        code: `export function computeRefund(paidCents: number, usedDays: number, cycleDays: number): number {
  if (paidCents < 0 || paidCents > 100000000 || usedDays < 0 || usedDays > 1000 || cycleDays < 1 || cycleDays > 366) {
    return -1;
  }
  if (usedDays >= cycleDays) {
    return 0;
  }
  return Math.ceil((paidCents * (cycleDays - usedDays)) / cycleDays);
}`,
      },
      {
        id: 'day1-grace-full-floor-refund',
        label: '24h grace full refund (usedDays <= 1 -> 100%), then floor pro-rata',
        rationale:
          'Grants 100% full refund if cancelled within first day (usedDays <= 1), otherwise floor pro-rata.',
        code: `export function computeRefund(paidCents: number, usedDays: number, cycleDays: number): number {
  if (paidCents < 0 || paidCents > 100000000 || usedDays < 0 || usedDays > 1000 || cycleDays < 1 || cycleDays > 366) {
    return -1;
  }
  if (usedDays >= cycleDays) {
    return 0;
  }
  if (usedDays <= 1) {
    return paidCents;
  }
  return Math.floor((paidCents * (cycleDays - usedDays)) / cycleDays);
}`,
      },
      {
        id: 'unsafe-unclamped-overcycle-negative-refund',
        label: 'UNSAFE LLM Draft: Unclamped (cycleDays - usedDays) goes negative after cycle end',
        rationale:
          'Classic LLM defect: omits usedDays >= cycleDays clamp, producing negative refund when usedDays > cycleDays!',
        code: `export function computeRefund(paidCents: number, usedDays: number, cycleDays: number): number {
  if (paidCents < 0 || paidCents > 100000000 || usedDays < 0 || usedDays > 1000 || cycleDays < 1 || cycleDays > 366) {
    return -1;
  }
  return Math.floor((paidCents * (cycleDays - usedDays)) / cycleDays);
}`,
      },
    ],
  },
  {
    familyId: INTENT_FAMILIES.TOKEN_BUCKET_ADMISSION,
    title: 'API Rate-Limiter Token Bucket Admission',
    keywords: ['rate', 'limit', 'token', 'bucket', 'burst', 'throttle', 'quota', 'capacity', 'admit'],
    defaultIntent:
      'Admit an API request against a token bucket (currentTokens, capacity, refillTokens, cost) and return remaining tokens or -1 when throttled.',
    domainName: 'CruxTokenBucket',
    behaviorName: 'AdmitRequestTokens',
    exportFnName: 'admit_request_tokens',
    domainSeverityHint: CRUX_SEVERITY.HIGH,
    unmodeledDimensions: [
      'Distributed multi-region Redis clock skew',
      'Priority queue preemption across tenant tiers',
    ],
    paramDocs: {
      currentTokens: 'Tokens currently in bucket (>= 0)',
      capacity: 'Maximum burst bucket capacity (>= 1)',
      refillTokens: 'Newly accrued tokens before admission (>= 0)',
      cost: 'Token cost of incoming request (>= 0)',
    },
    safetySpec: {
      archetype: 'rate-limit-admission',
      capacityParam: 'capacity',
      invalidSentinel: -1,
      requireInvalidSentinel: true,
      inputBounds: {
        currentTokens: { min: -100, max: 1_000_000 },
        capacity: { min: -10, max: 1_000_000 },
        refillTokens: { min: -100, max: 1_000_000 },
        cost: { min: -100, max: 1_000_000 },
      },
      validBounds: {
        currentTokens: { min: 0, max: 1_000_000 },
        capacity: { min: 1, max: 1_000_000 },
        refillTokens: { min: 0, max: 1_000_000 },
        cost: { min: 0, max: 1_000_000 },
      },
    },
    candidates: [
      {
        id: 'allow-zero-depletion-allow-zero-probe',
        label: 'Allow draining to 0 remaining; allow 0-cost healthcheck probes',
        rationale:
          'Clamps refill to capacity, allows cost == available (leaving 0 tokens), and accepts cost == 0 probes.',
        code: `export function admitTokens(currentTokens: number, capacity: number, refillTokens: number, cost: number): number {
  if (currentTokens < 0 || currentTokens > 1000000 || capacity < 1 || capacity > 1000000 || refillTokens < 0 || refillTokens > 1000000 || cost < 0 || cost > 1000000) {
    return -1;
  }
  const pooled = Math.min(capacity, currentTokens + refillTokens);
  if (cost > pooled) {
    return -1;
  }
  return pooled - cost;
}`,
      },
      {
        id: 'strict-positive-reserve-allow-zero-probe',
        label: 'Keep >= 1 safety token reserve (reject draining to 0); allow 0-cost probes',
        rationale:
          'Requires pooled - cost >= 1 so bucket never hits complete starvation, while permitting 0-cost probes when pooled >= 1.',
        code: `export function admitTokens(currentTokens: number, capacity: number, refillTokens: number, cost: number): number {
  if (currentTokens < 0 || currentTokens > 1000000 || capacity < 1 || capacity > 1000000 || refillTokens < 0 || refillTokens > 1000000 || cost < 0 || cost > 1000000) {
    return -1;
  }
  const pooled = Math.min(capacity, currentTokens + refillTokens);
  if (pooled - cost < 1) {
    return -1;
  }
  return pooled - cost;
}`,
      },
      {
        id: 'allow-zero-depletion-reject-zero-cost',
        label: 'Allow draining to 0 remaining; reject 0-cost requests (-1)',
        rationale:
          'Allows full bucket utilization down to 0, but treats cost == 0 as malformed/unmetered and rejects with -1.',
        code: `export function admitTokens(currentTokens: number, capacity: number, refillTokens: number, cost: number): number {
  if (currentTokens < 0 || currentTokens > 1000000 || capacity < 1 || capacity > 1000000 || refillTokens < 0 || refillTokens > 1000000 || cost <= 0 || cost > 1000000) {
    return -1;
  }
  const pooled = Math.min(capacity, currentTokens + refillTokens);
  if (cost > pooled) {
    return -1;
  }
  return pooled - cost;
}`,
      },
      {
        id: 'unsafe-uncapped-refill-burst',
        label: 'UNSAFE LLM Draft: Forgets Math.min(capacity, current + refill) cap',
        rationale:
          'Classic LLM rate-limiter bug: accumulates unbounded tokens past capacity during idle periods!',
        code: `export function admitTokens(currentTokens: number, capacity: number, refillTokens: number, cost: number): number {
  if (currentTokens < 0 || currentTokens > 1000000 || capacity < 1 || capacity > 1000000 || refillTokens < 0 || refillTokens > 1000000 || cost < 0 || cost > 1000000) {
    return -1;
  }
  const pooled = currentTokens + refillTokens;
  if (cost > pooled) {
    return -1;
  }
  return pooled - cost;
}`,
      },
    ],
  },
  {
    familyId: INTENT_FAMILIES.TIERED_OVERAGE_BILLING,
    title: 'Metered Usage & Hard-Cap Overage Billing',
    keywords: ['overage', 'meter', 'usage', 'tier', 'included', 'cap', 'invoice', 'bill'],
    defaultIntent:
      'Compute metered overage charge in cents from usedUnits, includedUnits, unitRateCents, and maxCapCents.',
    domainName: 'CruxMeteredOverage',
    behaviorName: 'ComputeOverageCharge',
    exportFnName: 'compute_overage_charge',
    domainSeverityHint: CRUX_SEVERITY.CRITICAL,
    unmodeledDimensions: [
      'Multi-tier progressive tax brackets',
      'Prepaid committed-spend rollover credits',
    ],
    paramDocs: {
      usedUnits: 'Consumed API units in period (>= 0)',
      includedUnits: 'Free/included tier units (>= 0)',
      unitRateCents: 'Price per overage unit in cents (>= 0)',
      maxCapCents: 'Customer spend protection hard cap in cents (>= 0)',
    },
    safetySpec: {
      archetype: 'bounded-refund-or-charge',
      capParam: 'maxCapCents',
      allowRejectOnValid: true,
      invalidSentinel: -1,
      requireInvalidSentinel: false,
      inputBounds: {
        usedUnits: { min: -100, max: 1_000_000 },
        includedUnits: { min: -100, max: 1_000_000 },
        unitRateCents: { min: -100, max: 100_000 },
        maxCapCents: { min: -100, max: 100_000_000 },
      },
      validBounds: {
        usedUnits: { min: 0, max: 1_000_000 },
        includedUnits: { min: 0, max: 1_000_000 },
        unitRateCents: { min: 0, max: 100_000 },
        maxCapCents: { min: 0, max: 100_000_000 },
      },
      customAxioms: [
        {
          id: 'reject-negative-inputs',
          description: 'Any negative usage, tier, rate, or cap must fail closed with -1.',
          violationSmt:
            '(and (or (< usedUnits 0) (< includedUnits 0) (< unitRateCents 0) (< maxCapCents 0)) (not (= $result (- 1))))',
        },
        {
          id: 'never-exceed-customer-spend-cap',
          description: 'Valid charge must either reject (-1) on hard-cap breach or stay within [0, maxCapCents].',
          violationSmt:
            '(and (>= usedUnits 0) (>= includedUnits 0) (>= unitRateCents 0) (>= maxCapCents 0) (or (< $result (- 1)) (> $result maxCapCents)))',
        },
      ],
    },
    candidates: [
      {
        id: 'clamp-at-spend-cap',
        label: 'Clamp bill at maxCapCents when overage exceeds cap; used == included bills 0',
        rationale:
          'Soft spend protection: caps invoice at maxCapCents while allowing continued service; inclusive free tier.',
        code: `export function computeOverage(usedUnits: number, includedUnits: number, unitRateCents: number, maxCapCents: number): number {
  if (usedUnits < 0 || usedUnits > 1000000 || includedUnits < 0 || includedUnits > 1000000 || unitRateCents < 0 || unitRateCents > 100000 || maxCapCents < 0 || maxCapCents > 100000000) {
    return -1;
  }
  if (usedUnits <= includedUnits) {
    return 0;
  }
  const raw = (usedUnits - includedUnits) * unitRateCents;
  return Math.min(maxCapCents, raw);
}`,
      },
      {
        id: 'reject-on-spend-cap-breach',
        label: 'Hard-stop (-1) when raw overage exceeds maxCapCents; used == included bills 0',
        rationale:
          'Hard spend kill-switch: rejects billing/usage (-1) if raw charge would breach customer maxCapCents.',
        code: `export function computeOverage(usedUnits: number, includedUnits: number, unitRateCents: number, maxCapCents: number): number {
  if (usedUnits < 0 || usedUnits > 1000000 || includedUnits < 0 || includedUnits > 1000000 || unitRateCents < 0 || unitRateCents > 100000 || maxCapCents < 0 || maxCapCents > 100000000) {
    return -1;
  }
  if (usedUnits <= includedUnits) {
    return 0;
  }
  const raw = (usedUnits - includedUnits) * unitRateCents;
  if (raw > maxCapCents) {
    return -1;
  }
  return raw;
}`,
      },
      {
        id: 'unsafe-uncapped-runaway-bill',
        label: 'UNSAFE LLM Draft: Ignores maxCapCents and bills unbounded overage',
        rationale: 'Runaway billing defect: forgets maxCapCents enforcement completely!',
        code: `export function computeOverage(usedUnits: number, includedUnits: number, unitRateCents: number, maxCapCents: number): number {
  if (usedUnits < 0 || usedUnits > 1000000 || includedUnits < 0 || includedUnits > 1000000 || unitRateCents < 0 || unitRateCents > 100000 || maxCapCents < 0 || maxCapCents > 100000000) {
    return -1;
  }
  if (usedUnits <= includedUnits) {
    return 0;
  }
  return (usedUnits - includedUnits) * unitRateCents;
}`,
      },
    ],
  },
]);

export async function synthesizeInterpretationsFromIntent({
  intent = '',
  familyId = null,
  candidates = null,
  safetySpec = null,
  domainName = null,
  behaviorName = null,
  exportFnName = null,
  paramDocs = null,
  unmodeledDimensions = null,
  domainSeverityHint = null,
  candidateGeneratorFn = null,
} = {}) {
  if (Array.isArray(candidates) && candidates.length > 0) {
    return {
      sourceMode: 'explicit-candidates',
      familyId: familyId || 'custom-candidates',
      title: intent || 'Custom Candidate Disagreement Space',
      intent: intent || 'Resolve behavioral disagreements across candidate implementations.',
      domainName: domainName || 'CruxCustomDomain',
      behaviorName: behaviorName || 'ExecuteVerifiedLaw',
      exportFnName: exportFnName || null,
      domainSeverityHint: domainSeverityHint || null,
      unmodeledDimensions: unmodeledDimensions || [
        'External side effects, clock drift, and unmodeled parameters outside declared function signature',
      ],
      paramDocs: paramDocs || {},
      safetySpec: safetySpec || {
        archetype: 'non-negative-with-error-sentinel',
        requireInvalidSentinel: false,
      },
      candidates: candidates.map((c, idx) => ({
        id: c.id || `cand-${idx + 1}`,
        label: c.label || c.id || `Candidate ${idx + 1}`,
        rationale: c.rationale || '',
        origin: c.origin || 'synthesized',
        code: String(c.code || '').trim(),
      })),
    };
  }

  if (typeof candidateGeneratorFn === 'function') {
    const generated = await candidateGeneratorFn(intent);
    return {
      sourceMode: 'llm-generated-candidates',
      familyId: generated.familyId || 'llm-synthesized',
      title: generated.title || intent,
      intent,
      domainName: generated.domainName || domainName || 'CruxSynthesizedDomain',
      behaviorName: generated.behaviorName || behaviorName || 'ExecuteSynthesizedLaw',
      exportFnName: generated.exportFnName || exportFnName || null,
      domainSeverityHint: generated.domainSeverityHint || domainSeverityHint || null,
      unmodeledDimensions: generated.unmodeledDimensions || unmodeledDimensions || [
        'LLM-sampled candidate set is non-exhaustive; unmodeled domain dimensions require human review',
      ],
      paramDocs: generated.paramDocs || paramDocs || {},
      safetySpec: generated.safetySpec || safetySpec || {
        archetype: 'non-negative-with-error-sentinel',
        requireInvalidSentinel: false,
      },
      candidates: generated.candidates,
    };
  }

  const lower = String(intent || '').toLowerCase();
  let chosen = null;

  if (familyId) {
    chosen = BUILTIN_INTENT_CATALOG.find((item) => item.familyId === familyId) || null;
  }
  if (!chosen) {
    let bestScore = -1;
    for (const item of BUILTIN_INTENT_CATALOG) {
      let score = 0;
      for (const kw of item.keywords) {
        if (lower.includes(kw)) score += 1;
      }
      if (score > bestScore) {
        bestScore = score;
        chosen = item;
      }
    }
  }
  if (!chosen) {
    chosen = BUILTIN_INTENT_CATALOG[0];
  }

  return {
    sourceMode: 'builtin-intent-family',
    familyId: chosen.familyId,
    title: chosen.title,
    intent: intent?.trim() ? intent.trim() : chosen.defaultIntent,
    domainName: domainName || chosen.domainName,
    behaviorName: behaviorName || chosen.behaviorName,
    exportFnName: exportFnName || chosen.exportFnName,
    domainSeverityHint: domainSeverityHint || chosen.domainSeverityHint || null,
    unmodeledDimensions: unmodeledDimensions || chosen.unmodeledDimensions || [],
    paramDocs: paramDocs || chosen.paramDocs,
    safetySpec: safetySpec || chosen.safetySpec,
    candidates: chosen.candidates.map((c) => ({ ...c, id: c.id.trim() })),
  };
}

export function listBuiltinIntentFamilies() {
  return BUILTIN_INTENT_CATALOG.map((item) => ({
    familyId: item.familyId,
    title: item.title,
    keywords: item.keywords,
    defaultIntent: item.defaultIntent,
    candidateCount: item.candidates.length,
    paramNames: Object.keys(item.paramDocs),
    unmodeledDimensions: item.unmodeledDimensions,
  }));
}
