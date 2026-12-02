/**
 * Repository & Underspecified Spec Counterfactual Absorber
 * (`packages/crux-engine/src/repo-crux-absorber.mjs`).
 *
 * Points Spec-by-Disagreement at ANY existing `.islx` domain spec or legacy `.js` / `.ts` / `.py`
 * file (`packages/absorb/` + `packages/core/decisions.mjs`) and translates structural hazards
 * and silent code assumptions into human-readable Counterfactual Scenario Cards with concrete
 * state before/after traces — zero formal DSL required from the developer.
 */

import { readFileSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { analyzeLegacySource, synthesizeIslxMigration } from '../../absorb/index.mjs';
import { compileIslxSpec } from '../../core/index.mjs';

/**
 * Concrete counterfactual scenario synthesizer for structural ISLX hazard IDs,
 * turning abstract compiler hazard IDs into crystal-clear state transitions.
 */
const HAZARD_COUNTERFACTUAL_TEMPLATES = Object.freeze({
  'scarcity-contention': {
    scenarioTitle: 'Two concurrent $80 transfers hit an account with $100 available',
    concreteInputs: {
      accountAvailable: 100,
      txA_amount: 80,
      txB_amount: 80,
      arrivalDeltaMs: 2,
    },
    optionOutcomes: {
      'first-atomic-reservation-wins': {
        outcomeSummary: 'Tx A reserves $80 (available -> $20); Tx B immediately rejects with insufficient-funds',
        postState: { available: 20, reserved: 80, txA: 'reserved', txB: 'rejected-insufficient-funds' },
      },
      'optimistic-abort-on-conflict': {
        outcomeSummary: 'Both read version v1; winner commits v2, loser aborts with version-conflict for caller retry',
        postState: { available: 20, reserved: 80, txA: 'committed-v2', txB: 'aborted-cas-conflict' },
      },
    },
  },
  'ambiguous-unknown-commit': {
    scenarioTitle: 'Payment provider times out after 5,000ms while $300 reservation is in-flight',
    concreteInputs: {
      senderAvailableBefore: 1000,
      reservedInFlight: 300,
      providerResponse: 'NETWORK_TIMEOUT_5000MS',
    },
    optionOutcomes: {
      'hold-reservation-and-reconcile': {
        outcomeSummary: 'Keep $300 locked in reserved; query provider lookup before releasing or settling (0 double-spend risk)',
        postState: { available: 700, reserved: 300, transferStatus: 'unknown-pending-lookup', providerSubmits: 1 },
      },
      'compensate-only-after-provider-not-found': {
        outcomeSummary: 'Refund $300 back to available ONLY after signed provider lookup confirms tx-not-found',
        postState: { available: 1000, reserved: 0, transferStatus: 'failed-verified-not-found', providerLookups: 1 },
      },
    },
  },
  'duplicate-settlement-webhook': {
    scenarioTitle: 'Provider delivers "settled $300" webhook twice (delivery-1 and retry delivery-2)',
    concreteInputs: {
      transferKey: 'tx_991',
      amount: 300,
      webhookDeliveries: ['deliv_1', 'deliv_2'],
    },
    optionOutcomes: {
      'idempotent-by-transfer-key': {
        outcomeSummary: 'First webhook credits $300; second webhook returns cached Transfer receipt with $0 extra credit',
        postState: { recipientCreditedTotal: 300, duplicateStatus: 'idempotent-noop' },
      },
      'reject-duplicate-delivery-id': {
        outcomeSummary: 'Records deliveryId ledger; rejects duplicate delivery with explicit duplicate-webhook error',
        postState: { recipientCreditedTotal: 300, duplicateStatus: 'rejected-duplicate-delivery' },
      },
    },
  },
  'freeze-with-pending-transfers': {
    scenarioTitle: 'Compliance freezes account while a $250 reserved transfer is awaiting settlement',
    concreteInputs: {
      accountStatusBefore: 'active',
      inFlightReservedCents: 250,
      action: 'FreezeAccount',
    },
    optionOutcomes: {
      'block-new-allow-inflight-settlement': {
        outcomeSummary: 'Blocks all new outbound transfers immediately; allows already-reserved $250 in-flight tx to settle cleanly',
        postState: { accountStatus: 'frozen', newTransfers: 'blocked', inFlight250: 'allowed-to-settle' },
      },
      'quarantine-inflight-until-manual-review': {
        outcomeSummary: 'Freezes account AND halts in-flight $250 settlement in compliance quarantine until signed release',
        postState: { accountStatus: 'frozen', newTransfers: 'blocked', inFlight250: 'quarantined-pending-review' },
      },
    },
  },
});

/**
 * Absorbs an existing `.islx` or legacy `.js` / `.ts` / `.py` file into concrete
 * Spec-by-Disagreement Crux Cards.
 */
export function absorbFileIntoCruxes({ filePath = null, sourceText = null, filename = 'input.js' } = {}) {
  const resolvedPath = filePath ? resolve(filePath) : null;
  const rawSource = sourceText ?? (resolvedPath ? readFileSync(resolvedPath, 'utf8') : '');
  const logicalName = resolvedPath || filename;
  const ext = extname(logicalName).toLowerCase();

  let islxSource = rawSource;
  let legacyAnalysis = null;

  if (ext !== '.islx') {
    legacyAnalysis = analyzeLegacySource(rawSource, logicalName);
    const migration = synthesizeIslxMigration(legacyAnalysis);
    islxSource = migration.islxSource;
  }

  const compiled = compileIslxSpec(islxSource, {}, { filename: logicalName });
  const requiredDecisions = compiled.decisionReport?.requiredDecisions || [];

  const cruxCards = requiredDecisions.map((hazard, idx) => {
    const tpl = HAZARD_COUNTERFACTUAL_TEMPLATES[hazard.id] || null;
    const options = (hazard.options || []).map((optKey, optIdx) => {
      const optLetter = String.fromCharCode(65 + optIdx);
      const outcomeMeta = tpl?.optionOutcomes?.[optKey] || null;
      return {
        optionId: optKey,
        badge: `Option ${optLetter}`,
        decisionValue: optKey,
        summary: outcomeMeta ? outcomeMeta.outcomeSummary : `Enforce policy "${optKey}"`,
        postState: outcomeMeta ? outcomeMeta.postState : { policy: optKey },
      };
    });

    return {
      cruxId: hazard.id,
      index: idx + 1,
      title: tpl ? tpl.scenarioTitle : hazard.title,
      hazardTitle: hazard.title,
      reason: hazard.reason,
      affectedBehaviors: hazard.affectedBehaviors || [],
      concreteInputs: tpl ? tpl.concreteInputs : hazard.triggerFeatures || {},
      informationGainBits: Math.round(Math.log2(Math.max(2, options.length)) * 10000) / 10000,
      options,
    };
  });

  const silentAssumptions = (legacyAnalysis?.silentAssumptions || []).map((sa, idx) => ({
    assumptionId: sa.id || `silent-${idx + 1}`,
    category: sa.category,
    description: sa.description,
    evidence: sa.evidence || null,
  }));

  const staticDefects = (legacyAnalysis?.defects || []).map((d) => ({
    id: d.id,
    severity: d.severity,
    title: d.title,
    description: d.description,
  }));

  const totalEntropyBits = Math.round(
    cruxCards.reduce((sum, c) => sum + c.informationGainBits, 0) * 10000,
  ) / 10000;

  return {
    mode: ext === '.islx' ? 'islx-spec-cruxes' : 'legacy-repo-cruxes',
    filename: logicalName,
    archetype: legacyAnalysis?.archetype || compiled.domain?.name || 'domain-spec',
    domainName: compiled.domain?.name || 'AbsorbedDomain',
    totalEntropyBits,
    staticDefectsPruned: staticDefects,
    silentAssumptionsSurfaced: silentAssumptions,
    cruxes: cruxCards,
    synthesizedIslxSource: islxSource,
  };
}
