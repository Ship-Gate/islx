import { createStatefulEngine } from './stateful-js.mjs';

export const DEFECT_NAMES = Object.freeze([
  'unauthorized-transfer',
  'recipient-substitution',
  'overdraft',
  'money-creation',
  'blind-retry',
  'webhook-double-credit',
]);

export function createDefectiveRealization(defectName, initialBalances) {
  if (!DEFECT_NAMES.includes(defectName)) {
    throw new Error(`Unknown defective realization: ${defectName}`);
  }
  return createStatefulEngine(initialBalances, { defect: defectName });
}

export const DEFECTIVE_REALIZATIONS = Object.freeze({
  'unauthorized-transfer': (initialBalances) =>
    createDefectiveRealization('unauthorized-transfer', initialBalances),
  'recipient-substitution': (initialBalances) =>
    createDefectiveRealization('recipient-substitution', initialBalances),
  overdraft: (initialBalances) =>
    createDefectiveRealization('overdraft', initialBalances),
  'money-creation': (initialBalances) =>
    createDefectiveRealization('money-creation', initialBalances),
  'blind-retry': (initialBalances) =>
    createDefectiveRealization('blind-retry', initialBalances),
  'webhook-double-credit': (initialBalances) =>
    createDefectiveRealization('webhook-double-credit', initialBalances),
});
