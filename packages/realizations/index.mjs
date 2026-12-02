import { createStatefulJsRealization } from './stateful-js.mjs';
import { createEventSourcedJsRealization } from './eventsourced-js.mjs';
import {
  createRustRealization,
  ensureRustBinary,
  disposeRustEngine,
} from './rust-realization.mjs';
import {
  DEFECTIVE_REALIZATIONS,
  DEFECT_NAMES,
  createDefectiveRealization,
} from './defective.mjs';

export const COMPLIANT_REALIZATIONS = Object.freeze({
  'stateful-js': createStatefulJsRealization,
  'eventsourced-js': createEventSourcedJsRealization,
  'rust-aarch64': createRustRealization,
});

export {
  createStatefulJsRealization,
  createEventSourcedJsRealization,
  createRustRealization,
  ensureRustBinary,
  disposeRustEngine,
  DEFECTIVE_REALIZATIONS,
  DEFECT_NAMES,
  createDefectiveRealization,
};
