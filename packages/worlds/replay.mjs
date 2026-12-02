import { canonicalJson } from './journal.mjs';
import { runWorldScenario } from './world.mjs';

/**
 * Deterministically replays a self-contained JSON witness capsule against a candidate
 * realization factory and verifies exact observable hash + violation match.
 */
export async function replayWitnessCapsule(capsule, realizationFactory, graph = null) {
  if (!capsule || typeof capsule !== 'object') {
    throw new Error('replayWitnessCapsule requires a valid witnessCapsule object');
  }
  if (typeof realizationFactory !== 'function') {
    throw new Error('replayWitnessCapsule requires a realizationFactory function');
  }

  const graphMismatch =
    Boolean(graph) &&
    Boolean(capsule.graphHash) &&
    Boolean(graph.graphHash ?? graph.hash) &&
    (graph.graphHash ?? graph.hash) !== capsule.graphHash;

  const result = await runWorldScenario({
    seed: capsule.seed,
    realizationFactory,
    graph,
    overridePlan: capsule.plan ?? null,
  });

  const expectedHash = capsule.observableHash;
  const actualHash = result.observableOutcome.observableHash;
  const violationsMatch =
    canonicalJson(result.violations) === canonicalJson(capsule.violations ?? []);
  const passMatch = result.pass === Boolean(capsule.pass);

  const matched = !graphMismatch && actualHash === expectedHash && violationsMatch && passMatch;

  return {
    matched,
    graphMismatch,
    seed: capsule.seed,
    expectedObservableHash: expectedHash,
    actualObservableHash: actualHash,
    pass: result.pass,
    violations: result.violations,
    observableOutcome: result.observableOutcome,
    injectedEvents: result.injectedEvents,
  };
}
