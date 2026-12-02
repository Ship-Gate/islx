import { isDeepStrictEqual } from 'node:util';
import { compileStructuredTsCandidate } from './structured-ts-compiler.mjs';

const SEEDS = [10000, 1, 0, -1];
const MAX_PROBES = 96;

function scalarValues(field, numbers, strings) {
  if (field.sort === 'Bool') return [true, false];
  if (field.sort === 'String') return field.enumValues || strings;
  return numbers;
}

function numericProbes(before, after) {
  const boundaries = [...new Set([...before.numberLiteralsSeen, ...after.numberLiteralsSeen])].slice(0, 16);
  return [...new Set([
    ...SEEDS,
    ...boundaries.flatMap((n) => [n, n - 1, n + 1, -n, -n - 1, -n + 1]),
  ])].filter(Number.isSafeInteger);
}

function isReplayOutput(value) {
  if (typeof value === 'string' || typeof value === 'boolean' || Number.isSafeInteger(value)) return true;
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.values(value).every(isReplayOutput);
}

// Replay closed, loop-free functions with concrete inputs. Missing a difference proves nothing.
export function findReviewBoundaryWitness(baseCode, headCode) {
  if ([baseCode, headCode].some((code) => code.length > 8192 || (code.match(/\bif\s*\(/g)?.length ?? 0) > 8)) {
    return { modeled: false, witness: null };
  }
  let before;
  let after;
  try {
    before = compileStructuredTsCandidate(baseCode);
    after = compileStructuredTsCandidate(headCode);
  } catch {
    return { modeled: false, witness: null };
  }
  if (!before.numericInputsAreNumbers || !after.numericInputsAreNumbers ||
      !isDeepStrictEqual(before.paramSchemas, after.paramSchemas)) {
    return { modeled: false, witness: null };
  }

  const schema = before.paramSchemas;
  const numbers = numericProbes(before, after);
  const strings = [...new Set([...before.stringLiteralsSeen, ...after.stringLiteralsSeen, ''])];
  const domains = schema.flatMap((param) => (param.kind === 'object' ? param.fields : [param])
    .map((field) => scalarValues(field, numbers, strings)));
  const seeds = SEEDS.map((_, i) => domains.map((values) => values[i % values.length]));
  const seen = new Set();

  function check(args) {
    const key = JSON.stringify(args);
    if (seen.has(key) || seen.size >= MAX_PROBES) return null;
    seen.add(key);
    let index = 0;
    const inputs = Object.fromEntries(schema.map((param) => [param.name, param.kind === 'scalar'
      ? args[index++]
      : Object.fromEntries(param.fields.map((field) => [field.name, args[index++]]))]));
    try {
      const baseOutput = before.evaluateConcrete(inputs);
      const headOutput = after.evaluateConcrete(inputs);
      if (!isReplayOutput(baseOutput) || !isReplayOutput(headOutput)) return null;
      const beforeOutput = JSON.parse(JSON.stringify(baseOutput));
      const afterOutput = JSON.parse(JSON.stringify(headOutput));
      if (!isDeepStrictEqual(beforeOutput, afterOutput)) {
        return { inputs, args: schema.map(({ name }) => inputs[name]), beforeOutput, afterOutput };
      }
    } catch {
      // Unsupported runtime values are outside this replay.
    }
    return null;
  }

  // Try each column in round-robin order so the first argument cannot use the whole probe budget.
  for (let i = 0; i < Math.max(1, ...domains.map((values) => values.length)) && seen.size < MAX_PROBES; i++) {
    for (const seed of seeds) {
      if (i === 0) {
        const witness = check(seed);
        if (witness) return { modeled: true, witness };
      }
      for (const [column, values] of domains.entries()) {
        if (i >= values.length || values[i] === seed[column]) continue;
        const args = [...seed];
        args[column] = values[i];
        const witness = check(args);
        if (witness) return { modeled: true, witness };
      }
    }
  }
  return { modeled: true, witness: null };
}
