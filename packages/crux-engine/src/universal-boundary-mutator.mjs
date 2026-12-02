/**
 * Universal Single-Draft Silent-Decision X-Ray (`packages/crux-engine/src/universal-boundary-mutator.mjs`).
 *
 * Paradigm Shift #1: Eliminates the need for multiple candidate implementations!
 * Given ANY single AI-generated TypeScript function `draftCode` (scalar or structured object/enum/bool),
 * automatically discovers the **Semantic Decision Lattice** silently embedded inside the AI's code:
 *
 *   1. Extracts semantic decision loci directly from executable function-body AST/source:
 *        - Relational boundary inclusivity (`<` <-> `<=`, `>` <-> `>=`)
 *        - Sub-unit integer rounding direction (`Math.floor` <-> `Math.ceil`, `Math.trunc` -> `floor`/`ceil`)
 *        - Compound condition strictness (`A && B` <-> `A || B`)
 *        - Unclamped subtraction floor (`a - b` -> `Math.max(0, a - b)`)
 *        - Zero-input / boundary guard policy (`> 0` <-> `>= 0`)
 *   2. Validates every perturbation through `compileStructuredTsCandidate` (guaranteeing type/sort soundness).
 *   3. Runs **Dual-SMT (`Z3` + `cvc5`) Reachability & Non-Equivalence Filtering**:
 *        - If a mutated locus is dead/unreachable or algebraically equivalent to `draftCode` (e.g., an
 *          earlier `if` already caught the boundary), Dual-SMT proves `UNSAT` in ~10ms and **suppresses
 *          the dead question** (`0` syntactic noise!).
 *   4. Feeds surviving distinct semantic variants into `startStructuredCruxSession` so the human sees
 *      ONLY the concrete, reachable scenarios where the AI silently guessed business policy!
 */

import { startStructuredCruxSession } from './structured-crux-session.mjs';
import { compileStructuredTsCandidate } from './structured-ts-compiler.mjs';

/**
 * Finds the exact index of the `{` opening the executable function body, skipping
 * structured object parameter types `(req: { ... })` and structured return types `: { ... }`.
 */
export function findFunctionBodyOpenBrace(src) {
  const fnMatch = /(?:export\s+)?function\s+[A-Za-z0-9_$]+\s*\(/.exec(src);
  if (!fnMatch) return src.indexOf('{');

  let i = fnMatch.index + fnMatch[0].length - 1; // points at `(`
  const n = src.length;
  let parenDepth = 0;
  while (i < n) {
    const ch = src[i];
    if (ch === '"' || ch === "'") {
      const q = ch;
      i++;
      while (i < n && src[i] !== q) {
        if (src[i] === '\\') i += 2;
        else i++;
      }
      i++;
      continue;
    }
    if (ch === '(') parenDepth++;
    else if (ch === ')') {
      parenDepth--;
      if (parenDepth === 0) {
        i++;
        break;
      }
    }
    i++;
  }

  while (i < n && /\s/.test(src[i])) i++;
  if (src[i] === ':') {
    i++;
    while (i < n && /\s/.test(src[i])) i++;
    if (src[i] === '{') {
      let braceDepth = 0;
      while (i < n) {
        const ch = src[i];
        if (ch === '"' || ch === "'") {
          const q = ch;
          i++;
          while (i < n && src[i] !== q) {
            if (src[i] === '\\') i += 2;
            else i++;
          }
          i++;
          continue;
        }
        if (ch === '{') braceDepth++;
        else if (ch === '}') {
          braceDepth--;
          if (braceDepth === 0) {
            i++;
            break;
          }
        }
        i++;
      }
    } else {
      while (i < n && src[i] !== '{') i++;
    }
  }

  while (i < n && src[i] !== '{') i++;
  return i < n ? i : src.indexOf('{');
}

/**
 * Produces a same-length character mask of `src` where function signature types,
 * comments (`//`, `/*`), and string literals (`"..."`, `'...'`) are blanked out with spaces.
 * Ensures regex offset mutations ONLY target live executable operators in the function body.
 */
function maskNonExecutableRegions(src) {
  const bodyOpenIdx = findFunctionBodyOpenBrace(src);
  const chars = Array.from(src);
  for (let k = 0; k <= bodyOpenIdx && k < chars.length; k++) {
    if (chars[k] !== '\n') chars[k] = ' ';
  }

  let i = Math.max(0, bodyOpenIdx + 1);
  const n = chars.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') {
        chars[i++] = ' ';
      }
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      chars[i++] = ' ';
      chars[i++] = ' ';
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (chars[i] !== '\n') chars[i] = ' ';
        i++;
      }
      if (i < n) chars[i++] = ' ';
      if (i < n) chars[i++] = ' ';
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      chars[i++] = ' ';
      while (i < n && src[i] !== q) {
        if (src[i] === '\\' && i + 1 < n) {
          chars[i++] = ' ';
          chars[i++] = ' ';
        } else {
          if (chars[i] !== '\n') chars[i] = ' ';
          i++;
        }
      }
      if (i < n) chars[i++] = ' ';
      continue;
    }
    i++;
  }
  return chars.join('');
}

/**
 * Generates candidate semantic counterfactual perturbations from a single TypeScript function.
 */
export function generateSemanticDecisionVariants(draftCode) {
  const src = String(draftCode || '').trim();
  // Ensure baseline compiles cleanly first
  compileStructuredTsCandidate(src);

  const masked = maskNonExecutableRegions(src);
  const variants = [];
  const seenSources = new Set([src]);

  function tryAddVariant(id, label, axisKind, mutatedCode, rationale) {
    const clean = mutatedCode.trim();
    if (seenSources.has(clean)) return;
    try {
      compileStructuredTsCandidate(clean);
      seenSources.add(clean);
      variants.push({
        id,
        label,
        axisKind,
        origin: 'synthesized',
        rationale,
        code: clean,
      });
    } catch {
      // Skip syntactically or sort-incompatible perturbation
    }
  }

  // Axis 1: Relational boundary flips (`<=` <-> `<`, `>=` <-> `>`)
  const relRegex = /(<==|!==|===|=>|==|!=|<=|>=|<|>)/g;
  let m;
  let relIdx = 0;
  while ((m = relRegex.exec(masked)) !== null) {
    const op = m[1];
    const offset = m.index;
    let flipped = null;
    let desc = '';
    if (op === '<') {
      flipped = '<=';
      desc = 'Inclusive upper boundary (<= instead of <)';
    } else if (op === '<=') {
      flipped = '<';
      desc = 'Strict exclusive boundary (< instead of <=)';
    } else if (op === '>') {
      flipped = '>=';
      desc = 'Inclusive lower boundary (>= instead of >)';
    } else if (op === '>=') {
      flipped = '>';
      desc = 'Strict positive/greater boundary (> instead of >=)';
    }
    if (flipped) {
      relIdx++;
      const mutated = src.slice(0, offset) + flipped + src.slice(offset + op.length);
      tryAddVariant(
        `axis-boundary-${relIdx}-${flipped === '<=' || flipped === '>=' ? 'inclusive' : 'exclusive'}`,
        desc,
        'boundary-inclusivity',
        mutated,
        `Counterfactual boundary policy at offset ${offset}: "${op}" -> "${flipped}".`,
      );
    }
  }

  // Axis 2: Sub-unit integer rounding direction (`Math.floor` <-> `Math.ceil`, `Math.trunc` -> `floor`/`ceil`)
  const roundRegex = /\bMath\.(floor|ceil|trunc)\b/g;
  let rIdx = 0;
  while ((m = roundRegex.exec(masked)) !== null) {
    rIdx++;
    const fromFn = m[1];
    const targets = fromFn === 'floor' ? ['ceil'] : fromFn === 'ceil' ? ['floor'] : ['floor', 'ceil'];
    for (const toFn of targets) {
      const mutated = src.slice(0, m.index) + `Math.${toFn}` + src.slice(m.index + m[0].length);
      tryAddVariant(
        `axis-rounding-${rIdx}-${toFn}`,
        `Round fractional units via Math.${toFn} instead of Math.${fromFn}`,
        'rounding-direction',
        mutated,
        `Tests whether sub-unit remainders should round via Math.${toFn} rather than Math.${fromFn}.`,
      );
    }
  }

  // Axis 3: Conjunction vs Disjunction policy relaxation (`&&` <-> `||`)
  const logicRegex = /(\&\&|\|\|)/g;
  let lIdx = 0;
  while ((m = logicRegex.exec(masked)) !== null) {
    lIdx++;
    const op = m[1];
    const flipped = op === '&&' ? '||' : '&&';
    const mutated = src.slice(0, m.index) + flipped + src.slice(m.index + op.length);
    tryAddVariant(
      `axis-logic-${lIdx}-${op === '&&' ? 'either' : 'both'}`,
      op === '&&'
        ? 'Require EITHER condition (||) rather than BOTH (&&)'
        : 'Require BOTH conditions (&&) rather than EITHER (||)',
      'compound-guard-strictness',
      mutated,
      `Counterfactual compound guard policy: "${op}" -> "${flipped}".`,
    );
  }

  // Axis 4: Unclamped subtraction `a - b` -> `Math.max(0, a - b)` (prevents silent negative balance/credit!)
  const subRegex = /:\s*([A-Za-z0-9_$.]+)\s*-\s*([A-Za-z0-9_$.]+)(?=\s*[,}])/g;
  let sIdx = 0;
  while ((m = subRegex.exec(masked)) !== null) {
    sIdx++;
    const lhs = src.slice(m.index, m.index + m[0].length).match(/:\s*([A-Za-z0-9_$.]+)\s*-\s*([A-Za-z0-9_$.]+)/);
    if (!lhs) continue;
    const [, opL, opR] = lhs;
    const mutated =
      src.slice(0, m.index) + `: Math.max(0, ${opL} - ${opR})` + src.slice(m.index + m[0].length);
    tryAddVariant(
      `axis-zero-floor-${sIdx}`,
      `Clamp ${opL} - ${opR} at 0 floor (never go negative)`,
      'underflow-floor-clamp',
      mutated,
      `Clamps ${opL} - ${opR} to >= 0 instead of allowing negative values.`,
    );
  }

  const retSubRegex = /\breturn\s+([A-Za-z0-9_$.]+)\s*-\s*([A-Za-z0-9_$.]+)\s*;/g;
  while ((m = retSubRegex.exec(masked)) !== null) {
    sIdx++;
    const rawSlice = src.slice(m.index, m.index + m[0].length);
    const parts = rawSlice.match(/\breturn\s+([A-Za-z0-9_$.]+)\s*-\s*([A-Za-z0-9_$.]+)\s*;/);
    if (!parts) continue;
    const [, lhs, rhs] = parts;
    const mutated =
      src.slice(0, m.index) + `return Math.max(0, ${lhs} - ${rhs});` + src.slice(m.index + m[0].length);
    tryAddVariant(
      `axis-ret-zero-floor-${sIdx}`,
      `Clamp ${lhs} - ${rhs} at 0 floor (never return negative)`,
      'underflow-floor-clamp',
      mutated,
      `Clamps return ${lhs} - ${rhs} at 0.`,
    );
  }

  return variants;
}

/**
 * X-Rays ANY single AI-generated TypeScript draft (`draftCode`) to surface every reachable,
 * safety-compliant silent policy assumption as interactive Dual-SMT Crux Cards!
 */
export async function xraySingleDraftForSilentDecisions({
  intent = 'X-Ray AI-generated implementation for silent behavioral assumptions',
  draftCode,
  safetySpec = {},
  unmodeledDimensions = [
    'Perturbations cover decision boundaries, rounding, clamps, and compound guards present in the draft AST; wholly omitted parameters or side effects remain open-world.',
  ],
  timeoutMs = 3500,
} = {}) {
  const variants = generateSemanticDecisionVariants(draftCode);
  const allCandidates = [
    {
      id: 'ai-initial-draft',
      label: 'AI Initial Draft [UNAPPROVED SILENT ASSUMPTIONS]',
      origin: 'observed-repo-code',
      rationale: 'Original single-shot implementation before human crux arbitration.',
      code: String(draftCode).trim(),
    },
    ...variants,
  ];

  const normalizedSafetySpec = {
    ...safetySpec,
    intBounds: safetySpec?.intBounds || safetySpec?.inputBounds || {},
    invariants: safetySpec?.invariants || safetySpec?.customAxioms || [],
  };

  const session = await startStructuredCruxSession({
    intent,
    candidates: allCandidates,
    safetySpec: normalizedSafetySpec,
    unmodeledDimensions,
    timeoutMs,
  });

  const snap = session.getStateSnapshot();
  return {
    synthesizedPerturbationCount: variants.length,
    prunedUnsafeVariantCount: snap.prunedUnsafeCandidates.length,
    liveDistinctPolicyCount: snap.survivingSemanticClassCount,
    deadOrEquivalentSuppressedCount:
      allCandidates.length - snap.prunedUnsafeCandidates.length - snap.survivingSemanticClassCount,
    session,
    snapshot: snap,
  };
}
