/**
 * Compiler-Guided LLM Candidate Synthesis & Self-Repair Adapter (CEGIS)
 * (`packages/crux-engine/src/llm-cegis-adapter.mjs`).
 *
 * Bridges arbitrary open-ended natural-language requirements into sound, symbolically
 * checkable TypeScript candidate sets:
 *   1. Requests `k` competing candidate TypeScript interpretations from a caller-provided
 *      `llmGenerateFn` (works with Claude, Gemini, OpenAI, local Ollama, or deterministic mocks;
 *      zero implicit network calls unless explicitly invoked by caller).
 *   2. Validates each candidate through `compileStructuredTsCandidate`.
 *   3. Whenever a draft violates cross-runtime semantic fidelity (e.g., bare JS `/` float
 *      division `AMBIGUOUS_JS_FLOAT_DIVISION`, float literals `0.05`, or mismatched object
 *      fields across branches), runs **CEGIS Compiler Feedback Repair** (`llmRepairFn`)
 *      until all surviving candidates compile cleanly into `Z3` + `cvc5` SMT-LIB!
 */

import { compileStructuredTsCandidate } from './structured-ts-compiler.mjs';

export async function synthesizeCandidatesWithCegisRepair({
  intent,
  llmGenerateFn,
  llmRepairFn = null,
  maxRepairRounds = 2,
} = {}) {
  if (typeof llmGenerateFn !== 'function') {
    throw new Error('synthesizeCandidatesWithCegisRepair requires an explicit llmGenerateFn callback.');
  }

  const initialDraft = await llmGenerateFn({ intent });
  const rawList = Array.isArray(initialDraft) ? initialDraft : initialDraft?.candidates || [];
  const repairFn = llmRepairFn || llmGenerateFn;

  const validCandidates = [];
  const repairLedger = [];
  const droppedCandidates = [];

  for (let i = 0; i < rawList.length; i++) {
    let cur = { ...rawList[i], id: rawList[i].id || `llm-cand-${i + 1}` };
    let compiledOk = false;
    let roundsUsed = 0;

    for (let round = 0; round <= maxRepairRounds; round++) {
      try {
        compileStructuredTsCandidate(cur.code);
        compiledOk = true;
        break;
      } catch (err) {
        const diagnostic = {
          candidateId: cur.id,
          round: round + 1,
          errorCode: err?.code || 'CANDIDATE_COMPILE_ERROR',
          message: err?.message || String(err),
          faultyCode: cur.code,
        };
        repairLedger.push(diagnostic);

        if (round === maxRepairRounds) {
          droppedCandidates.push({
            id: cur.id,
            finalError: diagnostic,
          });
          break;
        }

        roundsUsed++;
        const repaired = await repairFn({
          intent,
          mode: 'cegis-compiler-repair',
          candidate: cur,
          compilerDiagnostic: diagnostic,
        });
        if (repaired && typeof repaired.code === 'string') {
          cur = { ...cur, code: repaired.code };
        } else if (typeof repaired === 'string') {
          cur = { ...cur, code: repaired };
        } else {
          droppedCandidates.push({ id: cur.id, finalError: diagnostic });
          break;
        }
      }
    }

    if (compiledOk) {
      validCandidates.push({
        ...cur,
        cegisRepairsApplied: roundsUsed,
      });
    }
  }

  return {
    intent,
    validCandidates,
    repairLedger,
    droppedCandidates,
  };
}
