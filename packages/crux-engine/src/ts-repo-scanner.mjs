/**
 * Standalone TypeScript / JavaScript Repository Crux Scanner ("Git for Behavioral Intent")
 * (`packages/crux-engine/src/ts-repo-scanner.mjs`).
 *
 * Operates 100% independently of `.islx` source adoption:
 *   1. Scans existing `.ts` and `.js` files in any repository (`billing.ts`, `permissions.ts`,
 *      `subscriptions.ts`, `refunds.ts`, etc.),
 *   2. Extracts exported deterministic decision/calculation functions and explicitly marks
 *      their current implementation as `OBSERVED_UNAPPROVED_CODE_BEHAVIOR` (Requirement 5:
 *      existing code is evidence of what software currently does, NOT proof it was intended!),
 *   3. Synthesizes competing Counterfactual Policy Challengers from AST structure (subtraction
 *      underflows, privilege-vs-suspension precedence, boundary `<` vs `<=`, immediate vs
 *      period-end expiry),
 *   4. Uses Dual-SMT (`Z3` + `cvc5`) to surface concrete human-legible questions and checks
 *      subsequent pull requests / edits against `.crux.lock.json` / `.islx-crux.lock.json`.
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { parseCandidateFunction } from './candidate-compiler.mjs';
import { listBuiltinIntentFamilies } from './intent-synthesizer.mjs';
import { CRUX_SEVERITY } from './smt-crux-solver.mjs';

/**
 * Extracts top-level `export function ... { ... }` blocks from a `.ts` or `.js` file
 * using brace-balanced scanning.
 */
export function extractExportedFunctionsFromTs(fileSource) {
  const src = String(fileSource || '');
  // Keep offsets while ignoring declarations and braces inside comments or quoted text.
  const code = src.replace(/\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\r\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`/g,
    (text) => text.replace(/[^\r\n]/g, ' '));
  const extracted = [];
  const regex = /^[\t ]*(export\s+function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\()/gm;
  const matchingEnd = (start, open, close) => {
    let depth = 0;
    for (let i = start; i < code.length; i++) {
      if (code[i] === open) depth++;
      if (code[i] === close && --depth === 0) return i + 1;
    }
    return -1;
  };
  const skipSpace = (start) => start + /^\s*/.exec(code.slice(start))[0].length;

  let match;
  while ((match = regex.exec(code)) !== null) {
    const paramsEnd = matchingEnd(regex.lastIndex - 1, '(', ')');
    if (paramsEnd === -1) continue;
    let bodyStart = skipSpace(paramsEnd);
    if (code[bodyStart] === ':') {
      const typeStart = skipSpace(bodyStart + 1);
      if (code[typeStart] === '{') {
        const typeEnd = matchingEnd(typeStart, '{', '}');
        if (typeEnd === -1) continue;
        bodyStart = skipSpace(typeEnd);
      } else {
        const returnType = /^[^{};=\r\n]+/.exec(code.slice(typeStart));
        if (!returnType) continue;
        bodyStart = skipSpace(typeStart + returnType[0].length);
      }
    }
    if (code[bodyStart] !== '{') continue;
    const bodyEnd = matchingEnd(bodyStart, '{', '}');
    if (bodyEnd === -1) continue;
    const start = match.index + match[0].length - match[1].length;
    const line = src.slice(0, start).split('\n').length;
    extracted.push({ fnName: match[2], code: src.slice(start, bodyEnd), line });
    regex.lastIndex = bodyEnd;
  }
  return extracted;
}

/**
 * Synthesizes AST-driven Counterfactual Challengers around observed TypeScript code!
 * Never assumes the current code is normative truth — generates plausible policy alternatives
 * so Dual-SMT computes the exact input scenario where policies disagree.
 */
export function synthesizeCounterfactualChallengersForTsFunction(fnName, rawTsCode, relFilePath = '') {
  const parsed = parseCandidateFunction(rawTsCode);
  const params = parsed.params;
  const cleanCode = rawTsCode.trim();
  const candidates = [
    {
      id: 'observed-current-code',
      label: `Current repo code (${relFilePath || fnName}) [OBSERVED — UNAPPROVED]`,
      rationale: 'Observed behavior currently implemented in repository source.',
      origin: 'observed-repo-code',
      code: cleanCode,
    },
  ];

  let questionTitle = `Verify boundary behavior in ${fnName}(${params.join(', ')})`;
  let domainSeverityHint = CRUX_SEVERITY.HIGH;
  const inputBounds = {};
  const validBounds = {};
  for (const p of params) {
    const pLow = p.toLowerCase();
    if (pLow.startsWith('is') || pLow.startsWith('has') || pLow.startsWith('can') || pLow.includes('flag')) {
      inputBounds[p] = { min: 0, max: 1 };
      validBounds[p] = { min: 0, max: 1 };
    } else if (pLow.includes('day') || pLow.includes('period')) {
      inputBounds[p] = { min: 0, max: 365 };
      validBounds[p] = { min: 0, max: 365 };
    } else if (pLow.includes('hour')) {
      inputBounds[p] = { min: 0, max: 8760 };
      validBounds[p] = { min: 0, max: 8760 };
    } else {
      inputBounds[p] = { min: 0, max: 1_000_000 };
      validBounds[p] = { min: 0, max: 1_000_000 };
    }
  }

  let safetySpec = {
    archetype: 'non-negative-with-error-sentinel',
    requireInvalidSentinel: false,
    inputBounds,
    validBounds,
    customAxioms: [],
  };

  // Pattern 1: Unclamped subtraction `a - b` (e.g., `invoiceCents - discountCents` in `billing.ts`!)
  const subMatch = cleanCode.match(/return\s+([A-Za-z0-9_]+)\s*-\s*([A-Za-z0-9_]+)\s*;/);
  if (subMatch) {
    const [, lhs, rhs] = subMatch;
    domainSeverityHint = CRUX_SEVERITY.CRITICAL;
    questionTitle =
      lhs.toLowerCase().includes('invoice') || rhs.toLowerCase().includes('discount')
        ? 'Can discounts exceed the invoice total?'
        : `Can ${rhs} exceed ${lhs} (producing a negative balance/credit)?`;

    // Note: intentionally allow negative outputs in safetySpec ONLY if we want the human to decide
    // between clamping at 0 vs rejecting (-1) vs negative credit, OR flag negative credit!
    safetySpec = {
      archetype: 'custom-only',
      requireInvalidSentinel: false,
      inputBounds,
      validBounds,
      customAxioms: [],
    };

    candidates.push({
      id: 'clamp-at-zero-floor',
      label: `Floor at 0 when ${rhs} > ${lhs} (never issue negative invoice credit)`,
      rationale: `Clamps Math.max(0, ${lhs} - ${rhs}) so discounts can zero out an invoice without creating negative owed balance.`,
      origin: 'synthesized',
      code: cleanCode.replace(
        subMatch[0],
        `return Math.max(0, ${lhs} - ${rhs});`,
      ),
    });

    candidates.push({
      id: 'reject-excess-deduction',
      label: `Reject (-1) when ${rhs} > ${lhs}`,
      rationale: `Treats ${rhs} > ${lhs} as an invalid over-discount / over-deduction and rejects fail-closed (-1).`,
      origin: 'synthesized',
      code: cleanCode.replace(
        subMatch[0],
        `if (${rhs} > ${lhs}) { return -1; }\n  return ${lhs} - ${rhs};`,
      ),
    });
  }

  // Pattern 2: Admin / Suspension Precedence (`permissions.ts`: `if (isAdmin === 1) return 1;` before `isSuspended`)
  if (
    params.some((p) => p.toLowerCase().includes('admin')) &&
    params.some((p) => p.toLowerCase().includes('suspend'))
  ) {
    const adminParam = params.find((p) => p.toLowerCase().includes('admin'));
    const suspParam = params.find((p) => p.toLowerCase().includes('suspend'));
    const roleParam = params.find((p) => p !== adminParam && p !== suspParam);
    domainSeverityHint = CRUX_SEVERITY.CRITICAL;
    questionTitle = 'Should suspended administrators retain access?';
    safetySpec = {
      archetype: 'boolean-authorization',
      requireInvalidSentinel: false,
      inputBounds,
      validBounds,
    };

    const denySuspendedFirst = `export function ${fnName}(${params.join(', ')}) {
  if (${suspParam} === 1) {
    return 0;
  }
  if (${adminParam} === 1) {
    return 1;
  }
  ${roleParam ? `return ${roleParam} === 1 ? 1 : 0;` : 'return 0;'}
}`;
    if (denySuspendedFirst.trim() !== cleanCode) {
      candidates.push({
        id: 'suspension-overrides-admin',
        label: 'Suspension strictly revokes ALL access (including administrators -> 0)',
        rationale:
          'Security-first precedence: account suspension immediately blocks privileged admin actions.',
        origin: 'synthesized',
        code: denySuspendedFirst,
      });
    }
  }

  // Pattern 3: Cancellation / Subscription Expiry (`subscriptions.ts`)
  if (
    params.some((p) => p.toLowerCase().includes('cancel')) &&
    params.some((p) => p.toLowerCase().includes('day') || p.toLowerCase().includes('period'))
  ) {
    const cancelParam = params.find((p) => p.toLowerCase().includes('cancel'));
    const curDayParam = params.find((p) => p.toLowerCase().includes('current') || p.toLowerCase().includes('elapsed')) || params[0];
    const endDayParam = params.find((p) => p.toLowerCase().includes('end') || p.toLowerCase().includes('period') || p.toLowerCase().includes('paid')) || params[1];
    domainSeverityHint = CRUX_SEVERITY.HIGH;
    questionTitle = 'When does a cancelled subscription expire?';
    safetySpec = {
      archetype: 'boolean-authorization',
      requireInvalidSentinel: false,
      inputBounds,
      validBounds,
    };

    candidates.push({
      id: 'active-until-paid-period-end',
      label: `Retain access through paid period end (${curDayParam} < ${endDayParam}) even after cancellation`,
      rationale:
        'Customer already paid for current billing cycle; cancellation only stops next renewal.',
      origin: 'synthesized',
      code: `export function ${fnName}(${params.join(', ')}) {
  if (${curDayParam} < ${endDayParam}) {
    return 1;
  }
  return 0;
}`,
    });

    candidates.push({
      id: 'immediate-revocation-on-cancel',
      label: `Expire immediately upon cancellation (${cancelParam} === 1 -> 0)`,
      rationale: 'Immediate termination: revokes service access the moment cancellation is recorded.',
      origin: 'synthesized',
      code: `export function ${fnName}(${params.join(', ')}) {
  if (${cancelParam} === 1) {
    return 0;
  }
  return ${curDayParam} < ${endDayParam} ? 1 : 0;
}`,
    });
  }

  // Pattern 4: Generic relational boundary `<` vs `<=` (e.g. `refunds.ts`: `< 30` vs `<= 30`)
  if (candidates.length === 1) {
    if (cleanCode.includes(' < ')) {
      if (cleanCode.toLowerCase().includes('refund') || fnName.toLowerCase().includes('refund')) {
        questionTitle = 'Is the refund deadline inclusive?';
      } else {
        questionTitle = `Is the upper boundary in ${fnName} inclusive (<=) or strictly exclusive (<)?`;
      }
      candidates.push({
        id: 'inclusive-upper-boundary',
        label: 'Inclusive boundary (<= instead of <)',
        rationale: 'Treats exact boundary match as eligible/included rather than expired.',
        origin: 'synthesized',
        code: cleanCode.replace(' < ', ' <= '),
      });
    } else if (cleanCode.includes(' <= ')) {
      if (cleanCode.toLowerCase().includes('refund') || fnName.toLowerCase().includes('refund')) {
        questionTitle = 'Is the refund deadline inclusive?';
      } else {
        questionTitle = `Is the boundary in ${fnName} strictly exclusive (<) instead of inclusive (<=)?`;
      }
      candidates.push({
        id: 'exclusive-upper-boundary',
        label: 'Strict exclusive boundary (< instead of <=)',
        rationale: 'Excludes exact boundary value.',
        origin: 'synthesized',
        code: cleanCode.replace(' <= ', ' < '),
      });
    }
  }

  return {
    fnName,
    relFilePath,
    questionTitle,
    domainSeverityHint,
    safetySpec,
    candidates,
    unmodeledDimensions: [
      `Automatically extracted from ${relFilePath || fnName}; external I/O, database state, and unmodeled parameters are outside this pure slice.`,
    ],
  };
}

/**
 * Recursively walks a repository directory for `.ts` / `.js` files (skipping `node_modules`, `.git`, `dist`)
 * and builds live Dual-SMT Spec-by-Disagreement items for every discovered business-logic function.
 */
export function collectRepoSourceFiles(repoDir) {
  const root = resolve(repoDir);
  const out = [];
  const skipDirs = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage']);

  function walk(dir) {
    for (const entry of readdirSync(dir)) {
      // Hidden dirs (.git, .claude worktree copies, .venv, .next) are never the repo's own source.
      if (skipDirs.has(entry) || entry.startsWith('.')) continue;
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (
        (entry.endsWith('.ts') || entry.endsWith('.js') || entry.endsWith('.mjs')) &&
        !entry.endsWith('.d.ts') &&
        !entry.endsWith('.test.ts') &&
        !entry.endsWith('.test.js') &&
        !entry.endsWith('.test.mjs')
      ) {
        out.push(full);
      }
    }
  }

  if (existsSync(root)) walk(root);
  return out.sort();
}

/**
 * Materializes a realistic 4-file standalone TypeScript `commerce-engine` sample repository
 * (`billing.ts`, `permissions.ts`, `subscriptions.ts`, `refunds.ts`) for instant CLI, test,
 * or Crux Studio inspection — with zero `.islx` files required!
 */
export function createSampleCommerceTsRepo(targetDir) {
  const root = resolve(targetDir);
  mkdirSync(join(root, 'src'), { recursive: true });

  const files = {
    'package.json':
      JSON.stringify(
        {
          name: 'commerce-engine',
          version: '1.4.0',
          private: true,
          description: 'Illustrative TypeScript commerce engine scanned by Crux Studio',
        },
        null,
        2,
      ) + '\n',
    'src/billing.ts': `// Existing billing calculation (contains unapproved discount underflow behavior)
export function calculateInvoiceTotalCents(invoiceCents: number, discountCents: number): number {
  return invoiceCents - discountCents;
}
`,
    'src/permissions.ts': `// Existing RBAC check (admin check short-circuits before account suspension!)
export function canAccessAdminAction(isAdmin: number, isSuspended: number, hasEditorRole: number): number {
  if (isAdmin === 1) {
    return 1;
  }
  if (isSuspended === 1) {
    return 0;
  }
  return hasEditorRole === 1 ? 1 : 0;
}
`,
    'src/subscriptions.ts': `// Existing cancellation expiry logic
export function isSubscriptionEntitled(currentDay: number, paidPeriodEndDay: number, isCancelled: number): number {
  if (isCancelled === 1) {
    return 0;
  }
  return currentDay < paidPeriodEndDay ? 1 : 0;
}
`,
    'src/refunds.ts': `// Existing 30-day refund cutoff
export function calculateWindowRefundCents(paidCents: number, daysSincePurchase: number): number {
  if (daysSincePurchase < 30) {
    return paidCents;
  }
  return 0;
}
`,
  };

  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  }

  return {
    repoRoot: root,
    isIllustrativeDemo: true,
    files: Object.keys(files),
  };
}

function repoSessionOptions(fnName, spec) {
  return {
    intent: spec.questionTitle,
    domainName: `Repo_${fnName}`,
    behaviorName: fnName,
    exportFnName: fnName,
    domainSeverityHint: spec.domainSeverityHint,
    unmodeledDimensions: spec.unmodeledDimensions,
    safetySpec: spec.safetySpec,
    candidates: spec.candidates,
  };
}

const PROMPT_STOPWORDS = new Set(
  'the and for with add new can should when from into that this are our all any per not its has have get set use make let allow support change update fix implement function export return number string boolean const async src lib index user'.split(' '),
);

// camelCase / snake_case / paths -> lowercase words, trailing plural "s" dropped.
function promptWords(text) {
  return String(text)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .map((w) => (w.length > 3 && w.endsWith('s') ? w.slice(0, -1) : w))
    .filter((w) => w.length >= 3 && !PROMPT_STOPWORDS.has(w));
}

/**
 * `islx crux "<prompt>"` on an existing repo: finds the exported functions the prompt is about and
 * runs Spec-by-Disagreement on them, so the cruxes describe this code rather than a generic template.
 * Falls back to the builtin intent templates (disclosed via `source` + `warning`) when nothing matches.
 */
export async function discoverRepoCruxesForIntent({
  intent,
  repoDir,
  startSessionFn,
  fnName = null,
  limit = 3,
} = {}) {
  const root = resolve(repoDir);
  const terms = new Set(promptWords(intent));
  // ponytail: keyword overlap with path + signature; add an embedding/LLM ranker if prompts rarely share words with identifiers.
  const ranked = [];
  for (const absFile of collectRepoSourceFiles(root)) {
    const relPath = relative(root, absFile);
    for (const fn of extractExportedFunctionsFromTs(readFileSync(absFile, 'utf8'))) {
      if (fnName && fn.fnName !== fnName) continue;
      const signature = fn.code.slice(0, fn.code.indexOf('{'));
      const matchedTerms = [...new Set(promptWords(`${relPath} ${signature}`).filter((w) => terms.has(w)))];
      if (matchedTerms.length || fnName) ranked.push({ relPath, fn, matchedTerms });
    }
  }
  ranked.sort((a, b) => b.matchedTerms.length - a.matchedTerms.length);

  const matches = [];
  const skipped = [];
  for (const { relPath, fn, matchedTerms } of ranked) {
    if (matches.length >= limit) break;
    const itemId = `${relPath}::${fn.fnName}`;
    let spec;
    try {
      spec = synthesizeCounterfactualChallengersForTsFunction(fn.fnName, fn.code, relPath);
    } catch (err) {
      skipped.push({ itemId, reason: err?.message || String(err) });
      continue;
    }
    if (spec.candidates.length < 2) {
      skipped.push({ itemId, reason: 'no competing interpretation synthesized' });
      continue;
    }
    const session = await startSessionFn(repoSessionOptions(fn.fnName, spec));
    matches.push({
      itemId,
      filePath: relPath,
      fnName: fn.fnName,
      matchedTerms,
      questionTitle: spec.questionTitle,
      session,
      snapshot: session.getStateSnapshot(),
    });
  }

  if (matches.length === 0) {
    const lower = String(intent).toLowerCase();
    const templateFits =
      !fnName && listBuiltinIntentFamilies().some((f) => f.keywords.some((kw) => lower.includes(kw)));
    if (!templateFits) {
      return {
        repoRoot: root,
        source: 'none',
        warning: `No modelable exported function in ${root} matched the prompt and no builtin template fits it; point at a function with --fn <name>.`,
        matches: [],
        skipped,
        cruxes: [],
      };
    }
    const session = await startSessionFn({ intent });
    const snapshot = session.getStateSnapshot();
    return {
      repoRoot: root,
      source: 'builtin-template',
      warning: `No modelable exported function in ${root} matched the prompt; these cruxes come from the generic "${snapshot.familyId}" template, not your code.`,
      matches: [{ itemId: `template:${snapshot.familyId}`, questionTitle: intent, matchedTerms: [], session, snapshot }],
      skipped,
      cruxes: snapshot.cruxes.slice(0, limit).map((c) => ({ itemId: `template:${snapshot.familyId}`, ...c })),
    };
  }

  // Round-robin: each matched function's best crux first, in relevance order.
  const cruxes = matches
    .flatMap((m, mi) =>
      m.snapshot.cruxes.map((c, ci) => ({ mi, ci, crux: { itemId: m.itemId, question: m.questionTitle, ...c } })),
    )
    .sort((a, b) => a.ci - b.ci || a.mi - b.mi)
    .slice(0, limit)
    .map((x) => x.crux);

  return { repoRoot: root, source: 'repo', warning: null, matches, skipped, cruxes };
}

/**
 * Scans a TypeScript / JavaScript repository and discovers all unresolved behavioral cruxes.
 */
export async function scanTypeScriptRepo(repoDir, { startSessionFn } = {}) {
  const root = resolve(repoDir);
  const files = collectRepoSourceFiles(root);
  const items = [];

  for (const absFile of files) {
    const relPath = relative(root, absFile);
    const content = readFileSync(absFile, 'utf8');
    const exportedFns = extractExportedFunctionsFromTs(content);

    for (const fn of exportedFns) {
      let spec;
      try {
        spec = synthesizeCounterfactualChallengersForTsFunction(fn.fnName, fn.code, relPath);
      } catch {
        continue;
      }
      if (spec.candidates.length < 2) continue;

      if (typeof startSessionFn === 'function') {
        const session = await startSessionFn(repoSessionOptions(fn.fnName, spec));
        const snap = session.getStateSnapshot();
        if (snap.cruxes.length > 0) {
          items.push({
            itemId: `${relPath}::${fn.fnName}`,
            filePath: relPath,
            fnName: fn.fnName,
            questionTitle: spec.questionTitle,
            observedCode: fn.code,
            epistemicNotice:
              'Existing repository behavior is recorded as OBSERVED_UNAPPROVED evidence, never auto-graduated to normative law.',
            session,
            snapshot: snap,
          });
        }
      } else {
        items.push({
          itemId: `${relPath}::${fn.fnName}`,
          filePath: relPath,
          fnName: fn.fnName,
          questionTitle: spec.questionTitle,
          observedCode: fn.code,
          spec,
        });
      }
    }
  }

  // Sort scanned items by top crux priority score (`CRITICAL` items like `billing.ts` and `permissions.ts` first!)
  items.sort((a, b) => {
    const pA = a.snapshot?.topCrux?.priorityScore ?? 0;
    const pB = b.snapshot?.topCrux?.priorityScore ?? 0;
    return pB - pA;
  });

  return {
    repoRoot: root,
    scannedFilesCount: files.length,
    unresolvedModuleCount: items.length,
    items,
  };
}
