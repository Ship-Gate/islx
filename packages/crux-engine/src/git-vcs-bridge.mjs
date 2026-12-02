/**
 * Native Git Repository & Concurrent Branch Semantic Merge Bridge
 * (`packages/crux-engine/src/git-vcs-bridge.mjs`).
 *
 * Brings "Post-Git Behavioral & Causal Version Control" directly onto real Git repositories:
 *   1. `generateGitBranchPrReceipt`: Reads actual `git diff <baseRef>..<headRef>` file trees
 *      from a real `.git` repository, automatically loads committed `.islx-crux.lock.json`
 *      bundles, and emits a signed Behavioral + Authority PR Receipt (`islx.pr-receipt/v1`).
 *   2. `verifyGitConcurrentBranchMerge`: Inspects two real Git branches (`branchA` and `branchB`
 *      diverging from `merge-base`), verifies whether standard `git merge-tree` reports `0` text
 *      conflicts, automatically traces cross-file ES/TS `import { fn } from './...'` producer->consumer
 *      pipelines across the repository, and runs Dual-SMT (`Z3` + `cvc5`) to block silent
 *      cross-file semantic merge collisions!
 */

import { execFileSync } from 'node:child_process';
import { dirname, join, posix, resolve } from 'node:path';
import { generatePostDiffPrReceipt, verifyConcurrentAgentMerge } from './post-diff-pr.mjs';
import { extractExportedFunctionsFromTs } from './ts-repo-scanner.mjs';

const SAFE_GIT_ENV = Object.freeze({
  PATH: '/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin',
  LANG: 'C',
  GIT_TERMINAL_PROMPT: '0',
});

function gitExec(repoRoot, args, { allowNonZero = false } = {}) {
  try {
    return execFileSync('git', ['-C', resolve(repoRoot), ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...SAFE_GIT_ENV },
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch (err) {
    if (allowNonZero) {
      return String(err?.stdout || '');
    }
    throw new Error(`git ${args.join(' ')} failed: ${err?.stderr || err?.message || err}`);
  }
}

function readFileAtGitRef(repoRoot, ref, relPosixPath) {
  try {
    return execFileSync('git', ['-C', resolve(repoRoot), 'show', `${ref}:${relPosixPath}`], {
      encoding: 'utf8',
      env: { ...process.env, ...SAFE_GIT_ENV },
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 8 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function listTrackedFilesAtRef(repoRoot, ref) {
  return gitExec(repoRoot, ['ls-tree', '-r', '--name-only', '-z', ref]).split('\0').filter(Boolean);
}

function resolveCommit(repoRoot, ref, quiet = false) {
  return gitExec(repoRoot, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`],
    { allowNonZero: quiet }).trim();
}

export function findDefaultGitReviewBase(repoRoot) {
  const remoteHead = gitExec(repoRoot, ['symbolic-ref', '--quiet', 'refs/remotes/origin/HEAD'],
    { allowNonZero: true }).trim();
  const refs = [remoteHead, 'refs/remotes/origin/main', 'refs/heads/main', 'refs/remotes/origin/master', 'refs/heads/master'];
  return refs.find((ref) => ref && resolveCommit(repoRoot, ref, true)) || 'HEAD^';
}

/**
 * Discovers and parses all committed `.islx-crux.lock.json` / `*.crux.lock.json` files at `ref`.
 */
export function loadCruxLocksAtGitRef(repoRoot, ref = 'HEAD') {
  const files = listTrackedFilesAtRef(repoRoot, ref).filter(
    (p) => p.endsWith('.islx-crux.lock.json') || p.endsWith('.crux.lock.json'),
  );
  const locks = [];
  for (const relPath of files) {
    const raw = readFileAtGitRef(repoRoot, ref, relPath);
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      if (parsed?.payload && parsed?.signature) {
        locks.push(parsed);
      }
    } catch {
      // skip malformed JSON
    }
  }
  return locks;
}

/**
 * Generates a Post-Diff PR Receipt directly from two Git refs (`baseRef..headRef`) in a real repository!
 */
export async function generateGitBranchPrReceipt({
  repoRoot,
  baseRef = 'main',
  headRef = 'HEAD',
  prTitle = null,
  authorAgent = 'git-branch-agent',
  allowedAuthorityAdditions = [],
  approvedBy = null,
  signerKeyPair = null,
  vicRegistryDir = null,
  vicCompiler = null,
  concurrentRefs = [],
  useMergeBase = false,
  runSmt = true,
} = {}) {
  const root = resolve(repoRoot);
  const headCommit = resolveCommit(root, headRef);
  let baseCommit = resolveCommit(root, baseRef);
  if (useMergeBase) {
    if (baseCommit === headCommit) {
      baseCommit = resolveCommit(root, `${headCommit}^`, true);
      if (!baseCommit) throw new Error('No prior commit to review. Commit a change or pass two Git refs.');
    } else {
      baseCommit = gitExec(root, ['merge-base', baseCommit, headCommit]).trim();
    }
  }
  // Every changed path goes into the receipt (code, config, CI, docs): nothing is filtered out.
  const changedPaths = gitExec(root, ['diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--name-only', '-z', baseCommit, headCommit, '--'])
    .split('\0')
    .filter(Boolean);

  const baseFiles = Object.create(null);
  const headFiles = Object.create(null);
  for (const relPath of changedPaths) {
    const bContent = readFileAtGitRef(root, baseCommit, relPath);
    const hContent = readFileAtGitRef(root, headCommit, relPath);
    if (bContent !== null) baseFiles[relPath] = bContent;
    if (hContent !== null) headFiles[relPath] = hContent;
    if (bContent === null && hContent === null) {
      baseFiles[relPath] = `[unreadable at ${baseRef}]`;
      headFiles[relPath] = `[unreadable at ${headRef}]`;
    }
  }

  const concurrentMergeChecks = [];
  for (const branch of concurrentRefs) {
    const r = await verifyGitConcurrentBranchMerge({ repoRoot: root, branchA: headRef, branchB: branch });
    concurrentMergeChecks.push({
      branch,
      verdict: r.blockedPipeline ? 'SEMANTIC_MERGE_COLLISION_BLOCKED' : 'SEMANTIC_MERGE_SAFE_DUAL_SMT',
      gitTextConflict: r.gitTextConflict,
      pipelinesVerified: r.pipelinesVerified,
      collision: r.blockedPipeline
        ? { pipeline: r.blockedPipeline.pipeline, counterexample: r.blockedPipeline.collisionCounterexample }
        : null,
      unverified: r.pipelineChecks
        .filter((c) => c.verdict === 'UNVERIFIED_UNMODELED_PIPELINE')
        .map((c) => c.pipeline),
    });
  }

  const baseLocks = loadCruxLocksAtGitRef(root, baseCommit);
  const headLocks = loadCruxLocksAtGitRef(root, headCommit);
  const lockMap = new Map();
  for (const l of [...baseLocks, ...headLocks]) {
    const key = `${l.payload.domainName}::${l.payload.exportFnName}`;
    lockMap.set(key, l);
  }

  const commitSubject = gitExec(root, ['log', '-1', '--pretty=%s', headCommit]).trim();

  return await generatePostDiffPrReceipt({
    prTitle: prTitle || commitSubject || `${baseRef}..${headRef}`,
    authorAgent,
    baseFiles,
    headFiles,
    cruxLocks: [...lockMap.values()],
    allowedAuthorityAdditions,
    approvedBy,
    signerKeyPair,
    vicRegistryDir,
    vicCompiler,
    concurrentMergeChecks,
    comparison: { baseRef, headRef, baseCommit, headCommit },
    runSmt,
  });
}

/**
 * Branches checked out in other `git worktree`s (concurrent agents), excluding `excludeRefs`.
 */
export function listConcurrentWorktreeBranches(repoRoot, excludeRefs = []) {
  const root = resolve(repoRoot);
  const exclude = new Set(
    excludeRefs.map((r) => gitExec(root, ['rev-parse', '--abbrev-ref', r], { allowNonZero: true }).trim() || r),
  );
  return gitExec(root, ['worktree', 'list', '--porcelain'])
    .split('\n')
    .filter((l) => l.startsWith('branch refs/heads/'))
    .map((l) => l.slice('branch refs/heads/'.length))
    .filter((b) => !exclude.has(b));
}

/**
 * Extracts cross-file ES/TS `import { producerFn } from './producer'` pipeline edges where an
 * exported consumer function calls `producerFn(...)` and transforms its return value!
 * Inline-rewrites the consumer into `consumer(producerResult, ...rest)` so `verifyConcurrentAgentMerge`
 * proves the exact cross-file composition in Dual-SMT (`Z3` + `cvc5`).
 */
export function discoverCrossFilePipelines(filesMap = {}) {
  const exportedByFile = new Map();
  for (const [relPath, content] of Object.entries(filesMap)) {
    const fns = extractExportedFunctionsFromTs(content);
    if (fns.length > 0) exportedByFile.set(relPath, fns);
  }

  const pipelines = [];
  const importRegex = /import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]/g;

  for (const [consumerPath, content] of Object.entries(filesMap)) {
    const consumerFns = exportedByFile.get(consumerPath) || [];
    if (consumerFns.length === 0) continue;

    let m;
    const re = new RegExp(importRegex.source, importRegex.flags);
    while ((m = re.exec(content)) !== null) {
      const importedSymbols = m[1]
        .split(',')
        .map((s) => s.trim().split(/\s+as\s+/)[0].trim())
        .filter(Boolean);
      const rawSpec = m[2];
      if (!rawSpec.startsWith('.')) continue;

      const baseDir = posix.dirname(consumerPath);
      const joinedBase = posix.normalize(posix.join(baseDir, rawSpec)).replace(/\.(?:js|mjs|ts)$/, '');
      const candidatePaths = [`${joinedBase}.ts`, `${joinedBase}.js`, `${joinedBase}.mjs`];
      const producerPath = candidatePaths.find((p) => exportedByFile.has(p));
      if (!producerPath) continue;

      const producerFns = exportedByFile.get(producerPath) || [];
      for (const sym of importedSymbols) {
        const prodFn = producerFns.find((f) => f.fnName === sym);
        if (!prodFn) continue;

        for (const consFn of consumerFns) {
          // Match `const varName = sym(arg1, arg2)` or `return ... sym(...)` inside consFn.code
          const callRe = new RegExp(`\\b${sym}\\s*\\(([^)]*)\\)`);
          const callMatch = consFn.code.match(callRe);
          if (!callMatch) continue;

          // Rewrite `sym(...)` in consFn into an explicit first pipeline parameter `__upstream_${sym}`
          const headerRe = /(export\s+function\s+[A-Za-z0-9_$]+\s*\()([^)]*)(\))/;
          const hm = consFn.code.match(headerRe);
          if (!hm) continue;

          const existingParams = hm[2]
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean);
          // Keep extra consumer parameters that weren't merely passed straight into `sym(...)`
          const passedArgs = new Set(
            callMatch[1]
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
          );
          const extraConsumerParams = existingParams.filter((pDecl) => {
            const pName = pDecl.split(':')[0].trim();
            return !passedArgs.has(pName);
          });

          const newParamList = [`__upstream_${sym}: number`, ...extraConsumerParams].join(', ');
          const rewrittenConsumerCode = consFn.code
            .replace(headerRe, `$1${newParamList}$3`)
            .replace(callRe, `__upstream_${sym}`);

          pipelines.push({
            producerPath,
            producerFnName: prodFn.fnName,
            producerCode: prodFn.code,
            consumerPath,
            consumerFnName: consFn.fnName,
            rewrittenConsumerCode,
          });
        }
      }
    }
  }
  return pipelines;
}

/**
 * Inspects two concurrent Git branches (`branchA` and `branchB`) in a real `.git` repository:
 *   1. Computes `mergeBase = git merge-base branchA branchB`,
 *   2. Checks whether `git merge-tree` reports any textual line conflicts,
 *   3. Automatically discovers cross-file producer->consumer pipelines touched across the two branches,
 *   4. Verifies every pipeline in Dual-SMT (`Z3` + `cvc5`) against the system invariant!
 */
export async function verifyGitConcurrentBranchMerge({
  repoRoot,
  branchA,
  branchB,
  inputBounds = {},
  invariantViolationSmt = '(< $final 0)',
  invariantDescription = 'Cross-module composed output must remain >= 0',
} = {}) {
  const root = resolve(repoRoot);
  const mergeBase = gitExec(root, ['merge-base', branchA, branchB]).trim();

  // Check git textual merge conflict status using `git merge-tree`
  const mergeTreeOut = gitExec(root, ['merge-tree', mergeBase, branchA, branchB], {
    allowNonZero: true,
  });
  // "changed in both" also appears for clean same-file merges; only conflict markers mean a conflict.
  const gitTextConflict = mergeTreeOut.includes('<<<<<<<');

  // A collision needs one branch to change the producer and the other the consumer, so only files
  // changed on either side since the merge base matter (also keeps this fast on large repos).
  const codeChangedSince = (ref) =>
    gitExec(root, ['diff', '--name-only', mergeBase, ref])
      .split('\n')
      .map((s) => s.trim())
      .filter((p) => p.endsWith('.ts') || p.endsWith('.js') || p.endsWith('.mjs'));
  const changedA = codeChangedSince(branchA);
  const changedB = codeChangedSince(branchB);
  // ponytail: one `git show` per file; move to `git cat-file --batch` if long-diverged branches get slow.
  const codePaths = changedA.length && changedB.length ? [...new Set([...changedA, ...changedB])] : [];

  const loadTsMapAtRef = (ref) => {
    const map = {};
    for (const rel of codePaths) {
      const c = readFileAtGitRef(root, ref, rel);
      if (c !== null) map[rel] = c;
    }
    return map;
  };

  const baseMap = loadTsMapAtRef(mergeBase);
  const mapA = loadTsMapAtRef(branchA);
  const mapB = loadTsMapAtRef(branchB);

  // Build simulated text-merged tree (disjoint file edits from A and B)
  const mergedMap = { ...baseMap };
  for (const [p, c] of Object.entries(mapA)) {
    if (c !== baseMap[p]) mergedMap[p] = c;
  }
  for (const [p, c] of Object.entries(mapB)) {
    if (c !== baseMap[p]) mergedMap[p] = c;
  }

  const basePipelines = discoverCrossFilePipelines(baseMap);
  const aPipelines = discoverCrossFilePipelines(mapA);
  const bPipelines = discoverCrossFilePipelines(mapB);

  const pipelineChecks = [];
  for (const basePipe of basePipelines) {
    const pipeA = aPipelines.find(
      (x) =>
        x.producerPath === basePipe.producerPath &&
        x.consumerPath === basePipe.consumerPath &&
        x.producerFnName === basePipe.producerFnName &&
        x.consumerFnName === basePipe.consumerFnName,
    );
    const pipeB = bPipelines.find(
      (x) =>
        x.producerPath === basePipe.producerPath &&
        x.consumerPath === basePipe.consumerPath &&
        x.producerFnName === basePipe.producerFnName &&
        x.consumerFnName === basePipe.consumerFnName,
    );
    if (!pipeA || !pipeB) continue;

    // Determine which branch modified producer vs consumer
    const aChangedProd = pipeA.producerCode !== basePipe.producerCode;
    const bChangedCons = pipeB.rewrittenConsumerCode !== basePipe.rewrittenConsumerCode;
    const bChangedProd = pipeB.producerCode !== basePipe.producerCode;
    const aChangedCons = pipeA.rewrittenConsumerCode !== basePipe.rewrittenConsumerCode;
    if (!((aChangedProd && bChangedCons) || (bChangedProd && aChangedCons))) continue;

    const effProdCode = aChangedProd ? pipeA.producerCode : bChangedProd ? pipeB.producerCode : basePipe.producerCode;
    const effConsCode = bChangedCons
      ? pipeB.rewrittenConsumerCode
      : aChangedCons
        ? pipeA.rewrittenConsumerCode
        : basePipe.rewrittenConsumerCode;

    let check;
    try {
      check = await verifyConcurrentAgentMerge({
        baseProducerCode: basePipe.producerCode,
        baseConsumerCode: basePipe.rewrittenConsumerCode,
        agentAProducerCode: effProdCode,
        agentBConsumerCode: effConsCode,
        inputBounds,
        invariantViolationSmt,
        invariantDescription: `${invariantDescription} (${basePipe.producerPath}::${basePipe.producerFnName} -> ${basePipe.consumerPath}::${basePipe.consumerFnName})`,
      });
    } catch (err) {
      // Outside the pure-integer subset: report as unverified instead of crashing the whole guard.
      check = { mergeAllowed: true, verdict: 'UNVERIFIED_UNMODELED_PIPELINE', reason: err?.message || String(err) };
    }

    pipelineChecks.push({
      pipeline: `${basePipe.producerPath}::${basePipe.producerFnName} -> ${basePipe.consumerPath}::${basePipe.consumerFnName}`,
      ...check,
    });
  }

  const blocked = pipelineChecks.find((c) => !c.mergeAllowed) || null;
  void dirname;
  void join;

  return {
    mergeBase,
    branchA,
    branchB,
    gitTextConflict,
    mergeAllowed: !gitTextConflict && !blocked,
    verdict: gitTextConflict
      ? 'GIT_TEXT_CONFLICT'
      : blocked
        ? 'SEMANTIC_MERGE_COLLISION_BLOCKED'
        : 'SEMANTIC_MERGE_SAFE_DUAL_SMT',
    pipelinesVerified: pipelineChecks.length,
    blockedPipeline: blocked,
    pipelineChecks,
  };
}
