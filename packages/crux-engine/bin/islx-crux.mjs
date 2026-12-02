#!/usr/bin/env node
/**
 * Unified CLI for the Post-Diff PR & Crux Engine (`packages/crux-engine/bin/islx-crux.mjs`).
 *
 * Commands:
 *   islx-crux crux "<prompt>" [--choose option-a,option-b --approve-by <actor> --out <dir>]
 *   islx-crux scan <repo-dir>
 *   islx-crux xray <file>
 *   islx-crux inductive-demo
 *   islx-crux pr --base <file> --head <file> [--lock <lock.json>] [--vic-registry <dir>]
 *   islx-crux studio [--port 4180] [--repo <dir>]
 *   islx-crux mcp
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { startCruxMcpStdioServer } from '../mcp/server.mjs';
import {
  generateGitBranchPrReceipt,
  generatePostDiffPrReceipt,
  installCruxGitHooks,
  proveInductiveInvariantUnbounded,
  proveUnboundedProtocolBisimulation,
  runCruxBenchmarkSuite,
  scanTypeScriptRepo,
  startCruxSession,
  verifyGitConcurrentBranchMerge,
  xraySingleDraftForSilentDecisions,
} from '../src/index.mjs';
import { startCruxStudioServer } from '../src/studio-server.mjs';

function parseCliArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq !== -1) {
        flags[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        flags[tok.slice(2)] = argv[++i];
      } else {
        flags[tok.slice(2)] = true;
      }
    } else {
      positionals.push(tok);
    }
  }
  return { cmd: positionals[0] || 'help', args: positionals.slice(1), flags };
}

async function main() {
  const { cmd, args, flags } = parseCliArgs(process.argv.slice(2));

  if (cmd === 'mcp') {
    startCruxMcpStdioServer();
    return;
  }

  if (cmd === 'crux') {
    const intent = args.join(' ') || flags.intent || 'Customers can receive a refund within 30 days.';
    const t0 = performance.now();
    const session = await startCruxSession({ intent });
    let snap = session.getStateSnapshot();
    const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;

    if (!flags.choose) {
      console.log(
        JSON.stringify(
          {
            command: 'islx-crux crux',
            elapsedMs,
            intent: snap.intent,
            prunedUnsafeCandidates: snap.prunedUnsafeCandidates.map((p) => ({
              id: p.id,
              reasonCode: p.reasonCode,
              witness: p.violation.witnessInputs,
            })),
            entropyBits: snap.entropyBits,
            completenessBoundary: snap.completenessBoundary,
            cruxes: snap.cruxes.slice(0, 3),
          },
          null,
          2,
        ),
      );
      return;
    }

    const choices = String(flags.choose)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const approver = flags['approve-by'];
    for (const optId of choices) {
      if (snap.converged) break;
      snap = await session.choose(snap.topCrux.cruxId, optId, { decidedBy: approver });
    }
    const cryst = await session.crystallize({
      approvedBy: approver,
      outDir: flags.out || null,
      lowerIslxTargets: flags.standalone !== true,
    });
    console.log(
      JSON.stringify(
        {
          converged: true,
          winner: cryst.lockBundle.payload.crystallizedWinner.candidateId,
          requirementVersion: cryst.lockBundle.payload.requirementVersion,
          artifacts: cryst.lockBundle.payload.artifacts,
          mutantAudit: cryst.mutantAudit,
          writtenFiles: cryst.writtenFiles,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'scan') {
    const repoDir = args[0] || process.cwd();
    const report = await scanTypeScriptRepo(repoDir, { startSessionFn: startCruxSession });
    console.log(
      JSON.stringify(
        {
          repoRoot: report.repoRoot,
          scannedFilesCount: report.scannedFilesCount,
          unresolvedModuleCount: report.unresolvedModuleCount,
          decisions: report.items.map((it) => ({
            filePath: it.filePath,
            fnName: it.fnName,
            question: it.questionTitle,
            severity: it.snapshot.topCrux?.severity,
            entropyBits: it.snapshot.entropyBits,
            scenarioInputs: it.snapshot.topCrux?.inputs,
            options: it.snapshot.topCrux?.options.map((o) => ({
              badge: o.badge,
              output: o.expectedOutput,
              observedRepoCode: o.matchesObservedRepoCode,
              rationale: o.rationale,
            })),
          })),
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'xray') {
    const rawTarget = args[0] || flags.file;
    if (!rawTarget) {
      throw new Error('Usage: islx-crux xray <file>');
    }
    const filePath = resolve(rawTarget);
    const draftCode = readFileSync(filePath, 'utf8');
    const t0 = performance.now();
    const res = await xraySingleDraftForSilentDecisions({
      intent: flags.intent || `Single-Draft Silent-Decision X-Ray for ${rawTarget}`,
      draftCode,
    });
    const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
    console.log(
      JSON.stringify(
        {
          command: 'islx-crux xray',
          file: filePath,
          elapsedMs,
          synthesizedPerturbationCount: res.synthesizedPerturbationCount,
          deadOrEquivalentSuppressedCount: res.deadOrEquivalentSuppressedCount,
          prunedUnsafeVariantCount: res.prunedUnsafeVariantCount,
          liveDistinctPolicyCount: res.liveDistinctPolicyCount,
          entropyBits: res.snapshot.entropyBits,
          cruxes: res.snapshot.cruxes,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'inductive-demo') {
    const t0 = performance.now();
    const conservedLedgerCode = `export function stepEscrow(state: { walletCents: number; escrowCents: number }, event: { op: "lock" | "release"; amountCents: number }): { walletCents: number; escrowCents: number } {
  if (event.op === "lock" && state.walletCents >= event.amountCents) {
    return { walletCents: state.walletCents - event.amountCents, escrowCents: state.escrowCents + event.amountCents };
  }
  if (event.op === "release" && state.escrowCents >= event.amountCents) {
    return { walletCents: state.walletCents + event.amountCents, escrowCents: state.escrowCents - event.amountCents };
  }
  return { walletCents: state.walletCents, escrowCents: state.escrowCents };
}`;
    const leakyLedgerCode = `export function stepEscrowLeaky(state: { walletCents: number; escrowCents: number }, event: { op: "lock" | "release"; amountCents: number }): { walletCents: number; escrowCents: number } {
  if (event.op === "lock" && state.walletCents >= event.amountCents) {
    return { walletCents: state.walletCents - event.amountCents, escrowCents: state.escrowCents + event.amountCents - 1 };
  }
  return { walletCents: state.walletCents, escrowCents: state.escrowCents };
}`;
    const refactoredLedgerCode = `export function stepEscrowRefactored(s: { walletCents: number; escrowCents: number }, ev: { op: "lock" | "release"; amountCents: number }): { walletCents: number; escrowCents: number } {
  const canLock = ev.op === "lock" && s.walletCents >= ev.amountCents;
  const canRelease = ev.op === "release" && s.escrowCents >= ev.amountCents;
  if (canLock) {
    return { walletCents: s.walletCents - ev.amountCents, escrowCents: s.escrowCents + ev.amountCents };
  }
  if (canRelease) {
    return { walletCents: s.walletCents + ev.amountCents, escrowCents: s.escrowCents - ev.amountCents };
  }
  return { walletCents: s.walletCents, escrowCents: s.escrowCents };
}`;
    const invariantSmt =
      '(and (= (+ $state.walletCents $state.escrowCents) 10000) (>= $state.walletCents 0) (>= $state.escrowCents 0))';
    const initialState = { walletCents: 10000, escrowCents: 0 };

    const [conservedProof, leakyCheck, bisimulationProof] = await Promise.all([
      proveInductiveInvariantUnbounded({
        stepCode: conservedLedgerCode,
        initialState,
        invariantSmt,
        invariantDescription: 'Total escrow + wallet conservation across all N -> infinity steps',
        intBounds: { amountCents: { min: 0, max: 10000 } },
      }),
      proveInductiveInvariantUnbounded({
        stepCode: leakyLedgerCode,
        initialState,
        invariantSmt,
        invariantDescription: 'Detect 1-cent conservation leak on lock transition',
        intBounds: { amountCents: { min: 1, max: 10000 } },
      }),
      proveUnboundedProtocolBisimulation({
        stepCodeA: conservedLedgerCode,
        stepCodeB: refactoredLedgerCode,
        initialState,
        reachableStateInvariantSmt: invariantSmt,
        intBounds: { amountCents: { min: 0, max: 10000 } },
      }),
    ]);

    const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
    console.log(
      JSON.stringify(
        {
          command: 'islx-crux inductive-demo',
          elapsedMs,
          conservedProof,
          leakyCheck,
          bisimulationProof,
        },
        null,
        2,
      ),
    );
    if (!conservedProof.ok || leakyCheck.ok || !bisimulationProof.ok) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'pr') {
    const baseFile = resolve(flags.base);
    const headFile = resolve(flags.head);
    const locks = flags.lock ? [JSON.parse(readFileSync(resolve(flags.lock), 'utf8'))] : [];
    const receipt = await generatePostDiffPrReceipt({
      prTitle: flags.title || 'CLI PR Verification',
      baseFiles: { [flags.base]: readFileSync(baseFile, 'utf8') },
      headFiles: { [flags.head]: readFileSync(headFile, 'utf8') },
      cruxLocks: locks,
      approvedBy: flags['approve-by'] || null,
      vicRegistryDir: flags['vic-registry'] || null,
    });
    console.log(receipt.markdownSummary);
    if (receipt.verdict === 'NO_SHIP') process.exitCode = 1;
    return;
  }

  if (cmd === 'git-pr') {
    const repoRoot = flags.repo || process.cwd();
    const baseRef = args[0] || flags.base || 'main';
    const headRef = args[1] || flags.head || 'HEAD';
    const receipt = await generateGitBranchPrReceipt({
      repoRoot,
      baseRef,
      headRef,
      approvedBy: flags['approve-by'] || null,
      vicRegistryDir: flags['vic-registry'] || null,
    });
    console.log(receipt.markdownSummary);
    if (receipt.verdict === 'NO_SHIP') process.exitCode = 1;
    return;
  }

  if (cmd === 'git-merge-guard') {
    const repoRoot = flags.repo || process.cwd();
    const branchA = args[0] || flags['branch-a'];
    const branchB = args[1] || flags['branch-b'];
    const report = await verifyGitConcurrentBranchMerge({
      repoRoot,
      branchA,
      branchB,
      invariantViolationSmt: flags.violation || '(< $final 0)',
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.mergeAllowed) process.exitCode = 1;
    return;
  }

  if (cmd === 'install-hooks') {
    const repoRoot = args[0] || flags.repo || process.cwd();
    const res = installCruxGitHooks(repoRoot, {
      baseBranch: flags.base || 'main',
      force: Boolean(flags.force),
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'benchmark') {
    const report = await runCruxBenchmarkSuite();
    console.log(JSON.stringify(report, null, 2));
    if (report.passedTasks !== report.totalTasks) process.exitCode = 1;
    return;
  }

  if (cmd === 'studio') {
    const port = Number(flags.port || 4180);
    const started = await startCruxStudioServer({
      port,
      repoDir: flags.repo || null,
    });
    console.log(`Crux Studio listening at ${started.url}`);
    return;
  }

  console.log(
    [
      'Post-Diff PR & Crux Engine (@ship-gate/crux-engine)',
      '',
      'Usage:',
      '  islx-crux crux "<prompt>"                        Surface concrete scenario disagreements in <1s',
      '  islx-crux scan <repo-dir>                        Scan standalone TypeScript/JS repo for open cruxes',
      '  islx-crux xray <file>                            X-Ray a single TypeScript file for silent policy decisions',
      '  islx-crux inductive-demo                         Run unbounded k -> infinity symbolic induction demo',
      '  islx-crux pr --base <f1> --head <f2> [--lock L]  Generate signed Behavioral + Authority PR Receipt',
      '  islx-crux studio [--port 4180] [--repo <dir>]    Launch interactive Crux Studio dashboard',
      '  islx-crux mcp                                    Start JSON-RPC 2.0 MCP server over stdio',
    ].join('\n'),
  );
}

main().catch((err) => {
  console.error(err?.message || err);
  process.exitCode = 1;
});
