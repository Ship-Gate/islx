#!/usr/bin/env node
/**
 * Post-Diff PR & Crux Engine MCP Server (`packages/crux-engine/mcp/server.mjs`).
 *
 * Dual-framed (`NDJSON` + `Content-Length`) JSON-RPC 2.0 stdio server (`2025-03-26` & `2024-11-05`)
 * exposing the complete pre-code + post-code + Wave 5 Post-Syntax workflow to Claude Code, Codex, Cursor, and Antigravity:
 *   1.  `crux_discover`            — Before coding: surface concrete clickable scenario disagreements in <1s
 *   2.  `crux_resolve`             — Pin human choices into an Ed25519-signed `.islx-crux.lock.json` (+ 0-token targets)
 *   3.  `crux_scan_repo`           — Scan standalone TypeScript/JS repositories (`OBSERVED_UNAPPROVED` vs counterfactuals)
 *   4.  `crux_pr_receipt`          — After coding: replace 1,000-line agent diffs with Behavioral + Authority Deltas (+ VIC promotion)
 *   5.  `crux_semantic_merge`      — Block 0-git-conflict semantic merge collisions across concurrent agent worktrees
 *   6.  `crux_verify_lock`         — Verify implementation compliance & revocation status against a signed lockfile
 *   7.  `crux_git_pr`              — Generate signed Behavioral + Authority PR Receipt directly from two Git refs
 *   8.  `crux_git_merge_guard`     — Trace cross-file Git branch imports and block 0-conflict semantic merge collisions
 *   9.  `crux_import_commons_pkg`  — Zero-trust import of a proof-carrying `.cruxpkg` envelope
 *   10. `crux_xray_draft`          — Single-Draft Silent-Decision X-Ray (`UNSAT`-filtered decision lattice)
 *   11. `crux_prove_inductive`     — Infinite-Horizon Unbounded Symbolic Induction & Bisimulation (`k -> infinity`)
 *   12. `crux_resynthesize_laws`   — Bidirectional Law-to-Code Resynthesis (+ Dual-SMT Zero-Blast-Radius proof)
 *   13. `crux_verify_choreography` — Distributed Multi-Service Choreography DAG Verifier
 */

import { randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { commercialVicAvailable } from '../src/post-diff-pr.mjs';
import {
  discoverRepoCruxesForIntent,
  generateGitBranchPrReceipt,
  generatePostDiffPrReceipt,
  importAndVerifyCapabilityPackage,
  listConcurrentWorktreeBranches,
  proveInductiveInvariantUnbounded,
  proveUnboundedProtocolBisimulation,
  resynthesizeFromUpdatedLaws,
  scanTypeScriptRepo,
  startCruxSession,
  verifyConcurrentAgentMerge,
  verifyDistributedChoreography,
  verifyGitConcurrentBranchMerge,
  verifyImplementationAgainstCruxLock,
  xraySingleDraftForSilentDecisions,
} from '../src/index.mjs';

const vicRegistryProperties = commercialVicAvailable() ? {
  vicRegistryDir: { type: 'string', description: 'Commercial registry for approved, dual-SMT-proven capabilities.' },
} : {};

export const CRUX_MCP_TOOLS = Object.freeze([
  {
    name: 'crux_discover',
    description:
      'Intercept an underspecified task or candidate implementations BEFORE writing code and surface severity-weighted, Dual-SMT-witnessed scenario disagreements in <1s.',
    inputSchema: {
      type: 'object',
      properties: {
        intent: { type: 'string', description: 'Natural-language task or requirement prompt.' },
        repoDir: {
          type: 'string',
          description:
            'Existing repo to ground the prompt in: cruxes come from the exported functions the prompt is about. Each crux carries the sessionId to pass to crux_resolve.',
        },
        fnName: { type: 'string', description: 'With repoDir: restrict to this exported function.' },
        familyId: { type: 'string', description: 'Optional built-in domain family override.' },
        candidates: {
          type: 'array',
          description: 'Optional competing TS/JS candidate implementations.',
          items: { type: 'object' },
        },
        safetySpec: { type: 'object', description: 'Optional safety & input bound specification.' },
      },
      required: ['intent'],
    },
  },
  {
    name: 'crux_resolve',
    description:
      'Apply explicit human crux decisions (`choices`), verify 0-bit ambiguity convergence in Z3 + cvc5, sign `.islx-crux.lock.json`, and optionally lower at 0 LLM tokens to Wasm/TS/Python/Rust.',
    inputSchema: {
      type: 'object',
      properties: {
        sessionId: { type: 'string', description: 'Session ID returned by crux_discover or crux_xray_draft.' },
        choices: {
          type: 'array',
          description: 'Ordered list of { cruxId, optionId } chosen by human authority.',
          items: {
            type: 'object',
            properties: {
              cruxId: { type: 'string' },
              optionId: { type: 'string' },
            },
            required: ['cruxId', 'optionId'],
          },
        },
        approvedBy: { type: 'string', description: 'Required human authority identifier (e.g. alice@acme.com).' },
        approverRole: { type: 'string' },
        requirementVersion: { type: 'string' },
        lowerIslxTargets: { type: 'boolean' },
        outDir: { type: 'string' },
      },
      required: ['sessionId', 'choices', 'approvedBy'],
    },
  },
  {
    name: 'crux_scan_repo',
    description:
      'Scan an existing standalone TypeScript/JavaScript repository to surface unapproved behavioral assumptions and concrete policy cruxes.',
    inputSchema: {
      type: 'object',
      properties: {
        repoDir: { type: 'string', description: 'Absolute or relative path to TypeScript/JS repository.' },
      },
      required: ['repoDir'],
    },
  },
  {
    name: 'crux_pr_receipt',
    description:
      'Create a signed receipt for behavior and authority changes across a source diff.',
    inputSchema: {
      type: 'object',
      properties: {
        prTitle: { type: 'string' },
        authorAgent: { type: 'string' },
        baseFiles: { type: 'object', description: 'Map of { [relPath]: sourceBefore }.' },
        headFiles: { type: 'object', description: 'Map of { [relPath]: sourceAfter }.' },
        cruxLocks: { type: 'array', items: { type: 'object' } },
        allowedAuthorityAdditions: { type: 'array', items: { type: 'string' } },
        approvedBy: { type: 'string' },
        ...vicRegistryProperties,
      },
      required: ['baseFiles', 'headFiles'],
    },
  },
  {
    name: 'crux_semantic_merge',
    description:
      'Verify two concurrent agent worktree edits across separate modules via Dual-SMT and block 0-git-conflict semantic merge collisions with a concrete counterexample.',
    inputSchema: {
      type: 'object',
      properties: {
        baseProducerCode: { type: 'string' },
        baseConsumerCode: { type: 'string' },
        agentAProducerCode: { type: 'string' },
        agentBConsumerCode: { type: 'string' },
        inputBounds: { type: 'object' },
        invariantViolationSmt: { type: 'string' },
        invariantDescription: { type: 'string' },
      },
      required: [
        'baseProducerCode',
        'baseConsumerCode',
        'agentAProducerCode',
        'agentBConsumerCode',
        'invariantViolationSmt',
      ],
    },
  },
  {
    name: 'crux_verify_lock',
    description:
      'Verify a candidate TypeScript/JS function against an Ed25519-signed `.islx-crux.lock.json` (including revocation certificates and Dual-SMT full-domain drift detection).',
    inputSchema: {
      type: 'object',
      properties: {
        lockBundle: { type: 'object' },
        candidateCode: { type: 'string' },
        revocations: { type: 'array', items: { type: 'object' } },
        minimumRequirementVersion: { type: 'string' },
      },
      required: ['lockBundle', 'candidateCode'],
    },
  },
  {
    name: 'crux_git_pr',
    description:
      'Generate a signed Behavioral + Authority PR Receipt directly from two Git refs (`baseRef..headRef`) in a repository.',
    inputSchema: {
      type: 'object',
      properties: {
        repoRoot: { type: 'string' },
        baseRef: { type: 'string' },
        headRef: { type: 'string' },
        approvedBy: { type: 'string' },
        allowedAuthorityAdditions: { type: 'array', items: { type: 'string' } },
        ...vicRegistryProperties,
        concurrentRefs: {
          type: 'array',
          items: { type: 'string' },
          description: 'Branches to merge-guard against. Default: every other git worktree branch.',
        },
      },
      required: ['repoRoot'],
    },
  },
  {
    name: 'crux_git_merge_guard',
    description:
      'Inspect two real Git branches, automatically trace cross-file ES/TS `import` call chains, and block 0-git-conflict semantic merge collisions via Dual-SMT.',
    inputSchema: {
      type: 'object',
      properties: {
        repoRoot: { type: 'string' },
        branchA: { type: 'string' },
        branchB: { type: 'string' },
        inputBounds: { type: 'object' },
        invariantViolationSmt: { type: 'string' },
      },
      required: ['repoRoot', 'branchA', 'branchB'],
    },
  },
  {
    name: 'crux_import_commons_pkg',
    description:
      'Zero-trust import of a proof-carrying `.cruxpkg` envelope: verifies 0 Wasm host imports (supply-chain immunity), checks revocations, and re-proves Dual-SMT obligations locally.',
    inputSchema: {
      type: 'object',
      properties: {
        pkgEnvelope: { type: 'object' },
        revocations: { type: 'array', items: { type: 'object' } },
      },
      required: ['pkgEnvelope'],
    },
  },
  {
    name: 'crux_xray_draft',
    description:
      'X-Ray ANY single AI-generated TypeScript function to extract its Semantic Decision Lattice, suppress dead/unreachable perturbations via Dual-SMT UNSAT, and surface live silent assumptions as Crux Cards.',
    inputSchema: {
      type: 'object',
      properties: {
        draftCode: { type: 'string', description: 'Single TypeScript/JS function source to X-Ray.' },
        intent: { type: 'string', description: 'Optional task description.' },
        safetySpec: { type: 'object', description: 'Optional intBounds and safety invariants.' },
        unmodeledDimensions: { type: 'array', items: { type: 'string' } },
        timeoutMs: { type: 'number' },
      },
      required: ['draftCode'],
    },
  },
  {
    name: 'crux_prove_inductive',
    description:
      'Prove an unbounded k -> infinity state-machine invariant (`proveInductiveInvariantUnbounded`) or infinite-trace protocol bisimulation (`proveUnboundedProtocolBisimulation`) in Z3 + cvc5.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: {
          type: 'string',
          enum: ['invariant', 'bisimulation'],
          description: 'Defaults to "bisimulation" when stepCodeA & stepCodeB are provided, otherwise "invariant".',
        },
        stepCode: { type: 'string', description: 'State transition reducer (state, event) => nextState.' },
        stepCodeA: { type: 'string', description: 'First reducer for unbounded bisimulation proof.' },
        stepCodeB: { type: 'string', description: 'Second reducer for unbounded bisimulation proof.' },
        initialState: { type: 'object', description: 'Initial concrete state S_0.' },
        invariantSmt: { type: 'string', description: 'SMT-LIB formula over $state.<field>.' },
        invariantDescription: { type: 'string' },
        reachableStateInvariantSmt: { type: 'string' },
        intBounds: { type: 'object' },
        stateBounds: { type: 'object' },
        timeoutMs: { type: 'number' },
      },
    },
  },
  {
    name: 'crux_resynthesize_laws',
    description:
      'Bidirectional Law-to-Code resynthesis: toggle or append concrete behavioral laws on a signed lockfile, synthesize safe updated code (+ Dual-SMT Zero-Blast-Radius proof), bump major version, and revoke the superseded lock.',
    inputSchema: {
      type: 'object',
      properties: {
        previousLockBundle: { type: 'object' },
        updatedLaws: { type: 'array', items: { type: 'object' } },
        approvedBy: { type: 'string' },
        reason: { type: 'string' },
        signerKeyPair: { type: 'object' },
        lowerIslxTargets: { type: 'boolean' },
        timeoutMs: { type: 'number' },
      },
      required: ['previousLockBundle', 'updatedLaws', 'approvedBy'],
    },
  },
  {
    name: 'crux_verify_choreography',
    description:
      'Verify an end-to-end topological DAG of microservice TypeScript handlers against cross-service invariants in Dual-SMT, catching enum/status wire drift and conservation leaks.',
    inputSchema: {
      type: 'object',
      properties: {
        choreographyName: { type: 'string' },
        services: { type: 'array', items: { type: 'object' } },
        intBounds: { type: 'object' },
        globalInvariants: { type: 'array', items: { type: 'object' } },
        timeoutMs: { type: 'number' },
      },
      required: ['services', 'globalInvariants'],
    },
  },
]);

export function createCruxMcpHandler() {
  const activeSessions = new Map();

  async function handleToolCall(name, args = {}) {
    switch (name) {
      case 'crux_discover': {
        if (args.repoDir) {
          const found = await discoverRepoCruxesForIntent({
            intent: args.intent,
            repoDir: args.repoDir,
            fnName: args.fnName || null,
            startSessionFn: startCruxSession,
          });
          const sessionIdByItem = new Map();
          for (const m of found.matches) {
            const sessionId = `crux_sess_${randomUUID().slice(0, 8)}`;
            activeSessions.set(sessionId, m.session);
            sessionIdByItem.set(m.itemId, sessionId);
          }
          return {
            source: found.source,
            warning: found.warning,
            repoRoot: found.repoRoot,
            matchedFunctions: found.matches.map((m) => ({
              sessionId: sessionIdByItem.get(m.itemId),
              itemId: m.itemId,
              matchedTerms: m.matchedTerms,
              question: m.questionTitle,
              completenessBoundary: m.snapshot.completenessBoundary,
            })),
            skipped: found.skipped,
            cruxes: found.cruxes.map((c) => ({ sessionId: sessionIdByItem.get(c.itemId), ...c })),
          };
        }
        const session = await startCruxSession({
          intent: args.intent,
          familyId: args.familyId || null,
          candidates: args.candidates || null,
          safetySpec: args.safetySpec || null,
        });
        const sessionId = `crux_sess_${randomUUID().slice(0, 8)}`;
        activeSessions.set(sessionId, session);
        return {
          sessionId,
          ...session.getStateSnapshot(),
        };
      }

      case 'crux_resolve': {
        const session = activeSessions.get(args.sessionId);
        if (!session) {
          throw new Error(`Unknown sessionId "${args.sessionId}". Call crux_discover or crux_xray_draft first.`);
        }
        let snap = session.getStateSnapshot();
        for (const c of args.choices || []) {
          snap = await session.choose(c.cruxId, c.optionId, { decidedBy: args.approvedBy });
        }
        if (!snap.converged) {
          return {
            converged: false,
            remainingEntropyBits: snap.entropyBits,
            nextCrux: snap.topCrux,
            cruxes: snap.cruxes,
          };
        }
        const crystallized = await session.crystallize({
          approvedBy: args.approvedBy,
          approverRole: args.approverRole || 'owner',
          requirementVersion: args.requirementVersion || '1.0.0',
          lowerIslxTargets: args.lowerIslxTargets !== false,
          outDir: args.outDir || null,
        });
        return {
          converged: true,
          lockBundle: crystallized.lockBundle,
          mutantAudit: crystallized.mutantAudit || null,
          parityChecks: crystallized.parityChecks || null,
          writtenFiles: crystallized.writtenFiles || null,
        };
      }

      case 'crux_scan_repo': {
        const report = await scanTypeScriptRepo(args.repoDir, { startSessionFn: startCruxSession });
        return {
          repoRoot: report.repoRoot,
          scannedFilesCount: report.scannedFilesCount,
          unresolvedModuleCount: report.unresolvedModuleCount,
          items: report.items.map((it) => {
            const sessionId = `crux_repo_${randomUUID().slice(0, 8)}`;
            activeSessions.set(sessionId, it.session);
            return {
              sessionId,
              itemId: it.itemId,
              filePath: it.filePath,
              fnName: it.fnName,
              questionTitle: it.questionTitle,
              epistemicNotice: it.epistemicNotice,
              entropyBits: it.snapshot.entropyBits,
              topCrux: it.snapshot.topCrux,
            };
          }),
        };
      }

      case 'crux_pr_receipt': {
        return await generatePostDiffPrReceipt(args);
      }

      case 'crux_semantic_merge': {
        return await verifyConcurrentAgentMerge(args);
      }

      case 'crux_verify_lock': {
        return await verifyImplementationAgainstCruxLock(args.lockBundle, args.candidateCode, {
          revocations: args.revocations || [],
          minimumRequirementVersion: args.minimumRequirementVersion || null,
        });
      }

      case 'crux_git_pr': {
        const concurrentRefs =
          args.concurrentRefs ??
          listConcurrentWorktreeBranches(args.repoRoot, [args.headRef || 'HEAD', args.baseRef || 'main']);
        return await generateGitBranchPrReceipt({ ...args, concurrentRefs });
      }

      case 'crux_git_merge_guard': {
        return await verifyGitConcurrentBranchMerge(args);
      }

      case 'crux_import_commons_pkg': {
        const res = await importAndVerifyCapabilityPackage(args.pkgEnvelope, {
          revocations: args.revocations || [],
        });
        const { executeWasm: _fn, ...serializable } = res;
        return serializable;
      }

      case 'crux_xray_draft': {
        const res = await xraySingleDraftForSilentDecisions(args);
        const sessionId = `crux_xray_${randomUUID().slice(0, 8)}`;
        activeSessions.set(sessionId, res.session);
        return {
          sessionId,
          synthesizedPerturbationCount: res.synthesizedPerturbationCount,
          prunedUnsafeVariantCount: res.prunedUnsafeVariantCount,
          liveDistinctPolicyCount: res.liveDistinctPolicyCount,
          deadOrEquivalentSuppressedCount: res.deadOrEquivalentSuppressedCount,
          snapshot: res.snapshot,
        };
      }

      case 'crux_prove_inductive': {
        const isBisim =
          args.mode === 'bisimulation' || (Boolean(args.stepCodeA) && Boolean(args.stepCodeB));
        if (isBisim) {
          return await proveUnboundedProtocolBisimulation({
            stepCodeA: args.stepCodeA,
            stepCodeB: args.stepCodeB,
            initialState: args.initialState,
            reachableStateInvariantSmt: args.reachableStateInvariantSmt || args.invariantSmt || 'true',
            intBounds: args.intBounds || {},
            stateBounds: args.stateBounds || {},
            timeoutMs: args.timeoutMs || 3500,
          });
        }
        return await proveInductiveInvariantUnbounded({
          stepCode: args.stepCode,
          initialState: args.initialState,
          invariantSmt: args.invariantSmt,
          invariantDescription: args.invariantDescription,
          intBounds: args.intBounds || {},
          stateBounds: args.stateBounds || {},
          timeoutMs: args.timeoutMs || 3500,
        });
      }

      case 'crux_resynthesize_laws': {
        const res = await resynthesizeFromUpdatedLaws(args);
        return {
          ok: res.ok,
          synthesisStrategy: res.synthesisStrategy,
          zeroBlastRadiusProofSha256: res.zeroBlastRadiusProofSha256,
          synthesizedCode: res.synthesizedCode,
          newRequirementVersion: res.newRequirementVersion,
          newLockBundle: res.newLockBundle,
          revocationCertificate: res.revocationCertificate,
          targets: res.targets
            ? {
                islxSource: res.targets.islxSource,
                irHash: res.targets.irHash,
                wasmByteLength: res.targets.wasmBytes.length,
                tsSource: res.targets.tsSource,
                pySource: res.targets.pySource,
                rustSource: res.targets.rustSource,
              }
            : null,
        };
      }

      case 'crux_verify_choreography': {
        return await verifyDistributedChoreography(args);
      }

      default:
        throw new Error(`Unknown Crux MCP tool "${name}"`);
    }
  }

  async function handleJsonRpc(msg) {
    if (!msg || typeof msg !== 'object') return null;
    const { id, method, params } = msg;
    if (id === undefined) return null; // notification

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: {
              name: '@ship-gate/crux-engine',
              version: '1.0.0',
            },
          },
        };
      }
      if (method === 'tools/list') {
        return {
          jsonrpc: '2.0',
          id,
          result: { tools: CRUX_MCP_TOOLS },
        };
      }
      if (method === 'tools/call') {
        const out = await handleToolCall(params?.name, params?.arguments || {});
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            isError: false,
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ error: err?.message || String(err), code: err?.code || 'CRUX_MCP_ERROR' }),
            },
          ],
          isError: true,
        },
      };
    }
  }

  return { handleToolCall, handleJsonRpc };
}

export function startCruxMcpStdioServer() {
  const { handleJsonRpc } = createCruxMcpHandler();
  let buffer = Buffer.alloc(0);
  let framingMode = null;

  function sendResponse(obj) {
    if (!obj) return;
    const json = JSON.stringify(obj);
    if (framingMode === 'content-length') {
      const len = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  }

  async function drainBuffer() {
    while (buffer.length > 0) {
      const str = buffer.toString('utf8');
      if (str.startsWith('Content-Length:')) {
        framingMode = 'content-length';
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const headerStr = buffer.slice(0, headerEnd).toString('utf8');
        const m = headerStr.match(/Content-Length:\s*(\d+)/i);
        const len = m ? Number(m[1]) : 0;
        const totalNeeded = headerEnd + 4 + len;
        if (buffer.length < totalNeeded) return;
        const body = buffer.slice(headerEnd + 4, totalNeeded).toString('utf8');
        buffer = buffer.slice(totalNeeded);
        const resp = await handleJsonRpc(JSON.parse(body));
        sendResponse(resp);
      } else {
        if (!framingMode) framingMode = 'ndjson';
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).toString('utf8').trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line) continue;
        const resp = await handleJsonRpc(JSON.parse(line));
        sendResponse(resp);
      }
    }
  }

  process.stdin.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    drainBuffer().catch((err) => {
      process.stderr.write(`Crux MCP fatal error: ${err?.message || err}\n`);
    });
  });
}

const isMain =
  process.argv[1] &&
  (() => {
    try {
      return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
    } catch {
      return false;
    }
  })();

if (isMain) {
  startCruxMcpStdioServer();
}
