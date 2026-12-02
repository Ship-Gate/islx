// ISLX MCP Tool Definitions & Execution Handlers (Zero External Dependencies).
// Exposes 8 production ISLX tools over Model Context Protocol (`tools/list`, `tools/call`).

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_KV_DECISIONS,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_VM_DECISIONS,
  applySemanticPatch,
  compileDecisions,
  compileIslxSpec,
  runChallenger,
  sha256,
} from '../core/index.mjs';
import { createKernelRealizationFactory, linkCapabilities } from '../kernel/index.mjs';
import { emitRustSource } from '../codegen-rust/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../codegen-targets/index.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';
import { createStandardForgeRegistry, verifyCapabilityEnvelope } from '../forge/index.mjs';
import { computeBehavioralDiff, renderLensMarkdown } from '../lens/index.mjs';
import {
  createEventSourcedJsRealization,
  createStatefulJsRealization,
} from '../realizations/index.mjs';
import {
  createKvReferenceRealization,
  executeIvm1Reference,
  runCodecSuite,
  runKvSuite,
  runVmSuite,
  runWorldSuite,
} from '../worlds/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, '..', '..');
const EXAMPLES_DIR = join(REPO_ROOT, 'examples');

let cachedForgeRegistryPromise = null;

async function getStandardRegistry() {
  if (!cachedForgeRegistryPromise) {
    cachedForgeRegistryPromise = createStandardForgeRegistry().catch((err) => {
      cachedForgeRegistryPromise = null;
      throw err;
    });
  }
  const { registry } = await cachedForgeRegistryPromise;
  return registry;
}

function realOrLexical(p) {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

// Workspace confinement: agent-supplied paths may only resolve (after symlinks)
// inside the workspace root (ISLX_MCP_ROOT or the server cwd) or the package's
// own bundled examples. Anything else is refused before it is read.
function getMcpWorkspaceRoot() {
  const override = process.env.ISLX_MCP_ROOT;
  return resolve(override && override.trim() ? override : process.cwd());
}

function confineToWorkspace(absPath, requested) {
  const root = getMcpWorkspaceRoot();
  const real = realOrLexical(absPath);
  const allowed = [realOrLexical(root), realOrLexical(EXAMPLES_DIR)];
  if (!allowed.some((r) => real === r || real.startsWith(r.endsWith(sep) ? r : r + sep))) {
    throw new Error(`PATH_OUTSIDE_WORKSPACE: "${requested}" resolves outside the MCP workspace root (${root})`);
  }
  return real;
}

function resolveInputPath(filePath) {
  if (!filePath || typeof filePath !== 'string') {
    throw new Error('filePath must be a non-empty string');
  }
  const root = getMcpWorkspaceRoot();
  if (isAbsolute(filePath)) {
    return confineToWorkspace(filePath, filePath);
  }
  const rootCandidate = resolve(root, filePath);
  if (!existsSync(rootCandidate)) {
    const repoCandidate = resolve(REPO_ROOT, filePath);
    if (existsSync(repoCandidate)) {
      return confineToWorkspace(repoCandidate, filePath);
    }
  }
  return confineToWorkspace(rootCandidate, filePath);
}

function loadSourceInput({ source = null, filePath = null, filename = null } = {}, label = 'spec.islx') {
  if (typeof source === 'string' && source.trim().length > 0) {
    return {
      sourceText: source,
      resolvedFilename: filename || (filePath ? String(filePath) : label),
      resolvedPath: filePath ? resolveInputPath(filePath) : null,
    };
  }
  if (filePath) {
    const absPath = resolveInputPath(filePath);
    if (!existsSync(absPath)) {
      throw new Error(`File not found: ${absPath}`);
    }
    return {
      sourceText: readFileSync(absPath, 'utf8'),
      resolvedFilename: filename || absPath,
      resolvedPath: absPath,
    };
  }
  throw new Error(`Either "source" or "filePath" must be provided (${label})`);
}

async function tryImportOptionalModule(relPath) {
  try {
    return await import(relPath);
  } catch (err) {
    if (err?.code === 'ERR_MODULE_NOT_FOUND') {
      return null;
    }
    throw err;
  }
}

function formatToolResult(payload, isError = false) {
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify(payload, null, 2),
      },
    ],
    isError: Boolean(isError),
  };
}

function inferDomainDefaults(sourceText) {
  const s = String(sourceText || '');
  if (/domain\s+IslxLedger\b/.test(s) || /behavior\s+SubmitTransfer\b/.test(s)) {
    return { ...DEFAULT_TRANSFER_DECISIONS };
  }
  if (/domain\s+IslxCodec\b/.test(s) || /behavior\s+DecodeFrame\b/.test(s)) {
    return { ...DEFAULT_CODEC_DECISIONS };
  }
  if (/domain\s+IslxVM\b/.test(s) || /behavior\s+ExecuteBytecode\b/.test(s)) {
    return { ...DEFAULT_VM_DECISIONS };
  }
  if (/domain\s+IslxKV\b/.test(s) || /behavior\s+CasIncr\b/.test(s)) {
    return { ...DEFAULT_KV_DECISIONS };
  }
  return {};
}

export const MCP_TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'islx_absorb_legacy',
    description:
      'Ingest legacy TypeScript, JavaScript, Python, or Rust code via packages/absorb to extract silent business assumptions, concrete safety defects, and a canonical .islx migration specification (plus optional verified replacement code).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        source: {
          type: 'string',
          description: 'Legacy source code string (.ts, .js, .py, or .rs). Provide either source or filePath.',
        },
        filePath: {
          type: 'string',
          description: 'Path to an existing legacy source file on disk.',
        },
        filename: {
          type: 'string',
          description: 'Optional virtual filename (e.g. "billing.ts", "webhook.py", "vault.rs") for language inference.',
        },
        language: {
          type: 'string',
          enum: ['typescript', 'javascript', 'python', 'rust'],
          description: 'Optional explicit language override.',
        },
        decisions: {
          type: ['object', 'null'],
          description: 'Optional resolved decision map. Omit or pass null to surface unresolved Decision Compiler hazards.',
          additionalProperties: { type: 'string' },
        },
        lockRecommended: {
          type: 'boolean',
          description: 'If true and decisions is omitted, automatically apply recommended decision options.',
          default: false,
        },
        compileReplacement: {
          type: 'boolean',
          description: 'Compile deterministic replacement targets when all decisions are resolved.',
          default: true,
        },
      },
    },
  },
  {
    name: 'islx_compile_decisions',
    description:
      'Compile an .islx specification via compileIslxSpec + compileDecisions to extract structural hazards, allowed decision options, executable IR status, and canonical graphHash so agents elicit human decisions before coding.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        source: {
          type: 'string',
          description: 'ISLX specification source text (.islx). Provide either source or filePath.',
        },
        filePath: {
          type: 'string',
          description: 'Path to an .islx specification file.',
        },
        decisions: {
          type: 'object',
          description: 'Resolved structural decision answers keyed by hazard ID.',
          additionalProperties: { type: 'string' },
        },
        approvals: {
          type: 'object',
          description: 'Optional cryptographic owner decision approvals keyed by hazard ID.',
          additionalProperties: { type: 'object' },
        },
        filename: {
          type: 'string',
          description: 'Logical filename used in diagnostics (default: "spec.islx").',
        },
        includeGraph: {
          type: 'boolean',
          description: 'Include full canonicalGraph JSON in response (default: false).',
          default: false,
        },
      },
    },
  },
  {
    name: 'islx_challenge_spec',
    description:
      'Run the zero-LLM automated ISLX Challenger (degenerate counter-programs, single/compound clause mutations, and 64-trial adversarial fuzzing) to falsify weak contracts and pinpoint concrete loopholes.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        source: {
          type: 'string',
          description: 'ISLX specification source text (.islx). Provide either source or filePath.',
        },
        filePath: {
          type: 'string',
          description: 'Path to an .islx specification file.',
        },
        decisions: {
          type: 'object',
          description: 'Optional decision answers map.',
          additionalProperties: { type: 'string' },
        },
        filename: {
          type: 'string',
          description: 'Logical filename used in diagnostics.',
        },
        fuzzTrials: {
          type: 'integer',
          minimum: 0,
          maximum: 512,
          description: 'Number of adversarial fuzz trials (default: 64).',
          default: 64,
        },
        fuzzSeed: {
          type: 'integer',
          description: 'Deterministic PRNG seed for fuzzing (default: 1337).',
          default: 1337,
        },
      },
    },
  },
  {
    name: 'islx_prove_smt',
    description:
      'Run unbounded mathematical verification via packages/prover-smt (dual Z3 + cvc5 SMT solvers), returning PROVEN_DUAL_SMT or FALSIFIED_SMT with concrete counterexample models.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        source: {
          type: 'string',
          description: 'ISLX specification source text (.islx). Provide either source or filePath.',
        },
        filePath: {
          type: 'string',
          description: 'Path to an .islx specification file.',
        },
        decisions: {
          type: 'object',
          description: 'Optional decision answers map.',
          additionalProperties: { type: 'string' },
        },
        filename: {
          type: 'string',
          description: 'Logical filename used in diagnostics.',
        },
        timeoutMs: {
          type: 'integer',
          minimum: 100,
          maximum: 60000,
          description: 'Per-solver timeout in milliseconds (default: 5000).',
          default: 5000,
        },
        includeRepairWitness: {
          type: 'boolean',
          description: 'Include executable kernel counterexample traces and a structured repair prompt when falsified.',
          default: false,
        },
        includeIntentCard: {
          type: 'boolean',
          description: 'Include a concise human intent & boundary review card.',
          default: false,
        },
      },
    },
  },
  {
    name: 'islx_simulate_worlds',
    description:
      'Execute deterministic seeded fault-injection simulation worlds across IslxLedger (transfer), IslxCodec (codec), IslxVM (vm), or IslxKV (kv) to grade safety invariants, observational equivalence, and witness replay.',
    inputSchema: {
      type: 'object',
      required: ['domain'],
      additionalProperties: false,
      properties: {
        domain: {
          type: 'string',
          enum: ['transfer', 'codec', 'vm', 'kv'],
          description: 'Target ISLX world suite to execute.',
        },
        seeds: {
          type: 'integer',
          minimum: 1,
          maximum: 1000,
          description: 'Number of seeded scenarios/programs to run (default: 20).',
          default: 20,
        },
        seedStart: {
          type: 'integer',
          minimum: 1,
          description: 'Starting seed index (default: 1).',
          default: 1,
        },
        source: {
          type: 'string',
          description: 'Optional custom .islx source with implementation { ... } to evaluate in the selected world.',
        },
        decisions: {
          type: 'object',
          description: 'Optional decision answers override.',
          additionalProperties: { type: 'string' },
        },
        mode: {
          type: 'string',
          enum: ['v1', 'v2-patch'],
          description: 'KV simulation mode ("v1" or "v2-patch" for casIncr).',
          default: 'v1',
        },
      },
    },
  },
  {
    name: 'islx_build_targets',
    description:
      'Deterministically compile an executable .islx specification (implementation { ... }) into Rust, TypeScript, Python, and/or W3C WebAssembly (.wasm) for 0 LLM tokens.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        source: {
          type: 'string',
          description: 'ISLX specification source text (.islx). Provide either source or filePath.',
        },
        filePath: {
          type: 'string',
          description: 'Path to an .islx specification file.',
        },
        targets: {
          type: 'array',
          items: {
            type: 'string',
            enum: ['rust', 'typescript', 'python', 'wasm'],
          },
          minItems: 1,
          description: 'Target languages/runtimes to compile (default: ["rust", "typescript", "python"]).',
        },
        decisions: {
          type: 'object',
          description: 'Optional decision answers map.',
          additionalProperties: { type: 'string' },
        },
        filename: {
          type: 'string',
          description: 'Logical filename used in diagnostics.',
        },
        linkForgeCapabilities: {
          type: 'boolean',
          description: 'Resolve "use capability" imports from createStandardForgeRegistry() (default: true).',
          default: true,
        },
        includeSource: {
          type: 'boolean',
          description: 'Include emitted source text / base64 wasm bytes in output (default: true).',
          default: true,
        },
      },
    },
  },
  {
    name: 'islx_behavioral_diff',
    description:
      'Compute a deterministic ISLX Behavioral Diff (computeBehavioralDiff) and ISLX Lens Markdown summary (renderLensMarkdown) between two .islx specifications or between a baseline spec and a semantic patch.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        beforeSource: {
          type: 'string',
          description: 'Baseline .islx source text. Provide beforeSource or beforeFilePath.',
        },
        beforeFilePath: {
          type: 'string',
          description: 'Path to baseline .islx file.',
        },
        beforeDecisions: {
          type: 'object',
          description: 'Decisions for baseline spec.',
          additionalProperties: { type: 'string' },
        },
        afterSource: {
          type: 'string',
          description: 'Updated .islx source text. Provide afterSource, afterFilePath, or patch.',
        },
        afterFilePath: {
          type: 'string',
          description: 'Path to updated .islx file.',
        },
        afterDecisions: {
          type: 'object',
          description: 'Decisions for updated spec (defaults to beforeDecisions if omitted).',
          additionalProperties: { type: 'string' },
        },
        patch: {
          type: 'object',
          description: 'Optional semantic patch object applied via applySemanticPatch to baseline graph.',
        },
        includeLensMarkdown: {
          type: 'boolean',
          description: 'Include renderLensMarkdown output for the updated graph (default: true).',
          default: true,
        },
      },
    },
  },
  {
    name: 'islx_forge_discover',
    description:
      'Query ISLX Forge (createStandardForgeRegistry) to discover, inspect, and cryptographically verify proof-carrying .islxpkg capabilities by capSpec, domain, effect, keyword, or function name.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        capSpec: {
          type: 'string',
          description: 'Exact capability spec (e.g. "islx/codec@1.0.0") or unversioned capId (e.g. "islx/merkle-seal").',
        },
        domain: {
          type: 'string',
          description: 'Filter capabilities by domain name.',
        },
        effect: {
          type: 'string',
          description: 'Filter capabilities by declared effect.',
        },
        keyword: {
          type: 'string',
          description: 'Filter capabilities by keyword or symbol.',
        },
        fnName: {
          type: 'string',
          description: 'Filter capabilities by exported function name.',
        },
        verifyIntegrity: {
          type: 'boolean',
          description: 'Verify HMAC/SHA-256 envelope & evidence integrity (default: true).',
          default: true,
        },
      },
    },
  },
]);

async function handleAbsorbLegacy(args = {}) {
  const absorbMod = await tryImportOptionalModule('../absorb/index.mjs');
  if (!absorbMod) {
    return formatToolResult(
      {
        ok: false,
        code: 'ABSORB_MODULE_UNAVAILABLE',
        message: 'packages/absorb/index.mjs is not present yet in this workspace.',
      },
      true,
    );
  }

  const hasSource = typeof args.source === 'string' && args.source.trim().length > 0;
  const hasFilePath = typeof args.filePath === 'string' && args.filePath.trim().length > 0;
  if (!hasSource && !hasFilePath) {
    return formatToolResult(
      { ok: false, code: 'INVALID_ARGUMENTS', message: 'Provide either "source" or "filePath".' },
      true,
    );
  }

  const opts = {
    decisions: args.decisions === undefined ? null : args.decisions,
    lockRecommended: Boolean(args.lockRecommended),
    compileReplacement: args.compileReplacement !== false,
  };

  let res;
  if (!hasSource && hasFilePath && typeof absorbMod.absorbLegacyFile === 'function') {
    const absPath = resolveInputPath(args.filePath);
    res = await absorbMod.absorbLegacyFile(absPath, opts);
  } else {
    const loaded = loadSourceInput(
      { source: args.source, filePath: args.filePath, filename: args.filename },
      args.filename || 'legacy-input',
    );
    res = await absorbMod.absorbLegacySource({
      source: loaded.sourceText,
      filename: args.filename || loaded.resolvedFilename,
      language: args.language,
      ...opts,
    });
  }

  return formatToolResult(res, res?.ok === false && (!res.islxSource && !res.findings));
}

async function handleCompileDecisions(args = {}) {
  const { sourceText, resolvedFilename } = loadSourceInput(args, 'spec.islx');
  const decisions = args.decisions && typeof args.decisions === 'object' ? args.decisions : {};
  const approvals = args.approvals && typeof args.approvals === 'object' ? args.approvals : {};

  let registry = null;
  if (sourceText.includes('use capability')) {
    registry = await getStandardRegistry();
  }

  const compiled = compileIslxSpec(sourceText, {
    decisions,
    approvals,
    filename: resolvedFilename,
    capabilityRegistry: registry,
  });

  if (!compiled.ast || !compiled.canonicalGraph) {
    return formatToolResult(
      {
        ok: false,
        filename: resolvedFilename,
        errors: compiled.errors || [{ code: 'COMPILE_FAILED', message: 'Failed to parse .islx specification' }],
      },
      true,
    );
  }

  const decisionReport = compileDecisions(compiled.ast, decisions, approvals);
  const graph = compiled.canonicalGraph;

  const payload = {
    ok: compiled.ok,
    domain: graph.semantic?.domain ?? compiled.ast.domain,
    filename: resolvedFilename,
    graphHash: compiled.graphHash,
    contractsHash: graph.normative?.contractsHash ?? null,
    decisionsHash: graph.normative?.decisions?.decisionsHash ?? null,
    allDecisionsResolved: Boolean(decisionReport.allResolved),
    releaseGate: decisionReport.allResolved ? 'DECISIONS_LOCKED' : 'BLOCKED_UNRESOLVED_DECISIONS',
    hazards: decisionReport.hazards,
    unresolvedHazards: decisionReport.unresolvedHazards,
    resolvedDecisions: graph.normative?.decisions?.resolved ?? {},
    hasExecutableIr: Boolean(compiled.executableIr),
    executableIrHash: compiled.executableIrHash,
    summary: {
      entities: (graph.semantic?.entities || []).map((e) => e.name),
      behaviors: (graph.semantic?.behaviors || []).map((b) => b.name),
      effects: graph.semantic?.effects || [],
      contractsCount: (graph.normative?.contracts || []).length,
    },
    errors: compiled.errors,
    ...(args.includeGraph ? { canonicalGraph: graph } : {}),
  };

  const hasBlockingSyntaxOrOptionError = compiled.errors.some(
    (e) => e.code !== 'UNKNOWN_DECISION' && e.code !== 'INVALID_DECISION_OPTION',
  );
  return formatToolResult(payload, hasBlockingSyntaxOrOptionError);
}

async function handleChallengeSpec(args = {}) {
  const { sourceText, resolvedFilename } = loadSourceInput(args, 'spec.islx');
  const decisions =
    args.decisions && typeof args.decisions === 'object'
      ? args.decisions
      : inferDomainDefaults(sourceText);

  let registry = null;
  if (sourceText.includes('use capability')) {
    registry = await getStandardRegistry();
  }

  const compiled = compileIslxSpec(sourceText, {
    decisions,
    filename: resolvedFilename,
    capabilityRegistry: registry,
  });

  if (!compiled.canonicalGraph) {
    return formatToolResult(
      {
        ok: false,
        errors: compiled.errors || [{ code: 'COMPILE_FAILED', message: 'Unable to compile specification for Challenger' }],
      },
      true,
    );
  }

  const fuzzTrials = Number.isInteger(args.fuzzTrials) ? args.fuzzTrials : 64;
  const fuzzSeed = Number.isInteger(args.fuzzSeed) ? args.fuzzSeed : 1337;
  const ch = runChallenger(compiled.canonicalGraph, { fuzzTrials, fuzzSeed, implementationSource: compiled.ast?.implementationSource });

  return formatToolResult({
    ok: true,
    domain: compiled.canonicalGraph.semantic?.domain ?? null,
    graphHash: compiled.graphHash,
    passed: ch.passed,
    domainArchetype: ch.domainArchetype,
    tier: ch.tier,
    llmTokensUsed: ch.llmTokensUsed,
    mutationKillRate: ch.mutationKillRate,
    necessaryClauseCount: ch.necessaryClauseCount,
    compoundMutationEscapeCount: ch.compoundMutationEscapeCount,
    loopholesFound: ch.loopholesFound,
    proposals: ch.proposals,
    fuzzAudit: ch.fuzzAudit,
    satisfiability: ch.satisfiability,
    witnessResults: (ch.witnessResults || []).map((w) => ({
      id: w.id,
      behavior: w.behavior,
      killed: w.killed,
      acceptedByFullContract: w.acceptedByFullContract,
      applicableContractCount: w.applicableContractCount,
      failedClauses: w.failedClauses,
    })),
  });
}

async function handleProveSmt(args = {}) {
  const { sourceText, resolvedFilename } = loadSourceInput(args, 'spec.islx');
  const decisions =
    args.decisions && typeof args.decisions === 'object'
      ? args.decisions
      : inferDomainDefaults(sourceText);

  let registry = null;
  if (sourceText.includes('use capability')) {
    registry = await getStandardRegistry();
  }

  const compiled = compileIslxSpec(sourceText, {
    decisions,
    filename: resolvedFilename,
    capabilityRegistry: registry,
  });

  if (!compiled.canonicalGraph) {
    return formatToolResult(
      {
        ok: false,
        errors: compiled.errors || [{ code: 'COMPILE_FAILED', message: 'Unable to compile specification for SMT prover' }],
      },
      true,
    );
  }

  const timeoutMs = Number.isInteger(args.timeoutMs) ? args.timeoutMs : 5000;
  const proverMod = await tryImportOptionalModule('../prover-smt/index.mjs');

  if (proverMod && typeof proverMod.proveIslxGraphSmt === 'function') {
    const solvers =
      typeof proverMod.detectSmtSolvers === 'function' ? await proverMod.detectSmtSolvers() : null;
    const smtReport = await proverMod.proveIslxGraphSmt(compiled.canonicalGraph, { timeoutMs, implementationSource: compiled.ast?.implementationSource });
    let extra = {};
    if (args.includeRepairWitness || args.includeIntentCard) {
      const repairMod = await tryImportOptionalModule('../repair-loop/index.mjs');
      if (repairMod) {
        if (args.includeRepairWitness) {
          const diag = await repairMod.diagnoseIslxCandidate({
            islxSource: sourceText,
            decisions,
            requireDualSmt: true,
            requireTargets: [],
            smtTimeoutMs: timeoutMs,
          });
          extra.repairWitness = {
            stage: diag.stage,
            defectKind: diag.defectKind,
            kernelCounterexampleTraces: diag.kernelCounterexampleTraces || [],
            repairPrompt: diag.ok ? null : repairMod.formatCounterexampleRepairPrompt(diag),
          };
        }
        if (args.includeIntentCard) {
          extra.intentCard = await repairMod.renderConciseIntentCard(compiled.canonicalGraph, {
            smtReport,
          });
        }
      }
    }
    return formatToolResult({
      ok: Boolean(smtReport?.ok ?? true),
      domain: compiled.canonicalGraph.semantic?.domain ?? null,
      graphHash: compiled.graphHash,
      solvers,
      ...smtReport,
      ...extra,
    });
  }

  // Clean fallback while @smt-prover finishes
  const ch = runChallenger(compiled.canonicalGraph, { fuzzTrials: 64, fuzzSeed: 1337, implementationSource: compiled.ast?.implementationSource });
  const z3Exists = existsSync('/opt/homebrew/bin/z3');
  const cvc5Exists = existsSync(join(homedir(), '.local/bin/cvc5'));
  return formatToolResult({
    ok: true,
    fallback: true,
    proverSmtAvailable: false,
    tier: ch.passed ? 'BOUNDED_FALLBACK_CHALLENGER_ONLY' : 'FALSIFIED_BOUNDED_FALLBACK',
    domain: compiled.canonicalGraph.semantic?.domain ?? null,
    graphHash: compiled.graphHash,
    detectedSolversOnHost: {
      z3BinaryPresent: z3Exists,
      cvc5BinaryPresent: cvc5Exists,
    },
    message:
      'packages/prover-smt/index.mjs is not yet available in this workspace; ran bounded Tier-1 Challenger fallback rather than claiming unbounded SMT proof.',
    boundedChallenger: {
      passed: ch.passed,
      mutationKillRate: ch.mutationKillRate,
      loopholesFound: ch.loopholesFound,
      fuzzAudit: ch.fuzzAudit,
    },
  });
}

async function handleSimulateWorlds(args = {}) {
  const domain = args.domain;
  if (!['transfer', 'codec', 'vm', 'kv'].includes(domain)) {
    return formatToolResult(
      { ok: false, code: 'UNKNOWN_DOMAIN', message: `Unsupported domain "${domain}". Expected transfer, codec, vm, or kv.` },
      true,
    );
  }

  const seeds = Number.isInteger(args.seeds) ? args.seeds : 20;
  const seedStart = Number.isInteger(args.seedStart) ? args.seedStart : 1;
  const mode = args.mode === 'v2-patch' ? 'v2-patch' : 'v1';

  const defaultFiles = {
    transfer: join(EXAMPLES_DIR, 'transfer.islx'),
    codec: join(EXAMPLES_DIR, 'codec.islx'),
    vm: join(EXAMPLES_DIR, 'vm.islx'),
    kv: join(EXAMPLES_DIR, 'kv-reference.islx'),
  };
  const defaultDecisions = {
    transfer: DEFAULT_TRANSFER_DECISIONS,
    codec: DEFAULT_CODEC_DECISIONS,
    vm: DEFAULT_VM_DECISIONS,
    kv: DEFAULT_KV_DECISIONS,
  };

  const hasCustomSource = typeof args.source === 'string' && args.source.trim().length > 0;
  const sourceText = hasCustomSource ? args.source : readFileSync(defaultFiles[domain], 'utf8');
  const decisions =
    args.decisions && typeof args.decisions === 'object' ? args.decisions : defaultDecisions[domain];

  const compiled = compileIslxSpec(sourceText, {
    decisions,
    filename: `${domain}.islx`,
  });
  if (!compiled.canonicalGraph) {
    return formatToolResult(
      { ok: false, errors: compiled.errors || [{ code: 'COMPILE_FAILED', message: 'Spec failed to compile' }] },
      true,
    );
  }

  const execIr = compiled.canonicalGraph.semantic?.executableIr || compiled.executableIr;
  let suite;

  if (domain === 'transfer') {
    const realizations = {
      'stateful-js': createStatefulJsRealization,
      'eventsourced-js': createEventSourcedJsRealization,
    };
    if (execIr) {
      realizations.kernel = createKernelRealizationFactory(execIr);
    }
    suite = await runWorldSuite({
      seeds,
      seedStart,
      realizations,
      graph: compiled.canonicalGraph,
      replaySampleCount: Math.min(3, seeds),
    });
  } else if (domain === 'codec') {
    if (!execIr) {
      return formatToolResult(
        { ok: false, code: 'MISSING_IMPLEMENTATION', message: 'Codec world requires an implementation { ... } block.' },
        true,
      );
    }
    suite = await runCodecSuite({
      seeds,
      realizations: {
        kernel: createKernelRealizationFactory(execIr),
      },
      graph: compiled.canonicalGraph,
      replaySampleCount: Math.min(3, seeds),
    });
  } else if (domain === 'vm') {
    const realizations = {
      reference: { execute: executeIvm1Reference },
    };
    if (execIr) {
      realizations.kernel = createKernelRealizationFactory(execIr);
    }
    suite = await runVmSuite({
      programs: seeds,
      realizations,
      graph: compiled.canonicalGraph,
      replaySampleCount: Math.min(3, seeds),
    });
  } else {
    const realizations = {
      reference: createKvReferenceRealization({ supportV2Patch: mode === 'v2-patch' }),
    };
    if (execIr && (mode === 'v1' || hasCustomSource)) {
      realizations.kernel = createKernelRealizationFactory(execIr);
    }
    suite = await runKvSuite({
      seeds,
      seedStart,
      mode,
      realizations,
      graph: compiled.canonicalGraph,
      replaySampleCount: Math.min(3, seeds),
    });
  }

  return formatToolResult({
    ok: Boolean(suite.passedAll),
    domain,
    mode: domain === 'kv' ? mode : undefined,
    graphHash: compiled.graphHash,
    totalSeeds: suite.totalSeeds ?? suite.totalPrograms ?? seeds,
    passedAll: Boolean(suite.passedAll),
    observationalEquivalencePassed: suite.observationalEquivalencePassed ?? true,
    replayDeterminismPassed: suite.replayDeterminismPassed ?? true,
    perRealization: suite.perRealization,
    failures: (suite.failures || []).slice(0, 10),
    releaseStatus: suite.releaseStatus?.badge ?? null,
    elapsedMs: suite.elapsedMs,
  });
}

async function handleBuildTargets(args = {}) {
  const { sourceText, resolvedFilename } = loadSourceInput(args, 'spec.islx');
  const decisions =
    args.decisions && typeof args.decisions === 'object'
      ? args.decisions
      : inferDomainDefaults(sourceText);

  const linkCaps = args.linkForgeCapabilities !== false;
  const registry = linkCaps ? await getStandardRegistry() : null;

  const compiled = compileIslxSpec(sourceText, {
    decisions,
    filename: resolvedFilename,
    capabilityRegistry: registry,
  });

  if (!compiled.ok || !compiled.canonicalGraph) {
    return formatToolResult(
      {
        ok: false,
        errors: compiled.errors || [{ code: 'COMPILE_FAILED', message: 'Failed to compile .islx spec' }],
      },
      true,
    );
  }

  let programIr = compiled.canonicalGraph.semantic?.executableIr || compiled.executableIr;
  if (!programIr) {
    return formatToolResult(
      {
        ok: false,
        code: 'NO_EXECUTABLE_IMPLEMENTATION',
        message: 'Specification compiled normatively, but contains no executable implementation { ... } block for target codegen.',
      },
      true,
    );
  }

  if (registry && (programIr.imports || []).length > 0 && programIr.linked !== true) {
    const linked = linkCapabilities(programIr, registry, {
      declaredEffects: compiled.canonicalGraph.semantic?.effects || [],
    });
    if (!linked.ok) {
      return formatToolResult({ ok: false, errors: linked.errors }, true);
    }
    programIr = linked.programIr;
  }

  const requestedTargets =
    Array.isArray(args.targets) && args.targets.length > 0
      ? [...new Set(args.targets)]
      : ['rust', 'typescript', 'python'];

  const includeSource = args.includeSource !== false;
  const emitted = {};
  let allOk = true;

  for (const target of requestedTargets) {
    if (target === 'rust') {
      const res = emitRustSource(programIr, { capabilityRegistry: registry });
      if (!res.ok) {
        allOk = false;
        emitted.rust = { ok: false, errors: res.errors };
      } else {
        emitted.rust = {
          ok: true,
          bytes: Buffer.byteLength(res.rustSource, 'utf8'),
          lines: res.rustSource.split('\n').length,
          sha256: sha256(res.rustSource),
          ...(includeSource ? { source: res.rustSource } : {}),
        };
      }
    } else if (target === 'typescript') {
      try {
        const res = emitTypeScriptSource(programIr, { capabilityRegistry: registry });
        emitted.typescript = {
          ok: true,
          bytes: Buffer.byteLength(res.tsSource, 'utf8'),
          lines: res.tsSource.split('\n').length,
          sha256: sha256(res.tsSource),
          ...(includeSource ? { source: res.tsSource } : {}),
        };
      } catch (err) {
        allOk = false;
        emitted.typescript = { ok: false, errors: [err.message] };
      }
    } else if (target === 'python') {
      try {
        const res = emitPythonSource(programIr, { capabilityRegistry: registry });
        emitted.python = {
          ok: true,
          bytes: Buffer.byteLength(res.pySource, 'utf8'),
          lines: res.pySource.split('\n').length,
          sha256: sha256(res.pySource),
          ...(includeSource ? { source: res.pySource } : {}),
        };
      } catch (err) {
        allOk = false;
        emitted.python = { ok: false, errors: [err.message] };
      }
    } else if (target === 'wasm') {
      const wasmRes = await compileIrToWasm(programIr);
      if (!wasmRes.ok || !wasmRes.wasmBytes) {
        allOk = false;
        emitted.wasm = { ok: false, valid: Boolean(wasmRes.valid), errors: wasmRes.errors };
      } else {
        const buf = Buffer.from(wasmRes.wasmBytes);
        emitted.wasm = {
          ok: true,
          valid: wasmRes.valid,
          bytes: buf.length,
          hexHeader: buf.subarray(0, 8).toString('hex'),
          sha256: sha256(buf),
          compileMs: wasmRes.compileMs,
          exportedFunctions: Object.keys(wasmRes.exports || {}),
          ...(includeSource ? { wasmBase64: buf.toString('base64') } : {}),
        };
      }
    } else {
      allOk = false;
      emitted[target] = { ok: false, errors: [`Unknown target "${target}"`] };
    }
  }

  return formatToolResult(
    {
      ok: allOk,
      llmTokensUsed: 0,
      domain: compiled.canonicalGraph.semantic?.domain ?? null,
      graphHash: compiled.graphHash,
      executableIrHash: compiled.executableIrHash,
      targets: emitted,
    },
    !allOk,
  );
}

async function handleBehavioralDiff(args = {}) {
  const beforeInput = loadSourceInput(
    { source: args.beforeSource, filePath: args.beforeFilePath },
    'before.islx',
  );
  const beforeDecisions =
    args.beforeDecisions && typeof args.beforeDecisions === 'object'
      ? args.beforeDecisions
      : inferDomainDefaults(beforeInput.sourceText);

  let registry = null;
  if (
    beforeInput.sourceText.includes('use capability') ||
    (typeof args.afterSource === 'string' && args.afterSource.includes('use capability'))
  ) {
    registry = await getStandardRegistry();
  }

  const beforeCompiled = compileIslxSpec(beforeInput.sourceText, {
    decisions: beforeDecisions,
    filename: beforeInput.resolvedFilename,
    capabilityRegistry: registry,
  });

  if (!beforeCompiled.canonicalGraph) {
    return formatToolResult(
      { ok: false, errors: beforeCompiled.errors || [{ code: 'BEFORE_COMPILE_FAILED', message: 'Baseline spec failed to compile' }] },
      true,
    );
  }

  let afterGraph = null;
  let patchApplied = null;

  if (args.patch && typeof args.patch === 'object') {
    const patchRes = applySemanticPatch(beforeCompiled.canonicalGraph, args.patch);
    if (!patchRes.ok || !patchRes.nextGraph) {
      return formatToolResult(
        {
          ok: false,
          code: 'SEMANTIC_PATCH_REJECTED',
          errors: patchRes.errors,
          affectedBehaviors: patchRes.affectedBehaviors,
          invalidatedContracts: patchRes.invalidatedContracts,
        },
        true,
      );
    }
    afterGraph = patchRes.nextGraph;
    patchApplied = {
      affectedBehaviors: patchRes.affectedBehaviors,
      invalidatedContracts: patchRes.invalidatedContracts,
    };
  } else {
    const afterInput = loadSourceInput(
      { source: args.afterSource, filePath: args.afterFilePath },
      'after.islx',
    );
    const afterDecisions =
      args.afterDecisions && typeof args.afterDecisions === 'object'
        ? args.afterDecisions
        : args.beforeDecisions && typeof args.beforeDecisions === 'object'
          ? args.beforeDecisions
          : inferDomainDefaults(afterInput.sourceText);

    if (!registry && afterInput.sourceText.includes('use capability')) {
      registry = await getStandardRegistry();
    }

    const afterCompiled = compileIslxSpec(afterInput.sourceText, {
      decisions: afterDecisions,
      filename: afterInput.resolvedFilename,
      capabilityRegistry: registry,
    });

    if (!afterCompiled.canonicalGraph) {
      return formatToolResult(
        { ok: false, errors: afterCompiled.errors || [{ code: 'AFTER_COMPILE_FAILED', message: 'Updated spec failed to compile' }] },
        true,
      );
    }
    afterGraph = afterCompiled.canonicalGraph;
  }

  const diff = computeBehavioralDiff(beforeCompiled.canonicalGraph, afterGraph);
  const includeLensMarkdown = args.includeLensMarkdown !== false;
  const lensMarkdown = includeLensMarkdown ? renderLensMarkdown(afterGraph) : undefined;

  return formatToolResult({
    ok: true,
    beforeGraphHash: beforeCompiled.canonicalGraph.graphHash,
    afterGraphHash: afterGraph.graphHash,
    patchApplied,
    diff,
    ...(includeLensMarkdown ? { lensMarkdown } : {}),
  });
}

async function handleForgeDiscover(args = {}) {
  const registry = await getStandardRegistry();
  const verifyIntegrity = args.verifyIntegrity !== false;

  if (typeof args.capSpec === 'string' && args.capSpec.trim().length > 0) {
    const env = registry.resolve(args.capSpec.trim(), { verify: verifyIntegrity });
    if (!env) {
      return formatToolResult({
        ok: true,
        found: false,
        capSpec: args.capSpec.trim(),
        capability: null,
      });
    }
    const verification = verifyIntegrity ? verifyCapabilityEnvelope(env) : { ok: true, skipped: true };
    return formatToolResult({
      ok: true,
      found: true,
      capSpec: env.manifest.capSpec,
      capability: {
        capSpec: env.manifest.capSpec,
        capId: env.manifest.capId,
        version: env.manifest.version,
        domain: env.manifest.domain,
        description: env.manifest.description,
        keywords: env.manifest.keywords,
        declaredEffects: env.declaredEffects,
        exportedFunctions: env.exportedFunctions,
        contractHash: env.contractHash,
        graphHash: env.graphHash,
        irHash: env.irHash,
        envelopeSha256: env.envelopeSha256,
        evidenceSummary: env.evidenceSummary ?? null,
      },
      verification: {
        ok: verification.ok,
        code: verification.code ?? null,
        errors: verification.errors ?? [],
      },
    });
  }

  const hasFilter = Boolean(args.domain || args.effect || args.keyword || args.fnName);
  const items = hasFilter
    ? registry.discover({
        domain: args.domain || null,
        effect: args.effect || null,
        keyword: args.keyword || null,
        fnName: args.fnName || null,
      })
    : registry.list();

  const capabilities = items.map((item) => {
    const envelope = item.envelope || registry.resolve(item.capSpec, { verify: false });
    const verification = verifyIntegrity && envelope ? verifyCapabilityEnvelope(envelope) : { ok: true };
    return {
      capSpec: item.capSpec,
      capId: item.capId,
      version: item.version,
      domain: item.domain,
      description: item.description,
      keywords: item.keywords,
      declaredEffects: item.declaredEffects,
      exportedFunctions: item.exportedFunctions,
      contractHash: item.contractHash,
      graphHash: item.graphHash,
      irHash: item.irHash,
      envelopeSha256: item.envelopeSha256,
      verified: verification.ok,
    };
  });

  return formatToolResult({
    ok: true,
    totalCount: capabilities.length,
    capabilities,
  });
}

const TOOL_HANDLERS = Object.freeze({
  islx_absorb_legacy: handleAbsorbLegacy,
  islx_compile_decisions: handleCompileDecisions,
  islx_challenge_spec: handleChallengeSpec,
  islx_prove_smt: handleProveSmt,
  islx_simulate_worlds: handleSimulateWorlds,
  islx_build_targets: handleBuildTargets,
  islx_behavioral_diff: handleBehavioralDiff,
  islx_forge_discover: handleForgeDiscover,
});

export function hasMcpTool(name) {
  return Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, name);
}

export async function callMcpTool(name, args = {}) {
  const handler = TOOL_HANDLERS[name];
  if (!handler) {
    throw new Error(`Unknown MCP tool: ${name}`);
  }
  try {
    return await handler(args || {});
  } catch (err) {
    return formatToolResult(
      {
        ok: false,
        tool: name,
        error: err instanceof Error ? err.message : String(err),
      },
      true,
    );
  }
}
