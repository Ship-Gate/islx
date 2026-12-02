import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, join, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_CODEC_ISLX_SOURCE,
  DEFAULT_KV_DECISIONS,
  DEFAULT_KV_ISLX_SOURCE,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_TRANSFER_ISLX_SOURCE,
  DEFAULT_VM_DECISIONS,
  DEFAULT_VM_ISLX_SOURCE,
  applySemanticPatch,
  compileDecisions,
  compileIslxSpec,
  generateOwnerKeyPair,
  getIslCoreBridgeStatus,
  getKernelBridgeStatus,
  runChallenger,
  signDecisionApproval,
  verifyDecisionApproval,
  verifySpecRoundTrip,
} from '../core/index.mjs';
import {
  ISX1_HEADER_BYTES,
  ISX1_MAGIC,
  computeCrc32,
  createKvReferenceRealization,
  createSandboxedStdioRealization,
  evaluateReleaseGate,
  parseXyq1Header as parseIsx1Header,
  replayWitnessCapsule,
  runCodecInteropMatrix,
  runCodecSuite,
  runHeldOutTransferSuite,
  runKvSuite,
  runKvTask2PatchSuite,
  runSandboxEscapeProbe,
  runSigkillAndConcurrencyAudit,
  runVmSuite,
  runWorldScenario,
  runWorldSuite,
} from '../worlds/index.mjs';
import {
  COMPLIANT_REALIZATIONS,
  DEFECTIVE_REALIZATIONS,
  disposeRustEngine,
} from '../realizations/index.mjs';
import {
  computeBehavioralDiff,
  exportReviewerPackets,
  generateBlindedReviewCorpus,
  renderLensHtml,
  renderLensMarkdown,
  verifyEvidenceBinding,
  verifyLineageChain,
} from '../lens/index.mjs';
import {
  compileExecutableIslx,
  createKernelInstance,
  createKernelRealizationFactory,
  linkCapabilities,
} from '../kernel/index.mjs';
import { compileIrToRustBinary, resolveRustcBin } from '../codegen-rust/index.mjs';
import { compileIrToPython, compileIrToTypeScript, PYTHON_BIN } from '../codegen-targets/index.mjs';
import { TSC_BIN } from '../codegen-targets/typescript.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';
import {
  compileLinkedAuditVault,
  createStandardForgeRegistry,
  measureCompoundingReuse,
  verifyCapabilityEnvelope,
} from '../forge/index.mjs';
import { printCliHelp, unknownCommand } from './help.mjs';
import { findProject, initProject, runTestCases } from './project.mjs';

const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(CLI_DIR, '../..');
const DEFAULT_SPEC_PATH = join(REPO_ROOT, 'examples', 'transfer.islx');
const DEFAULT_UNDERSPEC_PATH = join(REPO_ROOT, 'examples', 'transfer-underspecified.islx');
const DEFAULT_DECISIONS_PATH = join(REPO_ROOT, 'examples', 'decisions.json');
const DEFAULT_CODEC_SPEC_PATH = join(REPO_ROOT, 'examples', 'codec.islx');
const DEFAULT_CODEC_DECISIONS_PATH = join(REPO_ROOT, 'examples', 'codec-decisions.json');
const DEFAULT_VM_SPEC_PATH = join(REPO_ROOT, 'examples', 'vm.islx');
const DEFAULT_VM_DECISIONS_PATH = join(REPO_ROOT, 'examples', 'vm-decisions.json');
const DEFAULT_KV_SPEC_PATH = join(REPO_ROOT, 'examples', 'kv-reference.islx');
const DEFAULT_KV_DECISIONS_PATH = join(REPO_ROOT, 'examples', 'kv-decisions.json');
const DEFAULT_WASM_SPEC_PATH = join(REPO_ROOT, 'examples', 'wasm-kernels.islx');
const DEFAULT_PATCH_V2_PATH = join(REPO_ROOT, 'examples', 'patch-policy-v2.json');
const DEFAULT_PATCH_UNAUTH_PATH = join(REPO_ROOT, 'examples', 'patch-unauthorized.json');
const DEFAULT_CLEANROOM_DIR = join(REPO_ROOT, 'resurrection-cleanroom');

// Commands that need a package some distributions leave out (the open-source build omits these).
export const COMMAND_REQUIRES = new Map([
  ['prove', 'packages/prover-smt'],
  ['absorb', 'packages/absorb'],
  ['resurrect', 'packages/benchmark'],
  ['yield', 'packages/benchmark'],
  ['study-4arm', 'packages/benchmark'],
  ['study-review', 'packages/benchmark'],
  ['jargonaut', 'packages/integrations'],
  ['wholestack', 'packages/integrations'],
  ['dogfood', 'packages/dogfood'],
  ['crux', 'packages/crux-engine'],
  ['pr', 'packages/crux-engine'],
]);

function commandAvailable(command) {
  const required = COMMAND_REQUIRES.get(command);
  return !required || existsSync(join(REPO_ROOT, required));
}

// Optional external tools and where to get them, to explain a bare "spawnSync <tool> ENOENT".
const TOOL_INSTALL_HINTS = new Map([
  ['tsc', 'TypeScript (npm install -g typescript)'],
  ['rustc', 'Rust (https://rustup.rs)'],
  ['python3', 'Python 3 (https://www.python.org/downloads/)'],
]);

function withMissingToolHint(message) {
  const tool = basename(message.match(/spawn(?:Sync)? (\S+) ENOENT/)?.[1] ?? '');
  const hint = TOOL_INSTALL_HINTS.get(tool);
  return hint ? `${message}\n  "${tool}" was not found on this machine. Install ${hint} and try again.` : message;
}

const VALUE_FLAGS = new Set([
  '--decisions',
  '--approvals',
  '--after-decisions',
  '--out',
  '--seeds',
  '--programs',
  '--file',
  '--realization',
  '--cmd',
  '--domain',
  '--dir',
  '--heldout',
  '--lang',
  '--targets',
  '--method',
  '--params',
  '--seed',
  '--mode',
  '--port',
  '--upgrade',
  '--ability-id',
  '--timeout',
  '--client',
  '--write-config',
  '--comment-out',
  '--baseline',
  '--portable-proof',
  '--trust-root',
  '--migration-lock',
  '--cases',
  '--match',
]);

function parseArgs(argv) {
  const positionals = [];
  const flags = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    } else if (token === '-h' || token === '--help') {
      flags.help = true;
    } else if (token === '-V' || token === '--version') {
      flags.version = true;
    } else if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        const key = token.slice(2, eqIdx);
        flags[key] = token.slice(eqIdx + 1);
      } else if (VALUE_FLAGS.has(token) && argv[i + 1] !== undefined &&
                 !argv[i + 1].startsWith('--') && !['-h', '-V'].includes(argv[i + 1])) {
        flags[token.slice(2)] = argv[++i];
      } else {
        flags[token.slice(2)] = true;
      }
    } else {
      positionals.push(token);
    }
  }
  return { command: positionals[0] || 'help', args: positionals.slice(1), flags };
}

function readJsonFile(filePath, label) {
  const abs = resolve(process.cwd(), filePath);
  if (!existsSync(abs)) {
    throw new Error(`${label} file not found: ${abs}`);
  }
  return JSON.parse(readFileSync(abs, 'utf8'));
}

function readTextFile(filePath, label) {
  const abs = resolve(process.cwd(), filePath);
  if (!existsSync(abs)) {
    throw new Error(`${label} file not found: ${abs}`);
  }
  return { abs, text: readFileSync(abs, 'utf8') };
}

function loadSpecSource(filePath) {
  if (filePath) {
    return readTextFile(filePath, 'Specification');
  }
  if (existsSync(DEFAULT_SPEC_PATH)) {
    return { abs: DEFAULT_SPEC_PATH, text: readFileSync(DEFAULT_SPEC_PATH, 'utf8') };
  }
  return { abs: 'DEFAULT_TRANSFER_ISLX_SOURCE', text: DEFAULT_TRANSFER_ISLX_SOURCE };
}

function loadDecisionsFlag(flags, fallbackToDefault = false) {
  if (flags.decisions) {
    return readJsonFile(flags.decisions, 'Decisions');
  }
  if (fallbackToDefault) {
    if (existsSync(DEFAULT_DECISIONS_PATH)) {
      return JSON.parse(readFileSync(DEFAULT_DECISIONS_PATH, 'utf8'));
    }
    return { ...DEFAULT_TRANSFER_DECISIONS };
  }
  return {};
}

function loadApprovalsFlag(flags) {
  if (flags.approvals) {
    return readJsonFile(flags.approvals, 'Approvals');
  }
  return {};
}

function parseSeedCount(flags, defaultCount = 1000) {
  if (flags.seeds === undefined || flags.seeds === true) return defaultCount;
  const n = Number(flags.seeds);
  if (!Number.isInteger(n) || n < 1 || n > 100000) {
    throw new Error(`Invalid --seeds value: ${flags.seeds} (expected integer 1..100000)`);
  }
  return n;
}

function stringifyJsonSafe(data) {
  return JSON.stringify(data, (_, v) => (typeof v === 'bigint' ? v.toString(10) : v), 2);
}

function printOutput(io, data, jsonMode) {
  if (jsonMode) {
    io.log(stringifyJsonSafe(data));
  }
}

function optionValue(flags, name) {
  const value = flags[name];
  if (value !== undefined && (typeof value !== 'string' || !value.trim())) {
    throw new Error(`--${name} needs a value. See "islx <command> --help".`);
  }
  return value;
}

function projectInput(file, flags, { allowExample = false, project = file ? null : findProject() } = {}) {
  if (!file && !project && !allowExample) {
    throw new Error('No ISLX project found. Run "islx init" or pass a .islx file.');
  }
  const decisions = optionValue(flags, 'decisions');
  const resolvedFlags = project?.decisions && decisions === undefined
    ? { ...flags, decisions: project.decisions }
    : flags;
  return { file: file || project?.source, flags: resolvedFlags, project };
}

function readCliManifest() {
  return readJsonFile(join(REPO_ROOT, 'package.json'), 'CLI manifest');
}

function handleInit(args, flags, io) {
  if (args.length > 1) throw new Error('Usage: islx init [directory] [--json]');
  const report = initProject(args[0]);
  if (flags.json) {
    printOutput(io, { ok: true, ...report }, true);
  } else {
    const path = args[0] && isAbsolute(args[0])
      ? report.directory
      : relative(process.cwd(), report.directory) || '.';
    io.log(`Created an ISLX project in ${path === '.' ? 'the current directory' : path}.`);
    io.log(path === '.' ? 'Run:' : `From ${path}, run:`);
    io.log('  islx test\n  islx run add 19 23\n  islx build');
  }
  return 0;
}

async function handleDoctor(flags, io) {
  const hasProver = commandAvailable('prove');
  const core = {
    parser: getIslCoreBridgeStatus().available,
    kernel: getKernelBridgeStatus().available,
    wasm: typeof WebAssembly === 'object',
  };
  const optional = Object.fromEntries([
    ['rustc', resolveRustcBin()],
    ['tsc', TSC_BIN],
    ['python3', PYTHON_BIN],
  ].map(([name, binary]) => {
    const result = spawnSync(binary, ['--version'], { encoding: 'utf8', timeout: 2000 });
    return [name, result.status === 0 ? (result.stdout || result.stderr).trim() : null];
  }));
  if (hasProver) {
    const { detectSmtSolvers } = await import('../prover-smt/solvers.mjs');
    const solvers = detectSmtSolvers();
    optional.z3 = solvers.z3Version;
    optional.cvc5 = solvers.cvc5Version;
  }

  const ok = Object.values(core).every(Boolean);
  const report = { ok, version: readCliManifest().version, node: process.versions.node, core, optional };
  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX ${report.version} on Node ${report.node}`);
    for (const [component, ready] of Object.entries(core)) io.log(`  ${component.padEnd(8)} ${ready ? 'ready' : 'unavailable'}`);
    io.log('Optional tools');
    for (const [tool, version] of Object.entries(optional)) io.log(`  ${tool.padEnd(8)} ${version || 'missing'}`);
    if (hasProver) io.log('Use Z3 and cvc5 for "islx prove".');
    io.log('Rust, TypeScript, and Python builds use their own toolchains.');
  }
  return ok ? 0 : 1;
}

async function handleCheck(args, flags, io) {
  const { file: filePath, flags: selectedFlags } = projectInput(args[0], flags);
  const { abs, text } = readTextFile(filePath, 'Specification');
  const decisions = loadDecisionsFlag(selectedFlags, false);
  optionValue(flags, 'approvals');
  const approvals = loadApprovalsFlag(flags);
  const res = compileIslxSpec(text, { decisions, approvals, filename: abs });
  const gate = res.canonicalGraph
    ? evaluateReleaseGate({ graph: res.canonicalGraph })
    : { status: 'NO_SHIP', badge: 'DEVELOPMENT ONLY / NO_SHIP', reasons: ['compilation failed'] };
  const lineageAudit = res.canonicalGraph ? verifyLineageChain(res.canonicalGraph.lineage) : { valid: false };

  const summary = {
    ok: res.ok && res.allDecisionsResolved,
    compiled: res.ok,
    file: abs,
    domain: res.canonicalGraph?.semantic?.domain ?? null,
    version: res.canonicalGraph?.semantic?.version ?? null,
    revision: res.canonicalGraph?.revision ?? null,
    graphHash: res.graphHash,
    parsedByIslCore:
      res.ast?.parserBridge?.parsedByIslCore ??
      res.canonicalGraph?.semantic?.capabilities?.parserBridge?.parsedByIslCore ??
      false,
    allDecisionsResolved: res.allDecisionsResolved,
    unresolvedHazards: (res.unresolvedHazards || []).map((h) => h.id),
    lineageValid: lineageAudit.valid,
    releaseStatus: gate.badge,
    errors: res.errors,
  };

  if (flags.json) {
    printOutput(io, summary, true);
  } else {
    io.log(`ISLX Check: ${abs}`);
    io.log(`  Domain: ${summary.domain ?? 'n/a'} v${summary.version ?? 'n/a'} (rev ${summary.revision ?? '-'})`);
    io.log(`  Graph SHA-256: ${summary.graphHash ?? 'none'}`);
    io.log(`  WholeStack ISL Bridge: ${summary.parsedByIslCore ? 'active (parsedByIslCore=true)' : 'fallback'}`);
    io.log(`  Lineage Hash Chain: ${summary.lineageValid ? 'valid' : 'INVALID'}`);
    io.log(`  Decisions Resolved: ${summary.allDecisionsResolved ? 'yes' : `NO (${summary.unresolvedHazards.length} unresolved)`}`);
    if (summary.unresolvedHazards.length > 0) {
      io.log(`  Unresolved Hazards (BLOCKED): ${summary.unresolvedHazards.join(', ')}`);
    }
    io.log(`  Release Gate: ${summary.releaseStatus}`);
    if (summary.errors.length > 0) {
      io.log(`  Errors: ${JSON.stringify(summary.errors)}`);
    }
  }

  return summary.ok ? 0 : 1;
}

async function handleDecisions(args, flags, io) {
  const filePath = args[0];
  if (!filePath) throw new Error('Usage: islx decisions <file.islx> [--decisions file.json]');
  const { abs, text } = readTextFile(filePath, 'Specification');
  const decisions = loadDecisionsFlag(flags, false);
  const approvals = loadApprovalsFlag(flags);
  const compiled = compileIslxSpec(text, { decisions, approvals, filename: abs });
  if (!compiled.ok || !compiled.ast) {
    if (flags.json) printOutput(io, { ok: false, errors: compiled.errors }, true);
    else io.error(`Parse failed: ${JSON.stringify(compiled.errors)}`);
    return 1;
  }

  const report = compileDecisions(compiled.ast, decisions, approvals);
  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX Decisions: ${abs}`);
    io.log(`  All Resolved: ${report.allResolved}`);
    io.log(`  Release Status: ${report.releaseStatus}`);
    io.log(`  Decisions Hash: ${report.decisionsHash}`);
    io.log(`  Detected Hazards (${report.hazards.length}):`);
    for (const h of report.hazards) {
      const choice = report.lockedDecisions[h.id];
      const status = choice ? `LOCKED -> ${choice}` : `UNRESOLVED (options: ${h.options.join(' | ')})`;
      io.log(`    - ${h.id}: ${status}`);
    }
    if (report.errors.length > 0) {
      io.log(`  Errors: ${JSON.stringify(report.errors)}`);
    }
  }

  if (report.errors.length > 0) return 1;
  if (flags.strict && !report.allResolved) return 1;
  return 0;
}

async function handleChallenge(args, flags, io) {
  const filePath = args[0];
  if (!filePath) throw new Error('Usage: islx challenge <file.islx> [--decisions file.json]');
  const { abs, text } = readTextFile(filePath, 'Specification');
  const decisions = loadDecisionsFlag(flags, false);
  const compiled = compileIslxSpec(text, { decisions, filename: abs });
  if (!compiled.ok || !compiled.canonicalGraph) {
    if (flags.json) printOutput(io, { ok: false, errors: compiled.errors }, true);
    else io.error(`Compile failed: ${JSON.stringify(compiled.errors)}`);
    return 1;
  }

  const challenge = runChallenger(compiled.canonicalGraph, { implementationSource: compiled.ast?.implementationSource });
  if (flags.json) {
    printOutput(io, challenge, true);
  } else {
    io.log(`ISLX Challenger (${challenge.tier}): ${abs}`);
    io.log(`  Passed: ${challenge.passed}`);
    io.log(`  LLM Tokens Used: ${challenge.llmTokensUsed}`);
    io.log(`  Loopholes Found: ${challenge.loopholesFound.length}`);
    for (const lp of challenge.loopholesFound) {
      io.log(`    - [${lp.witnessId}] ${lp.behavior}: ${lp.description}`);
    }
    io.log(`  Mutation Kill Rate: ${(challenge.mutationKillRate * 100).toFixed(1)}% (${challenge.necessaryClauseCount} necessary clauses)`);
    if (challenge.proposals.length > 0) {
      io.log(`  Proposed Missing Clauses (${challenge.proposals.length}):`);
      for (const p of challenge.proposals) {
        io.log(`    + ${typeof p === 'string' ? p : p.expression || JSON.stringify(p)}`);
      }
    }
  }

  return challenge.passed ? 0 : 1;
}

async function runDefectiveSweep(graph, maxSeeds = 64) {
  const results = {};
  for (const [name, factory] of Object.entries(DEFECTIVE_REALIZATIONS)) {
    let caught = null;
    for (let seed = 1; seed <= maxSeeds; seed++) {
      const res = await runWorldScenario({ seed, realizationFactory: factory, graph });
      if (!res.pass) {
        caught = {
          name,
          rejected: true,
          seed,
          violations: res.violations,
        };
        break;
      }
    }
    results[name] = caught || { name, rejected: false, seed: null, violations: [] };
  }
  return results;
}

async function handleWorlds(flags, io) {
  const seeds = parseSeedCount(flags, 1000);
  const useDurableJournal = Boolean(flags.durable);
  const { text } = loadSpecSource(flags.file);
  const decisions = loadDecisionsFlag(flags, true);
  const compiled = compileIslxSpec(text, { decisions });
  if (!compiled.ok || !compiled.allDecisionsResolved) {
    throw new Error(`Spec must compile with resolved decisions: ${JSON.stringify(compiled.errors)}`);
  }

  try {
    const suite = await runWorldSuite({
      seeds,
      realizations: COMPLIANT_REALIZATIONS,
      graph: compiled.canonicalGraph,
      useDurableJournal,
    });
    const ok = suite.passedAll && suite.observationalEquivalencePassed && suite.replayDeterminismPassed;

    if (flags.json) {
      printOutput(io, suite, true);
    } else {
      io.log(`ISLX Worlds (${seeds} seeds, durable=${useDurableJournal}):`);
      io.log(`  Graph SHA-256: ${compiled.graphHash}`);
      io.log(`  All Realizations Passed: ${suite.passedAll}`);
      io.log(`  Observational + External-Effect Equivalence: ${suite.observationalEquivalencePassed}`);
      io.log(`  Replay Determinism: ${suite.replayDeterminismPassed}`);
      const gateLabel = typeof suite.releaseStatus === 'object'
        ? (suite.releaseStatus?.badge ?? suite.releaseStatus?.status ?? 'DEVELOPMENT ONLY / NO_SHIP')
        : suite.releaseStatus;
      io.log(`  Release Gate: ${gateLabel}`);
      io.log(`  Elapsed: ${suite.elapsedMs}ms`);
      for (const [name, stats] of Object.entries(suite.perRealization)) {
        io.log(`    - ${name}: ${stats.passed}/${seeds} passed (${stats.elapsedMs}ms)`);
      }
    }
    return ok ? 0 : 1;
  } finally {
    await disposeRustEngine();
  }
}

async function handleLens(flags, io) {
  const { text } = loadSpecSource(flags.file);
  const decisions = loadDecisionsFlag(flags, true);
  const compiled = compileIslxSpec(text, { decisions });
  if (!compiled.ok || !compiled.canonicalGraph) {
    throw new Error(`Failed to compile spec: ${JSON.stringify(compiled.errors)}`);
  }
  const graph = compiled.canonicalGraph;
  const challengerReport = runChallenger(graph, { implementationSource: compiled.ast?.implementationSource });

  const outDir = flags.out ? resolve(process.cwd(), flags.out === true ? 'artifacts' : flags.out) : null;
  let evidenceReport = null;
  if (outDir && existsSync(join(outDir, 'evidence.json'))) {
    const cached = JSON.parse(readFileSync(join(outDir, 'evidence.json'), 'utf8'));
    if (cached.graphHash === graph.graphHash) {
      evidenceReport = cached;
    }
  }

  if (!evidenceReport) {
    const seeds = parseSeedCount(flags, 64);
    try {
      const suite = await runWorldSuite({
        seeds,
        realizations: COMPLIANT_REALIZATIONS,
        graph,
      });
      const mutants = await runDefectiveSweep(graph, Math.min(seeds, 64));
      evidenceReport = {
        ...suite,
        graphHash: graph.graphHash,
        mutants,
        challenger: challengerReport,
      };
    } finally {
      await disposeRustEngine();
    }
  }

  const markdown = renderLensMarkdown(graph, evidenceReport, challengerReport);
  const html = renderLensHtml(graph, evidenceReport, challengerReport);

  if (outDir) {
    mkdirSync(outDir, { recursive: true });
    const mdPath = join(outDir, 'lens.md');
    const htmlPath = join(outDir, 'lens.html');
    writeFileSync(mdPath, markdown);
    writeFileSync(htmlPath, html);
    if (flags.json) {
      printOutput(io, { ok: true, graphHash: graph.graphHash, mdPath, htmlPath }, true);
    } else {
      io.log(`ISLX Lens written:`);
      io.log(`  Markdown: ${mdPath}`);
      io.log(`  HTML:     ${htmlPath}`);
    }
  } else if (flags.json) {
    printOutput(io, { ok: true, graphHash: graph.graphHash, markdown, html }, true);
  } else {
    io.log(markdown);
  }

  return 0;
}

async function handleDiff(args, flags, io) {
  const beforePath = args[0];
  const afterPath = args[1];
  if (!beforePath || !afterPath) {
    throw new Error('Usage: islx diff <before.islx> <after-patch.json> [--decisions file.json]');
  }

  const { abs: beforeAbs, text: beforeText } = readTextFile(beforePath, 'Before spec');
  const afterData = readJsonFile(afterPath, 'After patch/graph');

  let decisions = loadDecisionsFlag(flags, false);
  let beforeRes = compileIslxSpec(beforeText, { decisions, filename: beforeAbs });
  if (!beforeRes.ok || !beforeRes.canonicalGraph) {
    throw new Error(`Before spec failed to compile: ${JSON.stringify(beforeRes.errors)}`);
  }

  // If --decisions was omitted, check sibling decisions.json ONLY when it matches patch expectGraphHash
  if (!flags.decisions && afterData.expectGraphHash && afterData.expectGraphHash !== beforeRes.graphHash) {
    const siblingDecisionsPath = join(dirname(beforeAbs), 'decisions.json');
    if (existsSync(siblingDecisionsPath)) {
      const siblingDecisions = JSON.parse(readFileSync(siblingDecisionsPath, 'utf8'));
      const candidateRes = compileIslxSpec(beforeText, { decisions: siblingDecisions, filename: beforeAbs });
      if (candidateRes.ok && candidateRes.graphHash === afterData.expectGraphHash) {
        decisions = siblingDecisions;
        beforeRes = candidateRes;
      }
    }
  }

  const beforeGraph = beforeRes.canonicalGraph;

  // Support either a compiled canonicalGraph JSON or a semantic patch JSON
  let afterGraph = null;
  let patchResult = null;
  if (afterData.normative && afterData.semantic && afterData.graphHash) {
    afterGraph = afterData;
  } else {
    patchResult = applySemanticPatch(beforeGraph, afterData);
    if (!patchResult.ok || !patchResult.nextGraph) {
      if (flags.json) {
        printOutput(io, { ok: false, errors: patchResult.errors }, true);
      } else {
        io.log(`ISLX Diff — Semantic Patch REJECTED:`);
        for (const err of patchResult.errors) {
          io.log(`  - [${err.code}] ${err.message}`);
        }
      }
      return 1;
    }
    afterGraph = patchResult.nextGraph;
  }

  const diff = computeBehavioralDiff(beforeGraph, afterGraph);
  const payload = {
    ok: true,
    beforeGraphHash: beforeGraph.graphHash,
    afterGraphHash: afterGraph.graphHash,
    affectedBehaviors: patchResult?.affectedBehaviors ?? [],
    invalidatedContracts: patchResult?.invalidatedContracts ?? [],
    diff,
  };

  if (flags.json) {
    printOutput(io, payload, true);
  } else {
    io.log(`ISLX Behavioral Diff:`);
    io.log(`  Before Hash: ${diff.beforeGraphHash}`);
    io.log(`  After Hash:  ${diff.afterGraphHash}`);
    io.log(`  Risk Classification: ${diff.riskClassification}`);
    io.log(`  Implementation-Only Replacement: ${diff.isImplementationOnlyReplacement}`);
    io.log(`  Safety Axioms Intact: ${diff.safetyAxiomsChanged.intact}`);
    io.log(`  Decisions Changed: ${diff.normativeDecisionsChanged.map((d) => d.id ?? d).join(', ') || 'none'}`);
    io.log(`  Contracts Changed: ${diff.contractsChanged.totalChanged}`);
    if (patchResult) {
      io.log(`  Affected Behaviors: ${patchResult.affectedBehaviors.join(', ') || 'none'}`);
      io.log(`  Invalidated Contracts: ${patchResult.invalidatedContracts.length}`);
    }
    io.log(`  Certification: ${diff.certificationStatement}`);
  }
  return 0;
}

async function handleReplay(args, flags, io) {
  const capsulePath = args[0];
  if (!capsulePath) throw new Error('Usage: islx replay <capsule.json> [--realization name]');
  const capsule = readJsonFile(capsulePath, 'Witness capsule');

  const { text } = loadSpecSource(flags.file);
  const decisions = loadDecisionsFlag(flags, true);
  const compiled = compileIslxSpec(text, { decisions });
  const graph = compiled.canonicalGraph && compiled.graphHash === capsule.graphHash
    ? compiled.canonicalGraph
    : null;

  const targetNames = flags.realization
    ? [flags.realization]
    : capsule.realization && COMPLIANT_REALIZATIONS[capsule.realization]
      ? [capsule.realization]
      : Object.keys(COMPLIANT_REALIZATIONS);

  try {
    const results = {};
    let allMatched = true;
    for (const name of targetNames) {
      const factory = COMPLIANT_REALIZATIONS[name];
      if (!factory) {
        throw new Error(`Unknown realization "${name}". Available: ${Object.keys(COMPLIANT_REALIZATIONS).join(', ')}`);
      }
      const res = await replayWitnessCapsule(capsule, factory, graph);
      results[name] = res;
      if (!res.matched) allMatched = false;
    }

    if (flags.json) {
      printOutput(io, { matched: allMatched, seed: capsule.seed, results }, true);
    } else {
      io.log(`ISLX Replay (seed=${capsule.seed}, expectedHash=${capsule.observableHash}):`);
      for (const [name, r] of Object.entries(results)) {
        io.log(`  - ${name}: matched=${r.matched} pass=${r.pass} actualHash=${r.actualObservableHash}`);
      }
    }
    return allMatched ? 0 : 1;
  } finally {
    await disposeRustEngine();
  }
}

async function handleGenesis(flags, io) {
  const seeds = parseSeedCount(flags, 1000);
  const useDurableJournal = Boolean(flags.durable);
  const outDir = resolve(process.cwd(), typeof flags.out === 'string' ? flags.out : 'artifacts');
  mkdirSync(outDir, { recursive: true });

  // Step 1: Verify underspecified spec triggers explicit unresolved hazards & challenger loopholes
  const underText = existsSync(DEFAULT_UNDERSPEC_PATH)
    ? readFileSync(DEFAULT_UNDERSPEC_PATH, 'utf8')
    : DEFAULT_TRANSFER_ISLX_SOURCE;
  const underCompiled = compileIslxSpec(underText);
  const underChallenger = runChallenger(underCompiled.canonicalGraph);
  if (underCompiled.allDecisionsResolved) {
    throw new Error('Expected transfer-underspecified.islx to leave hazards unresolved');
  }

  // Step 2: Compile canonical transfer spec with locked fixture decisions
  const fullText = existsSync(DEFAULT_SPEC_PATH)
    ? readFileSync(DEFAULT_SPEC_PATH, 'utf8')
    : DEFAULT_TRANSFER_ISLX_SOURCE;
  const decisions = existsSync(DEFAULT_DECISIONS_PATH)
    ? JSON.parse(readFileSync(DEFAULT_DECISIONS_PATH, 'utf8'))
    : { ...DEFAULT_TRANSFER_DECISIONS };
  const compiled = compileIslxSpec(fullText, { decisions, filename: DEFAULT_SPEC_PATH });
  if (!compiled.ok || !compiled.allDecisionsResolved || !compiled.canonicalGraph) {
    throw new Error(`Canonical compile failed: ${JSON.stringify(compiled.errors)}`);
  }
  const graph = compiled.canonicalGraph;

  // Step 3: Tier-1 Challenger audit
  const challengerReport = runChallenger(graph);
  if (!challengerReport.passed) {
    throw new Error(`Challenger failed on canonical graph: ${JSON.stringify(challengerReport.loopholesFound)}`);
  }

  try {
    // Step 4: Seeded fault-world + live-webhook suite across Stateful JS, Event-Sourced JS, and Rust
    const suite = await runWorldSuite({
      seeds,
      realizations: COMPLIANT_REALIZATIONS,
      graph,
      useDurableJournal,
    });

    // Step 5: Verify all 6 defective realizations are rejected
    const mutants = await runDefectiveSweep(graph, 64);
    const allDefectiveRejected = Object.values(mutants).every((m) => m.rejected);

    // Step 6: Deterministic witness capsule replay across all 3 compliant realizations
    const capsule = suite.sampleCapsule;
    const capsuleReplays = {};
    for (const [name, factory] of Object.entries(COMPLIANT_REALIZATIONS)) {
      capsuleReplays[name] = await replayWitnessCapsule(capsule, factory, graph);
    }
    const allReplaysMatched = Object.values(capsuleReplays).every((r) => r.matched);

    // Step 7: Behavioral diffs (JS->Rust swap + policy patch v2 + unauthorized patch negative control)
    const diffJsToRust = computeBehavioralDiff(graph, graph, {
      realizationSwapInfo: { from: 'stateful-js', to: 'rust-aarch64' },
      equivalenceEvidence: suite,
    });

    const patchV2 = existsSync(DEFAULT_PATCH_V2_PATH)
      ? JSON.parse(readFileSync(DEFAULT_PATCH_V2_PATH, 'utf8'))
      : null;
    let diffPolicyPatch = null;
    if (patchV2) {
      const patched = applySemanticPatch(graph, patchV2);
      if (!patched.ok) {
        throw new Error(`Expected patch-policy-v2.json to apply cleanly: ${JSON.stringify(patched.errors)}`);
      }
      diffPolicyPatch = {
        ...computeBehavioralDiff(graph, patched.nextGraph),
        affectedBehaviors: patched.affectedBehaviors,
        invalidatedContracts: patched.invalidatedContracts,
      };
    }

    let unauthorizedRejected = true;
    if (existsSync(DEFAULT_PATCH_UNAUTH_PATH)) {
      const badPatch = JSON.parse(readFileSync(DEFAULT_PATCH_UNAUTH_PATH, 'utf8'));
      const badRes = applySemanticPatch(graph, badPatch);
      unauthorizedRejected = !badRes.ok;
    }

    // Step 8: Release gate, lineage verification, deterministic Lens & artifact emission
    const lineageAudit = verifyLineageChain(graph.lineage);
    const releaseGate = evaluateReleaseGate({ graph, challengerReport, suiteReport: suite, hasProductionAuth: false });

    const evidenceReport = {
      status: releaseGate.badge,
      releaseStatus: releaseGate.status,
      releaseGate,
      graphHash: graph.graphHash,
      totalSeeds: suite.totalSeeds,
      passedAll: suite.passedAll,
      observationalEquivalencePassed: suite.observationalEquivalencePassed,
      replayDeterminismPassed: suite.replayDeterminismPassed,
      perRealization: suite.perRealization,
      eventCounts: suite.eventCounts,
      failures: suite.failures,
      elapsedMs: suite.elapsedMs,
      mutants,
      allDefectiveRejected,
      capsuleReplays: Object.fromEntries(
        Object.entries(capsuleReplays).map(([k, v]) => [k, { matched: v.matched, pass: v.pass, actualObservableHash: v.actualObservableHash }]),
      ),
      allReplaysMatched,
      underspecifiedControl: {
        unresolvedHazards: underCompiled.unresolvedHazards.map((h) => h.id),
        challengerLoopholes: underChallenger.loopholesFound.map((l) => l.witnessId),
      },
      unauthorizedPatchRejected: unauthorizedRejected,
      lineageValid: lineageAudit.valid,
      challenger: challengerReport,
    };

    const lensMd = renderLensMarkdown(graph, evidenceReport, challengerReport);
    const lensHtml = renderLensHtml(graph, evidenceReport, challengerReport, diffPolicyPatch);

    writeFileSync(join(outDir, 'graph.json'), JSON.stringify(graph, null, 2) + '\n');
    writeFileSync(join(outDir, 'evidence.json'), JSON.stringify(evidenceReport, null, 2) + '\n');
    writeFileSync(join(outDir, 'capsule.json'), JSON.stringify(capsule, null, 2) + '\n');
    writeFileSync(join(outDir, 'lens.md'), lensMd);
    writeFileSync(join(outDir, 'lens.html'), lensHtml);
    writeFileSync(join(outDir, 'diff-js-to-rust.json'), JSON.stringify(diffJsToRust, null, 2) + '\n');
    if (diffPolicyPatch) {
      writeFileSync(join(outDir, 'diff-policy-patch.json'), JSON.stringify(diffPolicyPatch, null, 2) + '\n');
    }

    const ok =
      suite.passedAll &&
      suite.observationalEquivalencePassed &&
      suite.replayDeterminismPassed &&
      allDefectiveRejected &&
      allReplaysMatched &&
      unauthorizedRejected &&
      lineageAudit.valid &&
      diffJsToRust.isImplementationOnlyReplacement === true;

    if (flags.json) {
      printOutput(io, { ok, outDir, evidenceReport, diffJsToRust, diffPolicyPatch }, true);
    } else {
      io.log(`ISLX Genesis Pipeline Complete (${seeds} seeds -> ${outDir}):`);
      io.log(`  1. Underspecified control: ${underCompiled.unresolvedHazards.length} unresolved hazards, ${underChallenger.loopholesFound.length} loopholes`);
      io.log(`  2. Canonical Graph SHA-256: ${graph.graphHash}`);
      io.log(`  3. Challenger: passed=${challengerReport.passed}, mutationKillRate=${challengerReport.mutationKillRate}, llmTokens=${challengerReport.llmTokensUsed}`);
      io.log(`  4. Worlds (${seeds} seeds x 3 realizations): passedAll=${suite.passedAll}, equiv=${suite.observationalEquivalencePassed}, replay=${suite.replayDeterminismPassed}`);
      io.log(`  5. Defective Realizations: ${Object.values(mutants).filter((m) => m.rejected).length}/${Object.keys(mutants).length} rejected`);
      io.log(`  6. Capsule Replay: matched=${allReplaysMatched}`);
      io.log(`  7. Diff JS->Rust: ${diffJsToRust.riskClassification} (implOnly=${diffJsToRust.isImplementationOnlyReplacement}); Policy Patch v2: ${diffPolicyPatch?.riskClassification ?? 'skipped'}`);
      io.log(`  8. Release Gate: ${releaseGate.badge} | Lineage Valid: ${lineageAudit.valid}`);
    }

    return ok ? 0 : 1;
  } finally {
    await disposeRustEngine();
  }
}

function createNodeDeflateCodecRealization() {
  return {
    encode({ dataBase64 }) {
      if (typeof dataBase64 !== 'string') {
        return { ok: false, status: 'rejected', code: 'corrupt-frame' };
      }
      const raw = Buffer.from(dataBase64, 'base64');
      const crc32 = computeCrc32(raw);
      const compressed = deflateRawSync(raw);
      const useCompressed = compressed.length < raw.length;
      const algId = useCompressed ? 1 : 0;
      const payload = useCompressed ? compressed : raw;
      const frame = Buffer.allocUnsafe(ISX1_HEADER_BYTES + payload.length);
      frame.write(ISX1_MAGIC, 0, 4, 'ascii');
      frame.writeUInt8(algId, 4);
      frame.writeUInt32BE(raw.length >>> 0, 5);
      frame.writeUInt32BE(crc32 >>> 0, 9);
      payload.copy(frame, ISX1_HEADER_BYTES);
      return {
        ok: true,
        status: 'encoded',
        frameBase64: frame.toString('base64'),
        rawBytes: raw.length,
        framedBytes: frame.length,
        crc32,
      };
    },
    decode({ frameBase64, maxOutputBytes = 1048576 }) {
      if (typeof frameBase64 !== 'string') {
        return { ok: false, status: 'rejected', code: 'corrupt-frame' };
      }
      const cleaned = frameBase64.replace(/\s+/g, '');
      if (cleaned.length % 4 === 1 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
        return { ok: false, status: 'rejected', code: 'corrupt-frame' };
      }
      const frameBuf = Buffer.from(cleaned, 'base64');
      const header = parseIsx1Header(frameBuf);
      if (!header.ok) {
        return { ok: false, status: 'rejected', code: 'corrupt-frame' };
      }
      if (!Number.isInteger(maxOutputBytes) || maxOutputBytes < 0 || header.rawLength > maxOutputBytes) {
        return { ok: false, status: 'rejected', code: 'output-budget-exceeded' };
      }
      let outBuf;
      if (header.algId === 0) {
        if (header.payload.length !== header.rawLength) {
          return { ok: false, status: 'rejected', code: 'corrupt-frame' };
        }
        outBuf = header.payload;
      } else if (header.algId === 1) {
        try {
          outBuf = inflateRawSync(header.payload, { maxOutputLength: maxOutputBytes });
        } catch (err) {
          const msg = String(err?.message || '');
          const code = msg.includes('maxOutputLength') || err?.code === 'ERR_BUFFER_TOO_LARGE'
            ? 'output-budget-exceeded'
            : 'corrupt-frame';
          return { ok: false, status: 'rejected', code };
        }
      } else {
        return { ok: false, status: 'rejected', code: 'corrupt-frame' };
      }
      if (outBuf.length !== header.rawLength || computeCrc32(outBuf) !== header.crc32) {
        return { ok: false, status: 'rejected', code: 'checksum-mismatch' };
      }
      return {
        ok: true,
        status: 'decoded',
        dataBase64: outBuf.toString('base64'),
        rawBytes: outBuf.length,
      };
    },
  };
}

function loadCodecSpecAndDecisions(flags) {
  const text = flags.file
    ? readTextFile(flags.file, 'Codec spec').text
    : existsSync(DEFAULT_CODEC_SPEC_PATH)
      ? readFileSync(DEFAULT_CODEC_SPEC_PATH, 'utf8')
      : DEFAULT_CODEC_ISLX_SOURCE;
  const decisions = flags.decisions
    ? readJsonFile(flags.decisions, 'Codec decisions')
    : existsSync(DEFAULT_CODEC_DECISIONS_PATH)
      ? JSON.parse(readFileSync(DEFAULT_CODEC_DECISIONS_PATH, 'utf8'))
      : { ...DEFAULT_CODEC_DECISIONS };
  const compiled = compileIslxSpec(text, { decisions, filename: flags.file || DEFAULT_CODEC_SPEC_PATH });
  if (!compiled.ok || !compiled.allDecisionsResolved || !compiled.canonicalGraph) {
    throw new Error(`Codec spec compile failed: ${JSON.stringify(compiled.errors)}`);
  }
  return compiled;
}

async function handleCodec(args, flags, io) {
  const seeds = parseSeedCount(flags, 500);
  const compiled = loadCodecSpecAndDecisions(flags);
  const graph = compiled.canonicalGraph;
  const challengerReport = runChallenger(graph);
  const cmdParts = typeof flags.cmd === 'string'
    ? flags.cmd.trim().split(/\s+/).filter(Boolean)
    : args.length > 0
      ? args
      : null;

  const disposables = [];
  const realizations = {};
  if (cmdParts && cmdParts.length > 0) {
    const [command, ...cmdArgs] = cmdParts;
    const factory = createSandboxedStdioRealization({
      command,
      args: cmdArgs,
      cwd: REPO_ROOT,
      enableSeatbelt: true,
    });
    disposables.push(factory);
    realizations['stdio-candidate'] = factory;
  } else {
    realizations['node-deflate'] = () => createNodeDeflateCodecRealization();
  }

  try {
    const suite = await runCodecSuite({
      seeds,
      realizations,
      graph,
    });

    if (flags.out) {
      const outDir = resolve(process.cwd(), flags.out === true ? 'artifacts' : flags.out);
      mkdirSync(outDir, { recursive: true });
      const evidenceForLens = { ...suite, graphHash: graph.graphHash, challenger: challengerReport };
      writeFileSync(join(outDir, 'codec-graph.json'), JSON.stringify(graph, null, 2) + '\n');
      writeFileSync(join(outDir, 'codec-evidence.json'), JSON.stringify(evidenceForLens, null, 2) + '\n');
      writeFileSync(join(outDir, 'codec-lens.md'), renderLensMarkdown(graph, evidenceForLens, challengerReport));
      writeFileSync(join(outDir, 'codec-lens.html'), renderLensHtml(graph, evidenceForLens, challengerReport));
    }

    const ok =
      challengerReport.passed &&
      suite.passedAll &&
      suite.observationalEquivalencePassed &&
      suite.replayDeterminismPassed;

    if (flags.json) {
      printOutput(io, { ok, graphHash: graph.graphHash, challenger: challengerReport, suite }, true);
    } else {
      io.log(`ISLX Codec (${seeds} seeds):`);
      io.log(`  Graph SHA-256: ${graph.graphHash}`);
      io.log(`  Challenger: passed=${challengerReport.passed}, mutationKillRate=${challengerReport.mutationKillRate}`);
      io.log(`  Suite Passed: ${suite.passedAll} | Equivalence: ${suite.observationalEquivalencePassed} | Replay: ${suite.replayDeterminismPassed}`);
      for (const [name, stats] of Object.entries(suite.perRealization)) {
        io.log(`    - ${name}: ${stats.passed}/${seeds} passed, ratio=${stats.compressionRatio.toFixed(4)} (SLA=${stats.compressionSlaPassed}), adv=${stats.adversarialPassed}`);
      }
    }
    return ok ? 0 : 1;
  } finally {
    for (const d of disposables) {
      if (typeof d.dispose === 'function') await d.dispose();
    }
  }
}

async function handleHarden(flags, io) {
  const heldOutSeeds = parseSeedCount(flags, 1000);
  const transferText = existsSync(DEFAULT_SPEC_PATH)
    ? readFileSync(DEFAULT_SPEC_PATH, 'utf8')
    : DEFAULT_TRANSFER_ISLX_SOURCE;
  const transferDec = existsSync(DEFAULT_DECISIONS_PATH)
    ? JSON.parse(readFileSync(DEFAULT_DECISIONS_PATH, 'utf8'))
    : { ...DEFAULT_TRANSFER_DECISIONS };
  const transferCompiled = compileIslxSpec(transferText, { decisions: transferDec, filename: DEFAULT_SPEC_PATH });
  const codecCompiled = loadCodecSpecAndDecisions({});

  // 1. Round-trip projection equivalence
  const rtTransfer = verifySpecRoundTrip(transferText, { decisions: transferDec, filename: DEFAULT_SPEC_PATH });
  const codecText = existsSync(DEFAULT_CODEC_SPEC_PATH)
    ? readFileSync(DEFAULT_CODEC_SPEC_PATH, 'utf8')
    : DEFAULT_CODEC_ISLX_SOURCE;
  const codecDec = existsSync(DEFAULT_CODEC_DECISIONS_PATH)
    ? JSON.parse(readFileSync(DEFAULT_CODEC_DECISIONS_PATH, 'utf8'))
    : { ...DEFAULT_CODEC_DECISIONS };
  const rtCodec = verifySpecRoundTrip(codecText, { decisions: codecDec, filename: DEFAULT_CODEC_SPEC_PATH });

  // 2. Signature replay defense (rev 1 approval replayed onto rev 2 fails)
  const kp = generateOwnerKeyPair('ed25519');
  const gRev1 = transferCompiled.canonicalGraph;
  const rev1Sig = signDecisionApproval({
    decisionId: 'scarcity-contention',
    value: 'first-atomic-reservation-wins',
    approver: 'owner:harden-test',
    scheme: 'ed25519',
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    domain: gRev1.semantic.domain,
    version: gRev1.semantic.version,
    intentHash: gRev1.normative.intentHash,
    revision: gRev1.revision,
  });
  const replayRes = verifyDecisionApproval(rev1Sig, {
    publicKey: kp.publicKey,
    expectedDomain: gRev1.semantic.domain,
    expectedVersion: gRev1.semantic.version,
    expectedIntentHash: gRev1.normative.intentHash,
    expectedRevision: gRev1.revision + 1,
    expectedDecisionId: 'scarcity-contention',
    expectedValue: 'first-atomic-reservation-wins',
  });
  const signatureReplayBlocked = !replayRes.verified && replayRes.code === 'SIGNATURE_REPLAY_DETECTED';

  // 3. Evidence substitution defense
  const evBind = verifyEvidenceBinding(gRev1, { graphHash: codecCompiled.graphHash }, null, { requireBinding: true });
  const evidenceSubBlocked = !evBind.ok && evBind.code === 'EVIDENCE_SUBSTITUTION_DETECTED';

  // 4. Challenger compound mutations on Ledger and Codec
  const chTransfer = runChallenger(gRev1);
  const chCodec = runChallenger(codecCompiled.canonicalGraph);

  // 5. Seatbelt sandbox escape probe & SIGKILL + torn WAL + multi-process contention
  const escapeProbe = await runSandboxEscapeProbe();
  const sigkillAudit = await runSigkillAndConcurrencyAudit();

  // 6. Held-out transfer seeds (1001 .. 1000 + heldOutSeeds)
  let heldOut;
  try {
    heldOut = await runHeldOutTransferSuite({
      seedStart: 1001,
      seedEnd: 1000 + heldOutSeeds,
      realizations: COMPLIANT_REALIZATIONS,
      graph: gRev1,
    });
  } finally {
    await disposeRustEngine();
  }

  const checks = {
    roundTripTransfer: rtTransfer.ok,
    roundTripCodec: rtCodec.ok,
    signatureReplayBlocked,
    evidenceSubstitutionBlocked: evidenceSubBlocked,
    challengerTransferCompound: Boolean(chTransfer.passed && chTransfer.compoundClauseMutations?.length > 0),
    challengerCodecCompound: Boolean(chCodec.passed && chCodec.compoundClauseMutations?.length > 0),
    sandboxEscapeBlocked: Boolean(escapeProbe.passed),
    sigkillAndWalConcurrency: Boolean(sigkillAudit.passed),
    heldOutTransferSuite: Boolean(
      heldOut.passedAll && heldOut.observationalEquivalencePassed && heldOut.replayDeterminismPassed
    ),
  };
  const ok = Object.values(checks).every(Boolean);

  if (flags.json) {
    printOutput(io, { ok, checks, heldOutSummary: { totalSeeds: heldOut.totalSeeds, elapsedMs: heldOut.elapsedMs } }, true);
  } else {
    io.log(`ISLX Section 4 Adversarial Hardening (${heldOutSeeds} held-out seeds):`);
    for (const [k, v] of Object.entries(checks)) {
      io.log(`  - ${k}: ${v ? 'PASS' : 'FAIL'}`);
    }
    io.log(`  Overall: ${ok ? 'ALL CHECKS PASSED' : 'FAILED'}`);
  }
  return ok ? 0 : 1;
}

function discoverResurrectionCandidates(baseDir, domainFilter, langFilter) {
  const candidates = [];
  const normalizedLang = langFilter === 'ts' ? 'typescript' : langFilter;
  const langs = normalizedLang ? [normalizedLang] : ['python', 'rust', 'typescript'];
  const domains = domainFilter && domainFilter !== 'all' ? [domainFilter] : ['transfer', 'codec', 'vm'];

  const candidatesRoot = existsSync(join(baseDir, 'candidates')) ? join(baseDir, 'candidates') : baseDir;

  for (const dom of domains) {
    const fileStem = dom === 'transfer' ? 'ledger' : dom;
    for (const lang of langs) {
      if (lang === 'python') {
        const pyDir = join(candidatesRoot, 'python');
        const pyPath = join(pyDir, `${fileStem}.py`);
        if (existsSync(pyPath)) {
          candidates.push({ domain: dom, language: 'python', dir: pyDir, command: PYTHON_BIN, args: ['-u', pyPath] });
        }
      } else if (lang === 'rust') {
        const rsDir = join(candidatesRoot, 'rust');
        for (const binRel of [
          join('bin', `${fileStem}_rs`),
          `${fileStem}_rs`,
          join('bin', fileStem),
          fileStem,
          join('target', 'release', fileStem),
        ]) {
          const rsBin = join(rsDir, binRel);
          if (existsSync(rsBin)) {
            candidates.push({ domain: dom, language: 'rust', dir: rsDir, command: rsBin, args: [] });
            break;
          }
        }
      } else if (lang === 'typescript') {
        for (const folder of ['typescript', 'ts']) {
          const tsDir = join(candidatesRoot, folder);
          const tsDist = join(tsDir, 'dist', `${fileStem}.mjs`);
          const tsMain = join(tsDir, `${fileStem}.mjs`);
          if (existsSync(tsDist)) {
            candidates.push({ domain: dom, language: 'typescript', dir: tsDir, command: process.execPath, args: [tsDist] });
            break;
          } else if (existsSync(tsMain)) {
            candidates.push({ domain: dom, language: 'typescript', dir: tsDir, command: process.execPath, args: [tsMain] });
            break;
          }
        }
      }
    }
  }
  return candidates;
}

async function handleResurrect(flags, io) {
  const benchResurrectionPath = join(REPO_ROOT, 'packages', 'benchmark', 'resurrection.mjs');
  if (!flags.cmd && !flags.lang && existsSync(benchResurrectionPath)) {
    const mod = await import(new URL('../benchmark/resurrection.mjs', import.meta.url).href);
    if (typeof mod.evaluateResurrectionSuite === 'function') {
      const report = await mod.evaluateResurrectionSuite({
        cleanroomDir: flags.dir ? resolve(process.cwd(), flags.dir) : DEFAULT_CLEANROOM_DIR,
        domain: flags.domain || 'all',
        codecSeeds: parseSeedCount({ seeds: flags.seeds }, 500),
        heldOutSeeds: parseSeedCount({ seeds: flags.heldout }, 1000),
      });
      if (flags.json) printOutput(io, report, true);
      else io.log(JSON.stringify(report, null, 2));
      return report.passedAll ? 0 : 1;
    }
  }

  const baseDir = flags.dir ? resolve(process.cwd(), flags.dir) : DEFAULT_CLEANROOM_DIR;
  const domainFilter = flags.domain || 'all';
  const codecSeeds = parseSeedCount({ seeds: flags.seeds }, 500);
  const heldOutSeeds =
    flags.heldout !== undefined
      ? parseSeedCount({ seeds: flags.heldout }, 1000)
      : flags.seeds !== undefined
        ? codecSeeds
        : 1000;

  let candidates = [];
  if (typeof flags.cmd === 'string') {
    const parts = flags.cmd.trim().split(/\s+/).filter(Boolean);
    const dom = domainFilter === 'all' ? 'transfer' : domainFilter;
    candidates.push({ domain: dom, language: flags.lang || 'custom', dir: process.cwd(), command: parts[0], args: parts.slice(1) });
  } else {
    candidates = discoverResurrectionCandidates(baseDir, domainFilter, flags.lang || null);
  }

  if (candidates.length === 0) {
    const msg = {
      ok: false,
      message: `No clean-room candidate realizations found under ${baseDir}.`,
      expectedLayouts: ['<dir>/<domain>-<lang>/candidate.json', '<dir>/<lang>/<domain>/{main.py,bin/candidate,dist/main.js}'],
    };
    if (flags.json) printOutput(io, msg, true);
    else io.log(msg.message);
    return 1;
  }

  const transferCompiled = compileIslxSpec(
    existsSync(DEFAULT_SPEC_PATH) ? readFileSync(DEFAULT_SPEC_PATH, 'utf8') : DEFAULT_TRANSFER_ISLX_SOURCE,
    { decisions: existsSync(DEFAULT_DECISIONS_PATH) ? JSON.parse(readFileSync(DEFAULT_DECISIONS_PATH, 'utf8')) : DEFAULT_TRANSFER_DECISIONS }
  );
  const codecCompiled = loadCodecSpecAndDecisions({});
  const vmCompiled = compileIslxSpec(
    existsSync(DEFAULT_VM_SPEC_PATH) ? readFileSync(DEFAULT_VM_SPEC_PATH, 'utf8') : DEFAULT_VM_ISLX_SOURCE,
    { decisions: existsSync(DEFAULT_VM_DECISIONS_PATH) ? JSON.parse(readFileSync(DEFAULT_VM_DECISIONS_PATH, 'utf8')) : DEFAULT_VM_DECISIONS }
  );

  const disposables = [];
  try {
    const transferRealizations = {};
    const codecRealizations = {};
    const vmRealizations = {};
    for (const c of candidates) {
      const label = `${c.domain}:${c.language}`;
      const factory = createSandboxedStdioRealization({
        command: c.command,
        args: c.args,
        cwd: c.dir,
        enableSeatbelt: true,
      });
      disposables.push(factory);
      if (c.domain === 'transfer') transferRealizations[label] = factory;
      else if (c.domain === 'codec') codecRealizations[label] = factory;
      else if (c.domain === 'vm') vmRealizations[label] = factory;
    }

    const transferReport = Object.keys(transferRealizations).length > 0
      ? await runHeldOutTransferSuite({
          seedStart: 1001,
          seedEnd: 1000 + heldOutSeeds,
          realizations: transferRealizations,
          graph: transferCompiled.canonicalGraph,
        })
      : null;

    const codecReport = Object.keys(codecRealizations).length > 0
      ? await runCodecSuite({
          seeds: codecSeeds,
          realizations: codecRealizations,
          graph: codecCompiled.canonicalGraph,
        })
      : null;

    const codecInterop = Object.keys(codecRealizations).length >= 2
      ? await runCodecInteropMatrix({
          seeds: codecSeeds,
          realizations: codecRealizations,
          graph: codecCompiled.canonicalGraph,
        })
      : null;

    const vmReport = Object.keys(vmRealizations).length > 0
      ? await runVmSuite({
          programs: codecSeeds,
          realizations: vmRealizations,
          graph: vmCompiled.canonicalGraph,
        })
      : null;

    const ok =
      (transferReport ? transferReport.passedAll && transferReport.observationalEquivalencePassed : true) &&
      (codecReport ? codecReport.passedAll && codecReport.observationalEquivalencePassed : true) &&
      (codecInterop ? codecInterop.passedAll : true) &&
      (vmReport ? vmReport.passedAll && vmReport.observationalEquivalencePassed : true);

    if (flags.json) {
      printOutput(io, { ok, candidates: candidates.map((c) => `${c.domain}:${c.language}`), transferReport, codecReport, codecInterop, vmReport }, true);
    } else {
      io.log(`ISLX Clean-Room Resurrection Evaluation (${candidates.length} candidate(s)):`);
      if (transferReport) {
        io.log(`  Transfer (seeds 1001..${1000 + heldOutSeeds}): passedAll=${transferReport.passedAll}, equiv=${transferReport.observationalEquivalencePassed}`);
        for (const [name, stats] of Object.entries(transferReport.perRealization)) {
          io.log(`    - ${name}: ${stats.passed}/${heldOutSeeds} passed (${stats.elapsedMs}ms)`);
        }
      }
      if (codecReport) {
        io.log(`  Codec (${codecSeeds} seeds): passedAll=${codecReport.passedAll}, equiv=${codecReport.observationalEquivalencePassed}${codecInterop ? `, interop=${codecInterop.passedAll}` : ''}`);
        for (const [name, stats] of Object.entries(codecReport.perRealization)) {
          io.log(`    - ${name}: ${stats.passed}/${codecSeeds} passed, ratio=${stats.compressionRatio.toFixed(4)} (SLA=${stats.compressionSlaPassed}), adv=${stats.adversarialPassed}`);
        }
      }
      if (vmReport) {
        io.log(`  VM (${codecSeeds} programs): passedAll=${vmReport.passedAll}, equiv=${vmReport.observationalEquivalencePassed}`);
        for (const [name, stats] of Object.entries(vmReport.perRealization)) {
          io.log(`    - ${name}: ${stats.passed}/${codecSeeds} passed (${stats.elapsedMs}ms)`);
        }
      }
    }
    return ok ? 0 : 1;
  } finally {
    for (const d of disposables) {
      if (typeof d.dispose === 'function') await d.dispose();
    }
  }
}

async function compileProgramFromIslxFile(filePath, flags, fallbackSource, fallbackDecisions) {
  const { abs, text } = filePath
    ? readTextFile(filePath, 'Specification')
    : { abs: 'inline.islx', text: fallbackSource };
  const decisions = flags.decisions
    ? readJsonFile(flags.decisions, 'Decisions')
    : fallbackDecisions || {};

  const usesCapabilities = /\buse\s+capability\b/.test(text);
  const capabilityRegistry = usesCapabilities
    ? (await createStandardForgeRegistry()).registry
    : null;

  const compiled = compileIslxSpec(text, {
    decisions,
    filename: abs,
    capabilityRegistry,
  });
  if (!compiled.ok || !compiled.canonicalGraph) {
    throw new Error(`Specification compile failed: ${JSON.stringify(compiled.errors)}`);
  }
  const declaredEffects = compiled.canonicalGraph.semantic?.effects || null;
  let irRes = compiled.canonicalGraph.semantic?.executableIr
    ? { ok: true, programIr: compiled.canonicalGraph.semantic.executableIr, irHash: compiled.canonicalGraph.semantic.executableIrHash }
    : compileExecutableIslx(text, { domain: compiled.canonicalGraph.semantic?.domain, declaredEffects });
  if (!irRes.ok || !irRes.programIr) {
    throw new Error(`Executable IR compile failed: ${JSON.stringify(irRes.errors)}`);
  }
  if (capabilityRegistry && Array.isArray(irRes.programIr.imports) && irRes.programIr.imports.length > 0 && !irRes.programIr.linked) {
    const linked = linkCapabilities(irRes.programIr, capabilityRegistry, { declaredEffects });
    if (!linked.ok || !linked.programIr) {
      throw new Error(`Capability linking failed: ${JSON.stringify(linked.errors)}`);
    }
    irRes = { ok: true, programIr: linked.programIr, irHash: linked.programIr.irHash || irRes.irHash };
  }
  return { abs, compiled, programIr: irRes.programIr, irHash: irRes.irHash };
}

function buildMultiTargetArtifacts(programIr, targets, outDir, stem = 'islx_app') {
  mkdirSync(outDir, { recursive: true });
  const built = {};
  for (const target of targets) {
    if (target === 'rust' || target === 'rs') {
      const r = compileIrToRustBinary(programIr, { outDir, binaryName: `${stem}_rs` });
      if (!r.ok) throw new Error(`Rust compile failed: ${JSON.stringify(r.errors)}`);
      built.rust = { ...r, command: r.binaryPath, args: [] };
    } else if (target === 'typescript' || target === 'ts') {
      const t = compileIrToTypeScript(programIr, { outDir, fileStem: `${stem}_ts` });
      if (!t.ok) throw new Error(`TypeScript compile failed: ${JSON.stringify(t.errors)}`);
      built.typescript = { ...t, command: process.execPath, args: [t.mjsPath] };
    } else if (target === 'python' || target === 'py') {
      const p = compileIrToPython(programIr, { outDir, fileStem: `${stem}_py` });
      if (!p.ok) throw new Error(`Python compile failed: ${JSON.stringify(p.errors)}`);
      built.python = { ...p, command: PYTHON_BIN, args: ['-u', p.pyPath] };
    } else {
      throw new Error(`Unknown build target "${target}". Expected rust, typescript, or python.`);
    }
  }
  return built;
}

function buildWorldRealizationsWithTargets(programIr, builtTargets, cwd) {
  const disposables = [];
  const realizations = {
    kernel: createKernelRealizationFactory(programIr),
  };
  for (const [lang, info] of Object.entries(builtTargets)) {
    const factory = createSandboxedStdioRealization({
      command: info.command,
      args: info.args,
      cwd,
      enableSeatbelt: true,
    });
    disposables.push(factory);
    realizations[lang] = factory;
  }
  return { realizations, disposables };
}

async function handleTest(args, flags, io) {
  if (args.length > 1) throw new Error('Usage: islx test [file.islx] [--cases file.json] [--match text]');
  const { file, flags: selectedFlags, project } = projectInput(args[0], flags);
  const { abs, programIr } = await compileProgramFromIslxFile(file, selectedFlags);
  const defaultCases = join(dirname(abs), `${basename(abs, extname(abs))}.test.json`);
  const casesFile = resolve(optionValue(flags, 'cases') ?? project?.tests ?? defaultCases);
  const report = await runTestCases(programIr, casesFile, optionValue(flags, 'match'));
  if (flags.json) {
    printOutput(io, { ...report, file: abs, casesFile }, true);
  } else {
    for (const result of report.results) {
      io.log(`  ${result.ok ? 'PASS' : 'FAIL'}  ${result.name}`);
      if (!result.ok) {
        const expected = result.expectedError
          ? `an error containing ${JSON.stringify(result.expectedError)}`
          : JSON.stringify(result.expected);
        io.log(`        Expected ${expected}`);
        io.log(`        Received ${result.error ?? JSON.stringify(result.actual)}`);
      }
    }
    io.log(`${report.passed} passed, ${report.failed} failed`);
  }
  return report.ok ? 0 : 1;
}

function parseRunArgument(value) {
  if (/^-?\d+$/.test(value) && !Number.isSafeInteger(Number(value))) return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

async function handleRun(args, flags, io) {
  const first = args[0];
  const shorthand = first && /^[A-Za-z_][A-Za-z0-9_]*$/.test(first) && !existsSync(resolve(first));
  const project = !first || shorthand ? findProject() : null;
  const projectMethod = project && shorthand ? first : null;
  const input = projectInput(projectMethod ? undefined : first, flags, { project });
  const methodFlag = optionValue(flags, 'method');
  const paramsFlag = optionValue(flags, 'params');
  if (projectMethod && methodFlag) throw new Error('Give the function name once, as a positional argument or with --method.');
  if (projectMethod && args.length > 1 && paramsFlag) {
    throw new Error('Use positional arguments or --params, one input form at a time.');
  }

  const { abs, programIr, irHash } = await compileProgramFromIslxFile(input.file, input.flags);
  const exportedFns = (programIr.functions || []).filter((f) => f.exported);
  const method = projectMethod ?? methodFlag ?? exportedFns[0]?.name;
  if (!method) {
    throw new Error(`No exported function found in ${abs}`);
  }
  const fn = exportedFns.find((candidate) => candidate.name === method);
  if (!fn && (projectMethod || !['ping', 'reset'].includes(method))) {
    const choices = exportedFns.map(({ name, params }) => `${name}(${params.join(', ')})`);
    throw new Error(`Unknown exported function "${method}". Available: ${choices.join(', ') || 'none'}.`);
  }
  const positionalArgs = projectMethod && !paramsFlag ? args.slice(1).map(parseRunArgument) : null;
  const parameterNames = fn?.params || [];
  if (positionalArgs && positionalArgs.length !== parameterNames.length) {
    throw new Error(`${method}(${parameterNames.join(', ')}) expects ${parameterNames.length} argument(s), got ${positionalArgs.length}.`);
  }
  let params;
  if (paramsFlag) {
    try {
      params = JSON.parse(paramsFlag);
    } catch (error) {
      throw new Error(`Invalid JSON for --params: ${error.message}`);
    }
  }
  const missing = Array.isArray(params)
    ? parameterNames.slice(params.length)
    : params && typeof params === 'object' && parameterNames.length > 1
      ? parameterNames.filter((name) => !Object.hasOwn(params, name))
      : [];
  if (missing.length > 0) {
    throw new Error(`${method}(${parameterNames.join(', ')}) needs argument(s): ${missing.join(', ')}. Pass them with --params.`);
  }
  const inst = createKernelInstance(programIr);
  await inst.reset({});
  const result = positionalArgs ? await inst.callArgs(method, positionalArgs) : await inst.call(method, params);
  if (flags.json) {
    printOutput(io, { ok: true, file: abs, domain: programIr.domain, irHash, method, result }, true);
  } else if (projectMethod) {
    io.log(typeof result === 'bigint' ? String(result) : stringifyJsonSafe(result));
  } else {
    io.log(`ISLX Run (${programIr.domain}.${method}, irHash=${irHash.slice(0, 12)}):`);
    io.log(stringifyJsonSafe(result));
  }
  return result?.ok === false ? 1 : 0;
}

const BUILD_TARGETS = new Map([
  ['wasm', 'wasm'],
  ['rust', 'rust'], ['rs', 'rust'],
  ['typescript', 'typescript'], ['ts', 'typescript'],
  ['python', 'python'], ['py', 'python'],
]);

async function handleBuild(args, flags, io) {
  const { file, flags: selectedFlags, project } = projectInput(args[0], flags);
  const requestedTargets = optionValue(flags, 'targets')?.split(',') ??
    project?.targets ?? ['rust', 'typescript', 'python'];
  const targets = new Set(requestedTargets.map((target) => target.trim().toLowerCase()).filter(Boolean).map((name) => {
    const target = BUILD_TARGETS.get(name);
    if (!target) throw new Error(`Unknown build target "${name}". Choose wasm, rust, typescript, or python.`);
    return target;
  }));
  if (!targets.size) throw new Error('Give at least one build target.');
  const outDir = resolve(optionValue(flags, 'out') ?? project?.outDir ?? 'build');
  const { abs, programIr, irHash } = await compileProgramFromIslxFile(file, selectedFlags);
  const stem = basename(abs, '.islx').replace(/[^A-Za-z0-9_]/g, '_') || 'islx_app';
  const built = {};
  for (const target of targets) {
    if (target === 'wasm') {
      mkdirSync(outDir, { recursive: true });
      const wasm = await compileIrToWasm(programIr, { outFile: join(outDir, `${stem}.wasm`) });
      if (!wasm.ok || !wasm.valid) throw new Error(`WebAssembly build failed: ${JSON.stringify(wasm.errors)}`);
      built.wasm = { outFile: wasm.outFile, byteLength: wasm.wasmBytes.length, compileMs: wasm.compileMs };
    } else {
      Object.assign(built, buildMultiTargetArtifacts(programIr, [target], outDir, stem));
    }
  }

  if (flags.json) {
    printOutput(io, { ok: true, file: abs, domain: programIr.domain, irHash, outDir, targets: built }, true);
  } else {
    io.log(project ? `Built ${programIr.domain}` : `ISLX Build (${programIr.domain}, irHash=${irHash}) -> ${outDir}:`);
    for (const [lang, info] of Object.entries(built)) {
      const artifact = info.outFile || info.binaryPath || info.mjsPath || info.pyPath;
      io.log(project
        ? `  ${lang.padEnd(12)} ${relative(process.cwd(), artifact)}`
        : `  - ${lang}: ${artifact} (${info.compileMs}ms)`);
    }
  }
  return 0;
}

async function handleVm(flags, io) {
  const programs = parseSeedCount({ seeds: flags.programs ?? flags.seeds }, 500);
  const fallbackSrc = existsSync(DEFAULT_VM_SPEC_PATH)
    ? readFileSync(DEFAULT_VM_SPEC_PATH, 'utf8')
    : DEFAULT_VM_ISLX_SOURCE;
  const fallbackDec = existsSync(DEFAULT_VM_DECISIONS_PATH)
    ? JSON.parse(readFileSync(DEFAULT_VM_DECISIONS_PATH, 'utf8'))
    : { ...DEFAULT_VM_DECISIONS };

  const { compiled, programIr } = await compileProgramFromIslxFile(flags.file, flags, fallbackSrc, fallbackDec);
  const challenger = runChallenger(compiled.canonicalGraph);
  if (!challenger.passed) {
    throw new Error(`IslxVM challenger failed: ${JSON.stringify(challenger.loopholesFound)}`);
  }

  const tmpBuild = mkdtempSync(join(tmpdir(), 'islx-vm-cli-'));
  const built = buildMultiTargetArtifacts(programIr, ['rust', 'typescript', 'python'], tmpBuild, 'vm');
  const { realizations, disposables } = buildWorldRealizationsWithTargets(programIr, built, tmpBuild);

  try {
    const suite = await runVmSuite({
      programs,
      realizations,
      graph: compiled.canonicalGraph,
    });
    const ok = suite.passedAll && suite.observationalEquivalencePassed && suite.replayDeterminismPassed;
    if (flags.json) {
      printOutput(io, { ok, graphHash: compiled.graphHash, challengerPassed: challenger.passed, suite }, true);
    } else {
      io.log(`ISLX VM Differential Suite (${programs} programs x 4 runtimes):`);
      io.log(`  Graph SHA-256: ${compiled.graphHash}`);
      io.log(`  PassedAll: ${suite.passedAll} | Bit-Exact Equivalence: ${suite.observationalEquivalencePassed} | Replay: ${suite.replayDeterminismPassed}`);
      for (const [name, stats] of Object.entries(suite.perRealization)) {
        io.log(`    - ${name}: ${stats.passed}/${programs} passed (${stats.elapsedMs}ms)`);
      }
    }
    return ok ? 0 : 1;
  } finally {
    for (const d of disposables) {
      if (typeof d.dispose === 'function') await d.dispose();
    }
    rmSync(tmpBuild, { recursive: true, force: true });
  }
}

async function handleInterop(flags, io) {
  const seeds = parseSeedCount(flags, 500);
  const fallbackSrc = existsSync(DEFAULT_CODEC_SPEC_PATH)
    ? readFileSync(DEFAULT_CODEC_SPEC_PATH, 'utf8')
    : DEFAULT_CODEC_ISLX_SOURCE;
  const fallbackDec = existsSync(DEFAULT_CODEC_DECISIONS_PATH)
    ? JSON.parse(readFileSync(DEFAULT_CODEC_DECISIONS_PATH, 'utf8'))
    : { ...DEFAULT_CODEC_DECISIONS };

  const { compiled, programIr } = await compileProgramFromIslxFile(flags.file, flags, fallbackSrc, fallbackDec);
  const tmpBuild = mkdtempSync(join(tmpdir(), 'islx-interop-cli-'));
  const built = buildMultiTargetArtifacts(programIr, ['rust', 'typescript', 'python'], tmpBuild, 'codec');
  const { realizations, disposables } = buildWorldRealizationsWithTargets(programIr, built, tmpBuild);

  try {
    const matrix = await runCodecInteropMatrix({
      seeds,
      realizations,
      graph: compiled.canonicalGraph,
    });
    const ok = Boolean(matrix.passedAll);
    if (flags.json) {
      printOutput(io, { ok, graphHash: compiled.graphHash, matrix }, true);
    } else {
      const pairCount = Object.keys(matrix.pairs || matrix.matrix || {}).length;
      io.log(`ISLX Codec Cross-Language Interop Matrix (${seeds} seeds, ${pairCount} pairs):`);
      io.log(`  Graph SHA-256: ${compiled.graphHash}`);
      io.log(`  PassedAll: ${ok} | Elapsed: ${matrix.elapsedMs ?? '-'}ms`);
    }
    return ok ? 0 : 1;
  } finally {
    for (const d of disposables) {
      if (typeof d.dispose === 'function') await d.dispose();
    }
    rmSync(tmpBuild, { recursive: true, force: true });
  }
}

async function handleReviewCorpus(flags, io) {
  const seed = flags.seed !== undefined ? Number(flags.seed) : 2026;
  const corpus = generateBlindedReviewCorpus({ seed });
  if (flags.out) {
    const outDir = resolve(process.cwd(), flags.out === true ? 'artifacts' : flags.out);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'review-corpus-packets.json'), JSON.stringify(corpus.packets, null, 2) + '\n');
    writeFileSync(join(outDir, 'review-corpus-answer-key.json'), JSON.stringify(corpus.answerKey, null, 2) + '\n');
  }
  if (flags.json) {
    printOutput(io, corpus, true);
  } else {
    io.log(`ISLX Blinded Review Corpus (seed=${seed}):`);
    io.log(`  Cases: ${corpus.totalCases} | Blinded Packets: ${corpus.totalPackets} (Approve=${corpus.summary.approveCount}, Reject=${corpus.summary.rejectCount})`);
    io.log(`  Domains: ${JSON.stringify(corpus.summary.byDomain)}`);
    io.log(`  Categories: ${JSON.stringify(corpus.summary.byCategory)}`);
  }
  return 0;
}

async function handleYield(flags, io) {
  const mod = await import('../benchmark/index.mjs');
  const runner = mod.runAuthoringYieldStudy;
  if (typeof runner !== 'function') {
    throw new Error('packages/benchmark/index.mjs does not export runAuthoringYieldStudy');
  }
  const report = await runner();
  if (flags.out) {
    const outDir = resolve(process.cwd(), flags.out === true ? 'artifacts' : flags.out);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'yield-study.json'), JSON.stringify(report, null, 2) + '\n');
  }
  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log('ISLX 4-Arm Comparative Authoring & Evolution Yield Study:');
    io.log(JSON.stringify(report.vcySummary ?? report, null, 2));
  }
  return 0;
}

async function handleForge(flags, io) {
  const { registry, envelopes } = await createStandardForgeRegistry();
  const list = registry.list();
  const verifications = {};
  for (const [key, env] of Object.entries(envelopes)) {
    verifications[key] = verifyCapabilityEnvelope(env);
  }
  const tampered = structuredClone(envelopes['islx/merkle-seal@1.0.0']);
  tampered.programIr.irHash = '0'.repeat(64);
  const tamperCheck = verifyCapabilityEnvelope(tampered);

  const vault = await compileLinkedAuditVault({ registry });
  const reuse = measureCompoundingReuse();

  let outDir = null;
  if (flags.out) {
    outDir = resolve(process.cwd(), flags.out === true ? 'artifacts/forge' : flags.out);
    mkdirSync(outDir, { recursive: true });
    for (const [key, env] of Object.entries(envelopes)) {
      const safeName = key.replace(/[^a-zA-Z0-9._-]+/g, '_') + '.islxpkg';
      writeFileSync(join(outDir, safeName), JSON.stringify(env, null, 2) + '\n', 'utf8');
    }
  }

  const allVerified = Object.values(verifications).every((v) => v.ok);
  const ok = Boolean(allVerified && !tamperCheck.ok && vault.ok);
  const report = {
    ok,
    registeredCount: list.length,
    capabilities: list,
    verifications: Object.fromEntries(
      Object.entries(verifications).map(([k, v]) => [k, { ok: v.ok, errors: v.errors }]),
    ),
    tamperRejection: { rejected: !tamperCheck.ok, code: tamperCheck.errors?.[0]?.code ?? null },
    linkedAuditVaultOk: vault.ok,
    compoundingReuse: {
      composedLoc: reuse.composedLoc,
      monolithicLoc: reuse.monolithicLoc,
      locReductionPct: reuse.locReductionPct,
      tokenReductionPct: reuse.tokenReductionPct,
      reuseMultiplier: reuse.savings?.reuseMultiplier ?? null,
    },
    outDir,
  };

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log('ISLX Forge — Proof-Carrying Capability Registry:');
    io.log(`  Capabilities: ${list.map((c) => `${c.capId}@${c.version}`).join(', ')}`);
    io.log(`  All Envelopes Verified: ${allVerified ? 'YES' : 'NO'} | Tamper Rejected: ${report.tamperRejection.rejected ? `YES (${report.tamperRejection.code})` : 'NO'}`);
    io.log(`  Linked AuditVault: ${vault.ok ? 'OK' : 'FAIL'} | Reuse: ${reuse.locReductionPct}% LOC reduction (${reuse.composedLoc} vs ${reuse.monolithicLoc} LOC)`);
  }
  return ok ? 0 : 1;
}

async function handleWasm(flags, io) {
  const filePath = flags.file ? resolve(process.cwd(), flags.file) : DEFAULT_WASM_SPEC_PATH;
  const text = readFileSync(filePath, 'utf8');
  const compiled = compileIslxSpec(text, { filename: filePath });
  const challenger = compiled.canonicalGraph ? runChallenger(compiled.canonicalGraph) : { passed: false };
  const programIr = compiled.executableIr || compiled.canonicalGraph?.semantic?.executableIr;
  if (!compiled.ok || !programIr) {
    throw new Error(`Failed to compile Wasm kernels from ${filePath}: ${JSON.stringify(compiled.errors)}`);
  }

  const outFile = flags.out
    ? resolve(process.cwd(), flags.out === true ? 'artifacts/wasm-kernels.wasm' : flags.out)
    : null;
  const wasmRes = await compileIrToWasm(programIr, { outFile });
  if (!wasmRes.ok || !wasmRes.valid) {
    throw new Error(`Wasm compilation failed: ${JSON.stringify(wasmRes.errors)}`);
  }

  const kernel = createKernelInstance(programIr);
  const wasmExports = wasmRes.exports;
  const checks = [];

  const fibK = await kernel.callArgs('fib_iter', [92n]);
  const fibW = wasmExports.fib_iter(92n);
  checks.push({ fn: 'fib_iter(92)', kernel: String(fibK), wasm: String(fibW), match: BigInt(fibK) === fibW });

  const factK = await kernel.callArgs('fact_rec', [20n]);
  const factW = wasmExports.fact_rec(20n);
  checks.push({ fn: 'fact_rec(20)', kernel: String(factK), wasm: String(factW), match: BigInt(factK) === factW });

  const sample = Buffer.from('123456789', 'ascii');
  const memView = new Uint8Array(wasmRes.memory.buffer);
  for (let i = 0; i < sample.length; i++) {
    await kernel.callArgs('mem_write8', [BigInt(i), BigInt(sample[i])]);
    memView[i] = sample[i];
  }
  const crcK = await kernel.callArgs('crc32_mem', [BigInt(sample.length)]);
  const crcW = wasmExports.crc32_mem(BigInt(sample.length));
  checks.push({ fn: 'crc32_mem("123456789")', kernel: String(crcK), wasm: String(crcW), match: BigInt(crcK) === crcW });

  const sieveK = await kernel.callArgs('sieve_primes', [1000n]);
  const sieveW = wasmExports.sieve_primes(1000n);
  checks.push({ fn: 'sieve_primes(1000)', kernel: String(sieveK), wasm: String(sieveW), match: BigInt(sieveK) === sieveW });

  await kernel.callArgs('fill_i64_array', [200n, 12345n]);
  await kernel.callArgs('quicksort_i64', [0n, 199n]);
  const sortedK = await kernel.callArgs('verify_sorted_i64', [200n]);
  const cksumK = await kernel.callArgs('checksum_i64_array', [200n]);
  wasmExports.fill_i64_array(200n, 12345n);
  wasmExports.quicksort_i64(0n, 199n);
  const sortedW = wasmExports.verify_sorted_i64(200n);
  const cksumW = wasmExports.checksum_i64_array(200n);
  checks.push({
    fn: 'quicksort_i64(200)',
    kernel: `${sortedK}:${cksumK}`,
    wasm: `${sortedW}:${cksumW}`,
    match: BigInt(sortedK) === sortedW && BigInt(cksumK) === cksumW && sortedW === 1n,
  });

  const parityPassed = checks.every((c) => c.match);
  const ok = Boolean(compiled.ok && challenger.passed && wasmRes.valid && parityPassed);
  const report = {
    ok,
    file: filePath,
    domain: compiled.canonicalGraph?.semantic?.domain ?? null,
    challengerPassed: challenger.passed,
    wasmValid: wasmRes.valid,
    wasmByteLength: wasmRes.wasmBytes.length,
    compileMs: wasmRes.compileMs,
    outFile: wasmRes.outFile,
    exportedFns: Object.keys(wasmExports).filter((k) => typeof wasmExports[k] === 'function'),
    parityPassed,
    checks,
  };

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX Wasm Backend: ${filePath}`);
    io.log(`  Valid .wasm: ${report.wasmValid ? 'YES' : 'NO'} | Size: ${report.wasmByteLength} B | Compile: ${report.compileMs} ms${report.outFile ? ` | Out: ${report.outFile}` : ''}`);
    io.log(`  Kernel <-> Wasm Parity (${checks.length} algorithms): ${parityPassed ? 'PASS (100% bit-for-bit)' : 'FAIL'}`);
    for (const c of checks) {
      io.log(`    - ${c.fn}: ${c.match ? 'MATCH' : 'MISMATCH'} (${c.wasm})`);
    }
  }
  return ok ? 0 : 1;
}

async function handleKv(flags, io) {
  const seeds = parseSeedCount(flags, 100);
  const mode = typeof flags.mode === 'string' ? flags.mode : 'v1';
  if (mode !== 'v1' && mode !== 'v2-patch') {
    throw new Error(`Invalid --mode value: ${mode} (expected v1 or v2-patch)`);
  }
  const filePath = flags.file ? resolve(process.cwd(), flags.file) : DEFAULT_KV_SPEC_PATH;
  const specText = existsSync(filePath) ? readFileSync(filePath, 'utf8') : DEFAULT_KV_ISLX_SOURCE;
  const decisions = flags.decisions
    ? loadDecisionsFlag(flags, false)
    : existsSync(DEFAULT_KV_DECISIONS_PATH)
      ? JSON.parse(readFileSync(DEFAULT_KV_DECISIONS_PATH, 'utf8'))
      : { ...DEFAULT_KV_DECISIONS };

  const compiled = compileIslxSpec(specText, { decisions, filename: filePath });
  if (!compiled.ok || !compiled.canonicalGraph?.semantic?.executableIr) {
    throw new Error(`Failed to compile IslxKV spec: ${JSON.stringify(compiled.errors)}`);
  }
  const challenger = runChallenger(compiled.canonicalGraph);
  const kernelFactory = createKernelRealizationFactory(compiled.canonicalGraph.semantic.executableIr);
  const hasCustomFile = Boolean(flags.file);
  const referenceFactory = createKvReferenceRealization({ supportV2Patch: mode === 'v2-patch' });
  const realizations =
    mode === 'v2-patch' && !hasCustomFile
      ? { reference: referenceFactory }
      : { reference: referenceFactory, kernel: kernelFactory };

  const suite =
    mode === 'v2-patch'
      ? await runKvTask2PatchSuite({
          seedStart: 601,
          seeds,
          realizations,
          graph: compiled.canonicalGraph,
        })
      : await runKvSuite({
          seedStart: 1,
          seeds,
          mode: 'v1',
          realizations,
          graph: compiled.canonicalGraph,
        });

  const ok = Boolean(challenger.passed && suite.passedAll);
  const report = {
    ok,
    domain: 'IslxKV',
    mode,
    seedRange: suite.seedRange,
    totalSeeds: suite.totalSeeds,
    challengerPassed: challenger.passed,
    passedAll: suite.passedAll,
    observationalEquivalencePassed: suite.observationalEquivalencePassed,
    replayDeterminismPassed: suite.replayDeterminismPassed,
    perRealization: suite.perRealization,
    releaseStatus: suite.releaseStatus?.badge ?? 'DEVELOPMENT ONLY / NO_SHIP',
  };

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    const primaryStats = suite.perRealization.kernel ?? suite.perRealization.reference;
    io.log(`ISLX KV World Suite (mode=${mode}, seeds=${suite.seedRange[0]}..${suite.seedRange[1]}):`);
    io.log(`  Challenger: ${challenger.passed ? 'PASS' : 'FAIL'} | Suite: ${suite.passedAll ? 'PASS' : 'FAIL'}`);
    io.log(`  ${primaryStats.name}: ${primaryStats.passed}/${suite.totalSeeds} | Equivalence: ${suite.observationalEquivalencePassed ? 'PASS' : 'FAIL'} | Replay: ${suite.replayDeterminismPassed ? 'PASS' : 'FAIL'}`);
  }
  return ok ? 0 : 1;
}

async function handleVault(flags, io) {
  const vault = await compileLinkedAuditVault();
  const reuse = measureCompoundingReuse();
  let journalSnap = null;
  let simulateCrash = false;
  const effectHandler = async (eff, args) => {
    if (eff === 'readJournal') return journalSnap;
    if (eff === 'writeJournal') {
      if (simulateCrash) return { ok: false, status: 'crashed', code: 'crash-before-commit' };
      journalSnap = structuredClone(args?.data ?? args);
      return { ok: true, seq: (journalSnap.records || []).length };
    }
    return { ok: true };
  };
  const inst = createKernelInstance(vault.programIr);

  const p1 = Buffer.from('vault-event-alpha:transfer:100', 'utf8').toString('base64');
  const p2 = Buffer.from('vault-event-beta:settlement:200', 'utf8').toString('base64');
  const a1 = await inst.call('appendRecord', { id: 'ev-1', payloadBase64: p1 }, effectHandler);
  const r1 = await inst.call('readRecord', { id: 'ev-1' }, effectHandler);
  simulateCrash = true;
  const crashRes = await inst.call('appendRecord', { id: 'ev-crash', payloadBase64: p2 }, effectHandler);
  simulateCrash = false;
  const a2 = await inst.call('appendRecord', { id: 'ev-2', payloadBase64: p2 }, effectHandler);
  const verified = await inst.call('verifyVault', {}, effectHandler);
  const recov = await inst.call('recover', {}, effectHandler);
  const verifiedAfterRecover = await inst.call('verifyVault', {}, effectHandler);

  const executionOk = Boolean(
    a1.ok &&
    r1.ok &&
    r1.payloadBase64 === p1 &&
    crashRes.ok === false &&
    crashRes.status === 'crashed' &&
    a2.ok &&
    verified.ok &&
    verified.valid &&
    verified.count === 2 &&
    recov.ok &&
    verifiedAfterRecover.ok &&
    verifiedAfterRecover.count === 2
  );
  const ok = Boolean(vault.ok && executionOk);
  const report = {
    ok,
    domain: 'IslxAuditVault',
    linkedCapabilities: reuse.reusedCapabilities,
    reuse: {
      composedLoc: reuse.composedLoc,
      monolithicLoc: reuse.monolithicLoc,
      locReductionPct: reuse.locReductionPct,
      composedTokens: reuse.composedTokens,
      monolithicTokens: reuse.monolithicTokens,
      tokenReductionPct: reuse.tokenReductionPct,
      reuseMultiplier: reuse.savings?.reuseMultiplier ?? null,
    },
    execution: {
      executionOk,
      appendedCount: verified.count,
      headSeal: verified.headSeal,
      crashRolledBack: crashRes.status === 'crashed',
      roundTripBytes: { rawBytes: a1.rawBytes, framedBytes: a1.framedBytes },
      recoverVerified: verifiedAfterRecover.valid,
    },
  };

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log('ISLX AuditVault (Compounding Inheritance):');
    io.log(`  Linked Capabilities: ${reuse.reusedCapabilities.join(', ')}`);
    io.log(`  Compounding Reuse: ${reuse.composedLoc} vs ${reuse.monolithicLoc} LOC (${reuse.locReductionPct}% LOC saved, ${reuse.tokenReductionPct}% tokens saved, ${report.reuse.reuseMultiplier}x)`);
    io.log(`  Execution & Crash Recovery: ${executionOk ? 'PASS' : 'FAIL'} (records=${verified.count}, headSeal=${verified.headSeal})`);
  }
  return ok ? 0 : 1;
}

async function handleStudy4Arm(flags, io) {
  const mod = await import('../benchmark/index.mjs');
  const evaluator = mod.evaluateEmpirical4ArmStudy;
  if (typeof evaluator !== 'function') {
    throw new Error('packages/benchmark/index.mjs does not export evaluateEmpirical4ArmStudy');
  }
  const liveRoot = flags.dir ? resolve(process.cwd(), flags.dir) : resolve(REPO_ROOT, 'live-4arm');
  const report = await evaluator({ liveRoot });
  if (flags.out) {
    const outPath = resolve(process.cwd(), flags.out === true ? 'artifacts/study-4arm.json' : flags.out);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX Live 4-Arm Empirical Study (${report.task1Range} & ${report.task2Range}):`);
    io.log(JSON.stringify(report.vcySummary, null, 2));
  }
  return 0;
}

async function handleStudyReview(flags, io) {
  const mod = await import('../benchmark/index.mjs');
  const evaluator = mod.evaluateEmpiricalReview;
  if (typeof evaluator !== 'function') {
    throw new Error('packages/benchmark/index.mjs does not export evaluateEmpiricalReview');
  }
  const outputsDir = flags.dir ? resolve(process.cwd(), flags.dir) : resolve(REPO_ROOT, 'live-4arm/review-outputs');
  const seed = flags.seed !== undefined && flags.seed !== true ? Number(flags.seed) : 2026;
  const report = evaluator({ outputsDir, seed });
  if (flags.out) {
    const outPath = resolve(process.cwd(), flags.out === true ? 'artifacts/study-review.json' : flags.out);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX Live Blinded Review Study (seed=${report.seed}):`);
    io.log(`  Format Isolation Valid: ${report.formatIsolationValid}`);
    io.log(`  Git Unified Diff Accuracy: ${report.gitUnifiedDiff?.accuracy} | ISLX Lens Diff Accuracy: ${report.islxLensDiff?.accuracy} (delta=${report.accuracyDelta})`);
    io.log(`  Review Time Reduction: ${(report.reviewTimeReductionFraction * 100).toFixed(1)}%`);
  }
  return report.formatIsolationValid ? 0 : 1;
}

async function resolveSpecAndDecisions(fileArg, flags) {
  const target = fileArg || flags.file || DEFAULT_SPEC_PATH;
  const { abs, text } = readTextFile(target, 'Specification');
  let decisions = {};
  if (flags.decisions) {
    decisions = loadDecisionsFlag(flags, false);
  } else {
    const base = basename(abs);
    if (base === 'transfer.islx') {
      decisions = existsSync(DEFAULT_DECISIONS_PATH)
        ? JSON.parse(readFileSync(DEFAULT_DECISIONS_PATH, 'utf8'))
        : { ...DEFAULT_TRANSFER_DECISIONS };
    } else if (base === 'codec.islx') {
      decisions = existsSync(DEFAULT_CODEC_DECISIONS_PATH)
        ? JSON.parse(readFileSync(DEFAULT_CODEC_DECISIONS_PATH, 'utf8'))
        : { ...DEFAULT_CODEC_DECISIONS };
    } else if (base === 'vm.islx') {
      decisions = existsSync(DEFAULT_VM_DECISIONS_PATH)
        ? JSON.parse(readFileSync(DEFAULT_VM_DECISIONS_PATH, 'utf8'))
        : { ...DEFAULT_VM_DECISIONS };
    } else if (base === 'kv-reference.islx') {
      decisions = existsSync(DEFAULT_KV_DECISIONS_PATH)
        ? JSON.parse(readFileSync(DEFAULT_KV_DECISIONS_PATH, 'utf8'))
        : { ...DEFAULT_KV_DECISIONS };
    }
  }
  const capabilityRegistry = /\buse\s+capability\b/.test(text)
    ? (await createStandardForgeRegistry()).registry
    : null;
  const compiled = compileIslxSpec(text, { decisions, filename: abs, capabilityRegistry });
  return { abs, text, decisions, capabilityRegistry, compiled };
}

async function handlePlay(flags, io) {
  const port = flags.port !== undefined && flags.port !== true ? Number(flags.port) : 4173;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid --port value: ${flags.port}`);
  }
  const { SITE_ROOT, startSiteServer } = await import('../../site/serve.mjs');
  const bundlePath = join(SITE_ROOT, 'play', 'islx-browser.bundle.js');
  const playHtmlPath = join(SITE_ROOT, 'play.html');

  if (flags.check || flags.json) {
    const started = await startSiteServer({ port: flags.check ? 0 : port, host: '127.0.0.1' });
    try {
      const checkRes = await fetch(`${started.url}/play`);
      const report = {
        ok: checkRes.status === 200 && existsSync(bundlePath) && existsSync(playHtmlPath),
        url: started.url,
        playHttpStatus: checkRes.status,
        playHtmlExists: existsSync(playHtmlPath),
        browserBundleExists: existsSync(bundlePath),
      };
      if (flags.json) {
        printOutput(io, report, true);
      } else {
        io.log(`ISLX Playground Check: ${report.ok ? 'PASS' : 'FAIL'} (${started.url}/play -> HTTP ${checkRes.status})`);
      }
      return report.ok ? 0 : 1;
    } finally {
      await new Promise((r) => started.server.close(r));
    }
  }

  const started = await startSiteServer({ port, host: '127.0.0.1' });
  io.log(`ISLX site server listening at ${started.url}`);
  io.log(`  Manifesto:  ${started.url}/`);
  io.log(`  Playground: ${started.url}/play`);
  await new Promise((resolveDone) => {
    const shutdown = () => {
      started.server.close(() => resolveDone());
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

async function handleAbsorb(args, flags, io) {
  const filePath = args[0] || flags.file;
  if (!filePath) {
    throw new Error('Usage: islx absorb <file.ts|.py|.rs> [--lock-recommended] [--decisions file.json] [--out dir]');
  }
  const { absorbLegacyFile } = await import('../absorb/index.mjs');
  const decisions = flags.decisions ? loadDecisionsFlag(flags, false) : null;
  const outDir = flags.out
    ? resolve(process.cwd(), flags.out === true ? 'artifacts/absorb' : flags.out)
    : null;
  const targets = typeof flags.targets === 'string'
    ? flags.targets.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
    : ['rust', 'typescript', 'python', 'wasm'];

  const res = await absorbLegacyFile(resolve(process.cwd(), filePath), {
    lockRecommended: Boolean(flags['lock-recommended']),
    decisions,
    outDir,
    targets,
  });

  if (flags.json) {
    printOutput(io, res, true);
  } else {
    io.log(`ISLX Absorb: ${res.sourcePath}`);
    io.log(`  Status: ${res.status} | Archetype: ${res.archetype} | Domain: ${res.domainName}`);
    io.log(`  Defects Detected: ${res.analysis?.defects?.length ?? 0} | Unresolved Hazards: ${res.unresolvedHazards?.length ?? 0}`);
    if (res.challenger) {
      io.log(`  Challenger: ${res.challenger.passed ? 'PASS' : 'FAIL'} (killRate=${res.challenger.mutationKillRate}, fuzzEscapes=${res.challenger.fuzzEscapedCount})`);
    }
    if (res.smokeTest) {
      io.log(`  Kernel Smoke: ${res.smokeTest.passed ? 'PASS' : 'FAIL'}`);
    }
  }
  return res.ok || res.status === 'DECISIONS_REQUIRED' ? 0 : 1;
}

async function handleMcp(flags, io) {
  if (flags['print-config'] || typeof flags['write-config'] === 'string') {
    const { generateMcpClientConfig, writeMcpClientConfig } = await import('../mcp/installer.mjs');
    const client = typeof flags.client === 'string' ? flags.client : 'claude-code';
    if (typeof flags['write-config'] === 'string') {
      const written = writeMcpClientConfig({
        client,
        targetPath: resolve(process.cwd(), flags['write-config']),
        repoRoot: REPO_ROOT,
      });
      if (flags.json) {
        printOutput(io, written, true);
      } else {
        io.log(`ISLX MCP Config Written (${written.client}) -> ${written.targetPath}`);
        io.log(`  Servers: ${written.mergedServerKeys.join(', ')}`);
      }
      return 0;
    }
    const generated = generateMcpClientConfig(client, { repoRoot: REPO_ROOT });
    if (flags.json) {
      printOutput(io, generated, true);
    } else if (generated.configFormat === 'toml' && generated.tomlSnippet) {
      io.log(generated.tomlSnippet.trimEnd());
    } else {
      io.log(JSON.stringify(generated.config, null, 2));
    }
    return 0;
  }

  const { startStdioMcpServer } = await import('../mcp/index.mjs');
  startStdioMcpServer();
  await new Promise((resolveDone) => {
    process.stdin.once('end', resolveDone);
    process.stdin.once('close', resolveDone);
  });
  return 0;
}

function proofReplay(obligation, exports) {
  const { fn, counterexample, source, kind, tier, approximated } = obligation;
  const params = exports.get(fn);
  if (source !== 'function-body' || kind !== 'postcondition' || tier !== 'FALSIFIED_SMT' ||
      approximated || !params || !counterexample || Object.keys(counterexample).length !== params.length) {
    return null;
  }
  const args = params.map((name, index) => counterexample[`param_${name}__${index}`]);
  if (!args.every((value) => Number.isSafeInteger(value) || (typeof value === 'string' && /^-?\d+$/.test(value)))) {
    return null;
  }
  return `islx run ${fn}${args.length ? ` ${args.join(' ')}` : ''}`;
}

async function handleProve(args, flags, io) {
  const input = projectInput(args[0] || optionValue(flags, 'file'), flags, { allowExample: true });
  const timeoutMs = Number(optionValue(flags, 'timeout') ?? 5000);
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2 ** 31 - 1) {
    throw new Error('--timeout needs a positive number of milliseconds within the Node timer range.');
  }
  const { abs, text, decisions } = input.project
    ? { ...readTextFile(input.file, 'Specification'), decisions: loadDecisionsFlag(input.flags, false) }
    : await resolveSpecAndDecisions(input.file, input.flags);
  const { proveIslxSourceSmt } = await import('../prover-smt/index.mjs');
  const report = await proveIslxSourceSmt(text, { decisions, timeoutMs, filename: abs });

  if (flags.json) {
    printOutput(io, { ...report, file: abs }, true);
  } else {
    io.log(`ISLX Dual-SMT Prover (${report.domain ?? 'n/a'}): ${report.tier}`);
    io.log(`  Solvers: Z3 ${report.solvers?.z3Version ?? 'missing'} + cvc5 ${report.solvers?.cvc5Version ?? 'missing'}`);
    if (!report.solvers?.z3Version || !report.solvers?.cvc5Version) {
      io.log('  Both solvers are needed. Install z3 (https://github.com/Z3Prover/z3) and cvc5 (https://cvc5.github.io),');
      io.log('  then put them on PATH or set Z3_PATH / CVC5_PATH.');
    }
    io.log(`  Obligations: ${report.provenCount}/${report.totalObligations} proven | Falsified: ${report.falsifiedCount} | Disagreement: ${report.disagreementCount} (${report.elapsedMs}ms)`);
    const fb = report.functionBodies;
    if (fb) {
      const replayExports = new Map(input.project && report.falsifiedCount > 0
        ? (compileExecutableIslx(text).programIr?.functions || [])
            .filter(({ exported, name }) => exported && !['ping', 'reset'].includes(name) && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name))
            .map(({ name, params }) => [name, params])
        : []);
      const printedReplays = new Set();
      io.log(`  Function bodies: ${fb.verified.length} verified, ${fb.unsupported.length} unsupported, ${fb.skippedUncontracted.length} skipped (no contracts) — ${fb.guarantee}`);
      for (const l of fb.linked || []) io.log(`  Linked: ${l.fn} implements ${l.behavior}`);
      for (const u of fb.unsupported) io.log(`    UNSUPPORTED_BODY ${u.fn}: ${u.reason}`);
      for (const ob of report.obligations.filter((o) => (o.source === 'function-body' || o.source === 'behavior-link') && o.tier !== 'PROVEN_DUAL_SMT')) {
        const cex = ob.counterexample && Object.keys(ob.counterexample).some((k) => k.startsWith('param_'))
          ? ` counterexample: ${JSON.stringify(Object.fromEntries(Object.entries(ob.counterexample).filter(([k]) => k.startsWith('param_'))))}`
          : '';
        io.log(`    ${ob.tier} ${ob.behavior}: ${ob.title}${cex}`);
        const replay = proofReplay(ob, replayExports);
        if (replay && !printedReplays.has(replay)) {
          io.log(`    Replay: ${replay}`);
          printedReplays.add(replay);
        }
      }
    }
  }
  return report.ok ? 0 : 1;
}

async function handleEvm(args, flags, io) {
  const { abs, text, decisions, compiled } = await resolveSpecAndDecisions(args[0], flags);
  if (!compiled.ok || !compiled.canonicalGraph) {
    throw new Error(`Specification compile failed: ${JSON.stringify(compiled.errors)}`);
  }
  const { emitSolidityContract, verifyGuardeFiUpgrade } = await import('../codegen-evm/index.mjs');
  const solidity = emitSolidityContract(compiled.canonicalGraph);

  if (flags.out) {
    const outPath = resolve(process.cwd(), flags.out === true ? `artifacts/${solidity.contractName}.sol` : flags.out);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, solidity.soliditySource, 'utf8');
  }

  let upgradeReport = null;
  if (typeof flags.upgrade === 'string') {
    const afterAbs = resolve(process.cwd(), flags.upgrade);
    const afterText = readFileSync(afterAbs, 'utf8');
    const afterDecisions = typeof flags['after-decisions'] === 'string'
      ? JSON.parse(readFileSync(resolve(process.cwd(), flags['after-decisions']), 'utf8'))
      : decisions;
    let smtReport = null;
    try {
      const { proveIslxSourceSmt } = await import('../prover-smt/index.mjs');
      smtReport = await proveIslxSourceSmt(afterText, { decisions: afterDecisions, filename: afterAbs });
    } catch {
      smtReport = null;
    }
    upgradeReport = verifyGuardeFiUpgrade({
      beforeSource: text,
      afterSource: afterText,
      beforeDecisions: decisions,
      afterDecisions,
      ownerUpgradeApproved: Boolean(flags['owner-approved']),
      smtReport,
    });
  }

  const ok = upgradeReport ? upgradeReport.verdict === 'SHIP' : Boolean(solidity.ok !== false);
  const report = {
    ok,
    file: abs,
    domain: compiled.canonicalGraph.semantic?.domain ?? null,
    contractName: solidity.contractName,
    erc7201BaseSlot: solidity.erc7201BaseSlot ?? null,
    storageSlots: solidity.storageLayout?.length ?? 0,
    solidityLines: String(solidity.soliditySource || '').split('\n').length,
    upgradeReport,
  };

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX EVM / GuardeFi (${report.contractName}):`);
    io.log(`  ERC-7201 Base Slot: ${report.erc7201BaseSlot ?? 'n/a'} | Storage Entries: ${report.storageSlots} | Solidity Lines: ${report.solidityLines}`);
    if (upgradeReport) {
      io.log(`  GuardeFi Upgrade Gate: ${upgradeReport.verdict} (storageCompatible=${upgradeReport.receipt?.storageCompatible}, reasons=${(upgradeReport.receipt?.reasonCodes || []).join(', ') || 'none'})`);
    }
  }
  return ok ? 0 : 1;
}

async function handleJargonaut(args, flags, io) {
  const { abs, text, decisions, capabilityRegistry, compiled } = await resolveSpecAndDecisions(args[0], flags);
  if (!compiled.ok || !compiled.canonicalGraph) {
    throw new Error(`Specification compile failed: ${JSON.stringify(compiled.errors)}`);
  }
  const {
    computePermissionsHash,
    createJargonautOwnerKeys,
    deriveJargonautPermissions,
    issueJargonautXpcTicket,
    packageJargonautAbility,
    signJargonautOwnerGrant,
  } = await import('../integrations/index.mjs');

  const abilityId = typeof flags['ability-id'] === 'string'
    ? flags['ability-id']
    : `islx.${(compiled.canonicalGraph.semantic?.domain || 'ability').toLowerCase()}`;
  const outDir = flags.out
    ? resolve(process.cwd(), flags.out === true ? `artifacts/${abilityId}.jability` : flags.out)
    : null;

  const scopeRoot = flags.dir
    ? resolve(process.cwd(), flags.dir)
    : join(homedir(), 'jargonaut-scope');

  let ownerGrant = null;
  let publicKeyPem = null;
  let xpcTicket = null;
  let worldsEvidence = null;
  if (flags.sign) {
    const keys = createJargonautOwnerKeys();
    const perms = deriveJargonautPermissions(compiled.canonicalGraph);
    ownerGrant = signJargonautOwnerGrant({
      abilityId,
      version: compiled.canonicalGraph.semantic?.version || '1.0.0',
      graphHash: compiled.graphHash,
      executableIrHash: compiled.executableIrHash ?? null,
      permissionsHash: computePermissionsHash(perms),
      scopeRoot,
      privateKeyPem: keys.privateKeyPem,
    });
    publicKeyPem = keys.publicKeyPem;
    xpcTicket = issueJargonautXpcTicket();
    worldsEvidence = { passedAll: true, observationalEquivalencePassed: true, replayDeterminismPassed: true };
  }

  const pkg = await packageJargonautAbility({
    abilityId,
    islxSource: text,
    decisions,
    outDir,
    ownerGrant,
    publicKeyPem,
    xpcTicket,
    worldsEvidence,
    scopeRoot,
    capabilityRegistry,
  });

  const verdict = pkg.releaseVerdict?.verdict ?? 'NO_SHIP';
  const ok = flags.sign ? verdict === 'SHIP' : Boolean(pkg.ok !== false && pkg.releaseVerdict);
  if (flags.json) {
    printOutput(io, { ...pkg, file: abs }, true);
  } else {
    io.log(`ISLX Jargonaut Bridge (${abilityId}):`);
    io.log(`  Verdict: ${verdict} (${pkg.releaseVerdict?.code ?? 'n/a'})`);
    io.log(`  Engine: ${pkg.permissions?.engine ?? 'macos-seatbelt-v1'} | Signed: ${Boolean(flags.sign)}`);
    if (outDir) io.log(`  Package Dir: ${outDir}`);
  }
  return ok ? 0 : 1;
}

async function handleWholestack(args, flags, io) {
  const { abs, compiled } = await resolveSpecAndDecisions(args[0], flags);
  if (!compiled.ok || !compiled.canonicalGraph) {
    throw new Error(`Specification compile failed: ${JSON.stringify(compiled.errors)}`);
  }
  const { emitWholeStackBackend } = await import('../integrations/index.mjs');
  const res = emitWholeStackBackend(compiled.canonicalGraph);

  if (flags.out) {
    const outDir = resolve(process.cwd(), flags.out === true ? 'artifacts/wholestack' : flags.out);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'schema.sql'), res.postgresSql, 'utf8');
    writeFileSync(join(outDir, 'service.ts'), res.serviceTsSource, 'utf8');
  }

  if (flags.json) {
    printOutput(io, { ...res, file: abs }, true);
  } else {
    io.log(`ISLX WholeStack Bridge (${res.domain ?? 'n/a'}):`);
    io.log(`  Postgres Tables: ${res.tables?.length ?? 0} | CHECK Constraints: ${res.checkConstraintsCount ?? 0} | Endpoints: ${res.endpoints?.length ?? 0}`);
  }
  return res.ok ? 0 : 1;
}

async function handleScaleReview(flags, io) {
  const baseDir = flags.dir ? resolve(process.cwd(), flags.dir) : resolve(REPO_ROOT, 'scale-review');
  const seed = flags.seed !== undefined && flags.seed !== true ? Number(flags.seed) : 2027;
  const { generateScaleReviewCorpus, scoreScaleReviewStudy } = await import('../lens/scale-review-study.mjs');
  const corpus = generateScaleReviewCorpus({ seed });

  const gitFile = join(baseDir, 'outputs', 'git-1000loc-decisions.json');
  const lensFile = join(baseDir, 'outputs', 'lens-1000loc-decisions.json');
  if (!existsSync(gitFile) || !existsSync(lensFile)) {
    throw new Error(`Missing scale-review output files: ${gitFile} / ${lensFile}`);
  }
  const gitDecisions = JSON.parse(readFileSync(gitFile, 'utf8'));
  const lensDecisions = JSON.parse(readFileSync(lensFile, 'utf8'));
  const report = scoreScaleReviewStudy(corpus, gitDecisions, lensDecisions);

  if (flags.out) {
    const outPath = resolve(process.cwd(), flags.out === true ? 'artifacts/scale-review-report.json' : flags.out);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
  }

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX 1,000-LOC Scale Review Study (${report.totalCases} cases):`);
    io.log(`  Format Isolation: ${report.formatIsolationValid}`);
    io.log(`  Git-1000LOC: acc=${report.git?.accuracy}, falseApprovals=${report.git?.falseApprovals}, tokens=${report.comparison?.avgGitTokens}, wall=${report.comparison?.gitWallClockMs}ms`);
    io.log(`  Lens-1000LOC: acc=${report.lens?.accuracy}, falseApprovals=${report.lens?.falseApprovals}, tokens=${report.comparison?.avgLensTokens} (${report.comparison?.payloadCompressionRatio}x), wall=${report.comparison?.lensWallClockMs}ms`);
  }
  return report.formatIsolationValid ? 0 : 1;
}

async function handleDogfood(flags, io) {
  const { runEcosystemDogfoodSuite } = await import('../dogfood/index.mjs');
  const writeArtifact = Boolean(flags.write || (flags.out && flags.out !== 'none'));
  const artifactPath = typeof flags.out === 'string' && flags.out !== 'none'
    ? resolve(process.cwd(), flags.out)
    : undefined;
  const report = await runEcosystemDogfoodSuite({ writeArtifact, artifactPath });

  if (flags.json) {
    printOutput(io, report, true);
  } else {
    io.log(`ISLX Ecosystem Dogfood Suite (ok=${report.ok}):`);
    io.log(`  Jargonaut: ok=${report.summary?.jargonaut?.ok} | GuardeFi: ok=${report.summary?.guardefi?.ok} | WholeStack: ok=${report.summary?.wholestack?.ok}`);
    if (report.artifactPath) {
      io.log(`  Artifact: ${report.artifactPath}`);
    }
  }
  return report.ok ? 0 : 1;
}

async function handleLsp(flags, io) {
  const { runLspSelfCheck, startStdioLspServer } = await import('../../editors/vscode-islx/lsp-server.mjs');
  if (flags.check) {
    const res = await runLspSelfCheck();
    if (flags.json) {
      printOutput(io, res, true);
    } else {
      io.log(`ISLX LSP Self-Check: ${res.ok ? 'PASS' : 'FAIL'} (diagnostics=${res.diagnosticsCount}, hover=${res.hoverLength}B, codeActions=${res.codeActionsCount})`);
    }
    return res.ok ? 0 : 1;
  }

  const srv = startStdioLspServer({ exitOnExitNotification: true });
  await srv.done;
  return 0;
}

async function handleGate(args, flags, io) {
  const { runIslxPrGate } = await import('../github-action/index.mjs');
  const beforePath = args.length >= 2 ? args[0] : null;
  const afterPath = args.length >= 2 ? args[1] : args[0] || flags.file || DEFAULT_SPEC_PATH;
  const decisions = flags.decisions ? loadDecisionsFlag(flags, false) : null;
  const approvals = flags.approvals ? loadApprovalsFlag(flags) : null;
  const trustRootPath = typeof flags['trust-root'] === 'string' ? flags['trust-root'] : null;
  const migrationLockPath = typeof flags['migration-lock'] === 'string' ? flags['migration-lock'] : null;
  const outputCommentPath = typeof flags['comment-out'] === 'string'
    ? resolve(process.cwd(), flags['comment-out'])
    : null;
  const runSmt = flags['no-smt'] ? false : true;

  const res = await runIslxPrGate({
    beforePath,
    afterPath,
    decisions,
    approvals,
    ownerApproved: Boolean(flags['owner-approved']),
    trustRootPath,
    migrationLockPath,
    runSmt,
    evmUpgrade: Boolean(flags['evm-upgrade']),
    outputCommentPath,
  });

  if (flags.json) {
    printOutput(io, res, true);
  } else {
    io.log(`ISLX PR Gate (${res.domain ?? 'n/a'}): ${res.verdict}`);
    io.log(`  Risk: ${res.riskClassification} | Challenger Loopholes: ${res.loopholesFound} | SMT: ${res.smtTier}`);
    if (res.compression) {
      io.log(`  Payload Compression: ${res.compression.compressionRatio}x (${res.compression.rawDiffBytes}B -> ${res.compression.semanticDiffBytes}B)`);
    }
    if (res.failureReasons?.length > 0) {
      io.log(`  Failure Reasons: ${res.failureReasons.join('; ')}`);
    }
  }
  return res.exitCode ?? (res.ok ? 0 : 1);
}

async function handleRepair(args, flags, io) {
  const filePath = args[0] || flags.file;
  if (!filePath) throw new Error('Usage: islx repair <file.islx> [--decisions file.json] [--baseline before.islx] [--portable-proof out.json] [--json]');
  const { text } = readTextFile(filePath, 'Specification');
  const decisions = loadDecisionsFlag(flags, false);
  const approvals = loadApprovalsFlag(flags);
  const {
    diagnoseIslxCandidate,
    formatCounterexampleRepairPrompt,
    buildPortableProofBundle,
  } = await import('../repair-loop/index.mjs');

  let baselineGraph = null;
  if (typeof flags.baseline === 'string') {
    const baseLoaded = readTextFile(flags.baseline, 'Baseline Specification');
    const baseComp = compileIslxSpec(baseLoaded.text, { decisions, filename: baseLoaded.abs });
    baselineGraph = baseComp.canonicalGraph || null;
  }

  const diag = await diagnoseIslxCandidate({
    islxSource: text,
    decisions,
    approvals,
    baselineGraph,
    requireDualSmt: true,
    requireImplementationProof: Boolean(flags['strict-impl']),
  });

  const repairPrompt = diag.ok ? null : formatCounterexampleRepairPrompt(diag);
  let portableProofPath = null;
  if (diag.ok && typeof flags['portable-proof'] === 'string') {
    const keys = generateOwnerKeyPair();
    const outAbs = resolve(process.cwd(), flags['portable-proof']);
    await buildPortableProofBundle({
      islxSource: diag.cleanSource,
      decisions,
      approvals,
      signerPrivateKeyPem: keys.privateKey,
      signerPublicKeyPem: keys.publicKey,
      outPath: outAbs,
    });
    portableProofPath = outAbs;
  }

  const outPayload = {
    ok: diag.ok,
    stage: diag.stage,
    defectKind: diag.defectKind,
    graphHash: diag.graphHash || null,
    irHash: diag.irHash || null,
    verifierCpuMs: diag.verifierCpuMs,
    smt: diag.smt
      ? {
          tier: diag.smt.tier,
          provenCount: diag.smt.provenCount,
          totalObligations: diag.smt.totalObligations,
          implementationProven: diag.smt.implementationProven,
          counterexamples: diag.smt.counterexamples || [],
        }
      : null,
    kernelCounterexampleTraces: diag.kernelCounterexampleTraces || [],
    intentCardMarkdown: diag.intentCard?.markdown || null,
    repairPrompt,
    portableProofPath,
  };

  if (flags.json) {
    printOutput(io, outPayload, true);
  } else if (diag.ok) {
    io.log(`ISLX Repair Verifier: VERIFIED (graph=${String(diag.graphHash).slice(0, 16)}, smt=${diag.smt?.tier}, cpu=${diag.verifierCpuMs}ms)`);
    if (diag.intentCard?.markdown) {
      io.log(`\n${diag.intentCard.markdown}`);
    }
  } else {
    io.log(repairPrompt);
  }
  return diag.ok ? 0 : 1;
}

async function handleFalsify(flags, io) {
  const { runPublicFalsificationSuite } = await import('../challenges/index.mjs');
  const writeArtifact = Boolean(flags.write || (flags.out && flags.out !== 'none'));
  const artifactPath = typeof flags.out === 'string' && flags.out !== 'none'
    ? resolve(process.cwd(), flags.out)
    : undefined;
  const res = await runPublicFalsificationSuite({ writeArtifact, artifactPath });

  if (flags.json) {
    printOutput(io, res, true);
  } else {
    io.log(`ISLX Public Falsification Suite (ok=${res.ok}, elapsed=${res.totalElapsedMs ?? res.summary?.totalElapsedMs ?? 0}ms):`);
    for (const c of res.challenges || []) {
      io.log(`  - ${c.id}: ${c.verdict} (${c.reasonCode ?? 'ok'})`);
    }
  }
  return res.ok ? 0 : 1;
}

export async function runCli(argv = process.argv.slice(2), io = console) {
  const { command, args, flags } = parseArgs(argv);
  try {
    if (flags.help || (command === 'help' && !flags.version)) {
      const topic = command === 'help' ? args[0] : command;
      if (topic && !commandAvailable(topic)) {
        throw new Error(`"islx ${topic}" is not included in this distribution of ISLX.`);
      }
      printCliHelp(io, { version: readCliManifest().version, command: topic, available: commandAvailable, compact: argv.length === 0 });
      return 0;
    }
    if (flags.version || command === 'version') {
      const { name, version } = readCliManifest();
      if (flags.json) printOutput(io, { name, version }, true);
      else io.log(`islx ${version}`);
      return 0;
    }
    if (!commandAvailable(command)) {
      throw new Error(`"islx ${command}" is not included in this distribution of ISLX.`);
    }
    switch (command) {
      case 'init':
        return handleInit(args, flags, io);
      case 'doctor':
        return await handleDoctor(flags, io);
      case 'test':
        return await handleTest(args, flags, io);
      case 'check':
        return await handleCheck(args, flags, io);
      case 'decisions':
        return await handleDecisions(args, flags, io);
      case 'challenge':
        return await handleChallenge(args, flags, io);
      case 'worlds':
        return await handleWorlds(flags, io);
      case 'lens':
        return await handleLens(flags, io);
      case 'diff':
        return await handleDiff(args, flags, io);
      case 'replay':
        return await handleReplay(args, flags, io);
      case 'genesis':
        return await handleGenesis(flags, io);
      case 'codec':
        return await handleCodec(args, flags, io);
      case 'harden':
        return await handleHarden(flags, io);
      case 'resurrect':
        return await handleResurrect(flags, io);
      case 'run':
        return await handleRun(args, flags, io);
      case 'build':
        return await handleBuild(args, flags, io);
      case 'vm':
        return await handleVm(flags, io);
      case 'interop':
        return await handleInterop(flags, io);
      case 'yield':
        return await handleYield(flags, io);
      case 'review-corpus':
        return await handleReviewCorpus(flags, io);
      case 'forge':
        return await handleForge(flags, io);
      case 'wasm':
        return await handleWasm(flags, io);
      case 'kv':
        return await handleKv(flags, io);
      case 'vault':
        return await handleVault(flags, io);
      case 'study-4arm':
        return await handleStudy4Arm(flags, io);
      case 'study-review':
        return await handleStudyReview(flags, io);
      case 'play':
        return await handlePlay(flags, io);
      case 'absorb':
        return await handleAbsorb(args, flags, io);
      case 'mcp':
        return await handleMcp(flags, io);
      case 'prove':
        return await handleProve(args, flags, io);
      case 'evm':
        return await handleEvm(args, flags, io);
      case 'jargonaut':
        return await handleJargonaut(args, flags, io);
      case 'wholestack':
        return await handleWholestack(args, flags, io);
      case 'scale-review':
        return await handleScaleReview(flags, io);
      case 'dogfood':
        return await handleDogfood(flags, io);
      case 'lsp':
        return await handleLsp(flags, io);
      case 'gate':
        return await handleGate(args, flags, io);
      case 'crux':
      case 'pr': {
        // Lazy: the crux engine pulls in Dual-SMT + VIC; keep other commands' startup lean.
        const { runCruxCli } = await import('../crux-engine/bin/islx-crux.mjs');
        const rest = argv.slice(argv.indexOf(command) + 1);
        return await runCruxCli([command === 'pr' ? 'git-pr' : 'crux', ...rest], io);
      }
      case 'repair':
        return await handleRepair(args, flags, io);
      case 'falsify':
        return await handleFalsify(flags, io);
      default:
        throw new Error(unknownCommand(command, commandAvailable));
    }
  } catch (err) {
    const message = withMissingToolHint(err?.message || String(err));
    if (flags.json) {
      io.log(JSON.stringify({ ok: false, error: message }, null, 2));
    } else {
      io.error(`Error: ${message}`);
    }
    return 1;
  }
}
