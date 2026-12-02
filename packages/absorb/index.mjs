// Frontier 2 — `islx absorb`: Legacy Code Ingestion, Silent-Decision Extractor
// & Verified Replacement Compiler.
// Zero external dependencies, deterministic static analysis, ISLX Decision Compiler
// hazard surfacing, Challenger loophole proof, kernel smoke verification, and
// multi-target replacement emission (`rust`, `typescript`, `python`, `.wasm`).

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { compileIslxSpec, runChallenger } from '../core/index.mjs';
import { compileExecutableIslx, createKernelInstance } from '../kernel/index.mjs';
import { compileIrToRustBinary, emitRustSource } from '../codegen-rust/index.mjs';
import {
  compileIrToPython,
  compileIrToTypeScript,
  emitPythonSource,
  emitTypeScriptSource,
} from '../codegen-targets/index.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';
import {
  DEFECT_CATALOG,
  SILENT_ASSUMPTION_CATEGORIES,
  SUPPORTED_LANGUAGES,
  analyzeLegacySource,
  classifyArchetype,
  detectLanguage,
  detectStaticDefects,
  extractEntrypoints,
  extractExternalEffects,
  extractSilentAssumptions,
  extractStateStructures,
} from './analyzers.mjs';
import {
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  buildWasmGuardIslxSource,
  deriveDomainName,
  synthesizeIslxMigration,
} from './synthesizer.mjs';

export {
  SUPPORTED_LANGUAGES,
  SILENT_ASSUMPTION_CATEGORIES,
  DEFECT_CATALOG,
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  detectLanguage,
  extractStateStructures,
  extractEntrypoints,
  extractExternalEffects,
  detectStaticDefects,
  extractSilentAssumptions,
  classifyArchetype,
  analyzeLegacySource,
  deriveDomainName,
  buildWasmGuardIslxSource,
  synthesizeIslxMigration,
};

async function runLedgerSmokeTest(programIr) {
  const inst = createKernelInstance(programIr);
  await inst.reset({ initialBalances: { alice: 1000, bob: 200 } });

  const checks = [];
  let submitCalls = 0;
  let lookupCalls = 0;

  const effectHandler = async (effectName, args) => {
    if (effectName === 'reserve' || effectName === 'settle' || effectName === 'webhook' || effectName === 'freeze') {
      return { ok: true };
    }
    if (effectName === 'submit') {
      submitCalls += 1;
      if (args.key === 'tx-timeout') {
        return { status: 'timeout' };
      }
      return { status: 'confirmed', providerTxId: `prov_${args.key}` };
    }
    if (effectName === 'lookup') {
      lookupCalls += 1;
      return { status: 'confirmed', providerTxId: `reconciled_${args.key}` };
    }
    return { ok: true };
  };

  // 1. Unauthorized actor !== sender MUST be rejected
  const unauth = await inst.call(
    'transfer',
    {
      key: 'tx-unauth',
      actor: 'mallory',
      sender: 'alice',
      reviewedRecipient: 'bob',
      requestedRecipient: 'bob',
      amount: 100,
    },
    effectHandler,
  );
  checks.push({
    name: 'reject-unauthorized-actor',
    passed: unauth.ok === false && unauth.code === 'unauthorized-actor',
    result: unauth,
  });

  // 2. Non-integer float amount MUST be rejected
  const floatRes = await inst.call(
    'transfer',
    {
      key: 'tx-float',
      actor: 'alice',
      sender: 'alice',
      reviewedRecipient: 'bob',
      requestedRecipient: 'bob',
      amount: 10.5,
    },
    effectHandler,
  );
  checks.push({
    name: 'reject-float-currency',
    passed: floatRes.ok === false && floatRes.code === 'invalid-integer-minor-units',
    result: floatRes,
  });

  // 3. Timeout reconciles via lookup instead of blind retry (exactly 1 submit + 1 lookup)
  const timeoutRes = await inst.call(
    'transfer',
    {
      key: 'tx-timeout',
      actor: 'alice',
      sender: 'alice',
      reviewedRecipient: 'bob',
      requestedRecipient: 'bob',
      amount: 300,
    },
    effectHandler,
  );
  checks.push({
    name: 'reconcile-timeout-via-lookup',
    passed: timeoutRes.ok === true && timeoutRes.status === 'completed' && submitCalls === 1 && lookupCalls === 1,
    result: { timeoutRes, submitCalls, lookupCalls },
  });

  // 4. Duplicate webhook does NOT double-credit recipient
  const beforeState = await inst.call('inspectState', {}, effectHandler);
  const dupHook = await inst.call(
    'onWebhook',
    {
      deliveryId: 'deliv-1',
      key: 'tx-timeout',
      providerStatus: 'confirmed',
      amount: 300,
      recipient: 'bob',
    },
    effectHandler,
  );
  const afterState = await inst.call('inspectState', {}, effectHandler);
  checks.push({
    name: 'idempotent-duplicate-webhook',
    passed:
      dupHook.ok === true &&
      dupHook.idempotent === true &&
      beforeState.accounts.bob.available === 500 &&
      afterState.accounts.bob.available === 500 &&
      afterState.accounts.alice.available + afterState.accounts.bob.available === 1200,
    result: { dupHook, alice: afterState.accounts.alice.available, bob: afterState.accounts.bob.available },
  });

  return {
    passed: checks.every((c) => c.passed),
    archetype: 'ledger',
    checks,
  };
}

async function runKvSmokeTest(programIr) {
  const inst = createKernelInstance(programIr);
  let lastSnapshot = null;
  const effectHandler = async (effectName, args) => {
    if (effectName === 'writeJournal') {
      lastSnapshot = args;
      return { ok: true };
    }
    if (effectName === 'readJournal') {
      return lastSnapshot || {};
    }
    return { ok: true };
  };

  await inst.reset({}, effectHandler);
  const checks = [];

  // 1. Put with TTL = 100 at nowMs = 1000 -> expiresAtMs = 1100
  const p1 = await inst.call('put', { key: 'sess:1', value: 'v1', nowMs: 1000, ttlMs: 100 }, effectHandler);
  const gLive = await inst.call('get', { key: 'sess:1', nowMs: 1099 }, effectHandler);
  const gExactExpiry = await inst.call('get', { key: 'sess:1', nowMs: 1100 }, effectHandler);
  checks.push({
    name: 'strict-ttl-boundary-at-expiry',
    passed: p1.ok === true && p1.version === 1 && gLive.found === true && gExactExpiry.found === false,
    result: { p1, gLiveFound: gLive.found, gExactExpiryFound: gExactExpiry.found },
  });

  // 2. Delete + compact + re-put MUST preserve monotonic version (v2, NOT v1 -> eliminates ABA bug!)
  const p2 = await inst.call('put', { key: 'sess:aba', value: 'first', nowMs: 2000 }, effectHandler);
  const d1 = await inst.call('del', { key: 'sess:aba', nowMs: 2005, expectedVersion: 1 }, effectHandler);
  const cmp = await inst.call('compact', { nowMs: 2010 }, effectHandler);
  const p3 = await inst.call('put', { key: 'sess:aba', value: 'recreated', nowMs: 2020 }, effectHandler);
  checks.push({
    name: 'monotonic-version-prevents-aba',
    passed: p2.version === 1 && d1.deleted === true && d1.maxVersion === 1 && cmp.status === 'compacted' && p3.version === 2,
    result: { firstVersion: p2.version, maxAfterDelete: d1.maxVersion, recreatedVersion: p3.version },
  });

  // 3. CAS mismatch rejected cleanly
  const casBad = await inst.call(
    'put',
    { key: 'sess:aba', value: 'stale', nowMs: 2025, expectedVersion: 1 },
    effectHandler,
  );
  checks.push({
    name: 'reject-cas-version-mismatch',
    passed: casBad.ok === false && casBad.code === 'cas-mismatch',
    result: casBad,
  });

  // 4. Duplicate webhook delivery does NOT double-credit
  const w1 = await inst.call(
    'processWebhook',
    { deliveryId: 'wh-42', accountId: 'acct-1', amountMinorUnits: 500 },
    effectHandler,
  );
  const w2 = await inst.call(
    'processWebhook',
    { deliveryId: 'wh-42', accountId: 'acct-1', amountMinorUnits: 500 },
    effectHandler,
  );
  checks.push({
    name: 'idempotent-webhook-dedup',
    passed: w1.ok === true && w1.balance === 500 && w2.ok === true && w2.idempotent === true && w2.balance === 500,
    result: { w1, w2 },
  });

  return {
    passed: checks.every((c) => c.passed),
    archetype: 'kv',
    checks,
  };
}

async function runCodecSmokeTest(programIr) {
  const inst = createKernelInstance(programIr);
  const checks = [];

  // 1. Valid lossless encode/decode round-trip
  const sampleB64 = Buffer.from('islx-verified-vault-payload', 'utf8').toString('base64');
  const enc = await inst.call('encode', { dataBase64: sampleB64 });
  const dec = await inst.call('decode', { frameBase64: enc.frameBase64, maxOutputBytes: 1024 });
  checks.push({
    name: 'lossless-isx1-roundtrip',
    passed: enc.ok === true && dec.ok === true && dec.dataBase64 === sampleB64,
    result: { framedBytes: enc.framedBytes, rawBytes: dec.rawBytes },
  });

  // 2. Decompression bomb (rawLength=0x40000000 > maxOutputBytes=64) rejected BEFORE allocation
  const bombHdr = Buffer.alloc(13);
  bombHdr.write('ISX1', 0, 'ascii');
  bombHdr[4] = 0;
  bombHdr.writeUInt32BE(0x40000000, 5);
  bombHdr.writeUInt32BE(0, 9);
  const bombRes = await inst.call('decode', { frameBase64: bombHdr.toString('base64'), maxOutputBytes: 64 });
  checks.push({
    name: 'reject-decompression-bomb-before-alloc',
    passed: bombRes.ok === false && bombRes.code === 'output-budget-exceeded',
    result: bombRes,
  });

  // 3. Corrupted CRC32 rejected fail-closed
  const corruptBuf = Buffer.from(enc.frameBase64, 'base64');
  corruptBuf[corruptBuf.length - 1] ^= 0xff;
  const corruptRes = await inst.call('decode', {
    frameBase64: corruptBuf.toString('base64'),
    maxOutputBytes: 1024,
  });
  checks.push({
    name: 'reject-corrupt-crc32-fail-closed',
    passed: corruptRes.ok === false && corruptRes.code === 'checksum-mismatch',
    result: corruptRes,
  });

  // 4. Checked i64 arithmetic traps overflow (instead of Rust wrapping_mul/add) + enforces actor == sender
  const ovfRes = await inst.call('checkedEscrowMath', {
    actor: 'alice',
    sender: 'alice',
    available: '9223372036854775807',
    amount: '9223372036854775807',
    feeBps: '100',
  });
  const unauthRes = await inst.call('checkedEscrowMath', {
    actor: 'eve',
    sender: 'alice',
    available: '1000',
    amount: '100',
    feeBps: '25',
  });
  checks.push({
    name: 'trap-integer-overflow-and-enforce-actor',
    passed:
      ovfRes.ok === false &&
      ovfRes.code === 'integer-overflow' &&
      unauthRes.ok === false &&
      unauthRes.code === 'unauthorized-actor',
    result: { ovfRes, unauthRes },
  });

  return {
    passed: checks.every((c) => c.passed),
    archetype: 'codec',
    checks,
  };
}

async function runKernelSmokeTest(archetype, programIr) {
  if (!programIr) {
    return { passed: false, archetype, checks: [], error: 'Missing executable ProgramIR' };
  }
  if (archetype === 'kv') return await runKvSmokeTest(programIr);
  if (archetype === 'codec') return await runCodecSmokeTest(programIr);
  return await runLedgerSmokeTest(programIr);
}

async function compileReplacementTargets({
  programIr,
  wasmGuardIslxSource,
  domainName,
  targets,
  outDir,
  islxSource,
  effectiveDecisions,
}) {
  const requested = Array.isArray(targets) && targets.length > 0
    ? targets.map((t) => String(t).toLowerCase())
    : ['rust', 'typescript', 'python', 'wasm'];

  const stem = domainName.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  const replacement = {
    targets: requested,
    outDir: outDir ? resolve(outDir) : null,
    sources: {},
    artifacts: {},
    errors: [],
  };

  if (outDir) {
    const absOut = resolve(outDir);
    mkdirSync(absOut, { recursive: true });
    const islxPath = join(absOut, `${stem}.islx`);
    const decisionsPath = join(absOut, `${stem}.decisions.json`);
    writeFileSync(islxPath, islxSource, 'utf8');
    writeFileSync(decisionsPath, `${JSON.stringify(effectiveDecisions, null, 2)}\n`, 'utf8');
    replacement.artifacts.islxPath = islxPath;
    replacement.artifacts.decisionsPath = decisionsPath;
  }

  for (const target of requested) {
    if (target === 'rust' || target === 'rs') {
      const emitted = emitRustSource(programIr);
      if (!emitted.ok) {
        replacement.errors.push(`rust: ${emitted.errors.join('; ')}`);
      } else {
        replacement.sources.rust = emitted.rustSource;
        if (outDir) {
          const built = compileIrToRustBinary(programIr, {
            outDir,
            binaryName: `${stem}_rs`,
          });
          replacement.artifacts.rust = {
            ok: built.ok,
            rustPath: built.rustPath,
            binaryPath: built.binaryPath,
            compileMs: built.compileMs,
            errors: built.errors,
          };
          if (!built.ok) replacement.errors.push(`rust-build: ${(built.errors || []).join('; ')}`);
        }
      }
    } else if (target === 'typescript' || target === 'ts') {
      try {
        const emitted = emitTypeScriptSource(programIr);
        replacement.sources.typescript = emitted.tsSource;
        if (outDir) {
          const built = compileIrToTypeScript(programIr, {
            outDir,
            fileStem: `${stem}_ts`,
          });
          replacement.artifacts.typescript = {
            ok: built.ok,
            tsPath: built.tsPath,
            mjsPath: built.mjsPath,
            compileMs: built.compileMs,
            errors: built.errors,
          };
          if (!built.ok) replacement.errors.push(`typescript-build: ${(built.errors || []).join('; ')}`);
        }
      } catch (err) {
        replacement.errors.push(`typescript: ${err instanceof Error ? err.message : String(err)}`);
      }
    } else if (target === 'python' || target === 'py') {
      try {
        const emitted = emitPythonSource(programIr);
        replacement.sources.python = emitted.pySource;
        if (outDir) {
          const built = compileIrToPython(programIr, {
            outDir,
            fileStem: `${stem}_py`,
          });
          replacement.artifacts.python = {
            ok: built.ok,
            pyPath: built.pyPath,
            compileMs: built.compileMs,
            errors: built.errors,
          };
          if (!built.ok) replacement.errors.push(`python-build: ${(built.errors || []).join('; ')}`);
        }
      } catch (err) {
        replacement.errors.push(`python: ${err instanceof Error ? err.message : String(err)}`);
      }
    } else if (target === 'wasm') {
      // Compile pure-numeric Wasm safety guard companion module to real W3C `.wasm` bytecode
      const guardCompiled = compileExecutableIslx(wasmGuardIslxSource, { domain: `${domainName}WasmGuard` });
      if (!guardCompiled.ok || !guardCompiled.programIr) {
        replacement.errors.push(`wasm-guard-ir: ${JSON.stringify(guardCompiled.errors)}`);
      } else {
        const wasmOutFile = outDir ? join(resolve(outDir), `${stem}_guard.wasm`) : null;
        const wasmRes = await compileIrToWasm(guardCompiled.programIr, { outFile: wasmOutFile });
        replacement.artifacts.wasm = {
          ok: wasmRes.ok,
          valid: wasmRes.valid,
          byteLength: wasmRes.wasmBytes ? wasmRes.wasmBytes.length : 0,
          exportedFunctions: wasmRes.exports ? Object.keys(wasmRes.exports).filter((k) => typeof wasmRes.exports[k] === 'function') : [],
          outFile: wasmRes.outFile,
          compileMs: wasmRes.compileMs,
          errors: wasmRes.errors,
        };
        if (wasmRes.ok && wasmRes.wasmBytes) {
          replacement.sources.wasmBase64 = Buffer.from(wasmRes.wasmBytes).toString('base64');
        } else {
          replacement.errors.push(`wasm-compile: ${JSON.stringify(wasmRes.errors)}`);
        }
      }
    }
  }

  replacement.ok = replacement.errors.length === 0;
  return replacement;
}

/**
 * Absorb a legacy TypeScript, Python, or Rust source string:
 *  1. Deterministically extracts state structures, entrypoints, external effects,
 *     silent unapproved business assumptions, and concrete static defect findings.
 *  2. Synthesizes a canonical, executable `.islx` domain + `implementation` fixing
 *     every structural defect while surfacing silent assumptions as explicit ISLX
 *     Decision Compiler hazards (`allDecisionsResolved: false`) when `decisions === null`.
 *  3. When `decisions` are provided (or `lockRecommended: true`), compiles through
 *     `compileIslxSpec`, proves 0 loopholes via `runChallenger`, runs kernel smoke
 *     execution, and optionally emits verified replacement code (`rust`, `typescript`,
 *     `python`, `.wasm`).
 */
export async function absorbLegacySource({
  source,
  filename = 'legacy.ts',
  language = null,
  decisions = null,
  lockRecommended = false,
  compileReplacement = true,
  targets = ['rust', 'typescript', 'python', 'wasm'],
  outDir = null,
} = {}) {
  const analysis = analyzeLegacySource(source, { filename, language });
  const migration = synthesizeIslxMigration(analysis);

  const hasExplicitDecisions =
    decisions !== null &&
    decisions !== undefined &&
    typeof decisions === 'object' &&
    Object.keys(decisions).length > 0;

  let decisionMode = 'unresolved-review';
  let effectiveDecisions = {};
  if (hasExplicitDecisions) {
    decisionMode = 'explicit';
    effectiveDecisions = { ...decisions };
  } else if (lockRecommended === true) {
    decisionMode = 'lock-recommended';
    effectiveDecisions = { ...migration.recommendedDecisions };
  }

  const compiled = compileIslxSpec(migration.islxSource, {
    decisions: effectiveDecisions,
    filename: `${migration.domainName}.islx`,
  });

  if (!compiled.ok || !compiled.canonicalGraph) {
    return {
      ok: false,
      status: 'COMPILE_FAILED',
      decisionMode,
      analysis,
      domainName: migration.domainName,
      archetype: migration.archetype,
      islxSource: migration.islxSource,
      recommendedDecisions: migration.recommendedDecisions,
      fixedDefects: migration.fixedDefects,
      hazardMappings: migration.hazardMappings,
      hazards: compiled.hazards || [],
      unresolvedHazards: compiled.unresolvedHazards || [],
      allDecisionsResolved: false,
      graphHash: compiled.graphHash || null,
      executableIrHash: compiled.executableIrHash || null,
      challenger: null,
      smokeTest: null,
      replacement: null,
      errors: compiled.errors || [],
    };
  }

  // If decisions are unresolved, halt BEFORE emitting unapproved replacement code
  if (!compiled.allDecisionsResolved) {
    return {
      ok: true,
      status: 'DECISIONS_REQUIRED',
      decisionMode,
      analysis,
      domainName: migration.domainName,
      archetype: migration.archetype,
      islxSource: migration.islxSource,
      recommendedDecisions: migration.recommendedDecisions,
      fixedDefects: migration.fixedDefects,
      hazardMappings: migration.hazardMappings,
      hazards: compiled.hazards,
      unresolvedHazards: compiled.unresolvedHazards,
      allDecisionsResolved: false,
      graphHash: compiled.graphHash,
      executableIrHash: compiled.executableIrHash,
      challenger: null,
      smokeTest: null,
      replacement: null,
      errors: [],
    };
  }

  // Decisions are locked: run Challenger (0 loopholes), kernel smoke tests, and optional codegen!
  const challenger = runChallenger(compiled.canonicalGraph);
  const programIr = compiled.executableIr;
  const smokeTest = await runKernelSmokeTest(migration.archetype, programIr);

  let replacement = null;
  if (compileReplacement && challenger.passed && smokeTest.passed && programIr) {
    replacement = await compileReplacementTargets({
      programIr,
      wasmGuardIslxSource: migration.wasmGuardIslxSource,
      domainName: migration.domainName,
      targets,
      outDir,
      islxSource: migration.islxSource,
      effectiveDecisions,
    });
  }

  const allOk =
    compiled.ok &&
    compiled.allDecisionsResolved &&
    challenger.passed &&
    challenger.loopholesFound.length === 0 &&
    smokeTest.passed &&
    (!compileReplacement || Boolean(replacement?.ok));

  return {
    ok: allOk,
    status: allOk ? 'VERIFIED_MIGRATION' : 'VERIFICATION_FAILED',
    decisionMode,
    analysis,
    domainName: migration.domainName,
    archetype: migration.archetype,
    islxSource: migration.islxSource,
    appliedDecisions: effectiveDecisions,
    recommendedDecisions: migration.recommendedDecisions,
    fixedDefects: migration.fixedDefects,
    hazardMappings: migration.hazardMappings,
    hazards: compiled.hazards,
    unresolvedHazards: compiled.unresolvedHazards,
    allDecisionsResolved: compiled.allDecisionsResolved,
    graphHash: compiled.graphHash,
    executableIrHash: compiled.executableIrHash,
    challenger: {
      passed: challenger.passed,
      domainArchetype: challenger.domainArchetype,
      loopholesFound: challenger.loopholesFound,
      loopholeCount: challenger.loopholesFound.length,
      mutationKillRate: challenger.mutationKillRate,
      fuzzEscapedCount: challenger.fuzzAudit?.escapedCount ?? 0,
      satisfiabilityPassed: Boolean(challenger.satisfiability?.passed),
    },
    smokeTest,
    replacement,
    errors: replacement && !replacement.ok ? replacement.errors : [],
  };
}

export async function absorbLegacyFile(filePath, options = {}) {
  const absPath = resolve(String(filePath));
  const source = readFileSync(absPath, 'utf8');
  const filename = options.filename || basename(absPath);
  const res = await absorbLegacySource({
    ...options,
    source,
    filename,
  });
  return {
    ...res,
    sourcePath: absPath,
  };
}
