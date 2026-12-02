import { spawn } from 'node:child_process';
import {
  appendFileSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createJournal } from './journal.mjs';

const JOURNAL_MODULE_URL = pathToFileURL(
  new URL('./journal.mjs', import.meta.url).pathname
).href;

function runSigkillPhase(rootDir) {
  return new Promise((resolve, reject) => {
    const ns = 'sigkill-recovery';
    const childCode = `
      import { createJournal } from ${JSON.stringify(JOURNAL_MODULE_URL)};
      const j = createJournal({ durableDir: ${JSON.stringify(rootDir)}, namespace: ${JSON.stringify(ns)} });
      j.write({
        phase: 'reserved',
        balances: { alice: { available: 30, reserved: 70 }, bob: { available: 0, reserved: 0 } },
        transfers: { t1: { status: 'reserved', sender: 'alice', recipient: 'bob', amount: 70, providerConfirmed: false } },
      });
      process.stdout.write('READY_FOR_SIGKILL\\n');
      setInterval(() => {}, 1000);
    `;

    const child = spawn(process.execPath, ['--input-type=module', '-e', childCode], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let killed = false;

    const timeout = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore
      }
      reject(new Error(`SIGKILL test child timed out. stderr=${stderr}`));
    }, 10000);

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (d) => {
      stderr += d;
    });
    child.stdout.on('data', (d) => {
      stdout += d;
      if (!killed && stdout.includes('READY_FOR_SIGKILL')) {
        killed = true;
        child.kill('SIGKILL');
      }
    });

    child.on('error', (err) => {
      clearTimeout(timeout);
      reject(err);
    });

    child.on('exit', (code, signal) => {
      clearTimeout(timeout);
      try {
        // Recover from disk in a fresh journal reader after real OS SIGKILL
        const recoveredJournal = createJournal({ durableDir: rootDir, namespace: ns });
        const integrityBeforeSettle = recoveredJournal.verifyIntegrity();
        const recoveredState = recoveredJournal.read();

        const reservationIntact =
          recoveredState?.phase === 'reserved' &&
          recoveredState?.balances?.alice?.available === 30 &&
          recoveredState?.balances?.alice?.reserved === 70 &&
          recoveredState?.transfers?.t1?.status === 'reserved';

        // Complete settlement post-recovery
        const settleWrite = recoveredJournal.write({
          phase: 'completed',
          balances: { alice: { available: 30, reserved: 0 }, bob: { available: 70, reserved: 0 } },
          transfers: { t1: { status: 'completed', sender: 'alice', recipient: 'bob', amount: 70, providerConfirmed: true } },
        });
        const finalState = recoveredJournal.read();
        const integrityAfterSettle = recoveredJournal.verifyIntegrity();
        const conserved =
          finalState?.balances?.alice?.available +
            finalState?.balances?.alice?.reserved +
            finalState?.balances?.bob?.available +
            finalState?.balances?.bob?.reserved ===
          100;

        resolve({
          passed:
            signal === 'SIGKILL' &&
            integrityBeforeSettle.ok &&
            reservationIntact &&
            integrityAfterSettle.ok &&
            settleWrite.seq === 2 &&
            conserved &&
            finalState?.balances?.bob?.available === 70,
          exitCode: code,
          exitSignal: signal,
          reservationIntact,
          conserved,
          finalSeq: settleWrite.seq,
          integrityBeforeSettle,
          integrityAfterSettle,
        });
      } catch (err) {
        reject(err);
      }
    });
  });
}

function runTornWalPhase(rootDir) {
  const ns = 'torn-wal';
  const j = createJournal({ durableDir: rootDir, namespace: ns });
  j.write({ step: 1, alice: 100, bob: 0 });
  j.write({ step: 2, alice: 30, bob: 70 });

  const walDir = join(rootDir, ns);
  const latestPath = join(walDir, 'journal.latest.json');
  const walPath = join(walDir, 'journal.wal.jsonl');

  // Inject real torn power-loss corruption: truncated latest snapshot + bit-flipped/truncated WAL tail
  writeFileSync(latestPath, '{"seq":3,"checksum":"deadbeef","data":{"step":', 'utf8');
  appendFileSync(
    walPath,
    '{"seq":3,"checksum":"0000000000000000","data":{"step":3,"corrupt":true}}\n{"seq":4,"truncated":',
    'utf8'
  );

  const reader = createJournal({ durableDir: rootDir, namespace: ns });
  const integrityBeforeRepair = reader.verifyIntegrity();
  const recovered = reader.read();
  const repair = reader.repairTornWal();
  const integrityAfterRepair = reader.verifyIntegrity();

  // Verify subsequent write succeeds with strictly monotonic seq=3
  const nextWrite = reader.write({ step: 3, alice: 30, bob: 70, repaired: true });
  const finalRead = reader.read();

  return {
    passed:
      integrityBeforeRepair.ok === false &&
      recovered?.step === 2 &&
      recovered?.bob === 70 &&
      repair.repaired === true &&
      repair.validFrames === 2 &&
      repair.droppedFrames === 2 &&
      integrityAfterRepair.ok === true &&
      nextWrite.seq === 3 &&
      finalRead?.repaired === true,
    integrityBeforeRepair,
    recoveredStep: recovered?.step ?? null,
    repair,
    integrityAfterRepair,
    postRepairSeq: nextWrite.seq,
  };
}

async function runMultiProcessContentionPhase(rootDir, { workerCount = 6, writesPerWorker = 10 } = {}) {
  const ns = 'multiprocess-contention';

  const workerPromises = [];
  for (let w = 0; w < workerCount; w += 1) {
    const workerCode = `
      import { createJournal } from ${JSON.stringify(JOURNAL_MODULE_URL)};
      const j = createJournal({ durableDir: ${JSON.stringify(rootDir)}, namespace: ${JSON.stringify(ns)} });
      for (let i = 0; i < ${writesPerWorker}; i += 1) {
        j.write({ workerId: ${w}, iter: i, pid: process.pid });
      }
    `;
    workerPromises.push(
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', workerCode], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stderr = '';
        child.stderr.setEncoding('utf8');
        child.stderr.on('data', (d) => {
          stderr += d;
        });
        child.on('error', reject);
        child.on('exit', (code, signal) => {
          resolve({ workerId: w, code, signal, stderr });
        });
      })
    );
  }

  const workerResults = await Promise.all(workerPromises);
  const allWorkersExitedZero = workerResults.every((r) => r.code === 0 && r.signal === null);

  const verifier = createJournal({ durableDir: rootDir, namespace: ns });
  const integrity = verifier.verifyIntegrity();
  const frames = verifier.readAllFrames();

  const expectedTotal = workerCount * writesPerWorker;
  const seenPairs = new Set();
  let strictlyMonotonic = true;
  for (let i = 0; i < frames.length; i += 1) {
    if (frames[i].seq !== i + 1) {
      strictlyMonotonic = false;
    }
    const d = frames[i].data;
    if (d && Number.isInteger(d.workerId) && Number.isInteger(d.iter)) {
      seenPairs.add(`${d.workerId}:${d.iter}`);
    }
  }

  return {
    passed:
      allWorkersExitedZero &&
      integrity.ok === true &&
      frames.length === expectedTotal &&
      strictlyMonotonic &&
      seenPairs.size === expectedTotal,
    workerCount,
    writesPerWorker,
    expectedTotal,
    observedFrames: frames.length,
    uniqueWorkerWrites: seenPairs.size,
    strictlyMonotonic,
    allWorkersExitedZero,
    integrity,
    workerErrors: workerResults.filter((r) => r.code !== 0).map((r) => ({ workerId: r.workerId, code: r.code, stderr: r.stderr })),
  };
}

/**
 * Runs real OS SIGKILL (`kill -9`), torn-WAL byte-corruption recovery, and
 * parallel multi-process WAL lock-contention audits against `journal.mjs`.
 */
export async function runSigkillAndConcurrencyAudit({
  durableDir = null,
  workerCount = 6,
  writesPerWorker = 10,
} = {}) {
  const start = Date.now();
  const ownTemp = !durableDir;
  const rootDir = durableDir ?? mkdtempSync(join(tmpdir(), 'islx-sigkill-audit-'));

  try {
    const sigkillRecovery = await runSigkillPhase(rootDir);
    const tornWalRecovery = runTornWalPhase(rootDir);
    const multiProcessContention = await runMultiProcessContentionPhase(rootDir, {
      workerCount,
      writesPerWorker,
    });

    const passed =
      sigkillRecovery.passed &&
      tornWalRecovery.passed &&
      multiProcessContention.passed;

    return {
      passed,
      sigkillRecovery,
      tornWalRecovery,
      multiProcessContention,
      elapsedMs: Date.now() - start,
    };
  } finally {
    if (ownTemp) {
      rmSync(rootDir, { recursive: true, force: true });
    }
  }
}
