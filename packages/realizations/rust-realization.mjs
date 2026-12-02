import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, renameSync, rmSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeInitialBalances } from './stateful-js.mjs';

const RUST_DIR = fileURLToPath(new URL('./rust', import.meta.url));
const SRC_PATH = join(RUST_DIR, 'src/main.rs');
const BIN_DIR = join(RUST_DIR, 'bin');
const BIN_PATH = join(BIN_DIR, 'transfer_engine');
// rustup's install location, else `rustc` on PATH.
const RUSTUP_RUSTC = join(homedir(), '.cargo/bin/rustc');
const RUSTC_PATH = existsSync(RUSTUP_RUSTC) ? RUSTUP_RUSTC : 'rustc';

let compiledChecked = false;

export function ensureRustBinary({ force = false } = {}) {
  if (compiledChecked && !force) {
    return BIN_PATH;
  }
  let needsCompile = force;
  if (!needsCompile) {
    try {
      const srcStat = statSync(SRC_PATH);
      const binStat = statSync(BIN_PATH);
      if (srcStat.mtimeMs > binStat.mtimeMs) {
        needsCompile = true;
      }
    } catch {
      needsCompile = true;
    }
  }
  if (needsCompile) {
    mkdirSync(BIN_DIR, { recursive: true });
    // Build in a private directory, then rename into place. Test files run as separate
    // processes; sharing rustc's intermediate object files in BIN_DIR breaks their link steps.
    const buildDir = mkdtempSync(join(BIN_DIR, 'build-'));
    try {
      const builtPath = join(buildDir, 'transfer_engine');
      execFileSync(RUSTC_PATH, ['-O', SRC_PATH, '-o', builtPath], {
        stdio: 'pipe',
      });
      renameSync(builtPath, BIN_PATH);
    } finally {
      rmSync(buildDir, { recursive: true, force: true });
    }
  }
  compiledChecked = true;
  return BIN_PATH;
}

class PersistentRustEngine {
  constructor() {
    this.current = null;
    this.nextCallId = 1;
    this.nextInstanceId = 1;
    this.exitHookInstalled = false;
  }

  ensureStarted() {
    if (
      this.current &&
      !this.current.disposed &&
      !this.current.child.killed &&
      this.current.child.exitCode === null
    ) {
      return this.current;
    }
    const binPath = ensureRustBinary();
    const child = spawn(binPath, [], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const proc = {
      child,
      buffer: '',
      pendingCalls: new Map(),
      disposed: false,
    };
    this.current = proc;

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => this.onStdoutData(proc, chunk));

    let stderrText = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => {
      stderrText += chunk;
    });

    child.on('exit', (code, signal) => {
      if (this.current === proc) {
        this.current = null;
      }
      if (proc.disposed) {
        proc.pendingCalls.clear();
        return;
      }
      const err = new Error(
        `Rust transfer_engine exited unexpectedly (code=${code}, signal=${signal})${
          stderrText ? `: ${stderrText.trim()}` : ''
        }`,
      );
      for (const entry of proc.pendingCalls.values()) {
        entry.reject(err);
      }
      proc.pendingCalls.clear();
    });

    child.on('error', (err) => {
      if (this.current === proc) {
        this.current = null;
      }
      if (proc.disposed) {
        proc.pendingCalls.clear();
        return;
      }
      for (const entry of proc.pendingCalls.values()) {
        entry.reject(err);
      }
      proc.pendingCalls.clear();
    });

    if (!this.exitHookInstalled) {
      this.exitHookInstalled = true;
      process.once('exit', () => {
        const active = this.current;
        if (active && !active.child.killed) {
          try {
            active.child.kill('SIGKILL');
          } catch {
            // Ignore cleanup errors during process exit
          }
        }
      });
    }

    this.unrefIfIdle(proc);
    return proc;
  }

  ref(proc) {
    if (!proc || proc.disposed) return;
    proc.child.ref?.();
    proc.child.stdin?.ref?.();
    proc.child.stdout?.ref?.();
    proc.child.stderr?.ref?.();
  }

  unrefIfIdle(proc) {
    if (!proc || proc.pendingCalls.size > 0) return;
    proc.child.unref?.();
    proc.child.stdin?.unref?.();
    proc.child.stdout?.unref?.();
    proc.child.stderr?.unref?.();
  }

  onStdoutData(proc, chunk) {
    if (proc.disposed) return;
    proc.buffer += chunk;
    let idx;
    while ((idx = proc.buffer.indexOf('\n')) !== -1) {
      const line = proc.buffer.slice(0, idx).trim();
      proc.buffer = proc.buffer.slice(idx + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      this.handleMessage(proc, msg);
    }
  }

  handleMessage(proc, msg) {
    const entry = proc.pendingCalls.get(msg.id);
    if (!entry) return;

    if (msg.type === 'effect') {
      this.dispatchEffect(proc, msg, entry.ctx);
      return;
    }

    if (msg.type === 'response') {
      proc.pendingCalls.delete(msg.id);
      this.unrefIfIdle(proc);
      if (msg.ok) {
        entry.resolve(msg.result);
      } else {
        entry.reject(new Error(msg.error || 'Rust RPC error'));
      }
    }
  }

  dispatchEffect(proc, msg, ctx) {
    const effectName = msg.effect;
    const args = Array.isArray(msg.args) ? msg.args : [msg.args];

    Promise.resolve()
      .then(() => {
        const fn = ctx?.effects?.[effectName];
        if (typeof fn !== 'function') {
          throw new Error(`Missing ctx.effects.${effectName}`);
        }
        return fn(...args);
      })
      .then(
        (value) => {
          this.writeLine(proc, {
            id: msg.id,
            type: 'effect_result',
            ok: true,
            value: value === undefined ? null : value,
          });
        },
        (err) => {
          this.writeLine(proc, {
            id: msg.id,
            type: 'effect_result',
            ok: false,
            error: err?.message || String(err),
          });
        },
      );
  }

  writeLine(proc, payload) {
    if (!proc || proc.disposed || !proc.child.stdin || proc.child.stdin.destroyed) {
      return false;
    }
    proc.child.stdin.write(`${JSON.stringify(payload)}\n`);
    return true;
  }

  call(op, instanceId, payload = {}, ctx = null) {
    const proc = this.ensureStarted();
    const id = this.nextCallId++;
    this.ref(proc);

    return new Promise((resolve, reject) => {
      proc.pendingCalls.set(id, { ctx, resolve, reject });
      const ok = this.writeLine(proc, {
        id,
        op,
        instanceId,
        ...payload,
      });
      if (!ok) {
        proc.pendingCalls.delete(id);
        this.unrefIfIdle(proc);
        reject(new Error('Failed to write to Rust transfer_engine stdin'));
      }
    });
  }

  dispose() {
    const proc = this.current;
    this.current = null;
    if (!proc) return;
    proc.disposed = true;
    const err = new Error('Rust transfer_engine disposed');
    for (const entry of proc.pendingCalls.values()) {
      entry.reject(err);
    }
    proc.pendingCalls.clear();
    if (!proc.child.killed) {
      try {
        proc.child.stdin?.end();
      } catch {
        // ignore
      }
      try {
        proc.child.kill();
      } catch {
        // ignore
      }
    }
  }
}

const sharedEngine = new PersistentRustEngine();

export function disposeRustEngine() {
  sharedEngine.dispose();
}

export function createRustRealization(initialBalances) {
  ensureRustBinary();
  const normalized = normalizeInitialBalances(initialBalances);
  const instanceId = sharedEngine.nextInstanceId++;
  let initPromise = null;
  let disposed = false;

  function ensureInitialized() {
    if (disposed) {
      return Promise.reject(new Error('Rust realization instance has been disposed'));
    }
    if (!initPromise) {
      initPromise = sharedEngine.call('create', instanceId, {
        initialBalances: normalized,
      });
    }
    return initPromise;
  }

  return {
    name: 'rust-aarch64',
    async transfer(ctx, req) {
      await ensureInitialized();
      return sharedEngine.call('transfer', instanceId, { req }, ctx);
    },
    async onWebhook(ctx, webhookEvent) {
      await ensureInitialized();
      return sharedEngine.call('onWebhook', instanceId, { event: webhookEvent }, ctx);
    },
    async recover(ctx) {
      await ensureInitialized();
      return sharedEngine.call('recover', instanceId, {}, ctx);
    },
    async inspectState() {
      await ensureInitialized();
      return sharedEngine.call('inspectState', instanceId, {});
    },
    async dispose() {
      if (disposed) return;
      disposed = true;
      if (initPromise) {
        try {
          await initPromise;
        } catch {
          return;
        }
        await sharedEngine.call('destroy', instanceId, {}).catch(() => {});
      }
    },
  };
}
