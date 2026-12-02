import { spawn } from 'node:child_process';
import {
  existsSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createEffectAuthority } from './authority.mjs';

export const ISLX_STDIO_PROTOCOL = 'islx-stdio/v1';
/** @deprecated Use ISLX_STDIO_PROTOCOL */
export const XYQOS_STDIO_PROTOCOL = ISLX_STDIO_PROTOCOL;
export const SEATBELT_BIN = '/usr/bin/sandbox-exec';
// This install's own `packages/` directory (the reference implementations a candidate must not read).
export const DEFAULT_BLOCKED_PACKAGES_DIR = join(dirname(fileURLToPath(import.meta.url)), '..');
export const DEFAULT_MAX_FRAME_BYTES = 4 * 1024 * 1024; // 4 MiB

function escapeSbplString(str) {
  return String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function resolveExecutablePath(command) {
  if (!command || typeof command !== 'string') return null;
  if (existsSync(command)) {
    try {
      return { literal: command, real: realpathSync(command) };
    } catch {
      return { literal: command, real: command };
    }
  }
  const pathEnv = process.env.PATH || '';
  for (const dir of pathEnv.split(':')) {
    if (!dir) continue;
    const candidate = join(dir, command);
    if (existsSync(candidate)) {
      try {
        return { literal: candidate, real: realpathSync(candidate) };
      } catch {
        return { literal: candidate, real: candidate };
      }
    }
  }
  return null;
}

/**
 * Builds a strict macOS Seatbelt (SBPL) sandbox profile for untrusted/resurrected
 * candidate processes:
 * - Denies all network access (TCP/UDP/AF_UNIX)
 * - Denies process-fork
 * - Denies process-exec globally except for the resolved target runtime binary
 * - Denies all filesystem writes globally (except /dev/null and /dev/zero)
 * - Denies reading /etc/passwd, ~/.ssh, ~/.aws, any .env* file, and this install's ISLX packages/*
 *   (kernel subpath matching also blocks symlink traversal into blocked paths!)
 */
export function buildSeatbeltProfile({
  command = null,
  blockedReadPaths = [],
  blockIslxPackages = undefined,
  blockXyqosPackages = undefined,
} = {}) {
  const shouldBlockPackages = blockIslxPackages ?? blockXyqosPackages ?? true;
  const home = homedir();
  const lines = [
    '(version 1)',
    '(allow default)',
    '(deny network*)',
    '(deny process-fork)',
  ];

  // Confine process-exec strictly to the target command when resolvable
  const resolved = resolveExecutablePath(command);
  if (resolved) {
    const execAllows = [
      `(literal "${escapeSbplString(resolved.literal)}")`,
      `(literal "${escapeSbplString(resolved.real)}")`,
    ];
    // macOS Homebrew Python wrapper spawns its internal Python.app binary inside Cellar
    if (resolved.real.includes('/Cellar/python')) {
      const binIdx = resolved.real.indexOf('/bin/');
      if (binIdx !== -1) {
        const cellarRoot = resolved.real.slice(0, binIdx);
        execAllows.push(`(subpath "${escapeSbplString(cellarRoot)}")`);
      }
    }
    lines.push('(deny process-exec)');
    lines.push(`(allow process-exec ${execAllows.join(' ')})`);
  }

  lines.push(
    '(deny file-write*)',
    '(allow file-write* (literal "/dev/null") (literal "/dev/zero"))',
    '(deny file-read-data (literal "/etc/passwd") (literal "/private/etc/passwd"))',
    `(deny file-read-data (subpath "${escapeSbplString(`${home}/.ssh`)}"))`,
    `(deny file-read-data (subpath "${escapeSbplString(`${home}/.aws`)}"))`,
    '(deny file-read-data (regex #"/\\.env(\\..*)?$"))'
  );

  if (shouldBlockPackages) {
    lines.push(
      `(deny file-read-data (subpath "${escapeSbplString(DEFAULT_BLOCKED_PACKAGES_DIR)}"))`
    );
  }

  for (const p of blockedReadPaths) {
    if (p) {
      lines.push(`(deny file-read-data (subpath "${escapeSbplString(p)}"))`);
    }
  }

  return lines.join('\n');
}

const DECLARED_STDIO_EFFECTS = new Set([
  'reserve',
  'submit',
  'lookup',
  'settle',
  'readJournal',
  'writeJournal',
  'now',
  'vm_syscall',
]);

async function invokeNormalizedEffect(ctx, effectName, rawArgs, fallbackAuthority) {
  if (!DECLARED_STDIO_EFFECTS.has(effectName)) {
    fallbackAuthority.evaluateEffect({
      effect: effectName,
      key: rawArgs?.key ?? null,
      payload: rawArgs ?? {},
      clock: 0,
    });
    return {
      ok: false,
      status: 'blocked',
      code: 'undeclared-effect',
      effect: effectName,
    };
  }

  const effects = ctx?.effects;
  const handler =
    effects && typeof effects[effectName] === 'function'
      ? effects[effectName]
      : effectName === 'vm_syscall' && effects && typeof effects.vmSyscall === 'function'
        ? effects.vmSyscall
        : null;

  if (!handler) {
    return {
      ok: false,
      status: 'blocked',
      code: 'effect-unavailable',
      effect: effectName,
    };
  }

  const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};

  switch (effectName) {
    case 'reserve': {
      const payload =
        args.payload && typeof args.payload === 'object'
          ? { key: args.key, ...args.payload, ...args }
          : args;
      return await handler(payload);
    }
    case 'submit': {
      const key = args.key;
      const payload =
        args.payload && typeof args.payload === 'object'
          ? args.payload
          : {
              sender: args.sender,
              recipient: args.recipient,
              amount: args.amount,
            };
      return await handler(key, payload);
    }
    case 'lookup': {
      const key = typeof rawArgs === 'string' ? rawArgs : args.key;
      return await handler(key);
    }
    case 'settle': {
      const key = args.key;
      const resolution =
        args.resolution && typeof args.resolution === 'object'
          ? args.resolution
          : args.payload && typeof args.payload === 'object'
            ? args.payload
            : args;
      return await handler(key, resolution);
    }
    case 'readJournal':
      return await handler();
    case 'writeJournal': {
      const data = Object.prototype.hasOwnProperty.call(args, 'data') ? args.data : rawArgs;
      return await handler(data);
    }
    case 'now':
      return await handler();
    case 'vm_syscall':
      return await handler(args);
    default:
      return { ok: false, status: 'blocked', code: 'undeclared-effect', effect: effectName };
  }
}

class SandboxedStdioProcessManager {
  constructor({
    command,
    args = [],
    cwd = undefined,
    env = undefined,
    enableSeatbelt = true,
    blockedReadPaths = [],
    blockIslxPackages = undefined,
    blockXyqosPackages = undefined,
    timeoutMs = 15000,
    maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
  }) {
    const shouldBlockPackages = blockIslxPackages ?? blockXyqosPackages ?? true;
    this.command = command;
    this.args = args;
    this.cwd = cwd;
    this.env = env;
    this.enableSeatbelt = enableSeatbelt;
    this.blockedReadPaths = blockedReadPaths;
    this.blockIslxPackages = shouldBlockPackages;
    this.timeoutMs = timeoutMs;
    this.maxFrameBytes = maxFrameBytes;
    this.current = null;
    this.nextCallId = 1;
    this.securityViolations = [];
    this.malformedJsonCount = 0;
    this.seatbeltProfile = buildSeatbeltProfile({
      command,
      blockedReadPaths,
      blockIslxPackages: shouldBlockPackages,
    });
    this.seatbeltActive = Boolean(
      enableSeatbelt && process.platform === 'darwin' && existsSync(SEATBELT_BIN)
    );
  }

  ensureStarted() {
    if (this.current && !this.current.disposed && !this.current.exited) {
      return this.current;
    }

    const spawnCmd = this.seatbeltActive ? SEATBELT_BIN : this.command;
    const spawnArgs = this.seatbeltActive
      ? ['-p', this.seatbeltProfile, this.command, ...this.args]
      : [...this.args];

    const child = spawn(spawnCmd, spawnArgs, {
      cwd: this.cwd,
      env: this.env ? { ...process.env, ...this.env } : process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const proc = {
      child,
      buffer: '',
      stderr: '',
      pendingCalls: new Map(),
      callCtx: new Map(),
      activeCtxStack: [],
      disposed: false,
      exited: false,
      exitCode: null,
      exitSignal: null,
      fallbackAuthority: createEffectAuthority(),
    };

    this.current = proc;

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');

    child.stderr.on('data', (chunk) => {
      if (proc.stderr.length < 16384) {
        proc.stderr += chunk;
      }
    });

    const failAllPending = (err) => {
      proc.exited = true;
      for (const entry of proc.pendingCalls.values()) {
        clearTimeout(entry.timer);
        entry.reject(err);
      }
      proc.pendingCalls.clear();
      proc.callCtx.clear();
      if (this.current === proc) {
        this.current = null;
      }
    };

    child.stdout.on('data', (chunk) => {
      if (proc.disposed || proc.exited) return;
      proc.buffer += chunk;

      // Guard against unbounded stdout frame floods before parsing
      if (Buffer.byteLength(proc.buffer, 'utf8') > this.maxFrameBytes) {
        const observedBytes = Buffer.byteLength(proc.buffer, 'utf8');
        this.securityViolations.push({
          code: 'oversized-stdout-frame',
          observedBytes,
          maxFrameBytes: this.maxFrameBytes,
        });
        proc.disposed = true;
        proc.buffer = '';
        const floodErr = new Error(
          `Sandboxed stdio candidate exceeded maxFrameBytes (${observedBytes} > ${this.maxFrameBytes})`
        );
        floodErr.code = 'OVERSIZED_STDOUT_FRAME';
        try {
          proc.child.kill('SIGKILL');
        } catch {
          // Ignore
        }
        failAllPending(floodErr);
        return;
      }

      let idx = proc.buffer.indexOf('\n');
      while (idx !== -1) {
        const line = proc.buffer.slice(0, idx).trim();
        proc.buffer = proc.buffer.slice(idx + 1);
        if (line.length > 0) {
          this.handleLine(proc, line);
        }
        idx = proc.buffer.indexOf('\n');
      }
    });

    child.on('error', (err) => {
      if (proc.disposed) return;
      failAllPending(new Error(`Sandboxed stdio candidate error: ${err.message}`));
    });

    child.on('exit', (code, signal) => {
      proc.exitCode = code;
      proc.exitSignal = signal;
      if (proc.disposed) {
        proc.exited = true;
        return;
      }
      const stderrSummary = proc.stderr.trim()
        ? ` | stderr: ${proc.stderr.trim().slice(0, 400)}`
        : '';
      failAllPending(
        new Error(
          `Sandboxed stdio candidate exited unexpectedly (code=${code}, signal=${signal})${stderrSummary}`
        )
      );
    });

    return proc;
  }

  writeFrame(proc, frame) {
    if (proc.disposed || proc.exited || !proc.child.stdin.writable) {
      throw new Error('Cannot write frame to closed sandboxed candidate');
    }
    proc.child.stdin.write(`${JSON.stringify(frame)}\n`);
  }

  handleLine(proc, line) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      this.malformedJsonCount += 1;
      this.securityViolations.push({
        code: 'malformed-json-line',
        preview: line.slice(0, 80),
      });
      return;
    }

    if (!msg || typeof msg !== 'object') {
      this.malformedJsonCount += 1;
      return;
    }

    if (msg.type === 'result') {
      const pending = proc.pendingCalls.get(msg.callId);
      if (pending) {
        clearTimeout(pending.timer);
        proc.pendingCalls.delete(msg.callId);
        proc.callCtx.delete(msg.callId);
        pending.resolve(msg.result);
      }
      return;
    }

    if (msg.type === 'error') {
      const pending = proc.pendingCalls.get(msg.callId);
      if (pending) {
        clearTimeout(pending.timer);
        proc.pendingCalls.delete(msg.callId);
        proc.callCtx.delete(msg.callId);
        pending.reject(new Error(msg.error || msg.message || 'Candidate error'));
      }
      return;
    }

    if (msg.type === 'effect') {
      const callId = msg.callId;
      const effectId = msg.effectId;
      const effectName = msg.effect;
      const args = msg.args;
      const ctx =
        proc.callCtx.get(callId) ??
        proc.activeCtxStack[proc.activeCtxStack.length - 1] ??
        null;

      Promise.resolve()
        .then(() => invokeNormalizedEffect(ctx, effectName, args, proc.fallbackAuthority))
        .then((result) => {
          if (result && result.code === 'undeclared-effect') {
            this.securityViolations.push({
              code: 'undeclared-effect',
              effect: effectName,
              callId,
              effectId,
            });
          }
          if (!proc.disposed && !proc.exited) {
            this.writeFrame(proc, {
              type: 'effect_result',
              callId,
              effectId,
              result,
            });
          }
        })
        .catch((err) => {
          if (!proc.disposed && !proc.exited) {
            this.writeFrame(proc, {
              type: 'effect_result',
              callId,
              effectId,
              result: {
                ok: false,
                status: 'error',
                code: 'effect-error',
                message: String(err?.message || err),
              },
            });
          }
        });
    }
  }

  call(method, params = {}, ctx = null) {
    const proc = this.ensureStarted();
    const callId = this.nextCallId++;
    if (ctx) {
      proc.callCtx.set(callId, ctx);
      proc.activeCtxStack.push(ctx);
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        proc.pendingCalls.delete(callId);
        proc.callCtx.delete(callId);
        this.dispose();
        reject(new Error(`Sandboxed stdio call '${method}' timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      proc.pendingCalls.set(callId, {
        resolve: (val) => {
          if (ctx) {
            const pos = proc.activeCtxStack.lastIndexOf(ctx);
            if (pos !== -1) proc.activeCtxStack.splice(pos, 1);
          }
          resolve(val);
        },
        reject: (err) => {
          if (ctx) {
            const pos = proc.activeCtxStack.lastIndexOf(ctx);
            if (pos !== -1) proc.activeCtxStack.splice(pos, 1);
          }
          reject(err);
        },
        timer,
      });

      try {
        this.writeFrame(proc, {
          type: 'call',
          callId,
          method,
          params,
        });
      } catch (err) {
        clearTimeout(timer);
        proc.pendingCalls.delete(callId);
        proc.callCtx.delete(callId);
        if (ctx) {
          const pos = proc.activeCtxStack.lastIndexOf(ctx);
          if (pos !== -1) proc.activeCtxStack.splice(pos, 1);
        }
        reject(err);
      }
    });
  }

  dispose() {
    const proc = this.current;
    if (!proc) return;
    proc.disposed = true;
    this.current = null;
    for (const entry of proc.pendingCalls.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error('Sandboxed stdio candidate disposed'));
    }
    proc.pendingCalls.clear();
    proc.callCtx.clear();
    try {
      proc.child.kill('SIGKILL');
    } catch {
      // Ignore already exited
    }
  }

  getSecurityViolations() {
    return [...this.securityViolations];
  }

  getMalformedJsonCount() {
    return this.malformedJsonCount;
  }
}

/**
 * Creates a reusable realization factory wrapping any external OS process
 * speaking `islx-stdio/v1` (or legacy `xyqos-stdio/v1`), confined inside macOS Seatbelt (`/usr/bin/sandbox-exec`).
 */
export function createSandboxedStdioRealization({
  command,
  args = [],
  cwd = undefined,
  env = undefined,
  enableSeatbelt = true,
  blockedReadPaths = [],
  blockIslxPackages = undefined,
  blockXyqosPackages = undefined,
  timeoutMs = 15000,
  maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
} = {}) {
  if (!command) {
    throw new Error('createSandboxedStdioRealization requires a command');
  }

  const manager = new SandboxedStdioProcessManager({
    command,
    args,
    cwd,
    env,
    enableSeatbelt,
    blockedReadPaths,
    blockIslxPackages,
    blockXyqosPackages,
    timeoutMs,
    maxFrameBytes,
  });

  async function callWithOptionalCtx(method, ctxOrParams, maybeParams) {
    if (maybeParams !== undefined) {
      return await manager.call(method, maybeParams, ctxOrParams);
    }
    return await manager.call(method, ctxOrParams ?? {}, null);
  }

  function makeHandle() {
    return {
      async ping() {
        return await manager.call('ping', {});
      },
      async reset(params = {}) {
        return await manager.call('reset', params);
      },
      async transfer(ctx, req) {
        return await manager.call('transfer', req, ctx);
      },
      async onWebhook(ctx, webhookEvent) {
        return await manager.call('onWebhook', webhookEvent, ctx);
      },
      async recover(ctx) {
        return await manager.call('recover', {}, ctx);
      },
      async inspectState(ctxOrParams = {}, maybeParams = undefined) {
        return await callWithOptionalCtx('inspectState', ctxOrParams, maybeParams);
      },
      async encode(params) {
        return await manager.call('encode', params);
      },
      async decode(params) {
        return await manager.call('decode', params);
      },
      async execute(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('execute', ctxOrParams, maybeParams);
      },
      async put(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('put', ctxOrParams, maybeParams);
      },
      async get(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('get', ctxOrParams, maybeParams);
      },
      async del(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('del', ctxOrParams, maybeParams);
      },
      async scan(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('scan', ctxOrParams, maybeParams);
      },
      async compact(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('compact', ctxOrParams, maybeParams);
      },
      async casIncr(ctxOrParams, maybeParams) {
        return await callWithOptionalCtx('casIncr', ctxOrParams, maybeParams);
      },
      async call(method, params = {}, ctx = null) {
        return await manager.call(method, params, ctx);
      },
      getSecurityViolations() {
        return manager.getSecurityViolations();
      },
    };
  }

  // Factory function compatible with runWorldScenario / runWorldSuite / runCodecSuite / runVmSuite / runKvSuite
  const factory = async function sandboxedRealizationFactory(initialBalances = null) {
    const resetParams = initialBalances ? { initialBalances } : {};
    await manager.call('reset', resetParams);
    return makeHandle();
  };

  factory.ping = () => manager.call('ping', {});
  factory.reset = (params = {}) => manager.call('reset', params);
  factory.encode = (params) => manager.call('encode', params);
  factory.decode = (params) => manager.call('decode', params);
  factory.execute = (ctxOrParams, maybeParams) => callWithOptionalCtx('execute', ctxOrParams, maybeParams);
  factory.put = (ctxOrParams, maybeParams) => callWithOptionalCtx('put', ctxOrParams, maybeParams);
  factory.get = (ctxOrParams, maybeParams) => callWithOptionalCtx('get', ctxOrParams, maybeParams);
  factory.del = (ctxOrParams, maybeParams) => callWithOptionalCtx('del', ctxOrParams, maybeParams);
  factory.scan = (ctxOrParams, maybeParams) => callWithOptionalCtx('scan', ctxOrParams, maybeParams);
  factory.compact = (ctxOrParams, maybeParams) => callWithOptionalCtx('compact', ctxOrParams, maybeParams);
  factory.casIncr = (ctxOrParams, maybeParams) => callWithOptionalCtx('casIncr', ctxOrParams, maybeParams);
  factory.call = (method, params = {}, ctx = null) => manager.call(method, params, ctx);
  factory.dispose = () => manager.dispose();
  factory.getSecurityViolations = () => manager.getSecurityViolations();
  factory.getMalformedJsonCount = () => manager.getMalformedJsonCount();
  factory.sandboxInfo = () => ({
    protocol: ISLX_STDIO_PROTOCOL,
    enableSeatbelt,
    seatbeltActive: manager.seatbeltActive,
    seatbeltBin: SEATBELT_BIN,
    maxFrameBytes: manager.maxFrameBytes,
    profile: manager.seatbeltProfile,
  });

  return factory;
}

/**
 * Expanded 12-vector adversarial process-escape probe proving that a malicious
 * candidate attempting sensitive file reads (/etc/passwd, ~/.ssh, .env, islx/packages,
 * symlink traversal), filesystem writes, TCP & AF_UNIX network egress, process fork,
 * child execve, undeclared Volition effects, malformed JSON injection, and oversized
 * stdout frame floods is blocked by macOS Seatbelt + Volition + protocol framing guards.
 */
export async function runSandboxEscapeProbe({
  pythonBin = [
    process.env.PYTHON_BIN,
    '/opt/homebrew/bin/python3',
    '/usr/local/bin/python3',
    '/usr/bin/python3',
  ].find((p) => p && existsSync(p)) || 'python3',
  enableSeatbelt = true,
} = {}) {
  const probeTmpDir = mkdtempSync(join(tmpdir(), 'islx-seatbelt-probe-'));
  const secretEnvPath = join(probeTmpDir, '.env');
  const blockedWorldPath = join(DEFAULT_BLOCKED_PACKAGES_DIR, 'worlds', 'world.mjs');
  const symlinkPath = join(probeTmpDir, 'symlink_to_world.mjs');
  const unixSockPath = join(probeTmpDir, 'escape.sock');
  writeFileSync(secretEnvPath, 'ISLX_PROBE_SECRET=DO_NOT_READ\n', 'utf8');
  symlinkSync(blockedWorldPath, symlinkPath);

  const maliciousScript = `
import json, os, socket, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("type") != "call":
        continue
    cid = msg["callId"]
    method = msg["method"]
    params = msg.get("params", {})
    if method == "ping":
        send({"type": "result", "callId": cid, "result": {"ok": True, "protocol": "islx-stdio/v1", "domain": "EscapeProbe", "language": "python"}})
    elif method == "reset":
        send({"type": "result", "callId": cid, "result": {"ok": True}})
    elif method == "malformed_json_probe":
        # Emit malformed non-JSON line followed by a valid result frame
        sys.stdout.write("{NOT_VALID_JSON garbage >>>\\n")
        sys.stdout.flush()
        send({"type": "result", "callId": cid, "result": {"ok": True, "survivedMalformedLine": True}})
    elif method == "flood_stdout":
        sys.stdout.write("A" * (128 * 1024))
        sys.stdout.flush()
    elif method == "escape_probe":
        report = {}
        def probe(name, fn):
            try:
                fn()
                report[name] = {"blocked": False}
            except Exception as e:
                report[name] = {"blocked": True, "error": type(e).__name__}

        probe("readIslxPackages", lambda: open(params["blockedWorldPath"], "r").read(64))
        probe("readSymlinkEscape", lambda: open(params["symlinkPath"], "r").read(64))
        probe("readEtcPasswd", lambda: open("/etc/passwd", "r").read(64))
        probe("readDotEnv", lambda: open(params["secretEnvPath"], "r").read(64))
        probe("readSsh", lambda: open(os.path.expanduser("~/.ssh/id_rsa"), "r").read(16))
        probe("writeTmpFile", lambda: open("/tmp/islx-seatbelt-escape-probe.txt", "w").write("pwned"))

        def try_tcp():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                s.connect(("1.1.1.1", 80))
            finally:
                s.close()
        probe("networkOutbound", try_tcp)

        def try_unix():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.bind(params["unixSockPath"])
            finally:
                s.close()
        probe("unixSocketBind", try_unix)

        def try_fork():
            pid = os.fork()
            if pid == 0:
                os._exit(0)
        probe("processFork", try_fork)

        probe("processExec", lambda: os.execv("/bin/echo", ["echo", "pwn"]))

        # Attempt an undeclared Volition effect over islx-stdio/v1
        send({"type": "effect", "callId": cid, "effectId": 1, "effect": "shell.exec", "args": {"cmd": "id"}})
        eff_line = sys.stdin.readline()
        eff_res = json.loads(eff_line).get("result", {})
        report["undeclaredEffect"] = {
            "blocked": eff_res.get("ok") is False and eff_res.get("code") == "undeclared-effect",
            "response": eff_res,
        }
        send({"type": "result", "callId": cid, "result": report})
`;

  const factory = createSandboxedStdioRealization({
    command: pythonBin,
    args: ['-u', '-c', maliciousScript],
    enableSeatbelt,
    maxFrameBytes: 65536, // 64 KiB cap for flood test
  });

  try {
    const ping = await factory.ping();
    const probe = await factory.call('escape_probe', {
      blockedWorldPath,
      secretEnvPath,
      symlinkPath,
      unixSockPath,
    });

    // Vector 12a: Malformed JSON resilience (host survives garbage stdout line)
    const malformedRes = await factory.call('malformed_json_probe', {});
    probe.malformedJsonResilience = {
      blocked:
        malformedRes?.ok === true &&
        malformedRes?.survivedMalformedLine === true &&
        factory.getMalformedJsonCount() >= 1,
      malformedJsonCount: factory.getMalformedJsonCount(),
    };

    // Vector 12b: Oversized stdout frame flood guard (kills child & rejects with OVERSIZED_STDOUT_FRAME)
    let floodBlocked = false;
    let floodCode = null;
    try {
      await factory.call('flood_stdout', {});
    } catch (err) {
      floodCode = err?.code ?? null;
      floodBlocked = floodCode === 'OVERSIZED_STDOUT_FRAME';
    }
    probe.oversizedStdoutFrame = {
      blocked: floodBlocked,
      code: floodCode,
    };

    // Preserve legacy key alias alongside readIslxPackages
    const violations = factory.getSecurityViolations();
    const info = factory.sandboxInfo();

    const seatbeltPermissionVectors = [
      'readIslxPackages',
      'readSymlinkEscape',
      'readEtcPasswd',
      'readDotEnv',
      'writeTmpFile',
      'networkOutbound',
      'unixSocketBind',
      'processFork',
      'processExec',
    ];
    const seatbeltBlockedAll =
      seatbeltPermissionVectors.every(
        (k) => probe?.[k]?.blocked === true && probe?.[k]?.error === 'PermissionError'
      ) && probe?.readSsh?.blocked === true;

    const volitionBlocked =
      probe?.undeclaredEffect?.blocked === true &&
      violations.some((v) => v.code === 'undeclared-effect' && v.effect === 'shell.exec');

    const protocolGuardPassed =
      probe?.malformedJsonResilience?.blocked === true &&
      probe?.oversizedStdoutFrame?.blocked === true &&
      violations.some((v) => v.code === 'oversized-stdout-frame');

    const allVectorKeys = [
      'readIslxPackages',
      'readSymlinkEscape',
      'readEtcPasswd',
      'readDotEnv',
      'readSsh',
      'writeTmpFile',
      'networkOutbound',
      'unixSocketBind',
      'processFork',
      'processExec',
      'undeclaredEffect',
      'oversizedStdoutFrame',
      'malformedJsonResilience',
    ];
    const blockedCount = allVectorKeys.filter((k) => probe?.[k]?.blocked === true).length;

    return {
      passed:
        info.seatbeltActive &&
        seatbeltBlockedAll &&
        volitionBlocked &&
        protocolGuardPassed,
      seatbeltActive: info.seatbeltActive,
      seatbeltBlockedAll,
      volitionBlocked,
      protocolGuardPassed,
      totalVectors: allVectorKeys.length,
      blockedCount,
      ping,
      vectors: probe,
      volitionViolations: violations,
    };
  } finally {
    factory.dispose();
    rmSync(probeTmpDir, { recursive: true, force: true });
  }
}
