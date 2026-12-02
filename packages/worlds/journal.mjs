import {
  mkdirSync,
  readFileSync,
  writeFileSync,
  appendFileSync,
  renameSync,
  openSync,
  fsyncSync,
  closeSync,
  existsSync,
  rmSync,
  unlinkSync,
  statSync,
} from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = [];
  for (const key of keys) {
    const val = value[key];
    if (val === undefined) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalJson(val)}`);
  }
  return `{${entries.join(',')}}`;
}

export function sha256(input) {
  const str = typeof input === 'string' ? input : canonicalJson(input);
  return createHash('sha256').update(str).digest('hex');
}

function atomicWriteFile(filePath, content) {
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  const fd = openSync(tmpPath, 'w');
  try {
    writeFileSync(fd, content, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmpPath, filePath);
}

const SLEEP_ARRAY = new Int32Array(new SharedArrayBuffer(4));
function sleepSyncMs(ms) {
  Atomics.wait(SLEEP_ARRAY, 0, 0, ms);
}

function withFileLock(lockPath, fn, { timeoutMs = 10000, staleMs = 30000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lockFd = null;
  while (lockFd === null) {
    try {
      lockFd = openSync(lockPath, 'wx');
      writeFileSync(lockFd, `${process.pid}:${Date.now()}\n`, 'utf8');
    } catch (err) {
      if (err && err.code === 'EEXIST') {
        // Check for stale lock from a SIGKILL'd process
        try {
          const st = statSync(lockPath);
          if (Date.now() - st.mtimeMs > staleMs) {
            try {
              unlinkSync(lockPath);
            } catch {
              // Another waiter won the unlink
            }
            continue;
          }
        } catch {
          // Lock vanished between open and stat
          continue;
        }
        if (Date.now() > deadline) {
          throw new Error(`Timed out acquiring WAL lockfile: ${lockPath}`);
        }
        sleepSyncMs(2 + Math.floor(Math.random() * 6));
        continue;
      }
      throw err;
    }
  }

  try {
    return fn();
  } finally {
    try {
      closeSync(lockFd);
    } catch {
      // Ignore close errors
    }
    try {
      unlinkSync(lockPath);
    } catch {
      // Ignore unlink errors
    }
  }
}

function readLatestSeqFromDisk(latestPath, walPath) {
  let maxSeq = 0;
  if (existsSync(latestPath)) {
    try {
      const parsed = JSON.parse(readFileSync(latestPath, 'utf8'));
      if (
        parsed &&
        parsed.checksum === sha256(parsed.data) &&
        Number.isSafeInteger(parsed.seq)
      ) {
        maxSeq = Math.max(maxSeq, parsed.seq);
      }
    } catch {
      // Fall through to WAL scan
    }
  }
  if (existsSync(walPath)) {
    const lines = readFileSync(walPath, 'utf8').split('\n').filter(Boolean);
    for (const line of lines) {
      try {
        const frame = JSON.parse(line);
        if (
          frame &&
          frame.checksum === sha256(frame.data) &&
          Number.isSafeInteger(frame.seq)
        ) {
          maxSeq = Math.max(maxSeq, frame.seq);
        }
      } catch {
        // Ignore torn tail
      }
    }
  }
  return maxSeq;
}

/**
 * Creates a deterministic, checksum-verified journal.
 * - When `durableDir` is null: uses an in-memory WAL with SHA-256 frame verification.
 * - When `durableDir` is provided: uses cross-process O_CREAT|O_EXCL lockfile,
 *   atomic temp-file + fsync + rename for latest snapshot, plus append-only
 *   checksummed WAL (`journal.wal.jsonl`) on disk using node:fs only.
 */
export function createJournal({ durableDir = null, namespace = 'default' } = {}) {
  let seq = 0;
  let memoryFrames = [];
  let reads = 0;
  let writes = 0;

  const dir = durableDir ? join(durableDir, String(namespace)) : null;
  const latestPath = dir ? join(dir, 'journal.latest.json') : null;
  const walPath = dir ? join(dir, 'journal.wal.jsonl') : null;
  const lockPath = dir ? join(dir, 'journal.lock') : null;

  if (dir) {
    mkdirSync(dir, { recursive: true });
    seq = readLatestSeqFromDisk(latestPath, walPath);
  }

  function write(data) {
    const cloned = data === undefined ? null : structuredClone(data);
    writes += 1;

    if (dir) {
      return withFileLock(lockPath, () => {
        const diskSeq = readLatestSeqFromDisk(latestPath, walPath);
        seq = Math.max(seq, diskSeq) + 1;
        const checksum = sha256(cloned);
        const frame = { seq, checksum, data: cloned };
        const serializedFrame = JSON.stringify(frame);
        appendFileSync(walPath, `${serializedFrame}\n`, 'utf8');
        atomicWriteFile(latestPath, serializedFrame);
        return { ok: true, seq, checksum };
      });
    }

    seq += 1;
    const checksum = sha256(cloned);
    memoryFrames.push({ seq, checksum, data: cloned });
    return { ok: true, seq, checksum };
  }

  function read() {
    reads += 1;
    if (!dir) {
      if (memoryFrames.length === 0) return null;
      const latest = memoryFrames[memoryFrames.length - 1];
      if (latest.checksum !== sha256(latest.data)) {
        throw new Error(`Journal integrity error at seq ${latest.seq}: checksum mismatch`);
      }
      return structuredClone(latest.data);
    }

    if (existsSync(latestPath)) {
      try {
        const parsed = JSON.parse(readFileSync(latestPath, 'utf8'));
        if (parsed && parsed.checksum === sha256(parsed.data)) {
          return structuredClone(parsed.data);
        }
      } catch {
        // Fall through to WAL replay
      }
    }

    if (existsSync(walPath)) {
      const lines = readFileSync(walPath, 'utf8').split('\n').filter(Boolean);
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        try {
          const frame = JSON.parse(lines[i]);
          if (frame && frame.checksum === sha256(frame.data)) {
            return structuredClone(frame.data);
          }
        } catch {
          // Skip torn tail
        }
      }
    }

    return null;
  }

  function readAllFrames() {
    if (!dir) {
      return memoryFrames.map((f) => structuredClone(f));
    }
    if (!existsSync(walPath)) return [];
    const lines = readFileSync(walPath, 'utf8').split('\n').filter(Boolean);
    const valid = [];
    for (const line of lines) {
      try {
        const frame = JSON.parse(line);
        if (frame && frame.checksum === sha256(frame.data)) {
          valid.push(frame);
        }
      } catch {
        // Skip corrupt frame
      }
    }
    return valid;
  }

  function repairTornWal() {
    if (!dir) {
      return { repaired: false, validFrames: memoryFrames.length, droppedFrames: 0 };
    }
    return withFileLock(lockPath, () => {
      const validFrames = [];
      let droppedFrames = 0;
      if (existsSync(walPath)) {
        const lines = readFileSync(walPath, 'utf8').split('\n').filter(Boolean);
        for (const line of lines) {
          try {
            const frame = JSON.parse(line);
            if (frame && frame.checksum === sha256(frame.data)) {
              validFrames.push(frame);
            } else {
              droppedFrames += 1;
            }
          } catch {
            droppedFrames += 1;
          }
        }
        const rewritten = validFrames.map((f) => JSON.stringify(f)).join('\n');
        atomicWriteFile(walPath, rewritten ? `${rewritten}\n` : '');
      }
      if (validFrames.length > 0) {
        const latest = validFrames[validFrames.length - 1];
        atomicWriteFile(latestPath, JSON.stringify(latest));
        seq = latest.seq;
      } else if (existsSync(latestPath)) {
        unlinkSync(latestPath);
        seq = 0;
      }
      return {
        repaired: droppedFrames > 0 || !existsSync(latestPath),
        validFrames: validFrames.length,
        droppedFrames,
        latestSeq: seq,
      };
    });
  }

  function verifyIntegrity() {
    if (!dir) {
      for (const frame of memoryFrames) {
        if (frame.checksum !== sha256(frame.data)) {
          return { ok: false, seq: frame.seq, reason: 'checksum-mismatch' };
        }
      }
      return { ok: true, frames: memoryFrames.length, durable: false };
    }

    let validFrames = 0;
    let prevSeq = 0;
    if (existsSync(walPath)) {
      const lines = readFileSync(walPath, 'utf8').split('\n').filter(Boolean);
      for (const line of lines) {
        try {
          const frame = JSON.parse(line);
          if (!frame || frame.checksum !== sha256(frame.data)) {
            return { ok: false, seq: frame?.seq ?? -1, reason: 'wal-checksum-mismatch' };
          }
          if (!Number.isSafeInteger(frame.seq) || frame.seq <= prevSeq) {
            return { ok: false, seq: frame.seq, reason: 'wal-nonmonotonic-seq' };
          }
          prevSeq = frame.seq;
          validFrames += 1;
        } catch {
          return { ok: false, seq: -1, reason: 'wal-parse-error' };
        }
      }
    }
    if (existsSync(latestPath)) {
      try {
        const latest = JSON.parse(readFileSync(latestPath, 'utf8'));
        if (!latest || latest.checksum !== sha256(latest.data)) {
          return { ok: false, seq: latest?.seq ?? -1, reason: 'latest-checksum-mismatch' };
        }
      } catch {
        return { ok: false, seq: -1, reason: 'latest-parse-error' };
      }
    }
    return { ok: true, frames: validFrames, durable: true, dir, latestSeq: prevSeq };
  }

  function stats() {
    return { seq, reads, writes, durable: Boolean(dir), dir };
  }

  function cleanup() {
    if (dir && existsSync(dir)) {
      rmSync(dir, { recursive: true, force: true });
    }
    memoryFrames = [];
  }

  return {
    read,
    write,
    readAllFrames,
    repairTornWal,
    verifyIntegrity,
    stats,
    cleanup,
  };
}
