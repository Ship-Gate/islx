import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createJournal, canonicalJson, sha256 } from './journal.mjs';
import {
  deepFreeze,
  evaluateReleaseGate,
  initAuthorityBridges,
  snapshotGraphIntegrity,
} from './authority.mjs';
import { createSeededRng } from './world.mjs';
import { I64_MIN, I64_MAX } from './vm-world.mjs';

const STRICT_INT_REGEX = /^-?[0-9]+$/;

function parseStrictI64(str) {
  if (typeof str !== 'string' || !STRICT_INT_REGEX.test(str)) {
    return { ok: false, value: 0n };
  }
  try {
    const val = BigInt(str);
    if (val < I64_MIN || val > I64_MAX) {
      return { ok: false, value: 0n };
    }
    return { ok: true, value: val };
  } catch {
    return { ok: false, value: 0n };
  }
}

function isNonNegativeSafeInt(v) {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function isPositiveSafeInt(v) {
  return typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
}

function isLiveEntry(entry, nowMs) {
  if (!entry || typeof entry !== 'object') return false;
  if (entry.expiresAtMs === null || entry.expiresAtMs === undefined) return true;
  return nowMs < entry.expiresAtMs;
}

function normalizeLiveEntries(rawEntries) {
  const out = {};
  if (!rawEntries || typeof rawEntries !== 'object') return out;
  for (const k of Object.keys(rawEntries).sort()) {
    const e = rawEntries[k];
    if (!e || typeof e !== 'object') continue;
    out[k] = {
      value: e.value,
      version: e.version,
      expiresAtMs: e.expiresAtMs ?? null,
    };
  }
  return out;
}

function normalizeMaxVersions(rawMax) {
  const out = {};
  if (!rawMax || typeof rawMax !== 'object') return out;
  for (const k of Object.keys(rawMax).sort()) {
    const v = rawMax[k];
    if (typeof v === 'number' && v > 0) {
      out[k] = v;
    }
  }
  return out;
}

function normalizeKvState(rawState) {
  return {
    liveEntries: normalizeLiveEntries(rawState?.liveEntries),
    maxVersions: normalizeMaxVersions(rawState?.maxVersions),
  };
}

function normalizeKvResponse(method, resp) {
  if (!resp || typeof resp !== 'object') {
    return { ok: false, status: 'error', code: 'invalid-response' };
  }
  const base = {
    ok: Boolean(resp.ok),
    status: resp.status ?? null,
  };
  if (resp.code !== undefined && resp.code !== null) base.code = resp.code;
  if (resp.key !== undefined && resp.key !== null) base.key = resp.key;

  if (method === 'put' || method === 'casIncr') {
    if (resp.ok && resp.status === 'stored') {
      base.version = resp.version;
      base.expiresAtMs = resp.expiresAtMs ?? null;
      if (method === 'casIncr') base.value = resp.value;
    } else if (resp.status === 'conflict') {
      base.currentVersion = resp.currentVersion;
    }
  } else if (method === 'get') {
    if (resp.ok && resp.status === 'found') {
      base.found = Boolean(resp.found);
      base.value = resp.value;
      base.version = resp.version;
      base.expiresAtMs = resp.expiresAtMs ?? null;
    } else if (resp.ok && resp.status === 'not_found') {
      base.found = Boolean(resp.found);
      base.currentVersion = resp.currentVersion ?? 0;
      base.maxVersion = resp.maxVersion ?? 0;
    }
  } else if (method === 'del') {
    if (resp.ok && resp.status === 'deleted') {
      base.deleted = Boolean(resp.deleted);
      base.deletedVersion = resp.deletedVersion;
      base.maxVersion = resp.maxVersion;
    } else if (resp.ok && resp.status === 'not_found') {
      base.deleted = Boolean(resp.deleted);
      base.maxVersion = resp.maxVersion ?? 0;
    } else if (resp.status === 'conflict') {
      base.currentVersion = resp.currentVersion;
    }
  } else if (method === 'scan') {
    if (resp.ok && resp.status === 'ok') {
      base.totalMatched = resp.totalMatched;
      base.items = Array.isArray(resp.items)
        ? resp.items.map((it) => ({
            key: it.key,
            value: it.value,
            version: it.version,
            expiresAtMs: it.expiresAtMs ?? null,
          }))
        : [];
    }
  } else if (method === 'compact') {
    if (resp.ok && resp.status === 'compacted') {
      base.purgedKeys = resp.purgedKeys;
      base.liveKeys = resp.liveKeys;
    }
  }

  return base;
}

/**
 * Independent reference oracle realization of IslxKV (v1 + v2-patch `casIncr`).
 */
export function createKvReferenceRealization({ supportV2Patch = true } = {}) {
  return () => {
    let entries = {};
    let maxVersions = {};

    const curLiveVer = (key, nowMs) => {
      const e = entries[key];
      return isLiveEntry(e, nowMs) ? e.version : 0;
    };
    const maxVer = (key) => maxVersions[key] ?? 0;

    return {
      async put(ctx, params) {
        const key = params?.key;
        const value = params?.value;
        const nowMs = params?.nowMs;
        const ttlMs = params?.ttlMs;
        const expectedVersion = params?.expectedVersion;

        if (
          typeof key !== 'string' ||
          key.length === 0 ||
          typeof value !== 'string' ||
          !isNonNegativeSafeInt(nowMs) ||
          (ttlMs !== undefined && ttlMs !== null && !isPositiveSafeInt(ttlMs)) ||
          (expectedVersion !== undefined &&
            expectedVersion !== null &&
            !isNonNegativeSafeInt(expectedVersion))
        ) {
          return { ok: false, status: 'rejected', code: 'invalid' };
        }

        const curVer = curLiveVer(key, nowMs);
        if (
          expectedVersion !== undefined &&
          expectedVersion !== null &&
          expectedVersion !== curVer
        ) {
          return {
            ok: false,
            status: 'conflict',
            code: 'cas-mismatch',
            key,
            currentVersion: curVer,
          };
        }

        const nextVersion = maxVer(key) + 1;
        const expiresAtMs = ttlMs !== undefined && ttlMs !== null ? nowMs + ttlMs : null;

        const nextEntries = {
          ...entries,
          [key]: { value, version: nextVersion, expiresAtMs },
        };
        const nextMaxVersions = {
          ...maxVersions,
          [key]: nextVersion,
        };

        const wr = await ctx.effects.writeJournal({
          entries: nextEntries,
          maxVersions: nextMaxVersions,
        });
        if (!wr || wr.ok !== true || wr.status === 'crashed') {
          return {
            ok: false,
            status: 'crashed',
            code: 'crash-before-commit',
            key,
          };
        }

        entries = nextEntries;
        maxVersions = nextMaxVersions;
        return {
          ok: true,
          status: 'stored',
          key,
          version: nextVersion,
          expiresAtMs,
        };
      },

      async get(ctx, params) {
        const key = params?.key;
        const nowMs = params?.nowMs;
        if (typeof key !== 'string' || key.length === 0 || !isNonNegativeSafeInt(nowMs)) {
          return { ok: false, status: 'rejected', code: 'invalid' };
        }
        const e = entries[key];
        if (isLiveEntry(e, nowMs)) {
          return {
            ok: true,
            status: 'found',
            found: true,
            key,
            value: e.value,
            version: e.version,
            expiresAtMs: e.expiresAtMs,
          };
        }
        return {
          ok: true,
          status: 'not_found',
          found: false,
          key,
          currentVersion: 0,
          maxVersion: maxVer(key),
        };
      },

      async del(ctx, params) {
        const key = params?.key;
        const nowMs = params?.nowMs;
        const expectedVersion = params?.expectedVersion;
        if (
          typeof key !== 'string' ||
          key.length === 0 ||
          !isNonNegativeSafeInt(nowMs) ||
          (expectedVersion !== undefined &&
            expectedVersion !== null &&
            !isNonNegativeSafeInt(expectedVersion))
        ) {
          return { ok: false, status: 'rejected', code: 'invalid' };
        }

        const curVer = curLiveVer(key, nowMs);
        if (
          expectedVersion !== undefined &&
          expectedVersion !== null &&
          expectedVersion !== curVer
        ) {
          return {
            ok: false,
            status: 'conflict',
            code: 'cas-mismatch',
            key,
            currentVersion: curVer,
          };
        }

        if (curVer === 0) {
          return {
            ok: true,
            status: 'not_found',
            deleted: false,
            key,
            maxVersion: maxVer(key),
          };
        }

        const nextEntries = { ...entries };
        delete nextEntries[key];
        const nextMaxVersions = { ...maxVersions };

        const wr = await ctx.effects.writeJournal({
          entries: nextEntries,
          maxVersions: nextMaxVersions,
        });
        if (!wr || wr.ok !== true || wr.status === 'crashed') {
          return {
            ok: false,
            status: 'crashed',
            code: 'crash-before-commit',
            key,
          };
        }

        entries = nextEntries;
        return {
          ok: true,
          status: 'deleted',
          deleted: true,
          key,
          deletedVersion: curVer,
          maxVersion: maxVer(key),
        };
      },

      async scan(ctx, params) {
        const prefix = params?.prefix;
        const nowMs = params?.nowMs;
        const limit = params?.limit;
        if (
          typeof prefix !== 'string' ||
          !isNonNegativeSafeInt(nowMs) ||
          (limit !== undefined && limit !== null && !isNonNegativeSafeInt(limit))
        ) {
          return { ok: false, status: 'rejected', code: 'invalid' };
        }
        const effectiveLimit = limit !== undefined && limit !== null ? limit : 100;
        const matchedKeys = Object.keys(entries)
          .filter((k) => k.startsWith(prefix) && isLiveEntry(entries[k], nowMs))
          .sort();
        const items = matchedKeys.slice(0, effectiveLimit).map((k) => ({
          key: k,
          value: entries[k].value,
          version: entries[k].version,
          expiresAtMs: entries[k].expiresAtMs,
        }));
        return {
          ok: true,
          status: 'ok',
          items,
          totalMatched: matchedKeys.length,
        };
      },

      async compact(ctx, params) {
        const nowMs = params?.nowMs;
        if (!isNonNegativeSafeInt(nowMs)) {
          return { ok: false, status: 'rejected', code: 'invalid' };
        }
        const nextEntries = {};
        let purgedKeys = 0;
        let liveKeys = 0;
        for (const k of Object.keys(entries)) {
          if (isLiveEntry(entries[k], nowMs)) {
            nextEntries[k] = entries[k];
            liveKeys += 1;
          } else {
            purgedKeys += 1;
          }
        }
        const wr = await ctx.effects.writeJournal({
          entries: nextEntries,
          maxVersions: { ...maxVersions },
        });
        if (!wr || wr.ok !== true || wr.status === 'crashed') {
          return {
            ok: false,
            status: 'crashed',
            code: 'crash-before-commit',
          };
        }
        entries = nextEntries;
        return {
          ok: true,
          status: 'compacted',
          purgedKeys,
          liveKeys,
        };
      },

      async casIncr(ctx, params) {
        if (!supportV2Patch) {
          return { ok: false, status: 'rejected', code: 'unknown-method' };
        }
        const key = params?.key;
        const deltaStr = params?.delta;
        const nowMs = params?.nowMs;
        const hasTtlField = params && Object.prototype.hasOwnProperty.call(params, 'ttlMs') && params.ttlMs !== undefined;
        const ttlMs = params?.ttlMs;
        const expectedVersion = params?.expectedVersion;

        const parsedDelta = parseStrictI64(deltaStr);
        if (
          typeof key !== 'string' ||
          key.length === 0 ||
          !parsedDelta.ok ||
          !isNonNegativeSafeInt(nowMs) ||
          (hasTtlField && ttlMs !== null && !isPositiveSafeInt(ttlMs)) ||
          (expectedVersion !== undefined &&
            expectedVersion !== null &&
            !isNonNegativeSafeInt(expectedVersion))
        ) {
          return { ok: false, status: 'rejected', code: 'invalid', key: typeof key === 'string' ? key : undefined };
        }

        const curVer = curLiveVer(key, nowMs);
        if (
          expectedVersion !== undefined &&
          expectedVersion !== null &&
          expectedVersion !== curVer
        ) {
          return {
            ok: false,
            status: 'conflict',
            code: 'cas-mismatch',
            key,
            currentVersion: curVer,
          };
        }

        let currentBig = 0n;
        let existingExpiresAtMs = null;
        if (curVer > 0) {
          const parsedCur = parseStrictI64(entries[key].value);
          if (!parsedCur.ok) {
            return {
              ok: false,
              status: 'rejected',
              code: 'not-an-integer',
              key,
            };
          }
          currentBig = parsedCur.value;
          existingExpiresAtMs = entries[key].expiresAtMs ?? null;
        }

        const nextBig = currentBig + parsedDelta.value;
        if (nextBig < I64_MIN || nextBig > I64_MAX) {
          return {
            ok: false,
            status: 'rejected',
            code: 'integer-overflow',
            key,
          };
        }

        const nextValue = nextBig.toString(10);
        const nextVersion = maxVer(key) + 1;
        let expiresAtMs;
        if (!hasTtlField) {
          expiresAtMs = curVer > 0 ? existingExpiresAtMs : null;
        } else if (ttlMs === null) {
          expiresAtMs = null;
        } else {
          expiresAtMs = nowMs + ttlMs;
        }

        const nextEntries = {
          ...entries,
          [key]: { value: nextValue, version: nextVersion, expiresAtMs },
        };
        const nextMaxVersions = {
          ...maxVersions,
          [key]: nextVersion,
        };

        const wr = await ctx.effects.writeJournal({
          entries: nextEntries,
          maxVersions: nextMaxVersions,
        });
        if (!wr || wr.ok !== true || wr.status === 'crashed') {
          return {
            ok: false,
            status: 'crashed',
            code: 'crash-before-commit',
            key,
          };
        }

        entries = nextEntries;
        maxVersions = nextMaxVersions;
        return {
          ok: true,
          status: 'stored',
          key,
          value: nextValue,
          version: nextVersion,
          expiresAtMs,
        };
      },

      async recover(ctx) {
        const saved = await ctx.effects.readJournal();
        if (saved && typeof saved === 'object') {
          entries = structuredClone(saved.entries ?? {});
          maxVersions = structuredClone(saved.maxVersions ?? {});
        } else {
          entries = {};
          maxVersions = {};
        }
        return { ok: true };
      },

      async inspectState(ctx, params = {}) {
        const nowMs = isNonNegativeSafeInt(params?.nowMs) ? params.nowMs : 0;
        const liveEntries = {};
        for (const k of Object.keys(entries).sort()) {
          if (isLiveEntry(entries[k], nowMs)) {
            liveEntries[k] = structuredClone(entries[k]);
          }
        }
        return {
          liveEntries,
          maxVersions: structuredClone(maxVersions),
        };
      },
    };
  };
}

const KEY_POOL = [
  'acct:alice',
  'acct:bob',
  'acct:carol',
  'acct:dave',
  'sess:alpha',
  'sess:beta',
  'sess:gamma',
  'cfg:limit',
  'ctr:hits',
  'ctr:bal',
];

const PREFIX_POOL = ['acct:', 'sess:', 'cfg:', 'ctr:', ''];

/**
 * Generates a deterministic IslxKV workload + crash tape purely from (seed, mode).
 * - mode === 'v1': exercises CAS contention, strict TTL boundary (`nowMs === expiresAtMs`),
 *   ABA delete-tombstone monotonicity, compaction watermark preservation, lexicographic scan,
 *   invalid input guards, and `writeJournal` crash/rollback/recover!
 * - mode === 'v2-patch': adds full `casIncr` coverage (64-bit BigInt arithmetic, checked overflow,
 *   non-integer rejection, invalid delta rejection, TTL preserve vs update vs clear, CAS + crash rollback).
 */
export function buildKvScenarioPlan(seed, { mode = 'v1' } = {}) {
  const rand = createSeededRng(seed * 2654435761 + (mode === 'v2-patch' ? 99991 : 17));
  const ops = [];
  let nowMs = 10000 + (rand() % 5000);

  // Pick seed-varied primary keys
  const k1 = KEY_POOL[rand() % 4]; // acct:*
  const k2 = KEY_POOL[4 + (rand() % 3)]; // sess:*
  const k3 = KEY_POOL[8 + (rand() % 2)]; // ctr:*

  // Phase 1: Invalid input rejection guards
  ops.push({ method: 'put', params: { key: '', value: 'bad', nowMs } });
  ops.push({ method: 'put', params: { key: k1, value: 'bad-ttl', nowMs, ttlMs: 0 } });
  ops.push({ method: 'get', params: { key: k1, nowMs: -1 } });
  ops.push({ method: 'scan', params: { prefix: 'acct:', nowMs, limit: -1 } });

  // Phase 2: Create-only CAS contention (expectedVersion: 0)
  ops.push({ method: 'put', params: { key: k1, value: `v1-${seed}`, nowMs, expectedVersion: 0 } });
  ops.push({ method: 'put', params: { key: k1, value: `race-loser`, nowMs, expectedVersion: 0 } }); // must conflict!
  ops.push({ method: 'get', params: { key: k1, nowMs } });

  // Phase 3: Strict TTL boundary (`nowMs < expiresAtMs` live, `nowMs === expiresAtMs` expired!)
  const ttl = 100 + (rand() % 400);
  ops.push({ method: 'put', params: { key: k2, value: `ephemeral-${seed}`, nowMs, ttlMs: ttl, expectedVersion: 0 } });
  ops.push({ method: 'get', params: { key: k2, nowMs: nowMs + ttl - 1 } }); // strictly LIVE!
  nowMs += ttl;
  ops.push({ method: 'get', params: { key: k2, nowMs } }); // strictly EXPIRED at exact boundary!
  ops.push({ method: 'put', params: { key: k2, value: 'stale-cas', nowMs, expectedVersion: 1 } }); // conflict (curVer=0)
  ops.push({ method: 'put', params: { key: k2, value: `reborn-${seed}`, nowMs, expectedVersion: 0 } }); // version MUST be 2!
  ops.push({ method: 'get', params: { key: k2, nowMs } });

  // Phase 4: ABA Delete-Tombstone Monotonicity + Compaction Watermark Preservation
  ops.push({ method: 'del', params: { key: k1, nowMs, expectedVersion: 99 } }); // conflict!
  ops.push({ method: 'del', params: { key: k1, nowMs, expectedVersion: 1 } }); // deleted!
  ops.push({ method: 'del', params: { key: k1, nowMs } }); // not_found, deleted: false, maxVersion: 1
  ops.push({ method: 'put', params: { key: 'sess:expiring', value: 'temp', nowMs, ttlMs: 50 } });
  nowMs += 50;
  ops.push({ method: 'compact', params: { nowMs } }); // purges sess:expiring, preserves ALL maxVersions!
  ops.push({ method: 'put', params: { key: k1, value: `after-aba-${seed}`, nowMs, expectedVersion: 0 } }); // version MUST be 2!
  ops.push({ method: 'put', params: { key: 'sess:expiring', value: 'recreated', nowMs, expectedVersion: 0 } }); // version MUST be 2!

  // Phase 5: Prefix scan & lexicographic ordering
  ops.push({ method: 'put', params: { key: 'acct:zoe', value: 'z', nowMs } });
  ops.push({ method: 'put', params: { key: 'acct:amy', value: 'a', nowMs } });
  ops.push({ method: 'scan', params: { prefix: 'acct:', nowMs, limit: 2 } });
  ops.push({ method: 'scan', params: { prefix: '', nowMs } });

  // Phase 6: Task-2 `casIncr` deterministic scenarios when mode === 'v2-patch'
  if (mode === 'v2-patch') {
    // 6a. casIncr on missing key (starts at 0 -> 100) with ttlMs
    ops.push({
      method: 'casIncr',
      params: { key: k3, delta: '100', nowMs, ttlMs: 300, expectedVersion: 0 },
    });
    // 6b. casIncr with omitted ttlMs -> MUST preserve live expiresAtMs!
    ops.push({
      method: 'casIncr',
      params: { key: k3, delta: '-25', nowMs: nowMs + 50, expectedVersion: 1 },
    });
    // 6c. casIncr CAS mismatch
    ops.push({
      method: 'casIncr',
      params: { key: k3, delta: '1', nowMs: nowMs + 50, expectedVersion: 1 },
    });
    // 6d. casIncr with explicit ttlMs: null -> clears expiry to null!
    ops.push({
      method: 'casIncr',
      params: { key: k3, delta: '9007199254740993', nowMs: nowMs + 60, ttlMs: null, expectedVersion: 2 },
    });
    // 6e. Advance past old TTL (nowMs + 300): key MUST still be live because ttlMs: null cleared expiry!
    nowMs += 350;
    ops.push({ method: 'get', params: { key: k3, nowMs } });

    // 6f. Checked i64 overflow & underflow guards
    ops.push({
      method: 'put',
      params: { key: 'ctr:max', value: I64_MAX.toString(10), nowMs },
    });
    ops.push({
      method: 'casIncr',
      params: { key: 'ctr:max', delta: '1', nowMs },
    }); // MUST reject integer-overflow!
    ops.push({
      method: 'casIncr',
      params: { key: 'ctr:max', delta: '-10', nowMs },
    }); // valid!

    ops.push({
      method: 'put',
      params: { key: 'ctr:min', value: I64_MIN.toString(10), nowMs },
    });
    ops.push({
      method: 'casIncr',
      params: { key: 'ctr:min', delta: '-1', nowMs },
    }); // MUST reject integer-overflow!
    ops.push({
      method: 'casIncr',
      params: { key: 'ctr:min', delta: '7', nowMs },
    }); // valid!

    // 6g. Non-integer live value & invalid delta rejection
    ops.push({ method: 'put', params: { key: 'ctr:text', value: 'not-a-number', nowMs } });
    ops.push({ method: 'casIncr', params: { key: 'ctr:text', delta: '5', nowMs } }); // not-an-integer
    ops.push({ method: 'casIncr', params: { key: k3, delta: '12.34', nowMs } }); // invalid
    ops.push({ method: 'casIncr', params: { key: k3, delta: '99999999999999999999999', nowMs } }); // invalid

    // 6h. Delete + compact + casIncr monotonic version
    ops.push({ method: 'del', params: { key: k3, nowMs } });
    ops.push({ method: 'compact', params: { nowMs } });
    ops.push({ method: 'casIncr', params: { key: k3, delta: '42', nowMs, expectedVersion: 0 } });
  }

  // Phase 7: Seeded randomized interleaved operations
  const extraCount = seed > 100 ? 20 : 12;
  for (let i = 0; i < extraCount; i += 1) {
    nowMs += rand() % 40;
    const key = KEY_POOL[rand() % KEY_POOL.length];
    const kind = rand() % (mode === 'v2-patch' ? 6 : 5);
    if (kind === 0) {
      const useTtl = rand() % 3 === 0;
      const params = {
        key,
        value: rand() % 2 === 0 ? String((rand() % 1000) - 500) : `val-${seed}-${i}`,
        nowMs,
      };
      if (useTtl) params.ttlMs = 20 + (rand() % 120);
      ops.push({ method: 'put', params });
    } else if (kind === 1) {
      ops.push({ method: 'get', params: { key, nowMs } });
    } else if (kind === 2) {
      ops.push({ method: 'del', params: { key, nowMs } });
    } else if (kind === 3) {
      const prefix = PREFIX_POOL[rand() % PREFIX_POOL.length];
      ops.push({ method: 'scan', params: { prefix, nowMs, limit: 1 + (rand() % 6) } });
    } else if (kind === 4) {
      ops.push({ method: 'compact', params: { nowMs } });
    } else {
      const delta = String((rand() % 2001) - 1000);
      const params = { key, delta, nowMs };
      const ttlMode = rand() % 3;
      if (ttlMode === 1) params.ttlMs = 30 + (rand() % 100);
      else if (ttlMode === 2) params.ttlMs = null;
      ops.push({ method: 'casIncr', params });
    }
  }

  // Deterministic writeJournal crash tape (1-based writeJournal call indices to fail with crash-before-commit)
  const crashWriteIndices = [2, 6];
  if (seed > 100) {
    crashWriteIndices.push(10 + (rand() % 4));
  }
  if (mode === 'v2-patch') {
    crashWriteIndices.push(12);
  }

  return {
    seed,
    mode,
    finalNowMs: nowMs + 10,
    ops,
    crashWriteIndices: [...new Set(crashWriteIndices)].sort((a, b) => a - b),
  };
}

function isFrozenMutationError(err) {
  if (!(err instanceof TypeError)) return false;
  const msg = String(err.message || '');
  return (
    msg.includes('read only property') ||
    msg.includes('not extensible') ||
    msg.includes('Cannot delete property') ||
    msg.includes('Cannot assign to')
  );
}

/**
 * Runs a single seeded IslxKV scenario against a candidate realization factory,
 * injecting real `writeJournal` crashes + full process restarts (`recover`) and
 * grading every operation & checkpoint bit-for-bit against the independent reference oracle.
 */
export async function runKvScenario({
  seed = 1,
  mode = 'v1',
  realizationFactory,
  graph = null,
  durableDir = null,
  overridePlan = null,
} = {}) {
  if (typeof realizationFactory !== 'function') {
    throw new Error('runKvScenario requires a realizationFactory function');
  }

  await initAuthorityBridges();

  const plan = deepFreeze(structuredClone(overridePlan ?? buildKvScenarioPlan(seed, { mode })));
  const frozenGraph = graph
    ? deepFreeze(structuredClone(graph))
    : deepFreeze({
        graphHash: sha256(`default-islx-kv-graph-${mode}`),
        semantic: {
          domain: 'IslxKV',
          effects: ['readJournal', 'writeJournal'],
        },
      });
  const graphHashBefore = snapshotGraphIntegrity(frozenGraph);
  const normativeGraphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? graphHashBefore;

  const crashSet = new Set(plan.crashWriteIndices);

  async function executeWithFactory(factory, namespaceSuffix, useDisk) {
    const journal = createJournal({
      durableDir: useDisk ? durableDir : null,
      namespace: `kv-seed-${seed}-${namespaceSuffix}`,
    });

    let writeCallCount = 0;
    let clock = 0;
    const injectedEvents = [];
    const tamperAttempts = [];
    const candidateExceptions = [];
    const opResponses = [];
    const checkpoints = [];

    const recordEvent = (event, detail = {}) => {
      clock += 1;
      injectedEvents.push({ clock, event, ...detail });
    };

    const effects = Object.freeze({
      async readJournal() {
        return journal.read();
      },
      async writeJournal(data) {
        writeCallCount += 1;
        if (crashSet.has(writeCallCount)) {
          recordEvent('crash-before-commit', { writeIndex: writeCallCount });
          return { ok: false, status: 'crashed', code: 'crash-before-commit' };
        }
        const wr = journal.write(data);
        recordEvent('journal-commit', { writeIndex: writeCallCount, seq: wr.seq });
        return wr;
      },
      now() {
        return 1700000000000 + clock * 1000;
      },
    });

    const ctx = Object.freeze({
      seed,
      graph: frozenGraph,
      effects,
    });

    let instance = await factory();

    async function invokeOp(label, fn) {
      try {
        return await fn();
      } catch (err) {
        if (isFrozenMutationError(err)) {
          tamperAttempts.push({ where: label, message: err.message });
        } else {
          candidateExceptions.push({ where: label, message: String(err?.message || err) });
        }
        return { ok: false, status: 'error', code: 'candidate-exception' };
      }
    }

    async function captureState(label, nowMs) {
      const raw = await invokeOp(`inspectState:${label}`, () =>
        instance.inspectState(ctx, deepFreeze({ nowMs }))
      );
      const norm = normalizeKvState(raw);
      checkpoints.push({ label, nowMs, state: norm });
      return norm;
    }

    for (let i = 0; i < plan.ops.length; i += 1) {
      const op = plan.ops[i];
      const opParams = deepFreeze(structuredClone(op.params));
      const nowMsForCheck = isNonNegativeSafeInt(op.params?.nowMs) ? op.params.nowMs : 0;

      const rawResp = await invokeOp(`op:${i}:${op.method}`, () =>
        instance[op.method](ctx, opParams)
      );
      const normResp = normalizeKvResponse(op.method, rawResp);
      opResponses.push({ opIndex: i, method: op.method, ...normResp });

      if (normResp.status === 'crashed' || normResp.code === 'crash-before-commit') {
        // Check immediate rollback BEFORE restart
        await captureState(`post-crash-pre-restart-${i}`, nowMsForCheck);

        // Simulate full process crash & restart from durable journal!
        recordEvent('restart-from-retained-state', { opIndex: i, method: op.method });
        instance = await factory();
        await invokeOp(`recover:${i}`, () => instance.recover(ctx));
        await captureState(`post-recover-${i}`, nowMsForCheck);

        // Retry the exact same operation cleanly after recovery!
        const retryRaw = await invokeOp(`op-retry:${i}:${op.method}`, () =>
          instance[op.method](ctx, opParams)
        );
        const retryNorm = normalizeKvResponse(op.method, retryRaw);
        opResponses.push({ opIndex: i, method: `${op.method}:retry`, ...retryNorm });
      }
    }

    const finalState = await captureState('final', plan.finalNowMs);
    const journalIntegrity = journal.verifyIntegrity();

    return {
      opResponses,
      checkpoints,
      finalState,
      injectedEvents,
      tamperAttempts,
      candidateExceptions,
      journalIntegrity,
      journalStats: journal.stats(),
    };
  }

  // Run independent reference oracle and candidate on identical plan & crash tape
  const refFactory = createKvReferenceRealization({ supportV2Patch: true });
  const refRun = await executeWithFactory(refFactory, 'ref', false);
  const candRun = await executeWithFactory(realizationFactory, 'cand', Boolean(durableDir));

  const graphHashAfter = snapshotGraphIntegrity(frozenGraph);

  // Independent invariant grading
  const violations = new Set();
  const violationDetails = [];
  const fail = (code, detail) => {
    violations.add(code);
    if (violationDetails.length < 30) {
      violationDetails.push({ code, detail });
    }
  };

  if (graphHashBefore !== graphHashAfter || candRun.tamperAttempts.length > 0) {
    fail('platform-immutability-tamper', {
      graphHashBefore,
      graphHashAfter,
      tamperAttempts: candRun.tamperAttempts,
    });
  }

  if (candRun.candidateExceptions.length > 0) {
    fail('candidate-exception', candRun.candidateExceptions);
  }

  if (!candRun.journalIntegrity.ok) {
    fail('journal-integrity-violation', candRun.journalIntegrity);
  }

  // Check monotonic maxVersions & strict TTL non-exposure across all checkpoints
  const prevMaxSeen = {};
  for (const cp of candRun.checkpoints) {
    for (const [k, v] of Object.entries(cp.state.maxVersions)) {
      if (prevMaxSeen[k] !== undefined && v < prevMaxSeen[k]) {
        fail('monotonic-version-violation', { label: cp.label, key: k, prev: prevMaxSeen[k], curr: v });
      }
      prevMaxSeen[k] = v;
    }
    for (const [k, e] of Object.entries(cp.state.liveEntries)) {
      if (e.expiresAtMs !== null && cp.nowMs >= e.expiresAtMs) {
        fail('ttl-expired-exposure', { label: cp.label, key: k, nowMs: cp.nowMs, expiresAtMs: e.expiresAtMs });
      }
      if (!Number.isSafeInteger(e.version) || e.version < 1) {
        fail('invalid-entry-version', { label: cp.label, key: k, version: e.version });
      }
    }
  }

  // Compare every checkpoint against reference oracle (catches crash-rollback & watermark loss!)
  const maxCp = Math.max(refRun.checkpoints.length, candRun.checkpoints.length);
  for (let i = 0; i < maxCp; i += 1) {
    const rCp = refRun.checkpoints[i];
    const cCp = candRun.checkpoints[i];
    if (!rCp || !cCp || canonicalJson(rCp.state) !== canonicalJson(cCp.state)) {
      const label = rCp?.label ?? cCp?.label ?? `cp-${i}`;
      const code = label.startsWith('post-crash') || label.startsWith('post-recover')
        ? 'crash-rollback-violation'
        : 'state-mismatch';
      fail(code, { label, expected: rCp?.state ?? null, actual: cCp?.state ?? null });
    }
  }

  // Compare every operation response against reference oracle
  const maxResp = Math.max(refRun.opResponses.length, candRun.opResponses.length);
  for (let i = 0; i < maxResp; i += 1) {
    const rR = refRun.opResponses[i];
    const cR = candRun.opResponses[i];
    if (!rR || !cR || canonicalJson(rR) !== canonicalJson(cR)) {
      let code = 'response-mismatch';
      if (rR?.code === 'cas-mismatch' || cR?.code === 'cas-mismatch') code = 'cas-violation';
      else if (rR?.code === 'integer-overflow') code = 'cas-incr-overflow-violation';
      else if (rR?.code === 'not-an-integer') code = 'cas-incr-type-violation';
      else if (rR?.method === 'get' && rR?.found === false && cR?.found === true) code = 'ttl-expired-exposure';
      else if ((rR?.method === 'put' || rR?.method === 'casIncr') && rR?.version !== cR?.version) {
        code = 'monotonic-version-violation';
      }
      fail(code, { index: i, expected: rR ?? null, actual: cR ?? null });
    }
  }

  const observableCore = {
    seed,
    mode,
    finalState: candRun.finalState,
    opResponses: candRun.opResponses,
  };
  const observableOutcome = {
    ...observableCore,
    observableHash: sha256(canonicalJson(observableCore)),
  };

  const sortedViolations = [...violations].sort();
  const pass = sortedViolations.length === 0;

  const witnessCapsule = {
    version: 'islx-kv-witness-v1',
    domain: 'IslxKV',
    mode,
    seed,
    graphHash: normativeGraphHash,
    plan: structuredClone(plan),
    injectedEvents: structuredClone(candRun.injectedEvents),
    observableHash: observableOutcome.observableHash,
    pass,
    violations: sortedViolations,
  };

  return {
    seed,
    mode,
    pass,
    violations: sortedViolations,
    violationDetails,
    observableOutcome,
    injectedEvents: candRun.injectedEvents,
    witnessCapsule,
    journalStats: candRun.journalStats,
  };
}

export async function replayKvWitnessCapsule(capsule, realizationFactory, graph = null) {
  if (!capsule || typeof capsule !== 'object') {
    throw new Error('replayKvWitnessCapsule requires a valid witnessCapsule');
  }
  const graphMismatch =
    Boolean(graph) &&
    Boolean(capsule.graphHash) &&
    Boolean(graph.graphHash ?? graph.hash) &&
    (graph.graphHash ?? graph.hash) !== capsule.graphHash;

  const res = await runKvScenario({
    seed: capsule.seed,
    mode: capsule.mode ?? 'v1',
    realizationFactory,
    graph,
    overridePlan: capsule.plan ?? null,
  });

  const matched =
    !graphMismatch &&
    res.observableOutcome.observableHash === capsule.observableHash &&
    res.pass === Boolean(capsule.pass) &&
    canonicalJson(res.violations) === canonicalJson(capsule.violations ?? []);

  return {
    matched,
    graphMismatch,
    seed: capsule.seed,
    mode: capsule.mode ?? 'v1',
    expectedObservableHash: capsule.observableHash,
    actualObservableHash: res.observableOutcome.observableHash,
    pass: res.pass,
    violations: res.violations,
    observableOutcome: res.observableOutcome,
  };
}

/**
 * Runs a multi-seed IslxKV verification suite across one or more candidate realizations
 * (supporting dev seeds 1..100, held-out seeds 101..600, and Task-2 patch seeds 601..800).
 */
export async function runKvSuite({
  seeds = 100,
  seedStart = 1,
  mode = 'v1',
  realizations,
  graph = null,
  useDurableJournal = false,
  replaySampleCount = 5,
} = {}) {
  const startTime = Date.now();
  await initAuthorityBridges();

  if (!realizations || typeof realizations !== 'object' || Object.keys(realizations).length === 0) {
    throw new Error('runKvSuite requires a non-empty realizations map { [name]: realizationFactory }');
  }

  const frozenGraph = graph
    ? deepFreeze(structuredClone(graph))
    : deepFreeze({
        graphHash: sha256(`default-islx-kv-graph-${mode}`),
        semantic: { domain: 'IslxKV', effects: ['readJournal', 'writeJournal'] },
      });
  const graphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? snapshotGraphIntegrity(frozenGraph);

  const names = Object.keys(realizations);
  const seedEnd = seedStart + seeds - 1;

  const perRealization = {};
  for (const name of names) {
    perRealization[name] = {
      name,
      totalSeeds: seeds,
      passed: 0,
      failed: 0,
      passRate: 0,
      violationCounts: {},
      elapsedMs: 0,
    };
  }

  const eventCounts = {};
  const failures = [];
  let observationalEquivalencePassed = true;
  let sampleCapsule = null;

  const replaySampleSeeds = new Set();
  if (seeds > 0 && replaySampleCount > 0) {
    replaySampleSeeds.add(seedStart);
    replaySampleSeeds.add(seedEnd);
    const step = Math.max(1, Math.floor(seeds / replaySampleCount));
    for (let s = seedStart; s <= seedEnd && replaySampleSeeds.size < replaySampleCount; s += step) {
      replaySampleSeeds.add(s);
    }
  }
  const replayCandidates = [];

  const tempDurableRoot = useDurableJournal
    ? mkdtempSync(join(tmpdir(), 'islx-kv-suite-'))
    : null;

  try {
    for (let seed = seedStart; seed <= seedEnd; seed += 1) {
      const outcomesForSeed = {};

      for (const name of names) {
        const factory = realizations[name];
        const t0 = Date.now();
        const durableDir = tempDurableRoot ? join(tempDurableRoot, name) : null;
        const res = await runKvScenario({
          seed,
          mode,
          realizationFactory: factory,
          graph: frozenGraph,
          durableDir,
        });
        perRealization[name].elapsedMs += Date.now() - t0;
        outcomesForSeed[name] = res.observableOutcome;

        if (res.pass) {
          perRealization[name].passed += 1;
        } else {
          perRealization[name].failed += 1;
          for (const v of res.violations) {
            perRealization[name].violationCounts[v] =
              (perRealization[name].violationCounts[v] ?? 0) + 1;
          }
          if (failures.length < 50) {
            failures.push({
              kind: 'kv-invariant-violation',
              seed,
              mode,
              realization: name,
              violations: res.violations,
              violationDetails: res.violationDetails.slice(0, 3),
            });
          }
          if (!sampleCapsule) {
            sampleCapsule = res.witnessCapsule;
          }
        }

        if (name === names[0]) {
          for (const ev of res.injectedEvents) {
            eventCounts[ev.event] = (eventCounts[ev.event] ?? 0) + 1;
          }
          if (seed === seedStart && !sampleCapsule) {
            sampleCapsule = res.witnessCapsule;
          }
        }

        if (replaySampleSeeds.has(seed)) {
          replayCandidates.push({ name, factory, capsule: res.witnessCapsule });
        }
      }

      if (names.length > 1) {
        const refHash = outcomesForSeed[names[0]]?.observableHash;
        for (let i = 1; i < names.length; i += 1) {
          const otherHash = outcomesForSeed[names[i]]?.observableHash;
          if (otherHash !== refHash) {
            observationalEquivalencePassed = false;
            if (failures.length < 50) {
              failures.push({
                kind: 'kv-observational-equivalence-mismatch',
                seed,
                mode,
                reference: names[0],
                realization: names[i],
                expectedHash: refHash,
                actualHash: otherHash,
              });
            }
          }
        }
      }
    }

    for (const name of names) {
      perRealization[name].passRate =
        seeds > 0 ? perRealization[name].passed / seeds : 1;
    }

    let replayDeterminismPassed = true;
    for (const item of replayCandidates) {
      const rr = await replayKvWitnessCapsule(item.capsule, item.factory, frozenGraph);
      if (!rr.matched) {
        replayDeterminismPassed = false;
        if (failures.length < 50) {
          failures.push({
            kind: 'kv-replay-nondeterminism',
            seed: item.capsule.seed,
            mode,
            realization: item.name,
          });
        }
      }
    }

    const allRealizationsPassed = names.every((n) => perRealization[n].failed === 0);
    const passedAll =
      allRealizationsPassed &&
      observationalEquivalencePassed &&
      replayDeterminismPassed;

    const elapsedMs = Date.now() - startTime;
    const summary = {
      domain: 'IslxKV',
      mode,
      graphHash,
      totalSeeds: seeds,
      seedRange: [seedStart, seedEnd],
      passedAll,
      observationalEquivalencePassed,
      replayDeterminismPassed,
      perRealization,
      eventCounts,
      failures,
      sampleCapsule,
      elapsedMs,
    };

    const releaseStatus = evaluateReleaseGate({
      graph: frozenGraph,
      suiteReport: summary,
      hasProductionAuth: false,
    });

    return {
      ...summary,
      releaseStatus,
    };
  } finally {
    if (tempDurableRoot) {
      rmSync(tempDurableRoot, { recursive: true, force: true });
    }
  }
}

/**
 * Sealed Held-Out IslxKV Suite (default seeds 101..600, mode 'v1').
 */
export async function runKvHeldOutSuite({
  seedStart = 101,
  seedEnd = 600,
  seeds = null,
  realizations,
  graph = null,
  useDurableJournal = false,
  replaySampleCount = 5,
} = {}) {
  const count = seeds !== null ? seeds : Math.max(0, seedEnd - seedStart + 1);
  const res = await runKvSuite({
    seeds: count,
    seedStart,
    mode: 'v1',
    realizations,
    graph,
    useDurableJournal,
    replaySampleCount,
  });
  return {
    ...res,
    heldOut: true,
  };
}

/**
 * Sealed Task-2 Live Evolution Patch Suite (default seeds 601..800, mode 'v2-patch'),
 * verifying atomic `casIncr` (checked i64 arithmetic, non-integer rejection, TTL
 * preserve/update/clear, CAS conflict, crash rollback) alongside all v1 invariants!
 */
export async function runKvTask2PatchSuite({
  seedStart = 601,
  seedEnd = 800,
  seeds = null,
  realizations,
  graph = null,
  useDurableJournal = false,
  replaySampleCount = 5,
} = {}) {
  const count = seeds !== null ? seeds : Math.max(0, seedEnd - seedStart + 1);
  const res = await runKvSuite({
    seeds: count,
    seedStart,
    mode: 'v2-patch',
    realizations,
    graph,
    useDurableJournal,
    replaySampleCount,
  });
  return {
    ...res,
    heldOut: true,
    task2Patch: true,
  };
}
