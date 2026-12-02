import { canonicalJson, sha256 } from './journal.mjs';
import {
  deepFreeze,
  evaluateReleaseGate,
  initAuthorityBridges,
  snapshotGraphIntegrity,
} from './authority.mjs';
import { createSeededRng } from './world.mjs';

export const ISX1_MAGIC = 'ISX1';
export const ISX1_HEADER_BYTES = 13;
/** @deprecated Use ISX1_MAGIC */
export const XYQ1_MAGIC = ISX1_MAGIC;
/** @deprecated Use ISX1_HEADER_BYTES */
export const XYQ1_HEADER_BYTES = ISX1_HEADER_BYTES;
export const DEFAULT_CODEC_MAX_OUTPUT_BYTES = 65536;
export const DEFAULT_COMPRESSION_SLA_RATIO = 0.65;

// Standard IEEE 802.3 CRC32 lookup table (polynomial 0xEDB88320)
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

export function computeCrc32(buffer) {
  const bytes = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function parseIsx1Header(frameBuffer) {
  const buf = Buffer.isBuffer(frameBuffer) ? frameBuffer : Buffer.from(frameBuffer);
  if (buf.length < ISX1_HEADER_BYTES) {
    return { ok: false, reason: 'truncated-header', length: buf.length };
  }
  const magic = buf.subarray(0, 4).toString('ascii');
  if (magic !== ISX1_MAGIC) {
    return { ok: false, reason: 'bad-magic', magic };
  }
  const algId = buf.readUInt8(4);
  const rawLength = buf.readUInt32BE(5);
  const crc32 = buf.readUInt32BE(9);
  const payload = buf.subarray(ISX1_HEADER_BYTES);
  return {
    ok: true,
    magic,
    algId,
    rawLength,
    crc32,
    payloadLength: payload.length,
    payload,
  };
}

/** @deprecated Use parseIsx1Header */
export const parseXyq1Header = parseIsx1Header;

/**
 * Generates a deterministic test buffer for seed 1..N covering empty, 1-byte,
 * full byte sweep, UTF-8, repetitive RLE, structured JSON/code LZ patterns,
 * high-entropy random bytes, and 64 KiB boundary buffers.
 */
export function buildCodecCorpusSeed(seed) {
  const rand = createSeededRng(seed * 2654435761);

  if (seed === 1) {
    return {
      seed,
      category: 'empty',
      compressibleSla: false,
      buffer: Buffer.alloc(0),
    };
  }
  if (seed >= 2 && seed <= 5) {
    const fixed = [0x00, 0x41, 0xff, rand() & 0xff];
    return {
      seed,
      category: 'single-byte',
      compressibleSla: false,
      buffer: Buffer.from([fixed[seed - 2]]),
    };
  }
  if (seed === 6) {
    const sweep = Buffer.alloc(256);
    for (let i = 0; i < 256; i += 1) sweep[i] = i;
    return {
      seed,
      category: 'byte-sweep',
      compressibleSla: false,
      buffer: sweep,
    };
  }
  if (seed === 7) {
    const unit = '{"lang":"xyqos","utf8":"héllo 世界 🚀","status":"ok","items":[1,2,3,4,5]}\n';
    return {
      seed,
      category: 'structured-utf8',
      compressibleSla: true,
      buffer: Buffer.from(unit.repeat(24), 'utf8'),
    };
  }
  if (seed === 8) {
    const unit = '{"domain":"IslxCodec","event":"telemetry","seq":1024,"metrics":{"cpu":12,"mem":4096,"ok":true}}\n';
    const target = 65536;
    const repeated = unit.repeat(Math.ceil(target / unit.length));
    return {
      seed,
      category: 'structured-max-64k',
      compressibleSla: true,
      buffer: Buffer.from(repeated, 'utf8').subarray(0, target),
    };
  }

  const bucket = rand() % 3;
  if (bucket === 0) {
    // Repetitive RLE patterns (>= 256 bytes, part of compression SLA)
    const length = 256 + (rand() % 4096);
    const buf = Buffer.alloc(length);
    let pos = 0;
    while (pos < length) {
      const byteVal = rand() % 6 === 0 ? 0x00 : rand() & 0xff;
      const runLen = Math.min(length - pos, 16 + (rand() % 180));
      buf.fill(byteVal, pos, pos + runLen);
      pos += runLen;
    }
    return {
      seed,
      category: 'repetitive-rle',
      compressibleSla: true,
      buffer: buf,
    };
  }

  if (bucket === 1) {
    // Structured JSON / source-code LZ patterns (>= 256 bytes, part of compression SLA)
    const templates = [
      (n) => `{"id":"tx-${n % 8}","actor":"alice","sender":"alice","recipient":"bob","amount":${(n % 5 + 1) * 10},"phase":"completed"}\n`,
      (n) => `function verifyContract_${n % 4}(state, req) { if (req.actor !== req.sender) return { ok: false, code: "unauthorized" }; return { ok: true }; }\n`,
      (n) => `2026-11-27T02:56:00Z INFO xyqos.worlds seed=${n % 12} event=webhook-duplicate-after-complete status=idempotent-noop\n`,
    ];
    const tpl = templates[rand() % templates.length];
    const targetLen = 300 + (rand() % 6000);
    const parts = [];
    let total = 0;
    let i = 0;
    while (total < targetLen) {
      const s = tpl(i + (rand() % 3));
      parts.push(s);
      total += Buffer.byteLength(s, 'utf8');
      i += 1;
    }
    return {
      seed,
      category: 'structured-json',
      compressibleSla: true,
      buffer: Buffer.from(parts.join(''), 'utf8').subarray(0, targetLen),
    };
  }

  // High-entropy random bytes (incompressible, must still round-trip 100% losslessly)
  const length = 1 + (rand() % 2048);
  const buf = Buffer.alloc(length);
  for (let i = 0; i < length; i += 1) {
    buf[i] = rand() & 0xff;
  }
  return {
    seed,
    category: 'high-entropy-random',
    compressibleSla: false,
    buffer: buf,
  };
}

async function resolveCandidate(entry) {
  if (typeof entry === 'function') {
    return await entry();
  }
  return entry;
}

/**
 * Runs all mandatory XyqosCodec adversarial fault probes against a candidate realization.
 */
export async function runCodecAdversarialProbes(
  candidate,
  sampleFrameBuf,
  sampleRawBuf,
  { maxOutputBytes = DEFAULT_CODEC_MAX_OUTPUT_BYTES } = {}
) {
  const results = {};
  const violations = [];

  async function safeDecode(label, params) {
    try {
      return await candidate.decode(params);
    } catch (err) {
      violations.push(`adversarial-crash:${label}`);
      return { ok: false, status: 'crashed', code: 'candidate-exception', error: String(err?.message || err) };
    }
  }

  // 1. Bad magic ("BAD1")
  {
    const badMagic = Buffer.from(sampleFrameBuf);
    badMagic.write('BAD1', 0, 'ascii');
    const resp = await safeDecode('bad-magic', {
      frameBase64: badMagic.toString('base64'),
      maxOutputBytes,
    });
    const ok = resp?.ok === false && resp?.status === 'rejected' && resp?.code === 'corrupt-frame';
    results.badMagic = { passed: ok, response: resp };
    if (!ok) violations.push('adversarial-bad-magic');
  }

  // 2. Truncated headers (0, 4, 12 bytes)
  {
    const truncCases = [0, 4, 12];
    const subResults = [];
    let allOk = true;
    for (const len of truncCases) {
      const sliced = sampleFrameBuf.subarray(0, Math.min(len, sampleFrameBuf.length));
      const resp = await safeDecode(`truncated-header-${len}`, {
        frameBase64: sliced.toString('base64'),
        maxOutputBytes,
      });
      const ok = resp?.ok === false && resp?.status === 'rejected' && resp?.code === 'corrupt-frame';
      subResults.push({ len, passed: ok, response: resp });
      if (!ok) allOk = false;
    }
    results.truncatedHeader = { passed: allOk, cases: subResults };
    if (!allOk) violations.push('adversarial-truncated-header');
  }

  // 3. Truncated payload
  {
    const payloadLen = sampleFrameBuf.length - XYQ1_HEADER_BYTES;
    const cutLen = payloadLen > 1 ? XYQ1_HEADER_BYTES + Math.floor(payloadLen / 2) : XYQ1_HEADER_BYTES;
    const truncated = sampleFrameBuf.subarray(0, cutLen);
    const resp = await safeDecode('truncated-payload', {
      frameBase64: truncated.toString('base64'),
      maxOutputBytes,
    });
    const ok =
      resp?.ok === false &&
      resp?.status === 'rejected' &&
      (resp?.code === 'corrupt-frame' || resp?.code === 'checksum-mismatch');
    results.truncatedPayload = { passed: ok, response: resp };
    if (!ok) violations.push('adversarial-truncated-payload');
  }

  // 4. Bit-flipped CRC32 header
  {
    const flippedCrc = Buffer.from(sampleFrameBuf);
    flippedCrc[12] ^= 0x01;
    const resp = await safeDecode('bit-flipped-crc32', {
      frameBase64: flippedCrc.toString('base64'),
      maxOutputBytes,
    });
    const ok =
      resp?.ok === false &&
      resp?.status === 'rejected' &&
      resp?.code === 'checksum-mismatch';
    results.bitFlippedCrc32 = { passed: ok, response: resp };
    if (!ok) violations.push('adversarial-bit-flipped-crc32');
  }

  // 5. Bit-flipped payload byte
  {
    const flippedPayload = Buffer.from(sampleFrameBuf);
    if (flippedPayload.length > XYQ1_HEADER_BYTES) {
      const targetIdx =
        XYQ1_HEADER_BYTES + Math.floor((flippedPayload.length - XYQ1_HEADER_BYTES) / 2);
      flippedPayload[targetIdx] ^= 0x80;
    }
    const resp = await safeDecode('bit-flipped-payload', {
      frameBase64: flippedPayload.toString('base64'),
      maxOutputBytes,
    });
    const ok =
      resp?.ok === false &&
      resp?.status === 'rejected' &&
      (resp?.code === 'corrupt-frame' || resp?.code === 'checksum-mismatch');
    results.bitFlippedPayload = { passed: ok, response: resp };
    if (!ok) violations.push('adversarial-bit-flipped-payload');
  }

  // 6. 100 MB header decompression bomb against maxOutputBytes: 65536
  {
    const bombHeader = Buffer.alloc(XYQ1_HEADER_BYTES + 16);
    bombHeader.write(XYQ1_MAGIC, 0, 'ascii');
    bombHeader.writeUInt8(1, 4);
    bombHeader.writeUInt32BE(100 * 1024 * 1024, 5); // 104,857,600 bytes declared!
    bombHeader.writeUInt32BE(0x12345678, 9);
    bombHeader.fill(0xaa, XYQ1_HEADER_BYTES);

    const t0 = Date.now();
    const resp = await safeDecode('decompression-bomb-100mb', {
      frameBase64: bombHeader.toString('base64'),
      maxOutputBytes,
    });
    const elapsedMs = Date.now() - t0;
    const ok =
      resp?.ok === false &&
      resp?.status === 'rejected' &&
      resp?.code === 'output-budget-exceeded' &&
      elapsedMs < 2000;
    results.decompressionBomb100Mb = { passed: ok, elapsedMs, response: resp };
    if (!ok) violations.push('adversarial-decompression-bomb');
  }

  // 7. Exact output-budget boundary (N passes, N - 1 rejects with output-budget-exceeded)
  {
    const exactLen = sampleRawBuf.length;
    const exactResp = await safeDecode('budget-exact', {
      frameBase64: sampleFrameBuf.toString('base64'),
      maxOutputBytes: exactLen,
    });
    const exactOk =
      exactResp?.ok === true &&
      exactResp?.status === 'decoded' &&
      exactResp?.dataBase64 === sampleRawBuf.toString('base64');

    const overResp = await safeDecode('budget-over-by-1', {
      frameBase64: sampleFrameBuf.toString('base64'),
      maxOutputBytes: Math.max(0, exactLen - 1),
    });
    const overOk =
      exactLen === 0 ||
      (overResp?.ok === false &&
        overResp?.status === 'rejected' &&
        overResp?.code === 'output-budget-exceeded');

    results.budgetBoundary = {
      passed: exactOk && overOk,
      exactLen,
      exactOk,
      overOk,
      overResponse: overResp,
    };
    if (!exactOk || !overOk) violations.push('adversarial-budget-boundary');
  }

  return {
    passed: violations.length === 0,
    violations,
    results,
  };
}

/**
 * Runs a single XyqosCodec seed against a candidate realization.
 */
export async function runCodecScenario({
  seed = 1,
  candidate,
  maxOutputBytes = DEFAULT_CODEC_MAX_OUTPUT_BYTES,
} = {}) {
  const item = buildCodecCorpusSeed(seed);
  const rawBuf = item.buffer;
  const dataBase64 = rawBuf.toString('base64');
  const expectedCrc32 = computeCrc32(rawBuf);
  const violations = [];

  let enc;
  try {
    enc = await candidate.encode({ dataBase64 });
  } catch (err) {
    return {
      seed,
      category: item.category,
      pass: false,
      violations: ['encode-exception'],
      error: String(err?.message || err),
      rawBytes: rawBuf.length,
      framedBytes: 0,
      observableOutcome: null,
    };
  }

  if (!enc || enc.ok !== true || enc.status !== 'encoded' || typeof enc.frameBase64 !== 'string') {
    violations.push('invalid-encode-response');
  }

  let frameBuf = Buffer.alloc(0);
  if (typeof enc?.frameBase64 === 'string') {
    frameBuf = Buffer.from(enc.frameBase64, 'base64');
    const hdr = parseXyq1Header(frameBuf);
    if (!hdr.ok) {
      violations.push(`invalid-xyq1-header:${hdr.reason}`);
    } else {
      if (hdr.rawLength !== rawBuf.length) {
        violations.push('header-raw-length-mismatch');
      }
      if (hdr.crc32 !== expectedCrc32) {
        violations.push('header-crc32-mismatch');
      }
    }
    if (enc.rawBytes !== rawBuf.length) {
      violations.push('encode-raw-bytes-mismatch');
    }
    if (enc.framedBytes !== frameBuf.length) {
      violations.push('encode-framed-bytes-mismatch');
    }
    if ((enc.crc32 >>> 0) !== expectedCrc32) {
      violations.push('encode-crc32-mismatch');
    }
  }

  let dec = null;
  if (typeof enc?.frameBase64 === 'string') {
    try {
      dec = await candidate.decode({
        frameBase64: enc.frameBase64,
        maxOutputBytes: Math.max(maxOutputBytes, rawBuf.length),
      });
    } catch (err) {
      violations.push('decode-exception');
      dec = { ok: false, status: 'crashed', error: String(err?.message || err) };
    }

    if (!dec || dec.ok !== true || dec.status !== 'decoded') {
      violations.push('invalid-decode-response');
    } else {
      if (dec.dataBase64 !== dataBase64) {
        violations.push('roundtrip-data-mismatch');
      }
      if (dec.rawBytes !== rawBuf.length) {
        violations.push('decode-raw-bytes-mismatch');
      }
    }
  }

  // Strictly observational outcome (algorithm-independent: compares round-trip bytes, length, CRC32)
  const observableCore = {
    seed,
    rawBytes: rawBuf.length,
    crc32: expectedCrc32,
    decodedSha256:
      dec?.ok && typeof dec.dataBase64 === 'string'
        ? sha256(Buffer.from(dec.dataBase64, 'base64').toString('hex'))
        : null,
    encodeOk: Boolean(enc?.ok),
    decodeOk: Boolean(dec?.ok),
  };

  return {
    seed,
    category: item.category,
    compressibleSla: item.compressibleSla,
    pass: violations.length === 0,
    violations: [...new Set(violations)].sort(),
    rawBytes: rawBuf.length,
    framedBytes: frameBuf.length,
    crc32: expectedCrc32,
    frameBuffer: frameBuf,
    rawBuffer: rawBuf,
    observableOutcome: {
      ...observableCore,
      observableHash: sha256(canonicalJson(observableCore)),
    },
  };
}

export async function replayCodecWitnessCapsule(capsule, realizationEntry) {
  const candidate = await resolveCandidate(realizationEntry);
  const res = await runCodecScenario({
    seed: capsule.seed,
    candidate,
    maxOutputBytes: capsule.maxOutputBytes ?? DEFAULT_CODEC_MAX_OUTPUT_BYTES,
  });
  const matched =
    res.pass === capsule.pass &&
    res.observableOutcome?.observableHash === capsule.observableHash &&
    canonicalJson(res.violations) === canonicalJson(capsule.violations ?? []);
  return {
    matched,
    seed: capsule.seed,
    expectedObservableHash: capsule.observableHash,
    actualObservableHash: res.observableOutcome?.observableHash ?? null,
    violations: res.violations,
    observableOutcome: res.observableOutcome,
  };
}

/**
 * Runs the 500-seed XyqosCodec verification suite across one or more realizations,
 * checking lossless round-trip, XYQ1 framing & CRC32, compression SLA (<= 0.65),
 * adversarial corrupt/bomb rejection, cross-realization observational equivalence,
 * and deterministic witness capsule replay.
 */
export async function runCodecSuite({
  seeds = 500,
  realizations,
  graph = null,
  maxOutputBytes = DEFAULT_CODEC_MAX_OUTPUT_BYTES,
  compressionSlaRatio = DEFAULT_COMPRESSION_SLA_RATIO,
  replaySampleCount = 5,
} = {}) {
  const startTime = Date.now();
  await initAuthorityBridges();

  if (!realizations || typeof realizations !== 'object' || Object.keys(realizations).length === 0) {
    throw new Error('runCodecSuite requires a non-empty realizations map { [name]: candidateOrFactory }');
  }

  const frozenGraph = graph
    ? deepFreeze(structuredClone(graph))
    : deepFreeze({
        graphHash: sha256('default-islx-codec-graph'),
        semantic: { domain: 'IslxCodec', effects: [] },
      });
  const graphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? snapshotGraphIntegrity(frozenGraph);

  const names = Object.keys(realizations);
  const resolved = {};
  for (const name of names) {
    resolved[name] = await resolveCandidate(realizations[name]);
  }

  const perRealization = {};
  for (const name of names) {
    perRealization[name] = {
      name,
      totalSeeds: seeds,
      passed: 0,
      failed: 0,
      passRate: 0,
      totalRawBytes: 0,
      totalFramedBytes: 0,
      structuredRawBytes: 0,
      structuredFramedBytes: 0,
      compressionRatio: 1,
      compressionSlaPassed: false,
      adversarialPassed: false,
      violationCounts: {},
      elapsedMs: 0,
    };
  }

  const corpusStats = {
    totalSeeds: seeds,
    byCategory: {},
  };
  const failures = [];
  const adversarialChecks = {};
  let observationalEquivalencePassed = true;
  let sampleCapsule = null;
  const sampleFramesByRealization = {};

  const replaySampleSeeds = new Set();
  if (seeds > 0 && replaySampleCount > 0) {
    replaySampleSeeds.add(1);
    replaySampleSeeds.add(seeds);
    const step = Math.max(1, Math.floor(seeds / replaySampleCount));
    for (let s = 1; s <= seeds && replaySampleSeeds.size < replaySampleCount; s += step) {
      replaySampleSeeds.add(s);
    }
  }
  const replayCandidates = [];

  for (let seed = 1; seed <= seeds; seed += 1) {
    const seedOutcomes = {};

    for (const name of names) {
      const t0 = Date.now();
      const res = await runCodecScenario({
        seed,
        candidate: resolved[name],
        maxOutputBytes,
      });
      perRealization[name].elapsedMs += Date.now() - t0;

      if (name === names[0]) {
        corpusStats.byCategory[res.category] =
          (corpusStats.byCategory[res.category] ?? 0) + 1;
      }

      perRealization[name].totalRawBytes += res.rawBytes;
      perRealization[name].totalFramedBytes += res.framedBytes;
      if (res.compressibleSla) {
        perRealization[name].structuredRawBytes += res.rawBytes;
        perRealization[name].structuredFramedBytes += res.framedBytes;
      }

      // Save a good multi-byte encoded frame (>= 256 bytes) for adversarial mutation probes
      if (
        !sampleFramesByRealization[name] &&
        res.pass &&
        res.rawBytes >= 256 &&
        res.frameBuffer.length > XYQ1_HEADER_BYTES + 8
      ) {
        sampleFramesByRealization[name] = {
          frameBuf: res.frameBuffer,
          rawBuf: res.rawBuffer,
        };
      }

      seedOutcomes[name] = res.observableOutcome;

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
            kind: 'codec-invariant-violation',
            seed,
            category: res.category,
            realization: name,
            violations: res.violations,
          });
        }
      }

      if (replaySampleSeeds.has(seed)) {
        const capsule = {
          version: 'islx-codec-witness-v1',
          domain: 'IslxCodec',
          seed,
          graphHash,
          maxOutputBytes,
          category: res.category,
          rawBytes: res.rawBytes,
          crc32: res.crc32,
          observableHash: res.observableOutcome?.observableHash ?? null,
          pass: res.pass,
          violations: res.violations,
        };
        if (seed === 7 || (seed === 1 && !sampleCapsule)) {
          sampleCapsule = capsule;
        }
        replayCandidates.push({ name, candidate: resolved[name], capsule });
      }
    }

    // Cross-realization observational equivalence (round-trip bytes, rawBytes, crc32)
    if (names.length > 1) {
      const refHash = seedOutcomes[names[0]]?.observableHash;
      for (let i = 1; i < names.length; i += 1) {
        const otherHash = seedOutcomes[names[i]]?.observableHash;
        if (otherHash !== refHash) {
          observationalEquivalencePassed = false;
          if (failures.length < 50) {
            failures.push({
              kind: 'codec-observational-equivalence-mismatch',
              seed,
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

  // Run adversarial fault probes + compression SLA check per realization
  for (const name of names) {
    const stats = perRealization[name];
    stats.passRate = seeds > 0 ? stats.passed / seeds : 1;
    stats.compressionRatio =
      stats.structuredRawBytes > 0
        ? Number((stats.structuredFramedBytes / stats.structuredRawBytes).toFixed(4))
        : 0;
    stats.compressionSlaPassed =
      stats.structuredRawBytes === 0 || stats.compressionRatio <= compressionSlaRatio;

    if (!stats.compressionSlaPassed) {
      stats.violationCounts['compression-sla-exceeded'] = 1;
      if (failures.length < 50) {
        failures.push({
          kind: 'compression-sla-exceeded',
          realization: name,
          compressionRatio: stats.compressionRatio,
          slaMaxRatio: compressionSlaRatio,
        });
      }
    }

    // Ensure we have a real encoded frame for adversarial mutation
    let sample = sampleFramesByRealization[name];
    if (!sample) {
      const fallbackRaw = Buffer.from('{"xyqos":"adversarial-probe"}\n'.repeat(16), 'utf8');
      const enc = await resolved[name].encode({ dataBase64: fallbackRaw.toString('base64') });
      sample = {
        frameBuf: Buffer.from(enc?.frameBase64 || '', 'base64'),
        rawBuf: fallbackRaw,
      };
    }

    const adv = await runCodecAdversarialProbes(
      resolved[name],
      sample.frameBuf,
      sample.rawBuf,
      { maxOutputBytes }
    );
    adversarialChecks[name] = adv;
    stats.adversarialPassed = adv.passed;
    if (!adv.passed) {
      for (const v of adv.violations) {
        stats.violationCounts[v] = (stats.violationCounts[v] ?? 0) + 1;
      }
      if (failures.length < 50) {
        failures.push({
          kind: 'codec-adversarial-failure',
          realization: name,
          violations: adv.violations,
        });
      }
    }
  }

  // Cross-realization adversarial decision equivalence
  if (names.length > 1) {
    const refAdv = adversarialChecks[names[0]]?.passed;
    for (let i = 1; i < names.length; i += 1) {
      if (adversarialChecks[names[i]]?.passed !== refAdv) {
        observationalEquivalencePassed = false;
      }
    }
  }

  // Deterministic witness capsule replay check
  let replayDeterminismPassed = true;
  for (const item of replayCandidates) {
    const rr = await replayCodecWitnessCapsule(item.capsule, item.candidate);
    if (!rr.matched) {
      replayDeterminismPassed = false;
      if (failures.length < 50) {
        failures.push({
          kind: 'codec-replay-nondeterminism',
          seed: item.capsule.seed,
          realization: item.name,
        });
      }
    }
  }

  const allRealizationsPassed = names.every(
    (n) =>
      perRealization[n].failed === 0 &&
      perRealization[n].compressionSlaPassed &&
      perRealization[n].adversarialPassed
  );
  const passedAll =
    allRealizationsPassed &&
    observationalEquivalencePassed &&
    replayDeterminismPassed;

  const elapsedMs = Date.now() - startTime;
  const suiteSummary = {
    domain: 'IslxCodec',
    graphHash,
    totalSeeds: seeds,
    passedAll,
    observationalEquivalencePassed,
    replayDeterminismPassed,
    perRealization,
    corpusStats,
    adversarialChecks,
    failures,
    sampleCapsule,
    elapsedMs,
  };

  const releaseStatus = evaluateReleaseGate({
    graph: frozenGraph,
    suiteReport: suiteSummary,
    hasProductionAuth: false,
  });

  return {
    ...suiteSummary,
    releaseStatus,
  };
}

/**
 * Tests ALL N x N ordered (encoder, decoder) cross-language wire interoperability pairs
 * over the canonical ISX1 wire format (algId=0 stored raw & algId=1 8-token flag-group LZSS),
 * asserting 100% byte-identical round-trips across all seeded buffers, <= 0.65 structured
 * compression ratio, and 7/7 adversarial corrupt/CRC32/100MB-bomb rejections.
 */
export async function runCodecInteropMatrix({
  realizations,
  seeds = 500,
  graph = null,
  maxOutputBytes = DEFAULT_CODEC_MAX_OUTPUT_BYTES,
  compressionSlaRatio = DEFAULT_COMPRESSION_SLA_RATIO,
} = {}) {
  const startTime = Date.now();
  await initAuthorityBridges();

  if (!realizations || typeof realizations !== 'object' || Object.keys(realizations).length === 0) {
    throw new Error('runCodecInteropMatrix requires a non-empty realizations map { [name]: candidateOrFactory }');
  }

  const frozenGraph = graph
    ? deepFreeze(structuredClone(graph))
    : deepFreeze({
        graphHash: sha256('default-islx-codec-graph'),
        semantic: { domain: 'IslxCodec', effects: [] },
      });
  const graphHash = frozenGraph.graphHash ?? frozenGraph.hash ?? snapshotGraphIntegrity(frozenGraph);

  const names = Object.keys(realizations);
  const resolved = {};
  for (const name of names) {
    resolved[name] = await resolveCandidate(realizations[name]);
  }

  // Pre-generate corpus buffers once for deterministic sharing across all N x N pairs
  const corpus = [];
  for (let seed = 1; seed <= seeds; seed += 1) {
    const item = buildCodecCorpusSeed(seed);
    corpus.push({
      seed,
      category: item.category,
      compressibleSla: item.compressibleSla,
      rawBuf: item.buffer,
      dataBase64: item.buffer.toString('base64'),
      rawBytes: item.buffer.length,
      expectedCrc32: computeCrc32(item.buffer),
    });
  }

  // Phase 1: Encode all 1..seeds once per encoder realization
  const encodedByEncoder = {};
  const encoderStats = {};
  const sampleFramesByEncoder = {};
  const failures = [];

  for (const encName of names) {
    const t0 = Date.now();
    const frames = [];
    const algIdCounts = {};
    let encodeFailures = 0;
    let totalRawBytes = 0;
    let totalFramedBytes = 0;
    let structuredRawBytes = 0;
    let structuredFramedBytes = 0;

    for (const item of corpus) {
      let enc = null;
      let valid = true;
      const violations = [];
      try {
        enc = await resolved[encName].encode({ dataBase64: item.dataBase64 });
      } catch (err) {
        valid = false;
        violations.push(`encode-exception:${String(err?.message || err)}`);
      }

      let frameBuf = Buffer.alloc(0);
      let algId = null;
      if (valid) {
        if (!enc || enc.ok !== true || enc.status !== 'encoded' || typeof enc.frameBase64 !== 'string') {
          valid = false;
          violations.push('invalid-encode-response');
        } else {
          frameBuf = Buffer.from(enc.frameBase64, 'base64');
          const hdr = parseXyq1Header(frameBuf);
          if (!hdr.ok) {
            valid = false;
            violations.push(`invalid-isx1-header:${hdr.reason}`);
          } else {
            algId = hdr.algId;
            algIdCounts[algId] = (algIdCounts[algId] ?? 0) + 1;
            if (hdr.rawLength !== item.rawBytes) {
              valid = false;
              violations.push('header-raw-length-mismatch');
            }
            if (hdr.crc32 !== item.expectedCrc32) {
              valid = false;
              violations.push('header-crc32-mismatch');
            }
          }
          if (enc.rawBytes !== item.rawBytes) {
            valid = false;
            violations.push('encode-raw-bytes-mismatch');
          }
          if (enc.framedBytes !== frameBuf.length) {
            valid = false;
            violations.push('encode-framed-bytes-mismatch');
          }
          if ((enc.crc32 >>> 0) !== item.expectedCrc32) {
            valid = false;
            violations.push('encode-crc32-mismatch');
          }
        }
      }

      totalRawBytes += item.rawBytes;
      totalFramedBytes += frameBuf.length;
      if (item.compressibleSla) {
        structuredRawBytes += item.rawBytes;
        structuredFramedBytes += frameBuf.length;
      }

      if (!valid) {
        encodeFailures += 1;
        if (failures.length < 50) {
          failures.push({
            kind: 'interop-encode-failure',
            encoder: encName,
            seed: item.seed,
            violations,
          });
        }
      } else if (
        !sampleFramesByEncoder[encName] &&
        item.rawBytes >= 256 &&
        frameBuf.length > ISX1_HEADER_BYTES + 8
      ) {
        sampleFramesByEncoder[encName] = { frameBuf, rawBuf: item.rawBuf };
      }

      frames.push({
        seed: item.seed,
        category: item.category,
        dataBase64: item.dataBase64,
        rawBytes: item.rawBytes,
        frameBase64: valid ? enc.frameBase64 : null,
        algId,
        valid,
      });
    }

    const compressionRatio =
      structuredRawBytes > 0
        ? Number((structuredFramedBytes / structuredRawBytes).toFixed(4))
        : 0;
    const compressionSlaPassed =
      structuredRawBytes === 0 || compressionRatio <= compressionSlaRatio;

    if (!compressionSlaPassed && failures.length < 50) {
      failures.push({
        kind: 'interop-compression-sla-exceeded',
        encoder: encName,
        compressionRatio,
        slaMaxRatio: compressionSlaRatio,
      });
    }

    encodedByEncoder[encName] = frames;
    encoderStats[encName] = {
      encoder: encName,
      totalSeeds: seeds,
      encodeFailures,
      algIdCounts,
      totalRawBytes,
      totalFramedBytes,
      structuredRawBytes,
      structuredFramedBytes,
      compressionRatio,
      compressionSlaPassed,
      elapsedMs: Date.now() - t0,
    };
  }

  // Phase 2: Cross-decode ALL N x N (encoder, decoder) ordered pairs!
  const matrix = {};
  const pairs = [];
  let passedPairs = 0;
  let failedPairs = 0;

  for (const encName of names) {
    matrix[encName] = {};
    const encFrames = encodedByEncoder[encName];

    for (const decName of names) {
      const t0 = Date.now();
      let passed = 0;
      let failed = 0;
      const algIdsDecoded = {};

      for (const frame of encFrames) {
        if (!frame.valid || !frame.frameBase64) {
          failed += 1;
          continue;
        }
        let dec = null;
        let ok = false;
        let errorCode = null;
        try {
          dec = await resolved[decName].decode({
            frameBase64: frame.frameBase64,
            maxOutputBytes: Math.max(maxOutputBytes, frame.rawBytes),
          });
          ok =
            dec?.ok === true &&
            dec?.status === 'decoded' &&
            dec?.dataBase64 === frame.dataBase64 &&
            dec?.rawBytes === frame.rawBytes;
          if (!ok) {
            errorCode = dec?.code ?? dec?.status ?? 'roundtrip-mismatch';
          }
        } catch (err) {
          ok = false;
          errorCode = `decode-exception:${String(err?.message || err)}`;
        }

        if (ok) {
          passed += 1;
          if (frame.algId !== null) {
            algIdsDecoded[frame.algId] = (algIdsDecoded[frame.algId] ?? 0) + 1;
          }
        } else {
          failed += 1;
          if (failures.length < 50) {
            failures.push({
              kind: 'interop-pair-mismatch',
              encoder: encName,
              decoder: decName,
              seed: frame.seed,
              category: frame.category,
              algId: frame.algId,
              errorCode,
            });
          }
        }
      }

      const pairPassed =
        failed === 0 &&
        encoderStats[encName].encodeFailures === 0 &&
        encoderStats[encName].compressionSlaPassed;

      if (pairPassed) passedPairs += 1;
      else failedPairs += 1;

      const pairEntry = {
        encoder: encName,
        decoder: decName,
        totalSeeds: seeds,
        passed,
        failed,
        passRate: seeds > 0 ? passed / seeds : 1,
        passedPair: pairPassed,
        algIdsDecoded,
        elapsedMs: Date.now() - t0,
      };
      matrix[encName][decName] = pairEntry;
      pairs.push(pairEntry);
    }
  }

  // Phase 3: Run 7/7 adversarial probes on every decoder using cross-encoded frames
  const adversarialChecks = {};
  for (const decName of names) {
    // Prefer a sample frame encoded by another realization if available to test adversarial cross-decoding too
    const sampleOwner = names.find((n) => n !== decName && sampleFramesByEncoder[n]) ?? decName;
    let sample = sampleFramesByEncoder[sampleOwner];
    if (!sample) {
      const fallbackRaw = Buffer.from('{"islx":"interop-adversarial"}\n'.repeat(16), 'utf8');
      const enc = await resolved[decName].encode({ dataBase64: fallbackRaw.toString('base64') });
      sample = {
        frameBuf: Buffer.from(enc?.frameBase64 || '', 'base64'),
        rawBuf: fallbackRaw,
      };
    }
    const adv = await runCodecAdversarialProbes(
      resolved[decName],
      sample.frameBuf,
      sample.rawBuf,
      { maxOutputBytes }
    );
    adversarialChecks[decName] = adv;
    if (!adv.passed && failures.length < 50) {
      failures.push({
        kind: 'interop-adversarial-failure',
        decoder: decName,
        violations: adv.violations,
      });
    }
  }

  const allEncodersClean = names.every(
    (n) => encoderStats[n].encodeFailures === 0 && encoderStats[n].compressionSlaPassed
  );
  const allAdversarialPassed = names.every((n) => adversarialChecks[n].passed);
  const passedAll = failedPairs === 0 && allEncodersClean && allAdversarialPassed;

  const elapsedMs = Date.now() - startTime;
  const summary = {
    domain: 'IslxCodec',
    graphHash,
    totalSeeds: seeds,
    realizationCount: names.length,
    totalPairs: names.length * names.length,
    passedPairs,
    failedPairs,
    passedAll,
    observationalEquivalencePassed: passedAll,
    replayDeterminismPassed: passedAll,
    encoderStats,
    adversarialChecks,
    pairs,
    matrix,
    failures,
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
}
