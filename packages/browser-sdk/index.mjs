// Zero-dependency ISLX Browser SDK entrypoint.
// Works both directly in Node ESM and when bundled for browsers into site/play/islx-browser.bundle.js.

import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_KV_DECISIONS,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_VM_DECISIONS,
  HAZARD_RULES,
  compileIslxSpec,
  runChallenger,
} from '../core/index.mjs';
import {
  compileExecutableIslx,
  createKernelInstance,
  linkCapabilities,
} from '../kernel/index.mjs';
import {
  computeBehavioralDiff,
  renderLensHtml,
  renderLensMarkdown,
} from '../lens/index.mjs';
import { emitRustSource } from '../codegen-rust/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../codegen-targets/index.mjs';
import { compileIrToWasm } from '../codegen-wasm/index.mjs';
import {
  DEFECT_CATALOG,
  SILENT_ASSUMPTION_CATEGORIES,
  analyzeLegacySource,
  detectLanguage,
} from '../absorb/analyzers.mjs';
import {
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  synthesizeIslxMigration,
} from '../absorb/synthesizer.mjs';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  sha256Hex,
  utf8ToBytes,
} from './sha256-pure.mjs';

const SOURCE_LEDGER = "domain IslxLedger {\n  version: \"1.0.0\"\n\n  entity Account {\n    id: String [unique]\n    owner: String\n    available: Int\n    reserved: Int\n    status: String\n\n    invariants {\n      available >= 0\n      reserved >= 0\n    }\n\n    permissions {\n      read: owner\n      write: owner\n      delete: owner\n    }\n\n    lifecycle {\n      active -> frozen\n      frozen -> closed\n    }\n  }\n\n  entity Transfer {\n    key: String [unique]\n    actor: String\n    sender: String\n    reviewedRecipient: String\n    requestedRecipient: String\n    amount: Int\n    status: String\n    providerTxId: String\n\n    invariants {\n      amount > 0\n      requestedRecipient == reviewedRecipient\n      actor == sender\n    }\n\n    lifecycle {\n      reserved -> unknown\n      unknown -> reserved\n      reserved -> confirmed\n      unknown -> confirmed\n      confirmed -> completed\n      reserved -> failed\n      unknown -> failed\n    }\n  }\n\n  entity ProviderReceipt {\n    key: String [unique]\n    providerTxId: String\n    providerStatus: String\n    amount: Int\n    recipient: String\n  }\n\n  behavior SubmitTransfer [effects: \"reserve, submit, lookup, settle\"] {\n    description: \"Move integer minor units between accounts through a simulated settlement provider.\"\n\n    actors {\n      Owner {\n        must: authenticated\n      }\n    }\n\n    input {\n      key: String\n      actor: String\n      sender: String\n      reviewedRecipient: String\n      requestedRecipient: String\n      amount: Int\n    }\n\n    output {\n      success: Transfer\n    }\n\n    preconditions {\n      input.actor == input.sender\n      input.requestedRecipient == input.reviewedRecipient\n      input.amount > 0\n      sender.available >= input.amount\n      sender.status == \"active\"\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"completed\"\n        result.recipient == input.reviewedRecipient\n        old(sender.available) - input.amount == sender.available\n        old(reviewedRecipient.available) + input.amount == reviewedRecipient.available\n        all(Account, a => a.available >= 0 and a.reserved >= 0)\n        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))\n        count(Transfer, t => t.key == input.key and t.status == \"completed\") == 1\n        any(ProviderReceipt, r => r.key == input.key and r.providerStatus == \"confirmed\")\n      }\n    }\n\n    invariants {\n      all(Account, a => a.available >= 0 and a.reserved >= 0)\n      sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))\n    }\n  }\n\n  behavior HandleSettlementWebhook [effects: \"webhook, settle\"] {\n    description: \"Process asynchronous settlement confirmation or failure webhook from provider.\"\n\n    actors {\n      ProviderWebhook {\n        must: authenticated\n      }\n    }\n\n    input {\n      deliveryId: String\n      key: String\n      providerStatus: String\n      amount: Int\n      recipient: String\n    }\n\n    output {\n      success: Transfer\n    }\n\n    preconditions {\n      input.amount > 0\n      input.providerStatus == \"confirmed\" or input.providerStatus == \"failed\"\n    }\n\n    postconditions {\n      success implies {\n        old(transfer.status) == \"completed\" implies recipient.available == old(recipient.available)\n        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))\n        count(Transfer, t => t.key == input.key and t.status == \"completed\") <= 1\n      }\n    }\n  }\n\n  behavior FreezeAccount [effects: \"freeze\"] {\n    description: \"Freeze or close an account while enforcing referential lifecycle integrity for non-terminal transfers.\"\n\n    actors {\n      Owner {\n        must: authenticated\n      }\n    }\n\n    input {\n      accountId: String\n      actor: String\n    }\n\n    output {\n      success: Account\n    }\n\n    preconditions {\n      input.actor == account.owner\n      count(Transfer, t => t.sender == input.accountId and (t.status == \"reserved\" or t.status == \"unknown\")) == 0\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"frozen\"\n        all(Account, a => a.available >= 0 and a.reserved >= 0)\n      }\n    }\n  }\n\n  invariants LedgerConservation {\n    all(Account, a => a.available >= 0 and a.reserved >= 0)\n    sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))\n  }\n}\n";
const SOURCE_CODEC = "domain IslxCodec {\n  version: \"1.0.0\"\n\n  entity FrameEnvelope {\n    magic: String\n    algId: Int\n    rawLength: Int\n    crc32: Int\n    payloadBytes: Int\n    framedBytes: Int\n    status: String\n\n    invariants {\n      magic == \"ISX1\"\n      algId >= 0\n      rawLength >= 0\n      crc32 >= 0\n      payloadBytes >= 0\n      framedBytes >= 13\n    }\n\n    lifecycle {\n      raw -> encoded\n      encoded -> verified\n      verified -> decoded\n      encoded -> rejected\n    }\n  }\n\n  entity CodecBuffer {\n    rawBytes: Int\n    framedBytes: Int\n    crc32: Int\n    compressionRatioMilli: Int\n    status: String\n    code: String\n\n    invariants {\n      rawBytes >= 0\n      framedBytes >= 0\n      crc32 >= 0\n    }\n  }\n\n  behavior EncodeFrame [effects: \"pure-byte-transform\"] {\n    description: \"Encode raw bytes into a self-contained ISX1 lossless compressed frame with header magic, algorithm id, big-endian u32 rawLength, big-endian u32 IEEE 802.3 CRC32, and compressed payload.\"\n\n    input {\n      dataBase64: String\n    }\n\n    output {\n      success: CodecBuffer\n    }\n\n    preconditions {\n      input.dataBase64 != null\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"encoded\"\n        result.rawBytes >= 0\n        result.framedBytes == result.payloadBytes + 13\n        result.crc32 >= 0\n      }\n    }\n\n    invariants {\n      all(FrameEnvelope, f => f.magic == \"ISX1\" and f.rawLength >= 0 and f.crc32 >= 0)\n    }\n  }\n\n  behavior DecodeFrame [effects: \"pure-byte-transform, untrusted-frame-parse\"] {\n    description: \"Verify ISX1 header magic, enforce maxOutputBytes budget before allocating uncompressed output, decode payload losslessly, and verify rawLength and IEEE 802.3 CRC32 before returning bytes.\"\n\n    input {\n      frameBase64: String\n      maxOutputBytes: Int\n    }\n\n    output {\n      success: CodecBuffer\n    }\n\n    preconditions {\n      input.frameBase64 != null\n      input.maxOutputBytes >= 0\n      envelope.magic == \"ISX1\"\n      envelope.rawLength <= input.maxOutputBytes\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"decoded\"\n        result.rawBytes >= 0\n        result.rawBytes <= input.maxOutputBytes\n        result.rawBytes == envelope.rawLength\n        result.crc32 == envelope.crc32\n        result.dataBase64 == old(original.dataBase64)\n      }\n    }\n\n    invariants {\n      all(FrameEnvelope, f => f.rawLength <= input.maxOutputBytes and f.magic == \"ISX1\")\n      all(CodecBuffer, b => b.rawBytes >= 0)\n    }\n  }\n\n  invariants CodecIntegrity {\n    all(FrameEnvelope, f => f.magic == \"ISX1\" and f.rawLength >= 0 and f.crc32 >= 0)\n    all(CodecBuffer, b => b.rawBytes >= 0 and b.framedBytes >= 0)\n  }\n}\n\nimplementation {\n  fn compress_lzss(raw, rawLen) {\n    let mut head1 = [];\n    let mut head2 = [];\n    let mut hi = 0;\n    while (hi < 4096) {\n      push(head1, -1);\n      push(head2, -1);\n      hi = hi + 1;\n    }\n\n    let mut out = bytes_empty();\n    let mut pos = 0;\n    while (pos < rawLen) {\n      let flagPos = bytes_len(out);\n      bytes_push(out, 0);\n      let mut flags = 0;\n      let mut bitIdx = 0;\n      while (bitIdx < 8 && pos < rawLen) {\n        let mut bestLen = 0;\n        let mut bestOff = 0;\n        if (pos + 3 <= rawLen) {\n          let b0 = bytes_get(raw, pos);\n          let b1 = bytes_get(raw, pos + 1);\n          let b2 = bytes_get(raw, pos + 2);\n          let h = ((b0 * 131 + b1) * 131 + b2) & 4095;\n          let c1 = head1[h];\n          let c2 = head2[h];\n          head2[h] = c1;\n          head1[h] = pos;\n          let rem = rawLen - pos;\n          let maxM = rem < 18 ? rem : 18;\n          if (c1 >= 0 && pos - c1 <= 4096) {\n            let mut m = 0;\n            while (m < maxM && bytes_get(raw, c1 + m) === bytes_get(raw, pos + m)) {\n              m = m + 1;\n            }\n            if (m >= 3) {\n              bestLen = m;\n              bestOff = pos - c1;\n            }\n          }\n          if (c2 >= 0 && pos - c2 <= 4096 && bestLen < maxM) {\n            let mut m2 = 0;\n            while (m2 < maxM && bytes_get(raw, c2 + m2) === bytes_get(raw, pos + m2)) {\n              m2 = m2 + 1;\n            }\n            if (m2 >= 3 && m2 > bestLen) {\n              bestLen = m2;\n              bestOff = pos - c2;\n            }\n          }\n          if (pos >= 1 && bestLen < maxM) {\n            let c3 = pos - 1;\n            let mut m3 = 0;\n            while (m3 < maxM && bytes_get(raw, c3 + m3) === bytes_get(raw, pos + m3)) {\n              m3 = m3 + 1;\n            }\n            if (m3 >= 3 && m3 > bestLen) {\n              bestLen = m3;\n              bestOff = 1;\n            }\n          }\n        }\n        if (bestLen >= 3) {\n          flags = flags | (1 << bitIdx);\n          let token = ((bestOff - 1) << 4) | (bestLen - 3);\n          bytes_push(out, (token >> 8) & 255);\n          bytes_push(out, token & 255);\n          if (pos + 4 <= rawLen) {\n            let nh = ((bytes_get(raw, pos + 1) * 131 + bytes_get(raw, pos + 2)) * 131 + bytes_get(raw, pos + 3)) & 4095;\n            head2[nh] = head1[nh];\n            head1[nh] = pos + 1;\n          }\n          pos = pos + bestLen;\n        } else {\n          bytes_push(out, bytes_get(raw, pos));\n          pos = pos + 1;\n        }\n        bitIdx = bitIdx + 1;\n      }\n      bytes_set(out, flagPos, flags);\n    }\n    return out;\n  }\n\n  export fn encode(params) {\n    if (!is_obj(params) || !has_key(params, \"dataBase64\") || !is_str(params.dataBase64)) {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n    let rawRes = bytes_from_b64(params.dataBase64);\n    if (!rawRes.ok) {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n    let raw = rawRes.data;\n    let rawLen = bytes_len(raw);\n    let crc = crc32_ieee(raw);\n\n    let mut algId = 0;\n    let mut payload = raw;\n    if (rawLen >= 4) {\n      let compressed = compress_lzss(raw, rawLen);\n      if (bytes_len(compressed) < rawLen) {\n        algId = 1;\n        payload = compressed;\n      }\n    }\n\n    let mut hdr = bytes_new(13);\n    bytes_set(hdr, 0, 73);\n    bytes_set(hdr, 1, 83);\n    bytes_set(hdr, 2, 88);\n    bytes_set(hdr, 3, 49);\n    bytes_set(hdr, 4, algId);\n    bytes_write_u32_be(hdr, 5, rawLen);\n    bytes_write_u32_be(hdr, 9, crc);\n\n    let frame = bytes_concat(hdr, payload);\n    return {\n      ok: true,\n      status: \"encoded\",\n      frameBase64: bytes_to_b64(frame),\n      rawBytes: rawLen,\n      framedBytes: bytes_len(frame),\n      crc32: crc\n    };\n  }\n\n  export fn decode(params) {\n    if (!is_obj(params) || !has_key(params, \"frameBase64\") || !is_str(params.frameBase64)) {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n    let frameRes = bytes_from_b64(params.frameBase64);\n    if (!frameRes.ok) {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n    let frame = frameRes.data;\n    let frameLen = bytes_len(frame);\n    if (frameLen < 13) {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n    if (bytes_ascii(frame, 0, 4) !== \"ISX1\") {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n\n    let algId = bytes_get(frame, 4);\n    let rawLength = bytes_u32_be(frame, 5);\n    let expectedCrc = bytes_u32_be(frame, 9);\n\n    let mut maxOut = 1048576;\n    if (has_key(params, \"maxOutputBytes\") && params.maxOutputBytes !== null) {\n      maxOut = to_int(params.maxOutputBytes);\n    }\n    if (maxOut < 0 || rawLength > maxOut) {\n      return { ok: false, status: \"rejected\", code: \"output-budget-exceeded\" };\n    }\n\n    let mut out = bytes_empty();\n    if (algId === 0) {\n      if (frameLen - 13 !== rawLength) {\n        return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n      }\n      out = bytes_slice(frame, 13, frameLen);\n    } else if (algId === 1) {\n      let mut pos = 13;\n      let mut outLen = 0;\n      while (outLen < rawLength) {\n        if (pos >= frameLen) {\n          return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n        }\n        let flags = bytes_get(frame, pos);\n        pos = pos + 1;\n        let mut bitIdx = 0;\n        while (bitIdx < 8 && outLen < rawLength) {\n          let bit = (flags >> bitIdx) & 1;\n          if (bit === 0) {\n            if (pos >= frameLen) {\n              return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n            }\n            if (outLen + 1 > maxOut) {\n              return { ok: false, status: \"rejected\", code: \"output-budget-exceeded\" };\n            }\n            bytes_push(out, bytes_get(frame, pos));\n            pos = pos + 1;\n            outLen = outLen + 1;\n          } else {\n            if (pos + 2 > frameLen) {\n              return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n            }\n            let token = bytes_u16_be(frame, pos);\n            pos = pos + 2;\n            let offset = ((token >> 4) & 4095) + 1;\n            let matchLen = (token & 15) + 3;\n            if (offset > outLen) {\n              return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n            }\n            if (outLen + matchLen > maxOut) {\n              return { ok: false, status: \"rejected\", code: \"output-budget-exceeded\" };\n            }\n            if (outLen + matchLen > rawLength) {\n              return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n            }\n            let mut k = 0;\n            while (k < matchLen) {\n              let b = bytes_get(out, outLen - offset);\n              bytes_push(out, b);\n              outLen = outLen + 1;\n              k = k + 1;\n            }\n          }\n          bitIdx = bitIdx + 1;\n        }\n      }\n      if (pos !== frameLen) {\n        return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n      }\n    } else {\n      return { ok: false, status: \"rejected\", code: \"corrupt-frame\" };\n    }\n\n    let actualCrc = crc32_ieee(out);\n    if (actualCrc !== expectedCrc) {\n      return { ok: false, status: \"rejected\", code: \"checksum-mismatch\" };\n    }\n    return {\n      ok: true,\n      status: \"decoded\",\n      dataBase64: bytes_to_b64(out),\n      rawBytes: rawLength\n    };\n  }\n}\n";
const SOURCE_VM = "domain IslxVM {\n  version: \"1.0.0\"\n\n  entity VmProgram {\n    magic: String\n    entryPc: Int\n    initialLocals: Int\n    codeBytes: Int\n\n    invariants {\n      magic == \"IVM1\"\n      entryPc >= 0\n      initialLocals >= 0\n      initialLocals <= 64\n      codeBytes >= 0\n    }\n  }\n\n  entity VmExecution {\n    status: String\n    exitValue: String\n    fuelUsed: Int\n    maxFuel: Int\n    callDepth: Int\n    syscalls: Int\n    code: String\n\n    invariants {\n      fuelUsed >= 0\n      maxFuel > 0\n      fuelUsed <= maxFuel\n      callDepth >= 0\n      callDepth <= 64\n      syscalls >= 0\n    }\n\n    lifecycle {\n      running -> halted\n      running -> trapped\n    }\n  }\n\n  entity LinearMemory {\n    sizeBytes: Int\n    sliceLen: Int\n\n    invariants {\n      sizeBytes == 65536\n      sliceLen >= 0\n      sliceLen <= 65536\n    }\n  }\n\n  behavior ExecuteBytecode [effects: \"vm_syscall\"] {\n    description: \"Execute an IVM1 64-bit bytecode program deterministically with bounded fuel, bounded call stack, 64 KiB linear memory, signed 64-bit arithmetic policy, and mediated vm_syscall effects.\"\n\n    actors {\n      VmRunner {\n        must: authenticated\n      }\n    }\n\n    input {\n      bytecodeBase64: String\n      initialMemoryBase64: String\n      maxFuel: Int\n      overflowPolicy: String\n      memorySliceLen: Int\n    }\n\n    output {\n      success: VmExecution\n    }\n\n    preconditions {\n      input.bytecodeBase64 != null\n      input.maxFuel > 0\n      input.memorySliceLen >= 0\n      input.memorySliceLen <= 65536\n      program.magic == \"IVM1\"\n      program.initialLocals <= 64\n      program.entryPc >= 0\n      program.entryPc < program.codeBytes\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"halted\"\n        result.fuelUsed >= 1\n        result.fuelUsed <= input.maxFuel\n        result.callDepth <= 64\n        result.syscalls >= 0\n        result.exitValue == old(expected.exitValue)\n        result.status == old(expected.status)\n        memory.sizeBytes == 65536\n        memory.sizeBytes == old(memory.sizeBytes)\n        all(VmProgram, p => p.magic == \"IVM1\" and p.initialLocals <= 64)\n        all(VmExecution, e => e.fuelUsed <= input.maxFuel and e.callDepth <= 64 and e.syscalls >= 0)\n        all(LinearMemory, m => m.sizeBytes == 65536)\n      }\n    }\n\n    invariants {\n      all(VmProgram, p => p.magic == \"IVM1\" and p.initialLocals <= 64)\n      all(VmExecution, e => e.fuelUsed <= input.maxFuel and e.callDepth <= 64)\n      all(LinearMemory, m => m.sizeBytes == 65536)\n    }\n  }\n\n  invariants VmSafety {\n    all(VmProgram, p => p.magic == \"IVM1\" and p.initialLocals <= 64)\n    all(VmExecution, e => e.fuelUsed <= e.maxFuel and e.callDepth <= 64 and e.syscalls >= 0)\n    all(LinearMemory, m => m.sizeBytes == 65536)\n  }\n}\n\nimplementation {\n  fn make_locals() {\n    let mut arr = [];\n    let mut i = 0;\n    while (i < 64) {\n      push(arr, i64(0));\n      i = i + 1;\n    }\n    return arr;\n  }\n\n  export fn execute(params) effects { vm_syscall } {\n    if (!is_obj(params)) {\n      return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n    }\n    let mut b64 = null;\n    if (has_key(params, \"bytecodeBase64\") && is_str(params.bytecodeBase64)) {\n      b64 = params.bytecodeBase64;\n    } else if (has_key(params, \"programBase64\") && is_str(params.programBase64)) {\n      b64 = params.programBase64;\n    }\n    if (b64 === null) {\n      return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n    }\n\n    let rawRes = bytes_from_b64(b64);\n    if (!rawRes.ok) {\n      return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n    }\n    let raw = rawRes.data;\n    let rawLen = bytes_len(raw);\n    if (rawLen < 8) {\n      return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n    }\n    if (bytes_ascii(raw, 0, 4) !== \"IVM1\") {\n      return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n    }\n\n    let entryPc = bytes_u16_be(raw, 4);\n    let initialLocals = bytes_u16_be(raw, 6);\n    if (initialLocals > 64) {\n      return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n    }\n\n    let code = bytes_slice(raw, 8, rawLen);\n    let codeLen = bytes_len(code);\n    if (codeLen === 0 || entryPc >= codeLen) {\n      return { ok: false, status: \"trapped\", code: \"oob-pc\", fuelUsed: 0 };\n    }\n\n    let mut memory = bytes_new(65536);\n    if (has_key(params, \"initialMemoryBase64\") && params.initialMemoryBase64 !== null) {\n      if (!is_str(params.initialMemoryBase64)) {\n        return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n      }\n      if (str_len(params.initialMemoryBase64) > 0) {\n        let memRes = bytes_from_b64(params.initialMemoryBase64);\n        if (!memRes.ok) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: 0 };\n        }\n        let initMem = memRes.data;\n        let initLen = bytes_len(initMem);\n        if (initLen > 65536) {\n          return { ok: false, status: \"trapped\", code: \"oob-memory\", fuelUsed: 0 };\n        }\n        let mut mi = 0;\n        while (mi < initLen) {\n          bytes_set(memory, mi, bytes_get(initMem, mi));\n          mi = mi + 1;\n        }\n      }\n    }\n\n    let mut maxFuel = 100000;\n    if (has_key(params, \"maxFuel\") && params.maxFuel !== null) {\n      maxFuel = to_int(params.maxFuel);\n    }\n    if (maxFuel <= 0) {\n      return { ok: false, status: \"trapped\", code: \"fuel-exhausted\", fuelUsed: 0 };\n    }\n\n    let mut overflowPolicy = \"trap-integer-overflow\";\n    if (has_key(params, \"overflowPolicy\") && is_str(params.overflowPolicy)) {\n      overflowPolicy = params.overflowPolicy;\n    }\n\n    let mut sliceLen = 64;\n    if (has_key(params, \"memorySliceLen\") && params.memorySliceLen !== null) {\n      sliceLen = to_int(params.memorySliceLen);\n    }\n    if (sliceLen < 0) {\n      sliceLen = 0;\n    }\n    if (sliceLen > 65536) {\n      sliceLen = 65536;\n    }\n\n    let mut stack = [];\n    let mut curLocals = make_locals();\n    let mut curFrame = { returnPc: -1, locals: curLocals };\n    let mut frameStack = [];\n    let mut pc = entryPc;\n    let mut fuelUsed = 0;\n    let mut syscalls = 0;\n    let zero64 = i64(0);\n    let one64 = i64(1);\n    let memLimit64 = i64(65536);\n    let memLimit64Word = i64(65528);\n    let shiftLimit64 = i64(64);\n    let maskFF64 = i64(255);\n\n    while (true) {\n      if (pc < 0 || pc >= codeLen) {\n        return { ok: false, status: \"trapped\", code: \"oob-pc\", fuelUsed: fuelUsed };\n      }\n      if (fuelUsed >= maxFuel) {\n        return { ok: false, status: \"trapped\", code: \"fuel-exhausted\", fuelUsed: fuelUsed };\n      }\n      fuelUsed = fuelUsed + 1;\n      let op = bytes_get(code, pc);\n      pc = pc + 1;\n\n      if (op === 0x00) {\n        let exitVal = len(stack) > 0 ? pop(stack) : zero64;\n        return {\n          ok: true,\n          status: \"halted\",\n          exitValue: i64_str(exitVal),\n          fuelUsed: fuelUsed,\n          memoryPrefixBase64: bytes_to_b64(bytes_slice(memory, 0, sliceLen)),\n          syscalls: syscalls\n        };\n      } else if (op === 0x01) {\n        if (pc + 8 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let val = bytes_i64_be(code, pc);\n        pc = pc + 8;\n        if (len(stack) >= 256) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        push(stack, val);\n      } else if (op === 0x02) {\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        pop(stack);\n      } else if (op === 0x03) {\n        let slen = len(stack);\n        if (slen < 1 || slen >= 256) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        push(stack, stack[slen - 1]);\n      } else if (op === 0x04) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let a = pop(stack);\n        let b = pop(stack);\n        push(stack, a);\n        push(stack, b);\n      } else if (op === 0x10) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        if (overflowPolicy === \"trap-integer-overflow\") {\n          let res = i64_checked_add(a, b);\n          if (!res.ok) {\n            return { ok: false, status: \"trapped\", code: \"integer-overflow\", fuelUsed: fuelUsed };\n          }\n          push(stack, res.value);\n        } else {\n          push(stack, i64_wrap_add(a, b));\n        }\n      } else if (op === 0x11) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        if (overflowPolicy === \"trap-integer-overflow\") {\n          let res = i64_checked_sub(a, b);\n          if (!res.ok) {\n            return { ok: false, status: \"trapped\", code: \"integer-overflow\", fuelUsed: fuelUsed };\n          }\n          push(stack, res.value);\n        } else {\n          push(stack, i64_wrap_sub(a, b));\n        }\n      } else if (op === 0x12) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        if (overflowPolicy === \"trap-integer-overflow\") {\n          let res = i64_checked_mul(a, b);\n          if (!res.ok) {\n            return { ok: false, status: \"trapped\", code: \"integer-overflow\", fuelUsed: fuelUsed };\n          }\n          push(stack, res.value);\n        } else {\n          push(stack, i64_wrap_mul(a, b));\n        }\n      } else if (op === 0x13) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        if (i64_eq(b, zero64)) {\n          return { ok: false, status: \"trapped\", code: \"div-by-zero\", fuelUsed: fuelUsed };\n        }\n        if (overflowPolicy === \"trap-integer-overflow\") {\n          let res = i64_checked_div(a, b);\n          if (!res.ok) {\n            return { ok: false, status: \"trapped\", code: \"integer-overflow\", fuelUsed: fuelUsed };\n          }\n          push(stack, res.value);\n        } else {\n          push(stack, i64_wrap_div(a, b));\n        }\n      } else if (op === 0x14) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        if (i64_eq(b, zero64)) {\n          return { ok: false, status: \"trapped\", code: \"div-by-zero\", fuelUsed: fuelUsed };\n        }\n        if (overflowPolicy === \"trap-integer-overflow\") {\n          let res = i64_checked_mod(a, b);\n          if (!res.ok) {\n            return { ok: false, status: \"trapped\", code: \"integer-overflow\", fuelUsed: fuelUsed };\n          }\n          push(stack, res.value);\n        } else {\n          push(stack, i64_wrap_mod(a, b));\n        }\n      } else if (op === 0x15) {\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let a = pop(stack);\n        if (overflowPolicy === \"trap-integer-overflow\") {\n          let res = i64_checked_neg(a);\n          if (!res.ok) {\n            return { ok: false, status: \"trapped\", code: \"integer-overflow\", fuelUsed: fuelUsed };\n          }\n          push(stack, res.value);\n        } else {\n          push(stack, i64_wrap_neg(a));\n        }\n      } else if (op === 0x20) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        push(stack, i64_and(a, b));\n      } else if (op === 0x21) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        push(stack, i64_or(a, b));\n      } else if (op === 0x22) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        push(stack, i64_xor(a, b));\n      } else if (op === 0x23) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let shift = pop(stack);\n        let a = pop(stack);\n        if (i64_lt(shift, zero64) || i64_gte(shift, shiftLimit64)) {\n          return { ok: false, status: \"trapped\", code: \"invalid-operand\", fuelUsed: fuelUsed };\n        }\n        push(stack, i64_shl(a, i64_to_num(shift)));\n      } else if (op === 0x24) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let shift = pop(stack);\n        let a = pop(stack);\n        if (i64_lt(shift, zero64) || i64_gte(shift, shiftLimit64)) {\n          return { ok: false, status: \"trapped\", code: \"invalid-operand\", fuelUsed: fuelUsed };\n        }\n        push(stack, i64_shr(a, i64_to_num(shift)));\n      } else if (op === 0x25) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let shift = pop(stack);\n        let a = pop(stack);\n        if (i64_lt(shift, zero64) || i64_gte(shift, shiftLimit64)) {\n          return { ok: false, status: \"trapped\", code: \"invalid-operand\", fuelUsed: fuelUsed };\n        }\n        push(stack, i64_ushr(a, i64_to_num(shift)));\n      } else if (op === 0x30) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        push(stack, i64_eq(a, b) ? one64 : zero64);\n      } else if (op === 0x31) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        push(stack, i64_lt(a, b) ? one64 : zero64);\n      } else if (op === 0x32) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let b = pop(stack);\n        let a = pop(stack);\n        push(stack, i64_gt(a, b) ? one64 : zero64);\n      } else if (op === 0x33) {\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let a = pop(stack);\n        push(stack, i64_eq(a, zero64) ? one64 : zero64);\n      } else if (op === 0x40) {\n        if (pc + 2 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let target = bytes_u16_be(code, pc);\n        pc = pc + 2;\n        if (target >= codeLen) {\n          return { ok: false, status: \"trapped\", code: \"oob-pc\", fuelUsed: fuelUsed };\n        }\n        pc = target;\n      } else if (op === 0x41) {\n        if (pc + 2 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let target = bytes_u16_be(code, pc);\n        pc = pc + 2;\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let cond = pop(stack);\n        if (i64_eq(cond, zero64)) {\n          if (target >= codeLen) {\n            return { ok: false, status: \"trapped\", code: \"oob-pc\", fuelUsed: fuelUsed };\n          }\n          pc = target;\n        }\n      } else if (op === 0x42) {\n        if (pc + 2 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let target = bytes_u16_be(code, pc);\n        pc = pc + 2;\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let cond = pop(stack);\n        if (!i64_eq(cond, zero64)) {\n          if (target >= codeLen) {\n            return { ok: false, status: \"trapped\", code: \"oob-pc\", fuelUsed: fuelUsed };\n          }\n          pc = target;\n        }\n      } else if (op === 0x50) {\n        if (pc + 1 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let idx = bytes_get(code, pc);\n        pc = pc + 1;\n        if (idx >= 64) {\n          return { ok: false, status: \"trapped\", code: \"invalid-operand\", fuelUsed: fuelUsed };\n        }\n        if (len(stack) >= 256) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        push(stack, curLocals[idx]);\n      } else if (op === 0x51) {\n        if (pc + 1 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let idx = bytes_get(code, pc);\n        pc = pc + 1;\n        if (idx >= 64) {\n          return { ok: false, status: \"trapped\", code: \"invalid-operand\", fuelUsed: fuelUsed };\n        }\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        curLocals[idx] = pop(stack);\n      } else if (op === 0x60) {\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let addr64 = pop(stack);\n        if (i64_lt(addr64, zero64) || i64_gte(addr64, memLimit64)) {\n          return { ok: false, status: \"trapped\", code: \"oob-memory\", fuelUsed: fuelUsed };\n        }\n        let addr = i64_to_num(addr64);\n        push(stack, i64(bytes_get(memory, addr)));\n      } else if (op === 0x61) {\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let addr64 = pop(stack);\n        if (i64_lt(addr64, zero64) || i64_gt(addr64, memLimit64Word)) {\n          return { ok: false, status: \"trapped\", code: \"oob-memory\", fuelUsed: fuelUsed };\n        }\n        let addr = i64_to_num(addr64);\n        push(stack, bytes_i64_le(memory, addr));\n      } else if (op === 0x62) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let val64 = pop(stack);\n        let addr64 = pop(stack);\n        if (i64_lt(addr64, zero64) || i64_gte(addr64, memLimit64)) {\n          return { ok: false, status: \"trapped\", code: \"oob-memory\", fuelUsed: fuelUsed };\n        }\n        let addr = i64_to_num(addr64);\n        let byteVal = i64_to_num(i64_and(val64, maskFF64));\n        bytes_set(memory, addr, byteVal);\n      } else if (op === 0x63) {\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let val64 = pop(stack);\n        let addr64 = pop(stack);\n        if (i64_lt(addr64, zero64) || i64_gt(addr64, memLimit64Word)) {\n          return { ok: false, status: \"trapped\", code: \"oob-memory\", fuelUsed: fuelUsed };\n        }\n        let addr = i64_to_num(addr64);\n        bytes_write_i64_le(memory, addr, val64);\n      } else if (op === 0x70) {\n        if (pc + 3 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let target = bytes_u16_be(code, pc);\n        let argc = bytes_get(code, pc + 2);\n        pc = pc + 3;\n        if (argc > 64) {\n          return { ok: false, status: \"trapped\", code: \"invalid-operand\", fuelUsed: fuelUsed };\n        }\n        if (target >= codeLen) {\n          return { ok: false, status: \"trapped\", code: \"oob-pc\", fuelUsed: fuelUsed };\n        }\n        if (len(frameStack) + 1 >= 64) {\n          return { ok: false, status: \"trapped\", code: \"callstack-overflow\", fuelUsed: fuelUsed };\n        }\n        if (len(stack) < argc) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let mut newLocals = make_locals();\n        let mut ai = argc - 1;\n        while (ai >= 0) {\n          newLocals[ai] = pop(stack);\n          ai = ai - 1;\n        }\n        push(frameStack, curFrame);\n        curFrame = { returnPc: pc, locals: newLocals };\n        curLocals = newLocals;\n        pc = target;\n      } else if (op === 0x71) {\n        if (len(stack) < 1) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let retVal = pop(stack);\n        if (len(frameStack) === 0) {\n          return {\n            ok: true,\n            status: \"halted\",\n            exitValue: i64_str(retVal),\n            fuelUsed: fuelUsed,\n            memoryPrefixBase64: bytes_to_b64(bytes_slice(memory, 0, sliceLen)),\n            syscalls: syscalls\n          };\n        }\n        pc = curFrame.returnPc;\n        curFrame = pop(frameStack);\n        curLocals = curFrame.locals;\n        push(stack, retVal);\n      } else if (op === 0x80) {\n        if (pc + 1 > codeLen) {\n          return { ok: false, status: \"trapped\", code: \"corrupt-bytecode\", fuelUsed: fuelUsed };\n        }\n        let sid = bytes_get(code, pc);\n        pc = pc + 1;\n        if (len(stack) < 2) {\n          return { ok: false, status: \"trapped\", code: \"stack-bounds\", fuelUsed: fuelUsed };\n        }\n        let arg2 = pop(stack);\n        let arg1 = pop(stack);\n        if (sid !== 1 && sid !== 2) {\n          return { ok: false, status: \"trapped\", code: \"unauthorized-syscall\", fuelUsed: fuelUsed };\n        }\n        let sysRes = perform vm_syscall({ syscallId: sid, arg1: i64_str(arg1), arg2: i64_str(arg2) });\n        if (!is_obj(sysRes) || !has_key(sysRes, \"ok\") || sysRes.ok !== true) {\n          return { ok: false, status: \"trapped\", code: \"unauthorized-syscall\", fuelUsed: fuelUsed };\n        }\n        syscalls = syscalls + 1;\n        let retStr = has_key(sysRes, \"returnValue\") && sysRes.returnValue !== null ? sysRes.returnValue : \"0\";\n        push(stack, i64(retStr));\n      } else {\n        return { ok: false, status: \"trapped\", code: \"invalid-opcode\", fuelUsed: fuelUsed };\n      }\n    }\n  }\n}\n";
const SOURCE_KV = "domain IslxKV {\n  version: \"1.0.0\"\n\n  entity KvEntry {\n    key: String [unique]\n    value: String\n    version: Int\n    expiresAtMs: Int?\n    exists: Boolean\n\n    invariants {\n      version >= 0\n    }\n\n    lifecycle {\n      absent -> live\n      live -> live\n      live -> deleted\n      live -> expired\n      deleted -> live\n      expired -> live\n    }\n  }\n\n  entity VersionWatermark {\n    key: String [unique]\n    maxVersion: Int\n\n    invariants {\n      maxVersion >= 0\n    }\n  }\n\n  entity KvScanResult {\n    totalMatched: Int\n\n    invariants {\n      totalMatched >= 0\n    }\n  }\n\n  behavior PutEntry [effects: \"writeJournal\"] {\n    description: \"Store a key-value entry atomically with optional CAS expectedVersion, optional TTL expiration, monotonic version watermark assignment, and durable writeJournal persistence.\"\n\n    input {\n      key: String\n      value: String\n      nowMs: Int\n      ttlMs: Int?\n      expectedVersion: Int?\n    }\n\n    output {\n      success: KvEntry\n    }\n\n    preconditions {\n      input.key != \"\"\n      input.nowMs >= 0\n    }\n\n    postconditions {\n      success implies {\n        result.status == old(expected.status)\n        result.version >= 1\n        result.version == old(expected.version)\n        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))\n        all(KvEntry, e => e.exists implies e.version >= 1)\n        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)\n        count(KvEntry, e => e.key == input.key and e.exists) == 1\n      }\n    }\n  }\n\n  behavior GetEntry {\n    description: \"Read a key at logical timestamp nowMs, hiding deleted or expired entries (nowMs >= expiresAtMs) while preserving monotonic maxVersion.\"\n\n    input {\n      key: String\n      nowMs: Int\n    }\n\n    output {\n      success: KvEntry\n    }\n\n    preconditions {\n      input.key != \"\"\n      input.nowMs >= 0\n    }\n\n    postconditions {\n      success implies {\n        result.status == old(expected.status)\n        result.found == old(expected.found)\n        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)\n        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))\n      }\n    }\n  }\n\n  behavior DeleteEntry [effects: \"writeJournal\"] {\n    description: \"Delete a live key with optional CAS expectedVersion while preserving its monotonic VersionWatermark across deletes to prevent ABA version reuse.\"\n\n    input {\n      key: String\n      nowMs: Int\n      expectedVersion: Int?\n    }\n\n    output {\n      success: VersionWatermark\n    }\n\n    preconditions {\n      input.key != \"\"\n      input.nowMs >= 0\n    }\n\n    postconditions {\n      success implies {\n        result.status == old(expected.status)\n        result.maxVersion >= old(watermark.maxVersion)\n        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))\n      }\n    }\n  }\n\n  behavior ScanPrefix {\n    description: \"Scan lexicographically sorted live entries matching prefix at nowMs up to limit.\"\n\n    input {\n      prefix: String\n      nowMs: Int\n      limit: Int?\n    }\n\n    output {\n      success: KvScanResult\n    }\n\n    preconditions {\n      input.nowMs >= 0\n    }\n\n    postconditions {\n      success implies {\n        result.totalMatched >= 0\n        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)\n      }\n    }\n  }\n\n  behavior CompactStore [effects: \"writeJournal\"] {\n    description: \"Purge deleted and expired entries from durable storage while strictly preserving all monotonic VersionWatermark records.\"\n\n    input {\n      nowMs: Int\n    }\n\n    output {\n      success: KvScanResult\n    }\n\n    preconditions {\n      input.nowMs >= 0\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"compacted\"\n        result.purgedKeys >= 0\n        result.liveKeys >= 0\n        result.liveKeys == old(expected.liveKeys)\n        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))\n        all(KvEntry, e => e.exists implies e.version >= 1)\n      }\n    }\n  }\n\n  behavior RecoverStore [effects: \"readJournal\"] {\n    description: \"Restore durable entries and monotonic version watermarks from readJournal after a crash or restart.\"\n\n    input {\n      nowMs: Int?\n    }\n\n    output {\n      success: KvScanResult\n    }\n\n    postconditions {\n      success implies {\n        all(VersionWatermark, w => w.maxVersion >= 0)\n      }\n    }\n  }\n\n  invariants KvIntegrity {\n    all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))\n    all(KvEntry, e => e.exists implies e.version >= 1)\n  }\n}\n\nimplementation {\n  state entries = {};\n  state maxVersions = {};\n\n  fn is_valid_key(k) {\n    return is_str(k) && str_len(k) > 0;\n  }\n\n  fn is_valid_now(nowMs) {\n    return is_int(nowMs) && nowMs >= 0;\n  }\n\n  fn is_live(rec, nowMs) {\n    if (rec === null) {\n      return false;\n    }\n    if (rec.expiresAtMs !== null && nowMs >= rec.expiresAtMs) {\n      return false;\n    }\n    return true;\n  }\n\n  fn current_live_version(key, nowMs) {\n    if (!has_key(entries, key)) {\n      return 0;\n    }\n    let rec = entries[key];\n    if (!is_live(rec, nowMs)) {\n      return 0;\n    }\n    return rec.version;\n  }\n\n  fn get_max_version(key) {\n    if (has_key(maxVersions, key)) {\n      return maxVersions[key];\n    }\n    return 0;\n  }\n\n  fn starts_with(s, prefix) {\n    let plen = str_len(prefix);\n    if (str_len(s) < plen) {\n      return false;\n    }\n    let mut i = 0;\n    while (i < plen) {\n      if (s[i] !== prefix[i]) {\n        return false;\n      }\n      i = i + 1;\n    }\n    return true;\n  }\n\n  fn persist_snapshot(nextEntries, nextMaxVersions) effects { writeJournal } {\n    let res = perform writeJournal({\n      data: {\n        entries: nextEntries,\n        maxVersions: nextMaxVersions\n      }\n    });\n    return is_obj(res) && res.ok === true;\n  }\n\n  export fn put(params) effects { writeJournal } {\n    if (!is_obj(params)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"key\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_key(params.key)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"value\") || !is_str(params.value)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"nowMs\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_now(params.nowMs)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n\n    let key = params.key;\n    let value = params.value;\n    let nowMs = params.nowMs;\n\n    let mut expiresAtMs = null;\n    if (has_key(params, \"ttlMs\") && params.ttlMs !== null) {\n      if (!is_int(params.ttlMs) || params.ttlMs <= 0) {\n        return { ok: false, status: \"rejected\", code: \"invalid\" };\n      }\n      expiresAtMs = nowMs + params.ttlMs;\n    }\n\n    let mut expectedVersion = null;\n    if (has_key(params, \"expectedVersion\") && params.expectedVersion !== null) {\n      if (!is_int(params.expectedVersion) || params.expectedVersion < 0) {\n        return { ok: false, status: \"rejected\", code: \"invalid\" };\n      }\n      expectedVersion = params.expectedVersion;\n    }\n\n    let curVer = current_live_version(key, nowMs);\n    if (expectedVersion !== null && curVer !== expectedVersion) {\n      return {\n        ok: false,\n        status: \"conflict\",\n        code: \"cas-mismatch\",\n        key: key,\n        currentVersion: curVer\n      };\n    }\n\n    let nextVer = get_max_version(key) + 1;\n    let nextEntries = clone(entries);\n    let nextMaxVersions = clone(maxVersions);\n\n    nextEntries[key] = {\n      value: value,\n      version: nextVer,\n      expiresAtMs: expiresAtMs\n    };\n    nextMaxVersions[key] = nextVer;\n\n    let committed = persist_snapshot(nextEntries, nextMaxVersions);\n    if (!committed) {\n      return {\n        ok: false,\n        status: \"crashed\",\n        code: \"crash-before-commit\",\n        key: key\n      };\n    }\n\n    entries = nextEntries;\n    maxVersions = nextMaxVersions;\n\n    return {\n      ok: true,\n      status: \"stored\",\n      key: key,\n      version: nextVer,\n      expiresAtMs: expiresAtMs\n    };\n  }\n\n  export fn get(params) {\n    if (!is_obj(params)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"key\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_key(params.key)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"nowMs\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_now(params.nowMs)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n\n    let key = params.key;\n    let nowMs = params.nowMs;\n    let maxVer = get_max_version(key);\n\n    if (!has_key(entries, key)) {\n      return {\n        ok: true,\n        status: \"not_found\",\n        found: false,\n        key: key,\n        currentVersion: 0,\n        maxVersion: maxVer\n      };\n    }\n\n    let rec = entries[key];\n    if (!is_live(rec, nowMs)) {\n      return {\n        ok: true,\n        status: \"not_found\",\n        found: false,\n        key: key,\n        currentVersion: 0,\n        maxVersion: maxVer\n      };\n    }\n\n    return {\n      ok: true,\n      status: \"found\",\n      found: true,\n      key: key,\n      value: rec.value,\n      version: rec.version,\n      expiresAtMs: rec.expiresAtMs\n    };\n  }\n\n  export fn del(params) effects { writeJournal } {\n    if (!is_obj(params)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"key\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_key(params.key)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"nowMs\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_now(params.nowMs)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n\n    let key = params.key;\n    let nowMs = params.nowMs;\n\n    let mut expectedVersion = null;\n    if (has_key(params, \"expectedVersion\") && params.expectedVersion !== null) {\n      if (!is_int(params.expectedVersion) || params.expectedVersion < 0) {\n        return { ok: false, status: \"rejected\", code: \"invalid\" };\n      }\n      expectedVersion = params.expectedVersion;\n    }\n\n    let curVer = current_live_version(key, nowMs);\n    if (expectedVersion !== null && curVer !== expectedVersion) {\n      return {\n        ok: false,\n        status: \"conflict\",\n        code: \"cas-mismatch\",\n        key: key,\n        currentVersion: curVer\n      };\n    }\n\n    let maxVer = get_max_version(key);\n    if (curVer === 0) {\n      return {\n        ok: true,\n        status: \"not_found\",\n        deleted: false,\n        key: key,\n        maxVersion: maxVer\n      };\n    }\n\n    let nextEntries = clone(entries);\n    let nextMaxVersions = clone(maxVersions);\n    delete_key(nextEntries, key);\n\n    let committed = persist_snapshot(nextEntries, nextMaxVersions);\n    if (!committed) {\n      return {\n        ok: false,\n        status: \"crashed\",\n        code: \"crash-before-commit\",\n        key: key\n      };\n    }\n\n    entries = nextEntries;\n    maxVersions = nextMaxVersions;\n\n    return {\n      ok: true,\n      status: \"deleted\",\n      deleted: true,\n      key: key,\n      deletedVersion: curVer,\n      maxVersion: maxVer\n    };\n  }\n\n  export fn scan(params) {\n    if (!is_obj(params)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"prefix\") || !is_str(params.prefix)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"nowMs\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_now(params.nowMs)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n\n    let mut limit = 100;\n    if (has_key(params, \"limit\") && params.limit !== null) {\n      if (!is_int(params.limit) || params.limit < 0) {\n        return { ok: false, status: \"rejected\", code: \"invalid\" };\n      }\n      limit = params.limit;\n    }\n\n    let prefix = params.prefix;\n    let nowMs = params.nowMs;\n    let allKeys = keys(entries);\n    let n = len(allKeys);\n\n    let items = [];\n    let mut totalMatched = 0;\n    let mut i = 0;\n\n    while (i < n) {\n      let k = allKeys[i];\n      if (starts_with(k, prefix)) {\n        let rec = entries[k];\n        if (is_live(rec, nowMs)) {\n          totalMatched = totalMatched + 1;\n          if (len(items) < limit) {\n            push(items, {\n              key: k,\n              value: rec.value,\n              version: rec.version,\n              expiresAtMs: rec.expiresAtMs\n            });\n          }\n        }\n      }\n      i = i + 1;\n    }\n\n    return {\n      ok: true,\n      status: \"ok\",\n      items: items,\n      totalMatched: totalMatched\n    };\n  }\n\n  export fn compact(params) effects { writeJournal } {\n    if (!is_obj(params)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!has_key(params, \"nowMs\")) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (!is_valid_now(params.nowMs)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n\n    let nowMs = params.nowMs;\n    let allKeys = keys(entries);\n    let n = len(allKeys);\n    let nextEntries = {};\n    let nextMaxVersions = clone(maxVersions);\n\n    let mut purgedKeys = 0;\n    let mut liveKeys = 0;\n    let mut i = 0;\n\n    while (i < n) {\n      let k = allKeys[i];\n      let rec = entries[k];\n      if (is_live(rec, nowMs)) {\n        nextEntries[k] = clone(rec);\n        liveKeys = liveKeys + 1;\n      } else {\n        purgedKeys = purgedKeys + 1;\n      }\n      i = i + 1;\n    }\n\n    let committed = persist_snapshot(nextEntries, nextMaxVersions);\n    if (!committed) {\n      return {\n        ok: false,\n        status: \"crashed\",\n        code: \"crash-before-commit\"\n      };\n    }\n\n    entries = nextEntries;\n    maxVersions = nextMaxVersions;\n\n    return {\n      ok: true,\n      status: \"compacted\",\n      purgedKeys: purgedKeys,\n      liveKeys: liveKeys\n    };\n  }\n\n  export fn recover(params) effects { readJournal } {\n    let snap = perform readJournal({});\n    if (is_obj(snap)) {\n      let mut nextEntries = {};\n      let mut nextMaxVersions = {};\n      if (has_key(snap, \"entries\") && is_obj(snap.entries)) {\n        nextEntries = clone(snap.entries);\n      }\n      if (has_key(snap, \"maxVersions\") && is_obj(snap.maxVersions)) {\n        nextMaxVersions = clone(snap.maxVersions);\n      }\n      entries = nextEntries;\n      maxVersions = nextMaxVersions;\n    } else {\n      entries = {};\n      maxVersions = {};\n    }\n    return { ok: true };\n  }\n\n  export fn inspectState(params) {\n    let mut nowMs = 0;\n    if (is_obj(params) && has_key(params, \"nowMs\") && params.nowMs !== null) {\n      let validNow = is_valid_now(params.nowMs);\n      if (!validNow) {\n        return { ok: false, status: \"rejected\", code: \"invalid\" };\n      }\n      nowMs = params.nowMs;\n    }\n\n    let allKeys = keys(entries);\n    let n = len(allKeys);\n    let liveEntries = {};\n    let mut i = 0;\n\n    while (i < n) {\n      let k = allKeys[i];\n      let rec = entries[k];\n      if (is_live(rec, nowMs)) {\n        liveEntries[k] = {\n          value: rec.value,\n          version: rec.version,\n          expiresAtMs: rec.expiresAtMs\n        };\n      }\n      i = i + 1;\n    }\n\n    return {\n      liveEntries: liveEntries,\n      maxVersions: clone(maxVersions)\n    };\n  }\n}\n";
const SOURCE_WASM_KERNELS = "domain IslxWasmKernels {\n  version: \"1.0.0\"\n\n  entity KernelResult {\n    value: Int\n    count: Int\n    checksum: Int\n    status: String\n\n    invariants {\n      count >= 0\n    }\n  }\n\n  entity WasmMemoryRegion {\n    baseOffset: Int\n    byteLength: Int\n    pageSizeBytes: Int\n\n    invariants {\n      baseOffset >= 0\n      byteLength >= 0\n      pageSizeBytes == 65536\n      baseOffset + byteLength <= pageSizeBytes\n    }\n  }\n\n  behavior ComputeFibonacci [effects: \"pure-numeric\"] {\n    description: \"Iteratively compute the n-th Fibonacci number in 64-bit signed arithmetic.\"\n\n    input {\n      n: Int\n    }\n\n    output {\n      success: KernelResult\n    }\n\n    preconditions {\n      input.n >= 0\n      input.n <= 92\n    }\n\n    postconditions {\n      success implies {\n        result.value >= 0\n      }\n    }\n  }\n\n  behavior ComputeFactorial [effects: \"pure-numeric\"] {\n    description: \"Recursively compute n! in 64-bit signed arithmetic.\"\n\n    input {\n      n: Int\n    }\n\n    output {\n      success: KernelResult\n    }\n\n    preconditions {\n      input.n >= 0\n      input.n <= 20\n    }\n\n    postconditions {\n      success implies {\n        result.value >= 1\n      }\n    }\n  }\n\n  behavior ComputeCrc32 [effects: \"pure-numeric\"] {\n    description: \"Compute IEEE 802.3 CRC-32 checksum over linear memory bytes [0..len).\"\n\n    input {\n      len: Int\n    }\n\n    output {\n      success: KernelResult\n    }\n\n    preconditions {\n      input.len >= 0\n      input.len <= 65536\n    }\n\n    postconditions {\n      success implies {\n        result.checksum >= 0\n      }\n    }\n  }\n\n  behavior SievePrimes [effects: \"pure-numeric\"] {\n    description: \"Run Sieve of Eratosthenes in 64KiB linear memory and return the prime count <= limit.\"\n\n    input {\n      limit: Int\n    }\n\n    output {\n      success: KernelResult\n    }\n\n    preconditions {\n      input.limit >= 0\n      input.limit <= 65535\n    }\n\n    postconditions {\n      success implies {\n        result.count >= 0\n      }\n    }\n  }\n\n  behavior QuicksortI64 [effects: \"pure-numeric\"] {\n    description: \"Sort an array of signed 64-bit integers in-place inside 64KiB linear memory at indices [lo..hi].\"\n\n    input {\n      lo: Int\n      hi: Int\n    }\n\n    output {\n      success: KernelResult\n    }\n\n    preconditions {\n      input.lo >= 0\n      input.hi < 8192\n    }\n\n    postconditions {\n      success implies {\n        result.count >= 0\n      }\n    }\n  }\n\n  invariants WasmKernelSafety {\n    all(WasmMemoryRegion, m => m.pageSizeBytes == 65536 and m.baseOffset >= 0 and m.byteLength >= 0)\n    all(KernelResult, r => r.count >= 0)\n  }\n}\n\nimplementation {\n  // 1. Iterative Fibonacci (exact i64 for n in [0, 92])\n  export fn fib_iter(n) {\n    let limit = i64(n);\n    if (limit <= 0n) {\n      return 0n;\n    }\n    if (limit === 1n) {\n      return 1n;\n    }\n    let mut a = 0n;\n    let mut b = 1n;\n    let mut i = 2n;\n    while (i <= limit) {\n      let next = a + b;\n      a = b;\n      b = next;\n      i = i + 1n;\n    }\n    return b;\n  }\n\n  // 2. Recursive Factorial (exact i64 for n in [0, 20])\n  export fn fact_rec(n) {\n    let k = i64(n);\n    if (k <= 1n) {\n      return 1n;\n    }\n    return k * fact_rec(k - 1n);\n  }\n\n  // 3. IEEE 802.3 CRC-32 over linear memory bytes [0..len)\n  export fn crc32_mem(len) {\n    let n = i64(len);\n    let mut crc = 4294967295n;\n    let mut i = 0n;\n    while (i < n) {\n      let byteVal = i64(wasm_load8_u(i));\n      crc = crc ^ byteVal;\n      let mut bit = 0n;\n      while (bit < 8n) {\n        if ((crc & 1n) !== 0n) {\n          crc = i64_ushr(crc, 1n) ^ 3988292384n;\n        } else {\n          crc = i64_ushr(crc, 1n);\n        }\n        bit = bit + 1n;\n      }\n      i = i + 1n;\n    }\n    return crc ^ 4294967295n;\n  }\n\n  // 4. Sieve of Eratosthenes in linear memory [0..limit], returns number of primes <= limit\n  export fn sieve_primes(limit) {\n    let n = i64(limit);\n    if (n < 2n) {\n      return 0n;\n    }\n    // Mark all entries [0..n] as candidate prime (1), 0 and 1 as composite (0)\n    let mut i = 0n;\n    while (i <= n) {\n      wasm_store8(i, 1n);\n      i = i + 1n;\n    }\n    wasm_store8(0n, 0n);\n    wasm_store8(1n, 0n);\n\n    let mut p = 2n;\n    while (p * p <= n) {\n      if (i64(wasm_load8_u(p)) !== 0n) {\n        let mut multiple = p * p;\n        while (multiple <= n) {\n          wasm_store8(multiple, 0n);\n          multiple = multiple + p;\n        }\n      }\n      p = p + 1n;\n    }\n\n    let mut count = 0n;\n    let mut k = 2n;\n    while (k <= n) {\n      if (i64(wasm_load8_u(k)) !== 0n) {\n        count = count + 1n;\n      }\n      k = k + 1n;\n    }\n    return count;\n  }\n\n  // Internal helper: Lomuto partition with midpoint pivot over i64 array in linear memory\n  fn partition_i64(lo, hi) {\n    let mid = lo + i64_ushr(hi - lo, 1n);\n    let midVal = wasm_load64(mid * 8n);\n    let hiVal = wasm_load64(hi * 8n);\n    wasm_store64(mid * 8n, hiVal);\n    wasm_store64(hi * 8n, midVal);\n\n    let pivot = wasm_load64(hi * 8n);\n    let mut storeIdx = lo;\n    let mut j = lo;\n    while (j < hi) {\n      let cur = wasm_load64(j * 8n);\n      if (cur <= pivot) {\n        let tmp = wasm_load64(storeIdx * 8n);\n        wasm_store64(storeIdx * 8n, cur);\n        wasm_store64(j * 8n, tmp);\n        storeIdx = storeIdx + 1n;\n      }\n      j = j + 1n;\n    }\n    let tmpEnd = wasm_load64(storeIdx * 8n);\n    wasm_store64(storeIdx * 8n, pivot);\n    wasm_store64(hi * 8n, tmpEnd);\n    return storeIdx;\n  }\n\n  // 5. In-place recursive Quicksort over i64 array in linear memory [lo..hi] (element indices)\n  export fn quicksort_i64(lo, hi) {\n    let l = i64(lo);\n    let h = i64(hi);\n    if (l >= h) {\n      if (l === h) {\n        return 1n;\n      }\n      return 0n;\n    }\n    let p = partition_i64(l, h);\n    if (p > l) {\n      quicksort_i64(l, p - 1n);\n    }\n    if (p < h) {\n      quicksort_i64(p + 1n, h);\n    }\n    return (h - l) + 1n;\n  }\n\n  // Linear memory utility helpers (shared across Kernel, Rust, TS, Python, and Wasm)\n  export fn mem_write8(addr, val) {\n    wasm_store8(i64(addr), i64(val));\n    return 0n;\n  }\n\n  export fn mem_read8(addr) {\n    return i64(wasm_load8_u(i64(addr)));\n  }\n\n  export fn mem_write64(addr, val) {\n    wasm_store64(i64(addr), i64(val));\n    return 0n;\n  }\n\n  export fn mem_read64(addr) {\n    return wasm_load64(i64(addr));\n  }\n\n  export fn fill_pattern_bytes(len, seed) {\n    let n = i64(len);\n    let mut s = i64(seed);\n    let mut i = 0n;\n    while (i < n) {\n      s = i64_wrap_add(i64_wrap_mul(s, 6364136223846793005n), 1442695040888963407n);\n      let b = i64_ushr(s, 24n) & 255n;\n      wasm_store8(i, b);\n      i = i + 1n;\n    }\n    return n;\n  }\n\n  export fn fill_i64_array(count, seed) {\n    let n = i64(count);\n    let mut s = i64(seed);\n    let mut i = 0n;\n    while (i < n) {\n      s = i64_wrap_add(i64_wrap_mul(s, 6364136223846793005n), 1442695040888963407n);\n      wasm_store64(i * 8n, s);\n      i = i + 1n;\n    }\n    return n;\n  }\n\n  export fn verify_sorted_i64(count) {\n    let n = i64(count);\n    let mut i = 1n;\n    while (i < n) {\n      let prev = wasm_load64((i - 1n) * 8n);\n      let cur = wasm_load64(i * 8n);\n      if (prev > cur) {\n        return 0n;\n      }\n      i = i + 1n;\n    }\n    return 1n;\n  }\n\n  export fn checksum_i64_array(count) {\n    let n = i64(count);\n    let mut acc = 1469598103934665603n;\n    let mut i = 0n;\n    while (i < n) {\n      let v = wasm_load64(i * 8n);\n      acc = i64_wrap_mul(acc ^ v, 1099511628211n);\n      i = i + 1n;\n    }\n    return acc;\n  }\n}\n";
const SOURCE_AUDIT_VAULT = "domain IslxAuditVault {\n  version: \"1.0.0\"\n\n  entity SealedRecord {\n    id: String\n    seq: Int\n    prevSeal: String\n    seal: String\n    rawBytes: Int\n    framedBytes: Int\n    invariants { seq >= 0 }\n  }\n\n  behavior AppendRecord [effects: \"writeJournal\"] {\n    input { id: String }\n    output { success: SealedRecord }\n    preconditions { input.id != \"\" }\n    postconditions { success implies { result.seq >= 0 and result.framedBytes >= 13 } }\n  }\n\n  behavior ReadRecord {\n    input { id: String }\n    output { success: SealedRecord }\n    preconditions { input.id != \"\" }\n    postconditions { success implies { result.rawBytes >= 0 } }\n  }\n\n  behavior VerifyVault {\n    output { success: SealedRecord }\n    postconditions { success implies { result.seq >= 0 } }\n  }\n\n  behavior RecoverVault [effects: \"readJournal\"] {\n    output { success: SealedRecord }\n    postconditions { success implies { result.seq >= 0 } }\n  }\n\n  invariants VaultIntegrity {\n    all(SealedRecord, r => r.seq >= 0 and r.framedBytes >= 13 and r.rawBytes >= 0)\n  }\n}\n\nimplementation {\n  use capability \"islx/codec@1.0.0\" as codec;\n  use capability \"islx/merkle-seal@1.0.0\" as merkle;\n\n  state records = [];\n  state indexById = {};\n  state headSeal = \"AAAAAAAAAAAAAAAAAAAAAA==\";\n\n  export fn appendRecord(params) effects { writeJournal } {\n    if (!is_obj(params) || !has_key(params, \"id\") || !is_str(params.id) || str_len(params.id) === 0 || !has_key(params, \"payloadBase64\") || !is_str(params.payloadBase64)) {\n      return { ok: false, status: \"rejected\", code: \"invalid\" };\n    }\n    if (has_key(indexById, params.id)) { return { ok: false, status: \"conflict\", code: \"duplicate-id\", id: params.id }; }\n    let enc = codec.encode({ dataBase64: params.payloadBase64 });\n    if (!enc.ok) { return { ok: false, status: \"rejected\", code: enc.code, id: params.id }; }\n    let seq = len(records);\n    let sealed = merkle.sealRecord({ seq: seq, prevSeal: headSeal, payloadBase64: enc.frameBase64 });\n    if (!sealed.ok) { return { ok: false, status: \"rejected\", code: sealed.code, id: params.id }; }\n    let entry = { id: params.id, seq: seq, prevSeal: sealed.prevSeal, seal: sealed.seal, frameBase64: enc.frameBase64, rawBytes: enc.rawBytes, framedBytes: enc.framedBytes };\n    let nextRecords = clone(records);\n    push(nextRecords, entry);\n    let jRes = perform writeJournal({ records: nextRecords, headSeal: sealed.seal });\n    if (!is_obj(jRes) || !jRes.ok) { return { ok: false, status: \"crashed\", code: \"crash-before-commit\", id: params.id }; }\n    push(records, entry);\n    indexById[params.id] = seq;\n    headSeal = sealed.seal;\n    return { ok: true, status: \"appended\", id: params.id, seq: seq, prevSeal: sealed.prevSeal, seal: sealed.seal, rawBytes: enc.rawBytes, framedBytes: enc.framedBytes };\n  }\n\n  export fn readRecord(params) {\n    if (!is_obj(params) || !has_key(params, \"id\") || !is_str(params.id) || !has_key(indexById, params.id)) {\n      return { ok: false, status: \"not_found\", code: \"not-found\" };\n    }\n    let rec = records[indexById[params.id]];\n    let check = merkle.sealRecord({ seq: rec.seq, prevSeal: rec.prevSeal, payloadBase64: rec.frameBase64 });\n    if (!check.ok || check.seal !== rec.seal) { return { ok: false, status: \"tampered\", code: \"seal-mismatch\", id: rec.id }; }\n    let mut maxOut = 1048576;\n    if (has_key(params, \"maxOutputBytes\") && params.maxOutputBytes !== null) { maxOut = to_int(params.maxOutputBytes); }\n    let dec = codec.decode({ frameBase64: rec.frameBase64, maxOutputBytes: maxOut });\n    if (!dec.ok) { return { ok: false, status: \"corrupt\", code: dec.code, id: rec.id }; }\n    return { ok: true, status: \"ok\", id: rec.id, seq: rec.seq, seal: rec.seal, payloadBase64: dec.dataBase64, rawBytes: dec.rawBytes, framedBytes: rec.framedBytes };\n  }\n\n  export fn verifyVault(params) {\n    let chain = [];\n    let total = len(records);\n    let mut i = 0;\n    while (i < total) {\n      let r = records[i];\n      push(chain, { seq: r.seq, prevSeal: r.prevSeal, seal: r.seal, payloadBase64: r.frameBase64 });\n      i = i + 1;\n    }\n    let vRes = merkle.verifyChain({ records: chain });\n    if (!vRes.ok || !vRes.valid || vRes.headSeal !== headSeal) { return { ok: false, valid: false, status: \"tampered\", code: vRes.code, brokenAt: vRes.brokenAt }; }\n    return { ok: true, valid: true, status: \"verified\", count: total, headSeal: headSeal };\n  }\n\n  export fn recover(params) effects { readJournal } {\n    let snap = perform readJournal({});\n    records = [];\n    indexById = {};\n    headSeal = \"AAAAAAAAAAAAAAAAAAAAAA==\";\n    if (is_obj(snap) && has_key(snap, \"records\")) {\n      let loaded = snap.records;\n      let total = len(loaded);\n      let mut i = 0;\n      while (i < total) {\n        let r = clone(loaded[i]);\n        push(records, r);\n        indexById[r.id] = r.seq;\n        headSeal = r.seal;\n        i = i + 1;\n      }\n    }\n    return { ok: true, status: \"recovered\", count: len(records), headSeal: headSeal };\n  }\n  export fn inspectVault(params) { return { ok: true, count: len(records), headSeal: headSeal, ids: keys(indexById) }; }\n}\n";
const SOURCE_MERKLE_SEAL = "domain IslxMerkleSeal {\n  version: \"1.0.0\"\n\n  entity MerkleReceipt {\n    seq: Int\n    prevSeal: String\n    seal: String\n    payloadCrc: Int\n    chainedCrc: Int\n    payloadBytes: Int\n    status: String\n\n    invariants {\n      seq >= 0\n      payloadCrc >= 0\n      chainedCrc >= 0\n      payloadBytes >= 0\n    }\n  }\n\n  entity ChainVerification {\n    verifiedCount: Int\n    headSeal: String\n    status: String\n\n    invariants {\n      verifiedCount >= 0\n    }\n  }\n\n  behavior SealRecord [effects: \"pure-merkle-seal\"] {\n    description: \"Seal a payload into a deterministic 128-bit (CRC32 + chained CRC32 + 64-bit FNV-1a/SplitMix64) Merkle chain receipt linked to prevSeal and seq.\"\n\n    input {\n      seq: Int\n      prevSeal: String\n      payloadBase64: String\n    }\n\n    output {\n      success: MerkleReceipt\n    }\n\n    preconditions {\n      input.seq >= 0\n      input.payloadBase64 != null\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"sealed\"\n        result.seq == input.seq\n        result.payloadCrc >= 0\n        result.chainedCrc >= 0\n        result.payloadBytes >= 0\n      }\n    }\n\n    invariants {\n      all(MerkleReceipt, r => r.seq >= 0 and r.payloadCrc >= 0 and r.chainedCrc >= 0)\n    }\n  }\n\n  behavior VerifyChain [effects: \"pure-merkle-seal\"] {\n    description: \"Verify an ordered sequence of Merkle-chained receipts from genesis (or initialSeal) and fail closed on any payload, sequence, or prevSeal tampering.\"\n\n    input {\n      initialSeal: String\n    }\n\n    output {\n      success: ChainVerification\n    }\n\n    postconditions {\n      success implies {\n        result.status == \"verified\"\n        result.verifiedCount >= 0\n      }\n    }\n\n    invariants {\n      all(ChainVerification, v => v.verifiedCount >= 0)\n    }\n  }\n\n  invariants MerkleChainIntegrity {\n    all(MerkleReceipt, r => r.seq >= 0 and r.payloadBytes >= 0)\n    all(ChainVerification, v => v.verifiedCount >= 0)\n  }\n}\n\nimplementation {\n  fn genesis_seal_b64() {\n    let z = bytes_new(16);\n    return bytes_to_b64(z);\n  }\n\n  fn mix64_bytes(buf) {\n    let mut h = 1469598103934665603n;\n    let n = bytes_len(buf);\n    let mut i = 0;\n    while (i < n) {\n      let b = i64(bytes_get(buf, i));\n      h = i64_wrap_mul(i64_xor(h, b), 1099511628211n);\n      i = i + 1;\n    }\n    h = i64_xor(h, i64_ushr(h, 33n));\n    h = i64_wrap_mul(h, -49064778989728563n);\n    h = i64_xor(h, i64_ushr(h, 33n));\n    return h;\n  }\n\n  export fn genesisSeal(params) {\n    return { ok: true, status: \"ok\", seal: genesis_seal_b64() };\n  }\n\n  export fn sealRecord(params) {\n    if (!is_obj(params) || !has_key(params, \"payloadBase64\") || !is_str(params.payloadBase64)) {\n      return { ok: false, status: \"rejected\", code: \"invalid-payload\" };\n    }\n    if (!has_key(params, \"seq\") || !is_int(params.seq)) {\n      return { ok: false, status: \"rejected\", code: \"invalid-seq\" };\n    }\n    let seq = to_int(params.seq);\n    if (seq < 0) {\n      return { ok: false, status: \"rejected\", code: \"invalid-seq\" };\n    }\n\n    let payloadRes = bytes_from_b64(params.payloadBase64);\n    if (!payloadRes.ok) {\n      return { ok: false, status: \"rejected\", code: \"invalid-payload\" };\n    }\n    let payloadBytes = payloadRes.data;\n\n    let mut prevSealStr = genesis_seal_b64();\n    if (has_key(params, \"prevSeal\") && params.prevSeal !== null && params.prevSeal !== \"\") {\n      if (!is_str(params.prevSeal)) {\n        return { ok: false, status: \"rejected\", code: \"invalid-prev-seal\" };\n      }\n      prevSealStr = params.prevSeal;\n    }\n\n    let prevRes = bytes_from_b64(prevSealStr);\n    if (!prevRes.ok) {\n      return { ok: false, status: \"rejected\", code: \"invalid-prev-seal\" };\n    }\n    let prevBytes = prevRes.data;\n    if (bytes_len(prevBytes) !== 16) {\n      return { ok: false, status: \"rejected\", code: \"invalid-prev-seal\" };\n    }\n\n    let hdr = bytes_new(24);\n    let mut k = 0;\n    while (k < 16) {\n      bytes_set(hdr, k, bytes_get(prevBytes, k));\n      k = k + 1;\n    }\n    bytes_write_i64_le(hdr, 16, i64(seq));\n\n    let chained = bytes_concat(hdr, payloadBytes);\n    let payloadCrc = crc32_ieee(payloadBytes);\n    let chainedCrc = crc32_ieee(chained);\n    let h64 = mix64_bytes(chained);\n\n    let sealBuf = bytes_new(16);\n    bytes_write_u32_be(sealBuf, 0, payloadCrc);\n    bytes_write_u32_be(sealBuf, 4, chainedCrc);\n    bytes_write_i64_le(sealBuf, 8, h64);\n\n    let seal = bytes_to_b64(sealBuf);\n    return {\n      ok: true,\n      status: \"sealed\",\n      seq: seq,\n      prevSeal: prevSealStr,\n      seal: seal,\n      payloadCrc: payloadCrc,\n      chainedCrc: chainedCrc,\n      payloadBytes: bytes_len(payloadBytes)\n    };\n  }\n\n  export fn verifyChain(params) {\n    if (!is_obj(params) || !has_key(params, \"records\")) {\n      return { ok: false, valid: false, status: \"rejected\", code: \"invalid-chain\", brokenAt: -1 };\n    }\n    let records = params.records;\n    let mut expectedPrev = genesis_seal_b64();\n    if (has_key(params, \"initialSeal\") && params.initialSeal !== null && params.initialSeal !== \"\") {\n      if (!is_str(params.initialSeal)) {\n        return { ok: false, valid: false, status: \"rejected\", code: \"invalid-initial-seal\", brokenAt: -1 };\n      }\n      expectedPrev = params.initialSeal;\n    }\n\n    let total = len(records);\n    let mut idx = 0;\n    while (idx < total) {\n      let rec = records[idx];\n      if (!is_obj(rec) || !has_key(rec, \"seq\") || !has_key(rec, \"prevSeal\") || !has_key(rec, \"seal\") || !has_key(rec, \"payloadBase64\")) {\n        return { ok: false, valid: false, status: \"tampered\", code: \"malformed-record\", brokenAt: idx };\n      }\n      if (to_int(rec.seq) !== idx) {\n        return { ok: false, valid: false, status: \"tampered\", code: \"sequence-mismatch\", brokenAt: idx };\n      }\n      if (rec.prevSeal !== expectedPrev) {\n        return { ok: false, valid: false, status: \"tampered\", code: \"broken-prev-link\", brokenAt: idx };\n      }\n      let check = sealRecord({\n        seq: rec.seq,\n        prevSeal: rec.prevSeal,\n        payloadBase64: rec.payloadBase64\n      });\n      if (!check.ok) {\n        return { ok: false, valid: false, status: \"tampered\", code: check.code, brokenAt: idx };\n      }\n      if (check.seal !== rec.seal) {\n        return { ok: false, valid: false, status: \"tampered\", code: \"seal-mismatch\", brokenAt: idx };\n      }\n      expectedPrev = rec.seal;\n      idx = idx + 1;\n    }\n\n    return {\n      ok: true,\n      valid: true,\n      status: \"verified\",\n      verifiedCount: total,\n      headSeal: expectedPrev\n    };\n  }\n}\n";

const LEGACY_CODE_BILLING_TS = "/**\n * Legacy Billing & Transfer Service (messy-billing.ts)\n * Typical AI-generated TypeScript payment module with silent assumptions and subtle bugs:\n *  - IEEE-754 floating-point currency math (0.1 + 0.2 drift & toFixed rounding)\n *  - Blind HTTP retry loop on timeout without provider lookup reconciliation\n *  - Silent catch {} blocks swallowing persistence and audit errors\n *  - Missing actor === sender and reviewedRecipient authorization checks\n *  - Non-idempotent webhook handler & unguarded account freeze/delete\n */\n\nexport interface AccountRecord {\n  id: string;\n  owner: string;\n  balance: number; // BUG: IEEE-754 float used for money\n  reserved: number;\n  status: 'active' | 'frozen' | 'closed';\n}\n\nexport interface TransferRequest {\n  key: string;\n  actor: string;\n  sender: string;\n  recipient: string;\n  amount: number; // BUG: floating-point dollars instead of integer minor units\n}\n\nexport interface TransferRecord {\n  key: string;\n  sender: string;\n  recipient: string;\n  amount: number;\n  fee: number;\n  status: 'pending' | 'unknown' | 'completed' | 'failed';\n  providerTxId?: string;\n}\n\nexport interface SettlementWebhookEvent {\n  deliveryId: string;\n  key: string;\n  recipient: string;\n  amount: number;\n  providerStatus: 'confirmed' | 'failed';\n}\n\nconst accounts = new Map<string, AccountRecord>();\nconst transfers = new Map<string, TransferRecord>();\nconst auditLog: Array<{ ts: number; msg: string }> = [];\n\nexport function seedAccount(id: string, owner: string, openingDollars: number): void {\n  accounts.set(id, {\n    id,\n    owner,\n    balance: openingDollars,\n    reserved: 0,\n    status: 'active',\n  });\n}\n\nexport function calculateSettlementFee(amount: number): number {\n  // BUG: IEEE-754 float arithmetic (0.1 + 0.2 !== 0.3)\n  const baseHandling = 0.1 + 0.2;\n  const pctFee = amount * 0.025;\n  return parseFloat((pctFee + baseHandling).toFixed(2));\n}\n\nexport async function submitPaymentTransfer(\n  req: TransferRequest,\n  providerEndpoint = 'https://payments.internal/v1/submit',\n): Promise<TransferRecord> {\n  const senderAcc = accounts.get(req.sender);\n  const recipientAcc = accounts.get(req.recipient);\n  if (!senderAcc || !recipientAcc) {\n    throw new Error('Account not found');\n  }\n\n  // BUG: Missing req.actor === req.sender check and reviewedRecipient binding!\n  const fee = calculateSettlementFee(req.amount);\n  const totalDebit = req.amount + fee;\n  if (senderAcc.balance < totalDebit) {\n    throw new Error('Insufficient funds');\n  }\n\n  senderAcc.balance = senderAcc.balance - totalDebit;\n  const record: TransferRecord = {\n    key: req.key,\n    sender: req.sender,\n    recipient: req.recipient,\n    amount: req.amount,\n    fee,\n    status: 'pending',\n  };\n  transfers.set(req.key, record);\n\n  // BUG: Blind retry loop on network timeout without calling provider.lookup(req.key) to reconcile!\n  let providerTxId: string | undefined;\n  for (let attempt = 0; attempt < 3; attempt++) {\n    try {\n      const response = await fetch(providerEndpoint, {\n        method: 'POST',\n        headers: { 'content-type': 'application/json' },\n        body: JSON.stringify({ key: req.key, to: req.recipient, amount: req.amount }),\n      });\n      if (response.ok) {\n        const body = (await response.json()) as { txId?: string };\n        providerTxId = body.txId ?? `tx_${req.key}_${attempt}`;\n        break;\n      }\n    } catch {\n      // BUG: Silent catch swallows timeout/network failure and blindly retries!\n    }\n  }\n\n  if (providerTxId) {\n    record.providerTxId = providerTxId;\n    record.status = 'completed';\n    recipientAcc.balance = recipientAcc.balance + req.amount;\n  } else {\n    record.status = 'unknown';\n  }\n\n  try {\n    auditLog.push({ ts: Date.now(), msg: `transfer:${req.key}:${record.status}` });\n  } catch (err) {\n    // Silent catch on audit persistence\n  }\n\n  return record;\n}\n\nexport function handleProviderWebhook(event: SettlementWebhookEvent): AccountRecord | undefined {\n  const recipientAcc = accounts.get(event.recipient);\n  const transfer = transfers.get(event.key);\n  if (!recipientAcc || !transfer) return undefined;\n\n  // BUG: Non-idempotent webhook — credits recipient again even if transfer already completed!\n  if (event.providerStatus === 'confirmed') {\n    recipientAcc.balance += event.amount;\n    transfer.status = 'completed';\n  } else {\n    transfer.status = 'failed';\n  }\n  return recipientAcc;\n}\n\nexport function freezeAccount(accountId: string): boolean {\n  const acc = accounts.get(accountId);\n  if (!acc) return false;\n  // BUG: Hard-freezes/deletes account without checking pending/unknown transfers or actor authority!\n  acc.status = 'frozen';\n  accounts.delete(accountId);\n  return true;\n}\n";
const LEGACY_CODE_WEBHOOK_PY = "\"\"\"\nLegacy Webhook & KV Session Store (fragile-webhook.py)\nTypical legacy Python service with subtle state/concurrency bugs:\n  - Non-idempotent duplicate webhook double-credit\n  - Hard-delete resetting per-key version counter to 0 (ABA version reuse bug)\n  - Inconsistent `<` vs `<=` TTL expiration boundary drift\n  - Silent exception swallowing around journal persistence\n\"\"\"\n\nfrom __future__ import annotations\n\nimport json\nfrom typing import Any\n\n\nclass FragileWebhookStore:\n    def __init__(self, journal_client: Any = None, webhook_client: Any = None) -> None:\n        self.entries: dict[str, dict[str, Any]] = {}\n        self.versions: dict[str, int] = {}\n        self.balances: dict[str, float] = {}\n        self.journal = journal_client\n        self.webhook = webhook_client\n\n    def put_session(\n        self,\n        key: str,\n        value: str,\n        now_ms: int,\n        ttl_ms: int | None = None,\n        expected_version: int | None = None,\n    ) -> dict[str, Any]:\n        current = self.entries.get(key)\n        current_ver = self.versions.get(key, 0)\n        if expected_version is not None and current_ver != expected_version:\n            # Implicit last-write-wins fallback instead of strict CAS rejection\n            pass\n\n        next_version = current_ver + 1\n        expires_at_ms = (now_ms + ttl_ms) if ttl_ms is not None else None\n        self.entries[key] = {\n            \"key\": key,\n            \"value\": value,\n            \"version\": next_version,\n            \"expires_at_ms\": expires_at_ms,\n        }\n        self.versions[key] = next_version\n        self._persist_journal()\n        return {\"ok\": True, \"key\": key, \"version\": next_version, \"expires_at_ms\": expires_at_ms}\n\n    def get_session(self, key: str, now_ms: int) -> dict[str, Any] | None:\n        entry = self.entries.get(key)\n        if entry is None:\n            return None\n        expires_at = entry.get(\"expires_at_ms\")\n        # BUG: TTL boundary drift — uses `<` here (now_ms == expires_at still treated as live!)\n        if expires_at is not None and expires_at < now_ms:\n            return None\n        return entry\n\n    def delete_session(self, key: str) -> bool:\n        existed = key in self.entries\n        if existed:\n            del self.entries[key]\n        # BUG: Hard-delete resets version watermark to 0, causing ABA version reuse on re-put!\n        if key in self.versions:\n            del self.versions[key]\n        self.versions[key] = 0\n        self._persist_journal()\n        return existed\n\n    def compact_expired(self, now_ms: int) -> int:\n        purged = 0\n        for key in list(self.entries.keys()):\n            entry = self.entries[key]\n            expires_at = entry.get(\"expires_at_ms\")\n            # BUG: Inconsistent `<=` boundary vs `<` in get_session, plus wipes versions map!\n            if expires_at is not None and expires_at <= now_ms:\n                del self.entries[key]\n                self.versions.pop(key, None)\n                purged += 1\n        self._persist_journal()\n        return purged\n\n    def handle_webhook_credit(self, event: dict[str, Any]) -> dict[str, Any]:\n        \"\"\"Process asynchronous settlement webhook without idempotency check.\"\"\"\n        account_id = str(event[\"account_id\"])\n        amount = float(event[\"amount\"])\n        status = event.get(\"provider_status\", \"confirmed\")\n\n        # BUG: Duplicate webhook with same delivery_id/tx_key double-credits account balance!\n        if status == \"confirmed\":\n            prior = self.balances.get(account_id, 0.0)\n            self.balances[account_id] = prior + amount\n            self._emit_webhook_ack(event)\n            return {\"ok\": True, \"account_id\": account_id, \"balance\": self.balances[account_id]}\n\n        return {\"ok\": False, \"status\": \"ignored\"}\n\n    def _persist_journal(self) -> None:\n        if self.journal is None:\n            return\n        try:\n            payload = json.dumps({\"entries\": self.entries, \"versions\": self.versions})\n            self.journal.write(payload)\n        except Exception:\n            pass\n\n    def _emit_webhook_ack(self, event: dict[str, Any]) -> None:\n        if self.webhook is None:\n            return\n        try:\n            self.webhook.post(\"/ack\", json=event)\n        except Exception:\n            pass\n";
const LEGACY_CODE_VAULT_RS = "//! Legacy Byte-Frame Parser & Escrow Vault (unsafe-vault.rs)\n//! Realistic legacy Rust module with memory safety and arithmetic policy bugs:\n//!   - Allocates user-supplied u32 frame length BEFORE checking max_output_bytes (decompression bomb)\n//!   - Uses wrapping integer arithmetic without explicit overflow policy\n//!   - Ignores CRC32 header checksum verification\n//!   - Silently discards journal persistence errors (`let _ = ...`)\n//!   - Missing actor == sender authority check on escrow settlement\n\nuse std::collections::HashMap;\n\n#[derive(Debug, Clone)]\npub struct FrameHeader {\n    pub magic: [u8; 4],\n    pub alg_id: u8,\n    pub raw_len: u32,\n    pub crc32: u32,\n}\n\n#[derive(Debug, Clone)]\npub struct EscrowAccount {\n    pub id: String,\n    pub available: i64,\n    pub reserved: i64,\n}\n\npub struct UnsafeVault {\n    pub accounts: HashMap<String, EscrowAccount>,\n    pub frames_decoded: u64,\n}\n\nimpl UnsafeVault {\n    pub fn new() -> Self {\n        Self {\n            accounts: HashMap::new(),\n            frames_decoded: 0,\n        }\n    }\n\n    pub fn parse_header(frame: &[u8]) -> Result<FrameHeader, &'static str> {\n        if frame.len() < 13 {\n            return Err(\"frame too short\");\n        }\n        let magic = [frame[0], frame[1], frame[2], frame[3]];\n        let alg_id = frame[4];\n        let raw_len = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]);\n        let crc32 = u32::from_be_bytes([frame[9], frame[10], frame[11], frame[12]]);\n        Ok(FrameHeader {\n            magic,\n            alg_id,\n            raw_len,\n            crc32,\n        })\n    }\n\n    /// BUG: Allocates `vec![0u8; raw_len as usize]` BEFORE checking `max_output_bytes`!\n    pub fn decode_frame(\n        &mut self,\n        frame: &[u8],\n        max_output_bytes: usize,\n    ) -> Result<Vec<u8>, &'static str> {\n        let header = Self::parse_header(frame)?;\n        if &header.magic != b\"ISX1\" {\n            return Err(\"bad magic\");\n        }\n\n        // BUG (UNBOUNDED_LENGTH_ALLOCATION): Decompression bomb allocates untrusted u32 header length first!\n        let mut out = vec![0u8; header.raw_len as usize];\n\n        if header.raw_len as usize > max_output_bytes {\n            return Err(\"output budget exceeded\");\n        }\n\n        let payload = &frame[13..];\n        let copy_len = payload.len().min(out.len());\n        out[..copy_len].copy_from_slice(&payload[..copy_len]);\n\n        // BUG: Parsed `header.crc32` is never verified against decoded payload bytes!\n        let _ignored_crc = header.crc32;\n        self.frames_decoded = self.frames_decoded.wrapping_add(1);\n        let _ = self.write_journal(\"decode_frame\");\n        Ok(out)\n    }\n\n    /// BUG: Wrapping integer arithmetic + missing actor == sender authorization!\n    pub fn settle_escrow(\n        &mut self,\n        _actor: &str,\n        sender: &str,\n        recipient: &str,\n        amount: i64,\n        fee_bps: i64,\n    ) -> Result<i64, &'static str> {\n        // BUG: Implicit wrapping arithmetic silently overflows instead of trapping!\n        let fee = amount.wrapping_mul(fee_bps) / 10_000;\n        let total = amount.wrapping_add(fee);\n\n        let sender_acc = self.accounts.get_mut(sender).ok_or(\"missing sender\")?;\n        sender_acc.available = sender_acc.available.wrapping_sub(total);\n        sender_acc.reserved = sender_acc.reserved.wrapping_add(amount);\n\n        if let Some(rec_acc) = self.accounts.get_mut(recipient) {\n            rec_acc.available = rec_acc.available.wrapping_add(amount);\n        }\n\n        let _ = self.write_journal(\"settle_escrow\");\n        Ok(total)\n    }\n\n    fn write_journal(&self, op: &str) -> Result<(), &'static str> {\n        if op.is_empty() {\n            return Err(\"empty op\");\n        }\n        Ok(())\n    }\n}\n";

export const LEGACY_SNIPPETS = Object.freeze({
  billingTs: Object.freeze({
    id: 'billingTs',
    title: 'Stripe-Style Billing (TypeScript)',
    subtitle: 'IEEE-754 float pennies, blind retry loop on timeout, silent catch, missing actor check, duplicate webhook.',
    language: 'typescript',
    filename: 'messy-billing.ts',
    code: LEGACY_CODE_BILLING_TS,
  }),
  webhookPy: Object.freeze({
    id: 'webhookPy',
    title: 'Webhook & Session Cache (Python)',
    subtitle: 'ABA version reset on delete, inconsistent TTL boundary (< vs <=), non-idempotent webhook credit.',
    language: 'python',
    filename: 'fragile-webhook.py',
    code: LEGACY_CODE_WEBHOOK_PY,
  }),
  vaultRs: Object.freeze({
    id: 'vaultRs',
    title: 'Binary Frame Parser & Escrow (Rust)',
    subtitle: 'Unbounded pre-budget allocation (decompression bomb), ignored CRC-32, wrapping arithmetic, silent Result drop.',
    language: 'rust',
    filename: 'unsafe-vault.rs',
    code: LEGACY_CODE_VAULT_RS,
  }),
});

let cachedBuiltinCapabilityMap = null;

function getBuiltinCapabilityIrMap() {
  if (cachedBuiltinCapabilityMap) return cachedBuiltinCapabilityMap;
  const map = new Map();
  const codecIrRes = compileExecutableIslx(SOURCE_CODEC, { domain: 'IslxCodec' });
  if (codecIrRes.ok && codecIrRes.programIr) {
    map.set('islx/codec@1.0.0', codecIrRes.programIr);
  }
  const merkleIrRes = compileExecutableIslx(SOURCE_MERKLE_SEAL, { domain: 'IslxMerkleSeal' });
  if (merkleIrRes.ok && merkleIrRes.programIr) {
    map.set('islx/merkle-seal@1.0.0', merkleIrRes.programIr);
  }
  cachedBuiltinCapabilityMap = map;
  return cachedBuiltinCapabilityMap;
}

function ensureLinkedIr(programIr, declaredEffects = null) {
  if (!programIr || typeof programIr !== 'object' || programIr.kind !== 'Program') {
    return {
      ok: false,
      programIr: null,
      errors: [{ code: 'INVALID_PROGRAM_IR', message: 'Expected a valid compiled ProgramIR.' }],
    };
  }
  const hasImports = Array.isArray(programIr.imports) && programIr.imports.length > 0;
  if (!hasImports || programIr.linked === true) {
    return { ok: true, programIr, errors: [] };
  }
  return linkCapabilities(programIr, getBuiltinCapabilityIrMap(), { declaredEffects });
}

export const PRESETS = Object.freeze({
  ledger: Object.freeze({
    id: 'ledger',
    title: 'Fault-Tolerant Ledger',
    subtitle: 'Atomic double-entry transfers, conservation invariants, and re-entrant webhook settlement.',
    source: SOURCE_LEDGER,
    decisions: DEFAULT_TRANSFER_DECISIONS,
    brokenLoopholePatch: Object.freeze({
      description: 'Remove sender-debit, recipient-credit, conservation, and receipt postconditions in SubmitTransfer (exposes no-op-transfer & mint-out-of-thin-air loopholes).',
      mutateSource(src) {
        return String(src || '')
          .replace(
            /^[ \t]*old\(sender\.available\)\s*-\s*input\.amount\s*==\s*sender\.available\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] sender debit postcondition removed\n',
          )
          .replace(
            /^[ \t]*old\(reviewedRecipient\.available\)\s*\+\s*input\.amount\s*==\s*reviewedRecipient\.available\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] recipient credit postcondition removed\n',
          )
          .replace(
            /^[ \t]*sum\(Account,\s*a\s*=>\s*a\.available\s*\+\s*a\.reserved\)\s*==\s*old\(sum\(Account,\s*a\s*=>\s*a\.available\s*\+\s*a\.reserved\)\)\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] conservation postcondition removed\n',
          )
          .replace(
            /^[ \t]*count\(Transfer,\s*t\s*=>\s*t\.key\s*==\s*input\.key\s*and\s*t\.status\s*==\s*"completed"\)\s*==\s*1\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] transfer count postcondition removed\n',
          )
          .replace(
            /^[ \t]*any\(ProviderReceipt,\s*r\s*=>\s*r\.key\s*==\s*input\.key\s*and\s*r\.providerStatus\s*==\s*"confirmed"\)\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] receipt postcondition removed\n',
          );
      },
    }),
  }),
  codec: Object.freeze({
    id: 'codec',
    title: 'Lossless ISX1 Codec',
    subtitle: 'LZSS + raw framing with IEEE 802.3 CRC-32 integrity and output-budget decompression-bomb guard.',
    source: SOURCE_CODEC,
    decisions: DEFAULT_CODEC_DECISIONS,
    brokenLoopholePatch: Object.freeze({
      description: 'Remove round-trip dataBase64 and CRC-32 equality postconditions (permits silent data corruption).',
      mutateSource(src) {
        return String(src || '')
          .replace(
            /^[ \t]*result\.dataBase64\s*==\s*old\(original\.dataBase64\)\s*\r?\n?/m,
            '        // [INJECTED LOOPHOLE] lossless round-trip equality removed\n',
          )
          .replace(
            /^[ \t]*result\.crc32\s*==\s*envelope\.crc32\s*\r?\n?/m,
            '        // [INJECTED LOOPHOLE] CRC-32 postcondition removed\n',
          );
      },
    }),
  }),
  vm: Object.freeze({
    id: 'vm',
    title: '64-Bit IVM1 Bytecode VM',
    subtitle: 'Bounded-fuel, bounded-callstack 64-bit bytecode interpreter with 64 KiB linear memory and trap policies.',
    source: SOURCE_VM,
    decisions: DEFAULT_VM_DECISIONS,
    brokenLoopholePatch: Object.freeze({
      description: 'Remove fuel-progress, fuel-ceiling, and exitValue fidelity postconditions (permits halt-zero-vm & unbounded-fuel loopholes).',
      mutateSource(src) {
        return String(src || '')
          .replace(
            /^[ \t]*result\.fuelUsed\s*>=\s*1\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] fuelUsed >= 1 progress guard removed\n',
          )
          .replace(
            /^[ \t]*result\.fuelUsed\s*<=\s*input\.maxFuel\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] fuel ceiling removed\n',
          )
          .replace(
            /^[ \t]*all\(VmExecution,\s*e\s*=>\s*e\.fuelUsed\s*<=\s*input\.maxFuel[^\n]*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] VmExecution fuel bound removed\n',
          )
          .replace(
            /^[ \t]*all\(VmExecution,\s*e\s*=>\s*e\.fuelUsed\s*<=\s*e\.maxFuel[^\n]*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] VmExecution domain fuel bound removed\n',
          )
          .replace(
            /^[ \t]*result\.exitValue\s*==\s*old\(expected\.exitValue\)\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] exitValue fidelity removed\n',
          );
      },
    }),
  }),
  kv: Object.freeze({
    id: 'kv',
    title: 'Crash-Safe IslxKV',
    subtitle: 'Durable CAS + TTL key-value store with monotonic version watermarks preventing ABA reuse.',
    source: SOURCE_KV,
    decisions: DEFAULT_KV_DECISIONS,
    brokenLoopholePatch: Object.freeze({
      description: 'Remove monotonic VersionWatermark and strict TTL expiration postconditions (permits ABA version reset & stale-TTL leaks).',
      mutateSource(src) {
        return String(src || '')
          .replace(
            /^[ \t]*result\.maxVersion\s*>=\s*old\(watermark\.maxVersion\)\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] delete watermark check removed\n',
          )
          .replace(
            /^[ \t]*all\(VersionWatermark,\s*w\s*=>\s*w\.maxVersion\s*>=\s*old\(w\.maxVersion\)\)\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] monotonic watermark check removed\n',
          )
          .replace(
            /^[ \t]*all\(KvEntry,\s*e\s*=>\s*\(e\.exists\s+and\s+e\.expiresAtMs\s*!=\s*null\)\s+implies\s+e\.expiresAtMs\s*>\s*input\.nowMs\)\s*\r?\n?/gm,
            '        // [INJECTED LOOPHOLE] strict TTL check removed\n',
          );
      },
    }),
  }),
  wasmKernels: Object.freeze({
    id: 'wasmKernels',
    title: 'WebAssembly Kernels',
    subtitle: 'Direct-to-.wasm W3C binary compiler for Fibonacci, Factorial, CRC-32, Sieve, and Quicksort.',
    source: SOURCE_WASM_KERNELS,
    decisions: Object.freeze({}),
    brokenLoopholePatch: Object.freeze({
      description: 'Strip all postconditions and WasmKernelSafety invariants (creates vacuous contract accepted by no-op).',
      mutateSource(src) {
        return String(src || '')
          .replace(/postconditions\s*\{[\s\S]*?\n\s*\}\s*\n\s*\}/g, '}')
          .replace(/invariants\s+WasmKernelSafety\s*\{[\s\S]*?\n\s*\}/g, '// [INJECTED LOOPHOLE] WasmKernelSafety invariants removed')
          .replace(/invariants\s*\{[^}]*\}/g, '');
      },
    }),
  }),
  auditVault: Object.freeze({
    id: 'auditVault',
    title: 'Composed AuditVault',
    subtitle: 'Multi-capability Forge composition linking islx/codec@1.0.0 and islx/merkle-seal@1.0.0.',
    source: SOURCE_AUDIT_VAULT,
    decisions: Object.freeze({}),
    brokenLoopholePatch: Object.freeze({
      description: 'Strip all postconditions and VaultIntegrity invariants (creates vacuous contract accepted by no-op).',
      mutateSource(src) {
        return String(src || '')
          .replace(/postconditions\s*\{[^}]*\{[^}]*\}\s*\}/g, '')
          .replace(/invariants\s+VaultIntegrity\s*\{[\s\S]*?\n\s*\}/g, '// [INJECTED LOOPHOLE] VaultIntegrity invariants removed')
          .replace(/invariants\s*\{[^}]*\}/g, '');
      },
    }),
  }),
});

export function compileInBrowser(islxSource, decisions = {}, options = {}) {
  const t0 = performance.now();
  const hasCapabilityImports = /\buse\s+capability\b/.test(String(islxSource || ''));
  const capabilityIrMap = options.capabilityIrMap || (hasCapabilityImports ? getBuiltinCapabilityIrMap() : null);
  const compiled = compileIslxSpec(islxSource, {
    ...options,
    decisions: decisions || {},
    ...(capabilityIrMap ? { capabilityIrMap } : {}),
  });
  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    ok: compiled.ok,
    errors: compiled.errors,
    ast: compiled.ast,
    hazards: compiled.hazards,
    unresolvedHazards: compiled.unresolvedHazards,
    allDecisionsResolved: compiled.allDecisionsResolved,
    executableIr: compiled.executableIr,
    executableIrHash: compiled.executableIrHash,
    canonicalGraph: compiled.canonicalGraph,
    graphHash: compiled.graphHash,
    elapsedMs,
  };
}

export function challengeInBrowser(canonicalGraph, options = {}) {
  const t0 = performance.now();
  const report = runChallenger(canonicalGraph, options);
  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
  return {
    ...report,
    passed: report.passed,
    loopholesFound: report.loopholesFound,
    witnessResults: report.witnessResults,
    mutationKillRate: report.mutationKillRate,
    fuzzAudit: report.fuzzAudit,
    elapsedMs,
  };
}

export function renderLensInBrowser(canonicalGraph, evidenceReport = null, diffReport = null) {
  const markdown = renderLensMarkdown(canonicalGraph, evidenceReport, diffReport);
  const html = renderLensHtml(canonicalGraph, evidenceReport, diffReport);
  return { markdown, html };
}

export function diffInBrowser(beforeGraph, afterGraph, opts = {}) {
  return computeBehavioralDiff(beforeGraph, afterGraph, opts);
}

export function emitTargetsInBrowser(programIr, options = {}) {
  const resolved = ensureLinkedIr(programIr, options.declaredEffects ?? null);
  if (!resolved.ok) {
    return {
      ok: false,
      rustSource: null,
      tsSource: null,
      pySource: null,
      errors: resolved.errors.map((e) => (typeof e === 'string' ? e : e.message || JSON.stringify(e))),
    };
  }
  const linkedIr = resolved.programIr;
  const errors = [];
  let rustSource = null;
  let tsSource = null;
  let pySource = null;

  try {
    const r = emitRustSource(linkedIr, options);
    if (r.ok) rustSource = r.rustSource;
    else errors.push(...(r.errors || ['Rust emission failed']));
  } catch (err) {
    errors.push(String(err?.message || err));
  }

  try {
    const t = emitTypeScriptSource(linkedIr, options);
    if (t.ok) tsSource = t.tsSource;
    else errors.push(...(t.errors || ['TypeScript emission failed']));
  } catch (err) {
    errors.push(String(err?.message || err));
  }

  try {
    const p = emitPythonSource(linkedIr, options);
    if (p.ok) pySource = p.pySource;
    else errors.push(...(p.errors || ['Python emission failed']));
  } catch (err) {
    errors.push(String(err?.message || err));
  }

  return {
    ok: errors.length === 0 && rustSource !== null && tsSource !== null && pySource !== null,
    rustSource,
    tsSource,
    pySource,
    errors,
  };
}

export async function runKernelInBrowser(programIr, method, params = {}, effectHandler = null) {
  const resolved = ensureLinkedIr(programIr);
  if (!resolved.ok) {
    return {
      ok: false,
      error: resolved.errors[0]?.code || 'INVALID_PROGRAM_IR',
      message: resolved.errors[0]?.message || 'ProgramIR is missing or invalid',
    };
  }
  const inst = createKernelInstance(resolved.programIr);
  if (Array.isArray(params)) {
    return await inst.callArgs(method, params, effectHandler);
  }
  return await inst.call(method, params, effectHandler);
}

export function createKernelSessionInBrowser(programIr, options = {}) {
  const resolved = ensureLinkedIr(programIr);
  if (!resolved.ok) {
    throw new Error(resolved.errors[0]?.message || 'ProgramIR is missing or invalid');
  }
  return createKernelInstance(resolved.programIr, options);
}

export async function compileAndRunWasmInBrowser(programIr, fnName, bigIntArgs = []) {
  const t0 = performance.now();
  const resolved = ensureLinkedIr(programIr);
  if (!resolved.ok) {
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmByteLength: 0,
      wasmHexPreview: '',
      result: null,
      errors: resolved.errors,
      elapsedMs,
    };
  }

  const compiled = await compileIrToWasm(resolved.programIr);
  if (!compiled.ok || !compiled.valid || !compiled.wasmBytes || !compiled.exports) {
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmByteLength: compiled.wasmBytes ? compiled.wasmBytes.length : 0,
      wasmHexPreview: compiled.wasmBytes
        ? Array.from(compiled.wasmBytes.slice(0, 32))
            .map((b) => b.toString(16).padStart(2, '0'))
            .join(' ')
        : '',
      result: null,
      errors: compiled.errors || [{ code: 'WASM_COMPILE_FAILED', message: 'Failed to compile Wasm module' }],
      elapsedMs,
    };
  }

  const fn = compiled.exports[fnName];
  if (typeof fn !== 'function') {
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmByteLength: compiled.wasmBytes.length,
      wasmHexPreview: Array.from(compiled.wasmBytes.slice(0, 32))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' '),
      result: null,
      errors: [{ code: 'WASM_EXPORT_NOT_FOUND', message: `Exported Wasm function '${fnName}' not found` }],
      elapsedMs,
    };
  }

  try {
    const args = (Array.isArray(bigIntArgs) ? bigIntArgs : [bigIntArgs]).map((a) =>
      typeof a === 'bigint' ? a : BigInt(a),
    );
    const out = fn(...args);
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: true,
      wasmByteLength: compiled.wasmBytes.length,
      wasmHexPreview: Array.from(compiled.wasmBytes.slice(0, 32))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' '),
      result: String(out),
      elapsedMs,
    };
  } catch (err) {
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      wasmByteLength: compiled.wasmBytes.length,
      wasmHexPreview: Array.from(compiled.wasmBytes.slice(0, 32))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' '),
      result: null,
      errors: [{ code: 'WASM_TRAP', message: String(err?.message || err) }],
      elapsedMs,
    };
  }
}


async function runBrowserAbsorbSmokeTest(archetype, programIr) {
  if (!programIr) {
    return { passed: false, archetype, checks: [], error: 'Missing executable ProgramIR' };
  }
  const inst = createKernelInstance(programIr);

  if (archetype === 'kv') {
    let lastSnapshot = null;
    const fx = async (eff, args) => {
      if (eff === 'writeJournal') {
        lastSnapshot = args;
        return { ok: true };
      }
      if (eff === 'readJournal') return lastSnapshot || {};
      return { ok: true };
    };
    await inst.reset({}, fx);
    const p1 = await inst.call('put', { key: 'sess:1', value: 'v1', nowMs: 1000, ttlMs: 100 }, fx);
    const gLive = await inst.call('get', { key: 'sess:1', nowMs: 1099 }, fx);
    const gExp = await inst.call('get', { key: 'sess:1', nowMs: 1100 }, fx);
    const p2 = await inst.call('put', { key: 'sess:aba', value: 'a', nowMs: 2000 }, fx);
    const d1 = await inst.call('del', { key: 'sess:aba', nowMs: 2005, expectedVersion: 1 }, fx);
    const p3 = await inst.call('put', { key: 'sess:aba', value: 'b', nowMs: 2020 }, fx);
    const w1 = await inst.call('processWebhook', { deliveryId: 'wh-1', accountId: 'a1', amountMinorUnits: 500 }, fx);
    const w2 = await inst.call('processWebhook', { deliveryId: 'wh-1', accountId: 'a1', amountMinorUnits: 500 }, fx);
    const checks = [
      { name: 'strict-ttl-boundary', passed: p1.ok === true && gLive.found === true && gExp.found === false },
      { name: 'monotonic-aba-version', passed: p2.version === 1 && d1.deleted === true && p3.version === 2 },
      { name: 'idempotent-webhook', passed: w1.balance === 500 && w2.idempotent === true && w2.balance === 500 },
    ];
    return { passed: checks.every((c) => c.passed), archetype, checks };
  }

  if (archetype === 'codec') {
    const sampleB64 = bytesToBase64(utf8ToBytes('islx-browser-absorb-check'));
    const enc = await inst.call('encode', { dataBase64: sampleB64 });
    const dec = await inst.call('decode', { frameBase64: enc.frameBase64, maxOutputBytes: 1024 });
    const bombBytes = new Uint8Array(13);
    bombBytes[0] = 73; bombBytes[1] = 83; bombBytes[2] = 88; bombBytes[3] = 49; // ISX1
    bombBytes[5] = 0x40; // 1 GiB rawLength BE
    const bomb = await inst.call('decode', { frameBase64: bytesToBase64(bombBytes), maxOutputBytes: 64 });
    const ovf = await inst.call('checkedEscrowMath', {
      actor: 'alice', sender: 'alice', available: '9223372036854775807', amount: '9223372036854775807', feeBps: '100',
    });
    const unauth = await inst.call('checkedEscrowMath', {
      actor: 'eve', sender: 'alice', available: '1000', amount: '100', feeBps: '25',
    });
    const checks = [
      { name: 'lossless-isx1-roundtrip', passed: enc.ok === true && dec.ok === true && dec.dataBase64 === sampleB64 },
      { name: 'reject-decompression-bomb', passed: bomb.ok === false && bomb.code === 'output-budget-exceeded' },
      { name: 'trap-overflow-and-actor', passed: ovf.code === 'integer-overflow' && unauth.code === 'unauthorized-actor' },
    ];
    return { passed: checks.every((c) => c.passed), archetype, checks };
  }

  // ledger default
  let submits = 0;
  let lookups = 0;
  const fx = async (eff, args) => {
    if (eff === 'submit') {
      submits += 1;
      return args.key === 'tx-timeout' ? { status: 'timeout' } : { status: 'confirmed', providerTxId: 'p_' + args.key };
    }
    if (eff === 'lookup') {
      lookups += 1;
      return { status: 'confirmed', providerTxId: 'rec_' + args.key };
    }
    return { ok: true };
  };
  await inst.reset({ initialBalances: { alice: 1000, bob: 200 } });
  const unauth = await inst.call('transfer', {
    key: 'tx-u', actor: 'mallory', sender: 'alice', reviewedRecipient: 'bob', requestedRecipient: 'bob', amount: 100,
  }, fx);
  const flt = await inst.call('transfer', {
    key: 'tx-f', actor: 'alice', sender: 'alice', reviewedRecipient: 'bob', requestedRecipient: 'bob', amount: 10.5,
  }, fx);
  const okTx = await inst.call('transfer', {
    key: 'tx-timeout', actor: 'alice', sender: 'alice', reviewedRecipient: 'bob', requestedRecipient: 'bob', amount: 300,
  }, fx);
  const dupHook = await inst.call('onWebhook', {
    deliveryId: 'd1', key: 'tx-timeout', providerStatus: 'confirmed', amount: 300, recipient: 'bob',
  }, fx);
  const checks = [
    { name: 'reject-unauthorized-actor', passed: unauth.ok === false && unauth.code === 'unauthorized-actor' },
    { name: 'reject-float-currency', passed: flt.ok === false && flt.code === 'invalid-integer-minor-units' },
    { name: 'reconcile-timeout-lookup', passed: okTx.ok === true && submits === 1 && lookups === 1 },
    { name: 'idempotent-webhook', passed: dupHook.ok === true && dupHook.idempotent === true },
  ];
  return { passed: checks.every((c) => c.passed), archetype, checks };
}

export async function absorbCodeInBrowser(
  sourceCode,
  { language = null, filename = null, decisions = null, lockRecommended = false } = {},
) {
  const t0 = performance.now();
  const text = String(sourceCode || '');
  const resolvedLanguage = language
    ? String(language).toLowerCase()
    : detectLanguage(filename || '', text);
  const extMap = { typescript: 'ts', javascript: 'js', python: 'py', rust: 'rs' };
  const resolvedFilename = filename || `snippet.${extMap[resolvedLanguage] || 'ts'}`;

  const analysis = analyzeLegacySource(text, {
    filename: resolvedFilename,
    language: resolvedLanguage,
  });
  const migration = synthesizeIslxMigration(analysis);

  const hasExplicitDecisions =
    decisions !== null &&
    decisions !== undefined &&
    typeof decisions === 'object' &&
    Object.keys(decisions).length > 0;

  let effectiveDecisions = {};
  if (hasExplicitDecisions) {
    effectiveDecisions = { ...decisions };
  } else if (lockRecommended === true) {
    effectiveDecisions = { ...migration.recommendedDecisions };
  }

  const compiled = compileIslxSpec(migration.islxSource, {
    decisions: effectiveDecisions,
    filename: `${migration.domainName}.islx`,
  });

  if (!compiled.ok || !compiled.canonicalGraph) {
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: false,
      status: 'COMPILE_FAILED',
      language: analysis.language,
      archetype: migration.archetype,
      defects: analysis.defects,
      silentAssumptions: analysis.silentAssumptions,
      hazards: compiled.hazards || [],
      unresolvedHazards: compiled.unresolvedHazards || [],
      recommendedDecisions: migration.recommendedDecisions,
      synthesizedIslx: migration.islxSource,
      replacement: null,
      errors: compiled.errors || [],
      elapsedMs,
    };
  }

  if (!compiled.allDecisionsResolved) {
    const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;
    return {
      ok: true,
      status: 'DECISIONS_REQUIRED',
      language: analysis.language,
      archetype: migration.archetype,
      defects: analysis.defects,
      silentAssumptions: analysis.silentAssumptions,
      hazards: compiled.hazards,
      unresolvedHazards: compiled.unresolvedHazards,
      recommendedDecisions: migration.recommendedDecisions,
      synthesizedIslx: migration.islxSource,
      graphHash: compiled.graphHash,
      replacement: null,
      elapsedMs,
    };
  }

  const challengerReport = challengeInBrowser(compiled.canonicalGraph);
  const smokeTest = await runBrowserAbsorbSmokeTest(migration.archetype, compiled.executableIr);
  const targets = emitTargetsInBrowser(compiled.executableIr);

  const guardCompiled = compileExecutableIslx(migration.wasmGuardIslxSource, {
    domain: `${migration.domainName}WasmGuard`,
  });
  let wasmRes = { ok: false, valid: false, wasmBytes: null, exports: null, errors: [] };
  if (guardCompiled.ok && guardCompiled.programIr) {
    wasmRes = await compileIrToWasm(guardCompiled.programIr);
  }
  const wasmHexPreview = wasmRes.wasmBytes
    ? Array.from(wasmRes.wasmBytes.slice(0, 32))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' ')
    : '';
  const wasmExportedFunctions = wasmRes.exports
    ? Object.keys(wasmRes.exports).filter((k) => typeof wasmRes.exports[k] === 'function')
    : [];

  const verifiedOk =
    Boolean(challengerReport.passed) &&
    challengerReport.loopholesFound.length === 0 &&
    Boolean(smokeTest.passed) &&
    Boolean(targets.ok) &&
    Boolean(wasmRes.ok && wasmRes.valid);

  const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;

  return {
    ok: verifiedOk,
    status: verifiedOk ? 'VERIFIED_MIGRATION' : 'VERIFICATION_FAILED',
    language: analysis.language,
    archetype: migration.archetype,
    defects: analysis.defects,
    silentAssumptions: analysis.silentAssumptions,
    resolvedDecisions: effectiveDecisions,
    hazards: compiled.hazards,
    unresolvedHazards: compiled.unresolvedHazards,
    synthesizedIslx: migration.islxSource,
    graphHash: compiled.graphHash,
    executableIrHash: compiled.executableIrHash,
    challengerReport,
    smokeTest,
    replacement: {
      rustSource: targets.rustSource,
      tsSource: targets.tsSource,
      pySource: targets.pySource,
      wasmByteLength: wasmRes.wasmBytes ? wasmRes.wasmBytes.length : 0,
      wasmValid: Boolean(wasmRes.valid),
      wasmHexPreview,
      wasmBase64: wasmRes.wasmBytes ? bytesToBase64(wasmRes.wasmBytes) : '',
      wasmExportedFunctions,
    },
    elapsedMs,
  };
}

export {
  DEFECT_CATALOG,
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  SILENT_ASSUMPTION_CATEGORIES,
  analyzeLegacySource,
  detectLanguage,
  synthesizeIslxMigration,
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_KV_DECISIONS,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_VM_DECISIONS,
  HAZARD_RULES,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  sha256Hex,
  utf8ToBytes,
};
