// Zero-Dependency ISLX Model Context Protocol (MCP) JSON-RPC 2.0 Stdio Server.
// Supports both standard MCP newline-delimited JSON-RPC 2.0 AND Content-Length LSP-style framing,
// replying in the matching framing per message. Never writes logs to stdout (stderr only).

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { MCP_TOOL_DEFINITIONS, REPO_ROOT, callMcpTool, hasMcpTool } from './tools.mjs';

export const MCP_WIRE_CONTRACT_VERSION = 'islx.mcp.wire/v1';
export const VERIFICATION_RECEIPT_SCHEMA = 'islx.verification-receipt/v1';
export const CAPABILITY_MANIFEST_SCHEMA = 'islxpkg/v1';
export const SUPPORTED_RECEIPT_SCHEMAS = Object.freeze([VERIFICATION_RECEIPT_SCHEMA]);

export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(['2025-03-26', '2024-11-05']);
export const DEFAULT_PROTOCOL_VERSION = '2025-03-26';
export const SERVER_INFO = Object.freeze({
  name: 'islx-mcp',
  version: '3.0.4',
  wireContract: MCP_WIRE_CONTRACT_VERSION,
  receiptSchema: VERIFICATION_RECEIPT_SCHEMA,
  capabilityManifestSchema: CAPABILITY_MANIFEST_SCHEMA,
  defaultPermissionPosture: 'read-only-untrusted-tool-io',
});
export const SERVER_CAPABILITIES = Object.freeze({
  tools: {},
  resources: {},
});

const RESOURCE_SPECS = Object.freeze([
  {
    uri: 'islx://spec/1.0',
    name: 'ISLX 1.0 Language & Verification Specification',
    description: 'Normative specification of ISLX two-plane semantics, type rules, IR, and verification architecture.',
    mimeType: 'text/markdown',
    resolvePath: () => join(REPO_ROOT, 'docs', 'ISLX-1.0-SPEC.md'),
  },
  {
    uri: 'islx://evidence/latest',
    name: 'ISLX Latest Release & Empirical Evidence Dossier',
    description: 'Latest release evidence report with SHA-256 manifests, empirical study metrics, and verification gates.',
    mimeType: 'text/markdown',
    resolvePath: () => {
      const v2 = join(REPO_ROOT, 'RELEASE-EVIDENCE-2.0.md');
      return existsSync(v2) ? v2 : join(REPO_ROOT, 'RELEASE-EVIDENCE-1.0.md');
    },
  },
  {
    uri: 'islx://examples/transfer',
    name: 'IslxLedger Transfer Reference (.islx)',
    description: 'Fault-tolerant ledger & idempotent settlement specification.',
    mimeType: 'text/plain',
    resolvePath: () => join(REPO_ROOT, 'examples', 'transfer.islx'),
  },
  {
    uri: 'islx://examples/codec',
    name: 'IslxCodec Lossless ISX1 Reference (.islx)',
    description: 'Executable LZSS/raw framing codec with CRC-32 and bomb budget enforcement.',
    mimeType: 'text/plain',
    resolvePath: () => join(REPO_ROOT, 'examples', 'codec.islx'),
  },
  {
    uri: 'islx://examples/vm',
    name: 'IslxVM 64-Bit IVM1 Reference (.islx)',
    description: 'Deterministic 64-bit register/stack bytecode VM specification & implementation.',
    mimeType: 'text/plain',
    resolvePath: () => join(REPO_ROOT, 'examples', 'vm.islx'),
  },
  {
    uri: 'islx://examples/kv',
    name: 'IslxKV Crash-Safe CAS/TTL Reference (.islx)',
    description: 'Durable CAS + monotonic delete-tombstone + TTL key-value engine.',
    mimeType: 'text/plain',
    resolvePath: () => {
      const kvRef = join(REPO_ROOT, 'examples', 'kv-reference.islx');
      return existsSync(kvRef) ? kvRef : join(REPO_ROOT, 'examples', 'kv.islx');
    },
  },
  {
    uri: 'islx://examples/audit-vault',
    name: 'IslxAuditVault Composed Forge Reference (.islx)',
    description: 'Tamper-evident audit vault composing verified islx/codec and islx/merkle-seal Forge capabilities.',
    mimeType: 'text/plain',
    resolvePath: () => join(REPO_ROOT, 'examples', 'audit-vault.islx'),
  },
]);

export const MCP_RESOURCES = Object.freeze(
  RESOURCE_SPECS.map(({ uri, name, description, mimeType }) => ({
    uri,
    name,
    description,
    mimeType,
  })),
);

const RESOURCE_BY_URI = new Map(RESOURCE_SPECS.map((spec) => [spec.uri, spec]));

export function readMcpResource(uri) {
  const spec = RESOURCE_BY_URI.get(uri);
  if (!spec) {
    return null;
  }
  const filePath = spec.resolvePath();
  if (!existsSync(filePath)) {
    throw new Error(`Resource file missing on disk for ${uri}: ${filePath}`);
  }
  return {
    uri: spec.uri,
    mimeType: spec.mimeType,
    text: readFileSync(filePath, 'utf8'),
  };
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id, error: err };
}

const FORBIDDEN_UNTRUSTED_EFFECT_KEYS = new Set([
  'allowDirectWrite',
  'allowSpend',
  'allowNetwork',
  'allowSecretAccess',
  'bypassAuthority',
  'ownerApproved',
]);

function canonicalReceiptJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalReceiptJson).join(',')}]`;
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalReceiptJson(value[k])}`).join(',')}}`;
}

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * Wraps an MCP verification tool output in a versioned, hash-bound receipt envelope
 * (`islx.verification-receipt/v1`) suitable for offline replay verification.
 */
export function createMcpVerificationReceipt({
  toolName,
  inputsSummary = {},
  outputPayload = {},
  verdict = 'NO_SHIP',
  assuranceScope = 'mcp-read-only-verification',
  schema = VERIFICATION_RECEIPT_SCHEMA,
} = {}) {
  const body = {
    schema,
    wireContract: MCP_WIRE_CONTRACT_VERSION,
    serverVersion: SERVER_INFO.version,
    toolName: String(toolName || 'unknown'),
    assuranceScope,
    authorityGranted: false,
    verdict,
    inputsSha256: sha256Hex(canonicalReceiptJson(inputsSummary)),
    outputSha256: sha256Hex(canonicalReceiptJson(outputPayload)),
  };
  const receiptSha256 = sha256Hex(canonicalReceiptJson(body));
  return Object.freeze({ ...body, receiptSha256 });
}

export function verifyMcpVerificationReceipt(receipt, { expectedOutputPayload } = {}) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    return { ok: false, code: 'MALFORMED_RECEIPT', reason: 'Receipt must be a JSON object.' };
  }
  if (!SUPPORTED_RECEIPT_SCHEMAS.includes(receipt.schema)) {
    return {
      ok: false,
      code: 'UNSUPPORTED_RECEIPT_SCHEMA',
      reason: `Unsupported receipt schema "${String(receipt.schema)}". Supported: ${SUPPORTED_RECEIPT_SCHEMAS.join(', ')}`,
    };
  }
  if (receipt.authorityGranted !== false) {
    return {
      ok: false,
      code: 'INVALID_MCP_AUTHORITY_CLAIM',
      reason: 'MCP verification receipts cannot self-grant host execution authority.',
    };
  }
  const { receiptSha256, ...body } = receipt;
  const expectedDigest = sha256Hex(canonicalReceiptJson(body));
  if (receiptSha256 !== expectedDigest) {
    return { ok: false, code: 'RECEIPT_HASH_MISMATCH', reason: 'Receipt digest does not match body.' };
  }
  if (expectedOutputPayload !== undefined) {
    const outDigest = sha256Hex(canonicalReceiptJson(expectedOutputPayload));
    if (outDigest !== receipt.outputSha256) {
      return { ok: false, code: 'OUTPUT_HASH_MISMATCH', reason: 'Output payload does not match receipt outputSha256.' };
    }
  }
  return { ok: true, code: 'VERIFIED', reason: null, receiptSha256 };
}

function validateUntrustedToolArguments(rawArgs) {
  if (rawArgs === undefined || rawArgs === null) return { ok: true, args: {} };
  if (typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    return { ok: false, code: -32602, message: 'Invalid params: tool "arguments" must be a JSON object' };
  }

  function scanObject(obj, depth = 0) {
    if (depth > 16) {
      return { ok: false, code: -32602, message: 'Invalid params: tool arguments exceed maximum nesting depth (16)' };
    }
    for (const key of Object.getOwnPropertyNames(obj)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return { ok: false, code: -32602, message: `Invalid params: forbidden prototype key "${key}" in tool arguments` };
      }
      if (FORBIDDEN_UNTRUSTED_EFFECT_KEYS.has(key) && Boolean(obj[key])) {
        return {
          ok: false,
          code: -32003,
          message: `PERMISSION_REFUSED: MCP tool call attempted unapproved privileged parameter "${key}". MCP tools are untrusted and read-only by default; host authorization is required.`,
        };
      }
      const val = obj[key];
      if (typeof val === 'string') {
        if (val.includes('\0')) {
          return { ok: false, code: -32602, message: `Invalid params: null byte prohibited in "${key}"` };
        }
        if (val.length > 2 * 1024 * 1024) {
          return { ok: false, code: -32602, message: `Invalid params: string parameter "${key}" exceeds 2 MiB limit` };
        }
      } else if (val && typeof val === 'object' && !Array.isArray(val)) {
        const sub = scanObject(val, depth + 1);
        if (!sub.ok) return sub;
      }
    }
    return { ok: true };
  }

  const check = scanObject(rawArgs, 0);
  return check.ok ? { ok: true, args: rawArgs } : check;
}

/**
 * Handles a single parsed JSON-RPC 2.0 MCP request or notification.
 * Returns `null` when the incoming message is a notification (no `id`) so no response is emitted.
 */
export async function handleMcpRequest(request, { callTimeoutMs = 0, toolExecutor = callMcpTool } = {}) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    return jsonRpcError(null, -32600, 'Invalid Request: expected JSON-RPC object');
  }

  const hasId = Object.prototype.hasOwnProperty.call(request, 'id') && request.id !== undefined;
  const id = hasId ? request.id : null;

  if (request.jsonrpc !== '2.0' || typeof request.method !== 'string') {
    return hasId ? jsonRpcError(id, -32600, 'Invalid Request: missing jsonrpc "2.0" or method') : null;
  }

  const method = request.method;
  const params = request.params && typeof request.params === 'object' ? request.params : {};

  if (method === 'initialize') {
    const requestedVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : null;
    const protocolVersion =
      requestedVersion && SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
        ? requestedVersion
        : DEFAULT_PROTOCOL_VERSION;
    const result = {
      protocolVersion,
      capabilities: SERVER_CAPABILITIES,
      serverInfo: SERVER_INFO,
    };
    return hasId ? jsonRpcResult(id, result) : null;
  }

  if (
    method === 'notifications/initialized' ||
    method === 'initialized' ||
    method === 'notifications/cancelled'
  ) {
    return hasId ? jsonRpcResult(id, {}) : null;
  }

  if (method === 'ping') {
    return hasId ? jsonRpcResult(id, {}) : null;
  }

  if (method === 'tools/list') {
    return hasId ? jsonRpcResult(id, { tools: MCP_TOOL_DEFINITIONS }) : null;
  }

  if (method === 'tools/call') {
    const toolName = params.name;
    if (typeof toolName !== 'string' || !hasMcpTool(toolName)) {
      return hasId
        ? jsonRpcError(id, -32602, `Unknown tool: ${String(toolName)}`)
        : null;
    }
    const validated = validateUntrustedToolArguments(params.arguments);
    if (!validated.ok) {
      return hasId ? jsonRpcError(id, validated.code, validated.message) : null;
    }
    const execPromise = Promise.resolve().then(() => toolExecutor(toolName, validated.args));
    if (Number.isFinite(callTimeoutMs) && callTimeoutMs > 0) {
      let timer = null;
      try {
        const result = await Promise.race([
          execPromise,
          new Promise((_, reject) => {
            timer = setTimeout(
              () => reject(Object.assign(new Error(`MCP tool "${toolName}" timed out after ${callTimeoutMs}ms`), { isTimeout: true })),
              callTimeoutMs,
            );
          }),
        ]);
        return hasId ? jsonRpcResult(id, result) : null;
      } catch (err) {
        if (err && err.isTimeout) {
          return hasId ? jsonRpcError(id, -32001, err.message) : null;
        }
        throw err;
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    const result = await execPromise;
    return hasId ? jsonRpcResult(id, result) : null;
  }

  if (method === 'resources/list') {
    return hasId ? jsonRpcResult(id, { resources: MCP_RESOURCES }) : null;
  }

  if (method === 'resources/read') {
    const uri = params.uri;
    if (typeof uri !== 'string' || uri.length === 0) {
      return hasId ? jsonRpcError(id, -32602, 'Invalid params: "uri" string is required') : null;
    }
    try {
      const contents = readMcpResource(uri);
      if (!contents) {
        return hasId ? jsonRpcError(id, -32002, `Resource not found: ${uri}`) : null;
      }
      return hasId ? jsonRpcResult(id, { contents: [contents] }) : null;
    } catch (err) {
      return hasId
        ? jsonRpcError(id, -32603, err instanceof Error ? err.message : String(err))
        : null;
    }
  }

  if (!hasId || method.startsWith('notifications/')) {
    return null;
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

export function createIslxMcpServer() {
  return {
    serverInfo: SERVER_INFO,
    capabilities: SERVER_CAPABILITIES,
    supportedProtocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
    tools: MCP_TOOL_DEFINITIONS,
    resources: MCP_RESOURCES,
    handleRequest: handleMcpRequest,
    startStdio: startStdioMcpServer,
  };
}

function encodeResponse(payload, framing) {
  const json = JSON.stringify(payload);
  if (framing === 'lsp') {
    const byteLength = Buffer.byteLength(json, 'utf8');
    return `Content-Length: ${byteLength}\r\n\r\n${json}`;
  }
  return `${json}\n`;
}

function skipLeadingWhitespace(buf) {
  let offset = 0;
  while (offset < buf.length && (buf[offset] === 0x0d || buf[offset] === 0x0a || buf[offset] === 0x20 || buf[offset] === 0x09)) {
    offset += 1;
  }
  return offset > 0 ? buf.subarray(offset) : buf;
}

/**
 * Extracts complete framed JSON-RPC messages from a Buffer.
 * Supports both Content-Length LSP headers (`Content-Length: N\r\n\r\n` or `\n\n`)
 * and standard MCP newline-delimited JSON (`\n`).
 */
export function drainFramedMessages(buffer, { flushRemainder = false } = {}) {
  const frames = [];
  let buf = buffer;

  while (buf.length > 0) {
    buf = skipLeadingWhitespace(buf);
    if (buf.length === 0) break;

    const headPreview = buf.subarray(0, Math.min(buf.length, 32)).toString('ascii');
    if (/^content-length\s*:/i.test(headPreview)) {
      const crlfIdx = buf.indexOf('\r\n\r\n');
      const lfIdx = buf.indexOf('\n\n');
      let headerEnd = -1;
      let sepLen = 0;
      if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
        headerEnd = crlfIdx;
        sepLen = 4;
      } else if (lfIdx !== -1) {
        headerEnd = lfIdx;
        sepLen = 2;
      }
      if (headerEnd === -1) {
        break;
      }

      const headerStr = buf.subarray(0, headerEnd).toString('ascii');
      const match = /content-length\s*:\s*(\d+)/i.exec(headerStr);
      if (!match) {
        throw new Error(`Malformed Content-Length header: ${headerStr}`);
      }
      const contentLength = Number.parseInt(match[1], 10);
      const bodyStart = headerEnd + sepLen;
      const bodyEnd = bodyStart + contentLength;
      if (buf.length < bodyEnd) {
        break;
      }

      const rawText = buf.subarray(bodyStart, bodyEnd).toString('utf8');
      frames.push({ framing: 'lsp', rawText });
      buf = buf.subarray(bodyEnd);
      continue;
    }

    const nlIdx = buf.indexOf(0x0a);
    if (nlIdx !== -1) {
      const rawLine = buf.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '').trim();
      buf = buf.subarray(nlIdx + 1);
      if (rawLine.length > 0) {
        frames.push({ framing: 'ndjson', rawText: rawLine });
      }
      continue;
    }

    if (flushRemainder) {
      const rem = buf.toString('utf8').trim();
      buf = Buffer.alloc(0);
      if (rem.length > 0) {
        frames.push({ framing: 'ndjson', rawText: rem });
      }
    }
    break;
  }

  return { frames, remaining: buf };
}

/**
 * Starts the ISLX MCP server on stdio (`stdin`/`stdout`), keeping `stdout` strictly for
 * JSON-RPC 2.0 responses and routing any diagnostics/logs to `stderr`.
 */
export function startStdioMcpServer({
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  redirectConsoleLog = true,
  callTimeoutMs = 30_000,
  maxFrameBytes = 4 * 1024 * 1024,
  toolExecutor = callMcpTool,
} = {}) {
  const originalConsoleLog = console.log;
  if (redirectConsoleLog) {
    console.log = (...args) => {
      stderr.write(`${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}\n`);
    };
  }

  let buffer = Buffer.alloc(0);
  let lastFraming = 'ndjson';
  const inFlight = new Set();
  const cancelledIds = new Set();
  let ended = false;
  let closed = false;
  let resolveDone;
  const donePromise = new Promise((res) => {
    resolveDone = res;
  });

  function safeWrite(chunk) {
    if (closed || ended && stdout.writableEnded) return;
    try {
      stdout.write(chunk);
    } catch (err) {
      stderr.write(`[islx-mcp] stdout write error: ${err instanceof Error ? err.message : String(err)}\n`);
    }
  }

  function maybeClose() {
    if (!closed && ended && inFlight.size === 0) {
      closed = true;
      if (redirectConsoleLog) {
        console.log = originalConsoleLog;
      }
      resolveDone();
    }
  }

  function dispatchFrame({ framing, rawText }) {
    lastFraming = framing;
    if (Buffer.byteLength(rawText, 'utf8') > maxFrameBytes) {
      safeWrite(
        encodeResponse(
          jsonRpcError(null, -32600, `Invalid Request: frame exceeds maximum size (${maxFrameBytes} bytes)`),
          framing,
        ),
      );
      return;
    }
    const task = (async () => {
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch (err) {
        const errResp = jsonRpcError(
          null,
          -32700,
          `Parse error: ${err instanceof Error ? err.message : String(err)}`,
        );
        safeWrite(encodeResponse(errResp, framing));
        return;
      }

      if (
        parsed &&
        typeof parsed === 'object' &&
        parsed.method === 'notifications/cancelled' &&
        parsed.params &&
        parsed.params.requestId !== undefined
      ) {
        cancelledIds.add(parsed.params.requestId);
        return;
      }

      const reqId =
        parsed && typeof parsed === 'object' && Object.prototype.hasOwnProperty.call(parsed, 'id')
          ? parsed.id
          : undefined;

      try {
        const response = await handleMcpRequest(parsed, { callTimeoutMs, toolExecutor });
        if (reqId !== undefined && cancelledIds.has(reqId)) {
          cancelledIds.delete(reqId);
          return;
        }
        if (response !== null && response !== undefined) {
          safeWrite(encodeResponse(response, framing));
        }
      } catch (err) {
        stderr.write(`[islx-mcp] internal error: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
        if (reqId !== null && reqId !== undefined && !cancelledIds.has(reqId)) {
          safeWrite(
            encodeResponse(
              jsonRpcError(reqId, -32603, err instanceof Error ? err.message : String(err)),
              framing,
            ),
          );
        }
      }
    })();

    inFlight.add(task);
    task.finally(() => {
      inFlight.delete(task);
      maybeClose();
    });
  }

  function processBuffer(flushRemainder = false) {
    try {
      const { frames, remaining } = drainFramedMessages(buffer, { flushRemainder });
      buffer = remaining;
      for (const frame of frames) {
        dispatchFrame(frame);
      }
    } catch (err) {
      stderr.write(`[islx-mcp] framing error: ${err instanceof Error ? err.message : String(err)}\n`);
      buffer = Buffer.alloc(0);
      stdout.write(
        encodeResponse(
          jsonRpcError(null, -32700, err instanceof Error ? err.message : String(err)),
          lastFraming,
        ),
      );
    }
  }

  const onData = (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    buffer = Buffer.concat([buffer, bufChunk]);
    processBuffer(false);
  };

  const onEnd = () => {
    processBuffer(true);
    ended = true;
    maybeClose();
  };

  const onError = (err) => {
    stderr.write(`[islx-mcp] stdin error: ${err instanceof Error ? err.message : String(err)}\n`);
    ended = true;
    maybeClose();
  };

  stdin.on('data', onData);
  stdin.on('end', onEnd);
  stdin.on('error', onError);
  if (typeof stdin.resume === 'function') {
    stdin.resume();
  }

  return {
    done: donePromise,
    stop() {
      stdin.off('data', onData);
      stdin.off('end', onEnd);
      stdin.off('error', onError);
      ended = true;
      maybeClose();
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  startStdioMcpServer();
}
