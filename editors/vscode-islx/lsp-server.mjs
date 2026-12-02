// Zero-Dependency `.islx` Language Server Protocol (JSON-RPC 2.0 over Stdio + Programmatic API).
// Supports `initialize`, `initialized`, `shutdown`, `exit`,
// `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/didClose`,
// `textDocument/hover`, and `textDocument/codeAction`.

import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  compileDecisions,
  compileIslxSpec,
  extractImplementationBlock,
  runChallenger,
} from '../../packages/core/index.mjs';
import {
  compileExecutableIslx,
  typecheckProgramIr,
} from '../../packages/kernel/index.mjs';
import { createStandardForgeRegistry } from '../../packages/forge/index.mjs';
import { emitRustSource } from '../../packages/codegen-rust/index.mjs';
import { emitPythonSource, emitTypeScriptSource } from '../../packages/codegen-targets/index.mjs';
import { emitWasmModule } from '../../packages/codegen-wasm/index.mjs';
import { emitSolidityContract } from '../../packages/codegen-evm/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const SERVER_INFO = Object.freeze({
  name: 'islx-lsp',
  version: '2.1.0',
});

export const DIAGNOSTIC_SEVERITY = Object.freeze({
  Error: 1,
  Warning: 2,
  Information: 3,
  Hint: 4,
});

let cachedForgeRegistryPromise = null;

async function getStandardRegistry() {
  if (!cachedForgeRegistryPromise) {
    cachedForgeRegistryPromise = createStandardForgeRegistry().catch((err) => {
      cachedForgeRegistryPromise = null;
      throw err;
    });
  }
  const { registry } = await cachedForgeRegistryPromise;
  return registry;
}

function uriToFilePath(uri) {
  if (typeof uri !== 'string' || !uri) return 'spec.islx';
  if (uri.startsWith('file://')) {
    try {
      return fileURLToPath(uri);
    } catch {
      return uri.replace(/^file:\/\//, '');
    }
  }
  return uri;
}

function computeLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\n') starts.push(i + 1);
  }
  return starts;
}

function offsetToPosition(lineStarts, offset, textLength) {
  const clamped = Math.max(0, Math.min(offset, textLength));
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= clamped) lo = mid + 1;
    else hi = mid - 1;
  }
  const line = Math.max(0, hi);
  return { line, character: clamped - lineStarts[line] };
}

function positionToOffset(lineStarts, pos, text) {
  const line = Math.max(0, Math.min(pos.line ?? 0, lineStarts.length - 1));
  const lineStart = lineStarts[line];
  const nextLineStart = line + 1 < lineStarts.length ? lineStarts[line + 1] : text.length;
  const maxChar = Math.max(0, nextLineStart - lineStart);
  const character = Math.max(0, Math.min(pos.character ?? 0, maxChar));
  return lineStart + character;
}

function makeLineRange(lines, zeroBasedLine, startChar = 0, endChar = null) {
  const safeLine = Math.max(0, Math.min(zeroBasedLine, Math.max(0, lines.length - 1)));
  const lineText = lines[safeLine] ?? '';
  const sc = Math.max(0, Math.min(startChar, lineText.length));
  const ec =
    endChar !== null && endChar !== undefined
      ? Math.max(sc + (lineText.length > sc ? 1 : 0), Math.min(endChar, lineText.length))
      : Math.max(sc, lineText.length);
  return {
    start: { line: safeLine, character: sc },
    end: { line: safeLine, character: ec },
  };
}

function findKeywordDeclarationRange(text, lines, lineStarts, keyword, name = null) {
  const escaped = name ? name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : null;
  const re = escaped
    ? new RegExp(`\\b${keyword}\\s+${escaped}\\b`)
    : new RegExp(`\\b${keyword}\\b`);
  const m = re.exec(text);
  if (!m) {
    return makeLineRange(lines, 0, 0, lines[0]?.length ?? 0);
  }
  const start = offsetToPosition(lineStarts, m.index, text.length);
  const end = offsetToPosition(lineStarts, m.index + m[0].length, text.length);
  return { start, end };
}

/**
 * Extracts and strips inline `decisions { ... }` blocks from `.islx` source text
 * while preserving exact line numbers and character offsets (replacing stripped chars with spaces).
 */
export function extractInlineDecisions(sourceText) {
  const src = String(sourceText || '');
  const len = src.length;
  const lineStarts = computeLineStarts(src);
  const lines = src.split('\n');
  const decisions = {};
  const entries = [];
  const blocks = [];
  let stripped = src;
  let i = 0;

  while (i < len) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < len && src[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      i += 1;
      while (i < len && src[i] !== q) {
        if (src[i] === '\\') i += 2;
        else i += 1;
      }
      i += 1;
      continue;
    }

    if (
      src.startsWith('decisions', i) &&
      (i === 0 || !/[A-Za-z0-9_-]/.test(src[i - 1])) &&
      (i + 9 >= len || !/[A-Za-z0-9_-]/.test(src[i + 9]))
    ) {
      let j = i + 9;
      while (j < len && /\s/.test(src[j])) j += 1;
      if (j < len && src[j] === '{') {
        let depth = 1;
        let k = j + 1;
        while (k < len && depth > 0) {
          const c = src[k];
          if (c === '/' && src[k + 1] === '/') {
            k += 2;
            while (k < len && src[k] !== '\n') k += 1;
            continue;
          }
          if (c === '/' && src[k + 1] === '*') {
            k += 2;
            while (k < len && !(src[k] === '*' && src[k + 1] === '/')) k += 1;
            k += 2;
            continue;
          }
          if (c === '"' || c === "'") {
            const q = c;
            k += 1;
            while (k < len && src[k] !== q) {
              if (src[k] === '\\') k += 2;
              else k += 1;
            }
            k += 1;
            continue;
          }
          if (c === '{') depth += 1;
          else if (c === '}') depth -= 1;
          k += 1;
        }
        if (depth === 0) {
          const blockStartPos = offsetToPosition(lineStarts, i, len);
          const closeBracePos = offsetToPosition(lineStarts, k - 1, len);
          const bodyStartPos = offsetToPosition(lineStarts, j + 1, len);
          const bodyText = src.slice(j + 1, k - 1);
          const bodyLines = bodyText.split('\n');
          bodyLines.forEach((rawLine, idx) => {
            const cleaned = rawLine.replace(/\/\/.*$/, '').trim().replace(/[,;]+$/, '');
            if (!cleaned) return;
            const m = /^["']?([A-Za-z0-9_-]+)["']?\s*:\s*["']?([A-Za-z0-9_-]+)["']?$/.exec(cleaned);
            if (m) {
              const key = m[1];
              const value = m[2];
              const docLine = bodyStartPos.line + idx;
              const fullLine = lines[docLine] ?? '';
              const keyCol = Math.max(0, fullLine.indexOf(key));
              decisions[key] = value;
              entries.push({
                key,
                value,
                line: docLine,
                startChar: keyCol,
                endChar: fullLine.length,
              });
            }
          });

          const indentMatch = /^(\s*)/.exec(lines[blockStartPos.line] ?? '');
          blocks.push({
            startOffset: i,
            endOffset: k,
            startLine: blockStartPos.line,
            startChar: blockStartPos.character,
            closeBraceLine: closeBracePos.line,
            closeBraceChar: closeBracePos.character,
            indent: indentMatch ? indentMatch[1] : '',
          });

          // Replace block with spaces preserving `\n` so line/column offsets stay identical
          const masked = src
            .slice(i, k)
            .replace(/[^\n]/g, ' ');
          stripped = stripped.slice(0, i) + masked + stripped.slice(k);
          i = k;
          continue;
        }
      }
    }

    i += 1;
  }

  return { decisions, entries, blocks, strippedSource: stripped };
}

function findImplementationBodyLocation(sourceText) {
  const src = String(sourceText || '');
  const len = src.length;
  const lineStarts = computeLineStarts(src);
  let i = 0;

  while (i < len) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < len && src[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      i += 1;
      while (i < len && src[i] !== q) {
        if (src[i] === '\\') i += 2;
        else i += 1;
      }
      i += 1;
      continue;
    }

    if (
      src.startsWith('implementation', i) &&
      (i === 0 || !/[A-Za-z0-9_$]/.test(src[i - 1])) &&
      (i + 14 >= len || !/[A-Za-z0-9_$]/.test(src[i + 14]))
    ) {
      let j = i + 14;
      while (j < len && /\s/.test(src[j])) j += 1;
      if (j < len && src[j] === '{') {
        return {
          keywordPos: offsetToPosition(lineStarts, i, len),
          bodyStartOffset: j + 1,
          bodyStartPos: offsetToPosition(lineStarts, j + 1, len),
        };
      }
    }
    i += 1;
  }
  return null;
}

function findKernelErrorRange(sourceText, lines, lineStarts, err, implLoc) {
  if (Number.isInteger(err?.line) && implLoc) {
    const docLine = implLoc.bodyStartPos.line + (err.line - 1);
    const colOffset = err.line === 1 ? implLoc.bodyStartPos.character : 0;
    const docChar = colOffset + Math.max(0, (err.col ?? 1) - 1);
    return makeLineRange(lines, docLine, docChar, docChar + 12);
  }

  const searchFrom = implLoc ? implLoc.bodyStartOffset : 0;
  const implSlice = sourceText.slice(searchFrom);

  if (err?.effect) {
    const fnName = err.function || err.fnName;
    if (fnName) {
      const fnIdx = implSlice.search(new RegExp(`\\bfn\\s+${fnName}\\b`));
      if (fnIdx !== -1) {
        const subSlice = implSlice.slice(fnIdx);
        const perfMatch = new RegExp(`\\bperform\\s+${err.effect}\\b`).exec(subSlice);
        if (perfMatch) {
          const absStart = searchFrom + fnIdx + perfMatch.index;
          return {
            start: offsetToPosition(lineStarts, absStart, sourceText.length),
            end: offsetToPosition(lineStarts, absStart + perfMatch[0].length, sourceText.length),
          };
        }
        const fnHeaderMatch = new RegExp(`\\bfn\\s+${fnName}\\b`).exec(subSlice);
        if (fnHeaderMatch) {
          const absStart = searchFrom + fnIdx + fnHeaderMatch.index;
          return {
            start: offsetToPosition(lineStarts, absStart, sourceText.length),
            end: offsetToPosition(lineStarts, absStart + fnHeaderMatch[0].length, sourceText.length),
          };
        }
      }
    }
    const perfMatch = new RegExp(`\\bperform\\s+${err.effect}\\b`).exec(implSlice);
    if (perfMatch) {
      const absStart = searchFrom + perfMatch.index;
      return {
        start: offsetToPosition(lineStarts, absStart, sourceText.length),
        end: offsetToPosition(lineStarts, absStart + perfMatch[0].length, sourceText.length),
      };
    }
  }

  if (err?.function || err?.fnName) {
    const fnName = err.function || err.fnName;
    const fnMatch = new RegExp(`\\bfn\\s+${fnName}\\b`).exec(implSlice);
    if (fnMatch) {
      const absStart = searchFrom + fnMatch.index;
      return {
        start: offsetToPosition(lineStarts, absStart, sourceText.length),
        end: offsetToPosition(lineStarts, absStart + fnMatch[0].length, sourceText.length),
      };
    }
  }

  if (implLoc) {
    return makeLineRange(lines, implLoc.keywordPos.line, implLoc.keywordPos.character, implLoc.keywordPos.character + 14);
  }
  return makeLineRange(lines, 0, 0, lines[0]?.length ?? 0);
}

/**
 * Verifies executable kernel effects and static type/mutability rules on an `.islx` source.
 */
export function verifyKernelEffects(
  sourceText,
  { domain = 'Unknown', declaredEffects = null, capabilityRegistry = null } = {},
) {
  const src = String(sourceText || '');
  const lines = src.split('\n');
  const lineStarts = computeLineStarts(src);
  const implLoc = findImplementationBodyLocation(src);

  let extracted;
  try {
    extracted = extractImplementationBlock(src);
  } catch (err) {
    const range = implLoc
      ? makeLineRange(lines, implLoc.keywordPos.line, implLoc.keywordPos.character, implLoc.keywordPos.character + 14)
      : makeLineRange(lines, 0, 0, lines[0]?.length ?? 0);
    return {
      ok: false,
      hasImplementation: Boolean(implLoc),
      programIr: null,
      errors: [
        {
          code: err?.code || 'PARSE_ERROR',
          message: err?.message || 'Unterminated implementation block',
          range,
        },
      ],
    };
  }

  if (!extracted.hasImplementation) {
    return { ok: true, hasImplementation: false, programIr: null, errors: [] };
  }

  const execRes = compileExecutableIslx(extracted.implementationSource, {
    domain,
    declaredEffects,
    capabilityRegistry,
  });

  if (!execRes.ok) {
    const mappedErrors = (execRes.errors || []).map((err) => ({
      ...err,
      range: findKernelErrorRange(src, lines, lineStarts, err, implLoc),
    }));
    return {
      ok: false,
      hasImplementation: true,
      programIr: null,
      errors: mappedErrors,
    };
  }

  const tc = typecheckProgramIr(execRes.programIr, { declaredEffects });
  if (!tc.ok) {
    const mappedErrors = tc.errors.map((err) => ({
      ...err,
      range: findKernelErrorRange(src, lines, lineStarts, err, implLoc),
    }));
    return {
      ok: false,
      hasImplementation: true,
      programIr: execRes.programIr,
      errors: mappedErrors,
    };
  }

  return {
    ok: true,
    hasImplementation: true,
    programIr: execRes.programIr,
    transitiveEffects: tc.transitiveEffects,
    errors: [],
  };
}

function mapIslErrorRange(err, lines, sourceText, lineStarts, implLoc) {
  const loc = err?.location;
  if (loc && Number.isInteger(loc.line)) {
    const startLine = Math.max(0, loc.line - 1);
    const startChar = Math.max(0, (loc.column ?? 1) - 1);
    const endLine = Number.isInteger(loc.endLine) ? Math.max(startLine, loc.endLine - 1) : startLine;
    const lineLen = (lines[endLine] ?? '').length;
    const endChar = Number.isInteger(loc.endColumn)
      ? Math.max(startLine === endLine ? startChar + 1 : 0, Math.min(loc.endColumn - 1, lineLen))
      : lineLen;
    return {
      start: { line: startLine, character: Math.min(startChar, (lines[startLine] ?? '').length) },
      end: { line: endLine, character: endChar },
    };
  }
  return findKernelErrorRange(sourceText, lines, lineStarts, err, implLoc);
}

function assessTargetReadiness(compiled) {
  const ir = compiled?.canonicalGraph?.semantic?.executableIr || compiled?.executableIr || null;
  const graph = compiled?.canonicalGraph || null;

  const targets = {
    rust: { ready: false, status: 'Unavailable', detail: 'Requires valid specification' },
    typescript: { ready: false, status: 'Unavailable', detail: 'Requires valid specification' },
    python: { ready: false, status: 'Unavailable', detail: 'Requires valid specification' },
    wasm: { ready: false, status: 'Unavailable', detail: 'Requires pure numeric/memory implementation' },
    solidity: { ready: false, status: 'Unavailable', detail: 'Requires valid canonical graph' },
  };

  if (ir) {
    try {
      const rustSrc = emitRustSource(ir);
      targets.rust = {
        ready: Boolean(rustSrc),
        status: rustSrc ? 'Ready' : 'Blocked',
        detail: rustSrc ? `${rustSrc.split('\n').length} lines of Rust emitted` : 'Empty output',
      };
    } catch (err) {
      targets.rust = { ready: false, status: 'Blocked', detail: err?.message || String(err) };
    }

    try {
      const tsSrc = emitTypeScriptSource(ir);
      targets.typescript = {
        ready: Boolean(tsSrc),
        status: tsSrc ? 'Ready' : 'Blocked',
        detail: tsSrc ? `${tsSrc.split('\n').length} lines of TypeScript emitted` : 'Empty output',
      };
    } catch (err) {
      targets.typescript = { ready: false, status: 'Blocked', detail: err?.message || String(err) };
    }

    try {
      const pySrc = emitPythonSource(ir);
      targets.python = {
        ready: Boolean(pySrc),
        status: pySrc ? 'Ready' : 'Blocked',
        detail: pySrc ? `${pySrc.split('\n').length} lines of Python emitted` : 'Empty output',
      };
    } catch (err) {
      targets.python = { ready: false, status: 'Blocked', detail: err?.message || String(err) };
    }

    try {
      const wasmOut = emitWasmModule(ir);
      const valid = Boolean(wasmOut?.ok && wasmOut.wasmBytes && WebAssembly.validate(wasmOut.wasmBytes));
      targets.wasm = {
        ready: valid,
        status: valid ? 'Ready' : 'Not numeric-Wasm subset',
        detail: valid
          ? `${wasmOut.wasmBytes.byteLength} bytes valid W3C .wasm`
          : (wasmOut?.errors?.[0]?.message || 'Uses host objects/strings outside pure i64/memory subset'),
      };
    } catch (err) {
      targets.wasm = { ready: false, status: 'Not numeric-Wasm subset', detail: err?.message || String(err) };
    }
  } else if (graph) {
    const msg = 'Contract-only (add implementation { ... } to emit executable code)';
    targets.rust = { ready: false, status: 'Contract-only', detail: msg };
    targets.typescript = { ready: false, status: 'Contract-only', detail: msg };
    targets.python = { ready: false, status: 'Contract-only', detail: msg };
    targets.wasm = { ready: false, status: 'Contract-only', detail: msg };
  }

  if (graph) {
    try {
      const sol = emitSolidityContract(graph);
      const ok = Boolean(sol && sol.ok !== false && sol.soliditySource);
      targets.solidity = {
        ready: ok,
        status: ok ? 'Ready' : 'Blocked',
        detail: ok
          ? `Solidity ^0.8.24 (${sol.contractName || 'Contract'}, ${sol.storageLayout?.length ?? 0} ERC-7201 slots)`
          : 'Failed to emit Solidity',
      };
    } catch (err) {
      targets.solidity = { ready: false, status: 'Blocked', detail: err?.message || String(err) };
    }
  }

  return targets;
}

function translateClauseToPlainEnglish(exprStr) {
  const s = String(exprStr || '').trim();
  if (!s) return '';
  if (/available\s*>=\s*0/.test(s) && /reserved\s*>=\s*0/.test(s)) {
    return 'All account `available` and `reserved` balances stay non-negative (`>= 0`).';
  }
  if (/sum\s*\(.*available\s*\+\s*reserved/.test(s) && /old\s*\(/.test(s)) {
    return 'Total minor units across `available + reserved` are strictly conserved before and after every operation.';
  }
  if (/input\.actor\s*==\s*input\.sender/.test(s) || /actor\s*==\s*sender/.test(s)) {
    return 'Only the authenticated account owner (`actor == sender`) may authorize mutations.';
  }
  if (/requestedRecipient\s*==\s*reviewedRecipient/.test(s)) {
    return 'Funds can only be settled to the exact human-reviewed recipient.';
  }
  if (/rawLength\s*<=\s*input\.maxOutputBytes/.test(s) || /rawBytes\s*<=\s*input\.maxOutputBytes/.test(s)) {
    return 'Uncompressed payload length is checked against `maxOutputBytes` before allocation (prevents decompression bombs).';
  }
  if (/crc32/.test(s)) {
    return 'IEEE 802.3 CRC-32 checksum is verified against the envelope header (fail-closed on corruption).';
  }
  if (/maxVersion\s*>=\s*old/.test(s)) {
    return 'Per-key `VersionWatermark` increases monotonically and never resets across deletes or compaction.';
  }
  if (/expiresAtMs/.test(s) && /nowMs/.test(s)) {
    return 'Expired TTL entries (`nowMs >= expiresAtMs`) are never exposed as live reads or scans.';
  }
  if (/fuelUsed\s*<=\s*input\.maxFuel/.test(s) || /callDepth\s*<=\s*64/.test(s)) {
    return 'VM execution stays strictly within the fuel budget and 64-frame call stack limit.';
  }
  if (/sizeBytes\s*==\s*65536/.test(s)) {
    return 'Linear memory is strictly bounded to 65,536 bytes (64 KiB).';
  }
  return `Enforces contract rule: \`${s}\``;
}

function buildPlainEnglishGuarantees(compiled) {
  const graph = compiled?.canonicalGraph;
  if (!graph) return [];
  const seen = new Set();
  const out = [];
  const pushText = (text) => {
    if (!text || seen.has(text)) return;
    seen.add(text);
    out.push(text);
  };

  for (const contract of graph.normative?.contracts || []) {
    pushText(translateClauseToPlainEnglish(contract.expression));
    if (out.length >= 8) break;
  }

  for (const ent of graph.semantic?.entities || []) {
    if (ent.permissions && Object.keys(ent.permissions).length > 0) {
      const perms = Object.entries(ent.permissions)
        .map(([op, roles]) => `${op}: ${roles.join(' | ')}`)
        .join(', ');
      pushText(`Entity \`${ent.name}\` enforces access permissions (${perms}).`);
    }
    if (ent.lifecycle?.transitions?.length > 0) {
      pushText(
        `Entity \`${ent.name}\` restricts state transitions across ${ent.lifecycle.transitions.length} lifecycle edges.`,
      );
    }
  }

  for (const beh of graph.semantic?.behaviors || []) {
    if (beh.effects?.length > 0) {
      pushText(`Behavior \`${beh.name}\` declares explicit algebraic effects: [${beh.effects.join(', ')}].`);
    }
  }

  return out.slice(0, 10);
}

function describeHazardPlainEnglish(hazard) {
  const optionsList = hazard.options.map((o, idx) => (idx === 0 ? `${o} (recommended)` : o)).join(' | ');
  return (
    `Unresolved business decision "${hazard.title}" (${hazard.id}): ${hazard.reason} ` +
    `This locks how ${(hazard.affectedBehaviors || []).join(', ') || 'the domain'} behaves under edge cases. ` +
    `Valid options: ${optionsList}.`
  );
}

/**
 * Performs complete synchronous/registry-aware analysis of an `.islx` document.
 */
export function analyzeIslxDocument(sourceText, { uri = 'untitled.islx', capabilityRegistry = null } = {}) {
  const text = String(sourceText ?? '');
  const lines = text.split('\n');
  const lineStarts = computeLineStarts(text);
  const filename = uriToFilePath(uri);
  const diagnostics = [];

  const inline = extractInlineDecisions(text);
  const implLoc = findImplementationBodyLocation(text);

  // Check unterminated implementation block early
  let hasUnterminatedImpl = false;
  try {
    extractImplementationBlock(inline.strippedSource);
  } catch (err) {
    hasUnterminatedImpl = true;
    const range = implLoc
      ? makeLineRange(lines, implLoc.keywordPos.line, implLoc.keywordPos.character, implLoc.keywordPos.character + 14)
      : makeLineRange(lines, 0, 0, lines[0]?.length ?? 0);
    diagnostics.push({
      range,
      severity: DIAGNOSTIC_SEVERITY.Error,
      code: 'PARSE_ERROR',
      source: 'islx-kernel',
      message: err?.message || 'Unterminated implementation { ... } block',
    });
  }

  const compiled = hasUnterminatedImpl
    ? {
        ok: false,
        errors: [],
        ast: null,
        hazards: [],
        unresolvedHazards: [],
        allDecisionsResolved: false,
        executableIr: null,
        canonicalGraph: null,
        graphHash: null,
      }
    : compileIslxSpec(inline.strippedSource, {
        decisions: inline.decisions,
        filename,
        capabilityRegistry,
      });

  // 1. Parse/syntax errors and kernel effect errors
  if (!compiled.ast || !compiled.canonicalGraph) {
    for (const err of compiled.errors || []) {
      diagnostics.push({
        range: mapIslErrorRange(err, lines, text, lineStarts, implLoc),
        severity: DIAGNOSTIC_SEVERITY.Error,
        code: err.code || 'PARSE_ERROR',
        source: 'islx-parser',
        message: err.message || 'Syntax error in .islx specification',
      });
    }
    return {
      uri,
      text,
      lines,
      lineStarts,
      inline,
      compiled,
      decisionReport: null,
      challengerReport: null,
      kernelCheck: null,
      targetReadiness: assessTargetReadiness(compiled),
      guarantees: [],
      diagnostics,
    };
  }

  // Explicit kernel effect verification on full source for precise line/column reporting
  const kernelCheck = verifyKernelEffects(inline.strippedSource, {
    domain: compiled.ast.domain,
    declaredEffects: compiled.ast.effects,
    capabilityRegistry,
  });

  const seenErrorKeys = new Set();
  const pushCompileOrEffectError = (err, defaultSource) => {
    let range;
    if (err.code === 'UNKNOWN_DECISION' || err.code === 'INVALID_DECISION_OPTION') {
      const entry = inline.entries.find((e) => e.key === err.decisionId);
      range = entry
        ? makeLineRange(lines, entry.line, entry.startChar, entry.endChar)
        : makeLineRange(lines, 0, 0, lines[0]?.length ?? 0);
    } else {
      range = mapIslErrorRange(err, lines, text, lineStarts, implLoc);
    }
    const key = `${err.code}:${err.message}:${range.start.line}:${range.start.character}`;
    if (seenErrorKeys.has(key)) return;
    seenErrorKeys.add(key);
    diagnostics.push({
      range,
      severity: DIAGNOSTIC_SEVERITY.Error,
      code: err.code || 'COMPILE_ERROR',
      source: err.code === 'UNDECLARED_EFFECT_IN_FN' ? 'islx-kernel' : defaultSource,
      message: err.message || 'Specification error',
    });
  };

  for (const err of compiled.errors || []) {
    pushCompileOrEffectError(err, err.code === 'UNDECLARED_EFFECT_IN_FN' ? 'islx-kernel' : 'islx-compiler');
  }
  for (const err of kernelCheck.errors || []) {
    const key = `${err.code}:${err.message}:${err.range.start.line}:${err.range.start.character}`;
    if (!seenErrorKeys.has(key)) {
      seenErrorKeys.add(key);
      diagnostics.push({
        range: err.range,
        severity: DIAGNOSTIC_SEVERITY.Error,
        code: err.code || 'UNDECLARED_EFFECT_IN_FN',
        source: 'islx-kernel',
        message: err.message,
      });
    }
  }

  // 2. Unresolved Decision Compiler hazards -> Warning (severity: 2)
  const decisionReport = compileDecisions(compiled.ast, inline.decisions);
  for (const hazard of decisionReport.unresolvedHazards || []) {
    const firstBehavior = (hazard.affectedBehaviors || [])[0];
    const range = firstBehavior
      ? findKeywordDeclarationRange(text, lines, lineStarts, 'behavior', firstBehavior)
      : findKeywordDeclarationRange(text, lines, lineStarts, 'domain', compiled.ast.domain);

    diagnostics.push({
      range,
      severity: DIAGNOSTIC_SEVERITY.Warning,
      code: hazard.id,
      source: 'islx-decisions',
      message: describeHazardPlainEnglish(hazard),
      data: {
        hazardId: hazard.id,
        title: hazard.title,
        options: [...hazard.options],
        affectedBehaviors: [...(hazard.affectedBehaviors || [])],
      },
    });
  }

  // 3. Challenger loophole escapes -> Error (severity: 1, code: 'CHALLENGER_LOOPHOLE')
  let challengerReport = null;
  try {
    challengerReport = runChallenger(compiled.canonicalGraph, { fuzzTrials: 64, fuzzSeed: 1337 });
  } catch {
    challengerReport = null;
  }

  if (challengerReport) {
    for (const lp of challengerReport.loopholesFound || []) {
      const range = lp.behavior
        ? findKeywordDeclarationRange(text, lines, lineStarts, 'behavior', lp.behavior)
        : findKeywordDeclarationRange(text, lines, lineStarts, 'domain', compiled.ast.domain);
      const clausesHint =
        lp.proposedClauses && lp.proposedClauses.length > 0
          ? ` Suggested fix: ${lp.proposedClauses.join('; ')}`
          : '';
      diagnostics.push({
        range,
        severity: DIAGNOSTIC_SEVERITY.Error,
        code: 'CHALLENGER_LOOPHOLE',
        source: 'islx-challenger',
        message: `Challenger exploit witness "${lp.witnessId}" escaped on ${lp.behavior || 'domain'}: ${lp.description}${clausesHint}`,
        data: {
          witnessId: lp.witnessId,
          behavior: lp.behavior || null,
          proposedClauses: lp.proposedClauses || [],
        },
      });
    }

    if (
      (challengerReport.loopholesFound || []).length === 0 &&
      challengerReport.fuzzAudit &&
      challengerReport.fuzzAudit.escapedCount > 0
    ) {
      const samples = challengerReport.fuzzAudit.escapedSamples || [];
      const firstSample = samples[0] || { behavior: null, mutation: 'adversarial-fuzz-mutant' };
      const witnessNames = [...new Set(samples.map((s) => s.mutation))].slice(0, 3).join(', ');
      const range = firstSample.behavior
        ? findKeywordDeclarationRange(text, lines, lineStarts, 'behavior', firstSample.behavior)
        : findKeywordDeclarationRange(text, lines, lineStarts, 'domain', compiled.ast.domain);
      diagnostics.push({
        range,
        severity: DIAGNOSTIC_SEVERITY.Error,
        code: 'CHALLENGER_LOOPHOLE',
        source: 'islx-challenger',
        message:
          `Challenger adversarial fuzzer found ${challengerReport.fuzzAudit.escapedCount}/${challengerReport.fuzzAudit.trials} escaping mutant(s) ` +
          `on ${firstSample.behavior || 'domain'} — exploit witness: ${witnessNames || firstSample.mutation}.`,
        data: {
          witnessId: firstSample.mutation,
          behavior: firstSample.behavior || null,
          escapedCount: challengerReport.fuzzAudit.escapedCount,
        },
      });
    }

    if (challengerReport.satisfiability && !challengerReport.satisfiability.passed) {
      const range = findKeywordDeclarationRange(text, lines, lineStarts, 'domain', compiled.ast.domain);
      diagnostics.push({
        range,
        severity: DIAGNOSTIC_SEVERITY.Error,
        code: 'CHALLENGER_LOOPHOLE',
        source: 'islx-challenger',
        message: 'Challenger satisfiability check failed: contract rejects valid compliant executions.',
      });
    }
  }

  return {
    uri,
    text,
    lines,
    lineStarts,
    inline,
    compiled,
    decisionReport,
    challengerReport,
    kernelCheck,
    targetReadiness: assessTargetReadiness(compiled),
    guarantees: buildPlainEnglishGuarantees(compiled),
    diagnostics,
  };
}

function getWordAtPosition(lines, position) {
  const lineIdx = Math.max(0, Math.min(position?.line ?? 0, lines.length - 1));
  const line = lines[lineIdx] ?? '';
  const ch = Math.max(0, Math.min(position?.character ?? 0, line.length));

  const isWordChar = (c) => /[A-Za-z0-9_-]/.test(c);
  let start = ch;
  if (start > 0 && (start === line.length || !isWordChar(line[start])) && isWordChar(line[start - 1])) {
    start -= 1;
  }
  if (!isWordChar(line[start] || '')) {
    return { word: '', lineIdx, line, start: ch, end: ch };
  }
  let end = start;
  while (start > 0 && isWordChar(line[start - 1])) start -= 1;
  while (end < line.length && isWordChar(line[end])) end += 1;
  return {
    word: line.slice(start, end),
    lineIdx,
    line,
    start,
    end,
  };
}

/**
 * Generates rich Markdown hover documentation for ISLX constructs.
 */
export function buildHoverForAnalysis(analysis, position) {
  const { word, lineIdx, line, start, end } = getWordAtPosition(analysis.lines, position);
  if (!word) return null;

  const hoverSections = new Set([
    'domain',
    'entity',
    'behavior',
    'decisions',
    'invariants',
    'implementation',
    'preconditions',
    'postconditions',
    'permissions',
    'lifecycle',
  ]);

  const ast = analysis.compiled?.ast;
  const entityNames = new Set((ast?.entities || []).map((e) => e.name));
  const behaviorNames = new Set((ast?.behaviors || []).map((b) => b.name));
  const hazardIds = new Set((analysis.decisionReport?.hazards || []).map((h) => h.id));

  const isRecognized =
    hoverSections.has(word) ||
    entityNames.has(word) ||
    behaviorNames.has(word) ||
    hazardIds.has(word);

  if (!isRecognized) {
    // Also check if the line itself starts with one of the primary keywords (e.g. hovering domain/entity/behavior header)
    const headerMatch = /^\s*(domain|entity|behavior|decisions|invariants|implementation)\b/.exec(line);
    if (!headerMatch) return null;
  }

  const domainName = ast?.domain || 'Unknown';
  const version = ast?.version || '1.0.0';
  let header = `### ISLX Specification — \`${domainName}\` (v${version})`;
  const focusNotes = [];

  if (word === 'domain' || (!hoverSections.has(word) && /^\s*domain\b/.test(line))) {
    header = `### ISLX Domain \`${domainName}\` (v${version})`;
    focusNotes.push(
      `Defines ${(ast?.entities || []).length} entities, ${(ast?.behaviors || []).length} behaviors, and ${analysis.compiled?.canonicalGraph?.normative?.contracts?.length ?? 0} normative contract clauses.`,
    );
  } else if (word === 'entity' || entityNames.has(word)) {
    const entName = entityNames.has(word)
      ? word
      : /^\s*entity\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(line)?.[1];
    const ent = (ast?.entities || []).find((e) => e.name === entName);
    header = `### ISLX Entity \`${ent?.name || word}\``;
    if (ent) {
      focusNotes.push(
        `Fields (${ent.fields.length}): ${ent.fields.map((f) => `\`${f.name}: ${f.type}${f.optional ? '?' : ''}\``).join(', ')}`,
      );
      if (ent.invariants?.length) {
        focusNotes.push(`Entity invariants (${ent.invariants.length}): ${ent.invariants.map((i) => `\`${i.expression}\``).join('; ')}`);
      }
    }
  } else if (word === 'behavior' || behaviorNames.has(word)) {
    const behName = behaviorNames.has(word)
      ? word
      : /^\s*behavior\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(line)?.[1];
    const beh = (ast?.behaviors || []).find((b) => b.name === behName);
    header = `### ISLX Behavior \`${beh?.name || word}\``;
    if (beh) {
      if (beh.description) focusNotes.push(beh.description);
      focusNotes.push(
        `Effects: ${beh.effects?.length ? beh.effects.map((e) => `\`${e}\``).join(', ') : 'pure (none)'} | Preconditions: ${beh.preconditions?.length ?? 0} | Postconditions: ${beh.postconditions?.length ?? 0}`,
      );
    }
  } else if (word === 'decisions' || hazardIds.has(word)) {
    header = word === 'decisions' ? '### ISLX Decisions Block' : `### ISLX Decision Hazard \`${word}\``;
    const h = (analysis.decisionReport?.hazards || []).find((x) => x.id === word);
    if (h) {
      focusNotes.push(`${h.title}: ${h.reason}`);
      focusNotes.push(`Options: ${h.options.map((o) => `\`${o}\``).join(', ')}`);
    } else {
      focusNotes.push('Locks structural business ambiguities into deterministic normative axioms before codegen.');
    }
  } else if (word === 'invariants' || word === 'preconditions' || word === 'postconditions') {
    header = `### ISLX \`${word}\` Contract Block`;
    focusNotes.push('Normative mathematical constraints enforced by the Challenger and Dual-SMT provers (Z3 + cvc5).');
  } else if (word === 'implementation') {
    header = '### ISLX Executable `implementation { ... }` Block';
    const fns = analysis.compiled?.executableIr?.functions || [];
    const exported = fns.filter((f) => f.exported).map((f) => `\`${f.name}\``);
    focusNotes.push(
      fns.length > 0
        ? `Compiled to deterministic ProgramIR (${fns.length} functions; exported: ${exported.join(', ') || 'none'}).`
        : 'Executable kernel block lowered deterministically to Rust, TypeScript, Python, and WebAssembly.',
    );
  }

  // Plain-English Safety Guarantees
  const guaranteesMd =
    analysis.guarantees.length > 0
      ? analysis.guarantees.map((g) => `- ${g}`).join('\n')
      : '- No normative invariants or postconditions parsed yet.';

  // Resolved vs Unresolved Decisions
  const resolved = analysis.decisionReport?.resolvedDecisions || [];
  const unresolved = analysis.decisionReport?.unresolvedHazards || [];
  const decisionsLines = [];
  if (resolved.length === 0 && unresolved.length === 0) {
    decisionsLines.push('- No structural hazard decisions required for this specification.');
  } else {
    for (const r of resolved) {
      decisionsLines.push(`- **Resolved** \`${r.id}\`: \`${r.value}\``);
    }
    for (const u of unresolved) {
      decisionsLines.push(`- **Unresolved** \`${u.id}\`: choose one of ${u.options.map((o) => `\`${o}\``).join(', ')}`);
    }
  }

  // Challenger Status
  const ch = analysis.challengerReport;
  let challengerMd;
  if (!ch) {
    challengerMd = '- **Status:** Pending valid parse (`compileIslxSpec` did not produce a canonical graph).';
  } else if (ch.passed) {
    challengerMd = `- **Status:** \`PASS\` — 0 loopholes, ${(ch.mutationKillRate * 100).toFixed(1)}% degenerate kill rate, ${ch.fuzzAudit?.escapedCount ?? 0}/${ch.fuzzAudit?.trials ?? 0} fuzz escapes.`;
  } else {
    const witnesses = [
      ...(ch.loopholesFound || []).map((l) => `\`${l.witnessId}\``),
      ...((ch.fuzzAudit?.escapedSamples || []).slice(0, 3).map((s) => `\`${s.mutation}\``)),
    ];
    challengerMd = `- **Status:** \`FAIL\` — ${(ch.loopholesFound || []).length} degenerate loophole(s), ${ch.fuzzAudit?.escapedCount ?? 0} fuzz escape(s)${witnesses.length ? ` (${witnesses.join(', ')})` : ''}.`;
  }

  // Target Readiness
  const tr = analysis.targetReadiness;
  const targetsMd = [
    `- **Rust:** ${tr.rust.status} — ${tr.rust.detail}`,
    `- **TypeScript:** ${tr.typescript.status} — ${tr.typescript.detail}`,
    `- **Python:** ${tr.python.status} — ${tr.python.detail}`,
    `- **WebAssembly (.wasm):** ${tr.wasm.status} — ${tr.wasm.detail}`,
    `- **Solidity (EVM):** ${tr.solidity.status} — ${tr.solidity.detail}`,
  ].join('\n');

  const parts = [header];
  if (focusNotes.length > 0) {
    parts.push(focusNotes.join('\n\n'));
  }
  parts.push(`**Plain-English Safety Guarantees**\n${guaranteesMd}`);
  parts.push(`**Decisions (Resolved vs Unresolved)**\n${decisionsLines.join('\n')}`);
  parts.push(`**Challenger Adversarial Audit**\n${challengerMd}`);
  parts.push(`**Target Readiness**\n${targetsMd}`);

  return {
    contents: {
      kind: 'markdown',
      value: parts.join('\n\n'),
    },
    range: {
      start: { line: lineIdx, character: start },
      end: { line: lineIdx, character: end },
    },
  };
}

function rangesOverlap(a, b) {
  if (!a || !b) return true;
  if (a.end.line < b.start.line || b.end.line < a.start.line) return false;
  if (a.end.line === b.start.line && a.end.character < b.start.character) return false;
  if (b.end.line === a.start.line && b.end.character < a.start.character) return false;
  return true;
}

function findDecisionsInsertionEdit(analysis, hazardId, optionValue) {
  const { text, lines, inline } = analysis;

  // Case 1: existing `decisions { ... }` block
  if (inline.blocks.length > 0) {
    const blk = inline.blocks[0];
    const existingEntry = inline.entries.find((e) => e.key === hazardId);
    if (existingEntry) {
      return {
        range: makeLineRange(lines, existingEntry.line, 0, lines[existingEntry.line]?.length ?? 0),
        newText: `${blk.indent}  ${hazardId}: "${optionValue}"`,
      };
    }
    const insertLine = blk.closeBraceLine;
    return {
      range: {
        start: { line: insertLine, character: 0 },
        end: { line: insertLine, character: 0 },
      },
      newText: `${blk.indent}  ${hazardId}: "${optionValue}"\n`,
    };
  }

  // Case 2: insert new `decisions { ... }` block inside `domain ... {` (after `version:` if present)
  let insertLine = 0;
  let indent = '  ';
  const domainLineIdx = lines.findIndex((l) => /^\s*domain\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(l));
  if (domainLineIdx !== -1) {
    insertLine = domainLineIdx + 1;
    const versionIdx = lines.findIndex((l, idx) => idx > domainLineIdx && /^\s*version\s*:/.test(l));
    if (versionIdx !== -1) {
      insertLine = versionIdx + 1;
    }
  } else {
    indent = '';
    insertLine = lines.length;
  }

  const prefixNewline = insertLine > 0 && (lines[insertLine - 1] ?? '').trim() !== '' ? '\n' : '';
  const blockText = `${prefixNewline}${indent}decisions {\n${indent}  ${hazardId}: "${optionValue}"\n${indent}}\n`;

  return {
    range: {
      start: { line: insertLine, character: 0 },
      end: { line: insertLine, character: 0 },
    },
    newText: blockText,
  };
}

function findLockAllDecisionsInsertionEdit(analysis, unresolvedHazards) {
  const { lines, inline } = analysis;
  if (inline.blocks.length > 0) {
    const blk = inline.blocks[0];
    const missing = unresolvedHazards.filter((h) => !inline.entries.some((e) => e.key === h.id));
    if (missing.length === 0) return null;
    const bodyLines = missing.map((h) => `${blk.indent}  ${h.id}: "${h.options[0]}"`).join('\n') + '\n';
    return {
      range: {
        start: { line: blk.closeBraceLine, character: 0 },
        end: { line: blk.closeBraceLine, character: 0 },
      },
      newText: bodyLines,
    };
  }

  let insertLine = 0;
  let indent = '  ';
  const domainLineIdx = lines.findIndex((l) => /^\s*domain\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/.test(l));
  if (domainLineIdx !== -1) {
    insertLine = domainLineIdx + 1;
    const versionIdx = lines.findIndex((l, idx) => idx > domainLineIdx && /^\s*version\s*:/.test(l));
    if (versionIdx !== -1) {
      insertLine = versionIdx + 1;
    }
  } else {
    indent = '';
    insertLine = lines.length;
  }
  const prefixNewline = insertLine > 0 && (lines[insertLine - 1] ?? '').trim() !== '' ? '\n' : '';
  const bodyLines = unresolvedHazards.map((h) => `${indent}  ${h.id}: "${h.options[0]}"`).join('\n');
  return {
    range: {
      start: { line: insertLine, character: 0 },
      end: { line: insertLine, character: 0 },
    },
    newText: `${prefixNewline}${indent}decisions {\n${bodyLines}\n${indent}}\n`,
  };
}

/**
 * Generates 1-click quick-fix `CodeAction`s with `WorkspaceEdit`s inserting `decisions { ... }`.
 */
export function buildCodeActionsForAnalysis(analysis, params = {}) {
  const uri = analysis.uri;
  const unresolved = analysis.decisionReport?.unresolvedHazards || [];
  if (unresolved.length === 0) return [];

  const reqRange = params.range || null;
  const contextDiagnostics = Array.isArray(params.context?.diagnostics) ? params.context.diagnostics : [];
  const contextCodes = new Set(contextDiagnostics.map((d) => d?.code).filter(Boolean));

  const matchingDiagnostics = analysis.diagnostics.filter((d) => d.source === 'islx-decisions');
  let targetHazards = unresolved.filter((h) => {
    if (contextCodes.size > 0 && contextCodes.has(h.id)) return true;
    const diag = matchingDiagnostics.find((d) => d.code === h.id);
    if (reqRange && diag) return rangesOverlap(reqRange, diag.range);
    return false;
  });

  if (targetHazards.length === 0) {
    targetHazards = unresolved;
  }

  const actions = [];
  for (const hazard of targetHazards) {
    const diag = matchingDiagnostics.find((d) => d.code === hazard.id);
    hazard.options.forEach((opt, idx) => {
      const edit = findDecisionsInsertionEdit(analysis, hazard.id, opt);
      actions.push({
        title: `Lock '${hazard.id}' = "${opt}"${idx === 0 ? ' (Recommended)' : ''}`,
        kind: 'quickfix',
        diagnostics: diag ? [diag] : [],
        isPreferred: idx === 0,
        edit: {
          changes: {
            [uri]: [edit],
          },
        },
      });
    });
  }

  if (targetHazards.length > 1) {
    const bulkEdit = findLockAllDecisionsInsertionEdit(analysis, targetHazards);
    if (bulkEdit) {
      actions.push({
        title: `Insert decisions { ... } locking all ${targetHazards.length} recommended options`,
        kind: 'quickfix',
        diagnostics: matchingDiagnostics.filter((d) => targetHazards.some((h) => h.id === d.code)),
        isPreferred: false,
        edit: {
          changes: {
            [uri]: [bulkEdit],
          },
        },
      });
    }
  }

  return actions;
}

function applyIncrementalChanges(originalText, contentChanges) {
  let text = String(originalText ?? '');
  for (const change of contentChanges || []) {
    if (!change) continue;
    if (!change.range) {
      text = String(change.text ?? '');
    } else {
      const lineStarts = computeLineStarts(text);
      const start = positionToOffset(lineStarts, change.range.start, text);
      const end = positionToOffset(lineStarts, change.range.end, text);
      text = text.slice(0, start) + String(change.text ?? '') + text.slice(end);
    }
  }
  return text;
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  return { jsonrpc: '2.0', id, error };
}

/**
 * Programmatic LSP service instance for unit testing & stdio transport wrapping.
 */
export function createIslxLspService({ sendNotification = null, onExit = null } = {}) {
  const documents = new Map(); // uri -> { uri, version, text, analysis }
  let initialized = false;
  let shutdownRequested = false;

  async function resolveRegistryIfNeeded(text) {
    if (!String(text || '').includes('use capability')) return null;
    try {
      return await getStandardRegistry();
    } catch {
      return null;
    }
  }

  async function analyzeAndPublish(uri, version, text) {
    const registry = await resolveRegistryIfNeeded(text);
    const analysis = analyzeIslxDocument(text, { uri, capabilityRegistry: registry });
    documents.set(uri, { uri, version, text, analysis });

    const publishPayload = {
      jsonrpc: '2.0',
      method: 'textDocument/publishDiagnostics',
      params: {
        uri,
        ...(version !== undefined && version !== null ? { version } : {}),
        diagnostics: analysis.diagnostics,
      },
    };
    if (typeof sendNotification === 'function') {
      sendNotification(publishPayload);
    }
    return analysis;
  }

  async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return {
        response: jsonRpcError(null, -32600, 'Invalid Request'),
        notifications: [],
        shouldExit: false,
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined;
    const id = hasId ? msg.id : null;
    if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return {
        response: hasId ? jsonRpcError(id, -32600, 'Invalid JSON-RPC 2.0 request') : null,
        notifications: [],
        shouldExit: false,
      };
    }

    const method = msg.method;
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
    const notifications = [];

    if (method === 'initialize') {
      initialized = true;
      const result = {
        capabilities: {
          textDocumentSync: {
            openClose: true,
            change: 1,
            save: { includeText: true },
          },
          hoverProvider: true,
          codeActionProvider: {
            codeActionKinds: ['quickfix'],
          },
        },
        serverInfo: SERVER_INFO,
      };
      return { response: hasId ? jsonRpcResult(id, result) : null, notifications, shouldExit: false };
    }

    if (method === 'initialized' || method === 'notifications/initialized') {
      initialized = true;
      return { response: hasId ? jsonRpcResult(id, null) : null, notifications, shouldExit: false };
    }

    if (method === 'shutdown') {
      shutdownRequested = true;
      return { response: hasId ? jsonRpcResult(id, null) : null, notifications, shouldExit: false };
    }

    if (method === 'exit') {
      if (typeof onExit === 'function') {
        onExit(shutdownRequested ? 0 : 1);
      }
      return { response: null, notifications, shouldExit: true, exitCode: shutdownRequested ? 0 : 1 };
    }

    if (method === 'textDocument/didOpen') {
      const td = params.textDocument || {};
      if (typeof td.uri === 'string') {
        const analysis = await analyzeAndPublish(td.uri, td.version ?? 0, String(td.text ?? ''));
        notifications.push({
          jsonrpc: '2.0',
          method: 'textDocument/publishDiagnostics',
          params: { uri: td.uri, version: td.version ?? 0, diagnostics: analysis.diagnostics },
        });
      }
      return { response: null, notifications, shouldExit: false };
    }

    if (method === 'textDocument/didChange') {
      const td = params.textDocument || {};
      const uri = td.uri;
      if (typeof uri === 'string') {
        const prev = documents.get(uri);
        const nextText = applyIncrementalChanges(prev?.text ?? '', params.contentChanges || []);
        const nextVersion = td.version ?? (prev ? prev.version + 1 : 1);
        const analysis = await analyzeAndPublish(uri, nextVersion, nextText);
        notifications.push({
          jsonrpc: '2.0',
          method: 'textDocument/publishDiagnostics',
          params: { uri, version: nextVersion, diagnostics: analysis.diagnostics },
        });
      }
      return { response: null, notifications, shouldExit: false };
    }

    if (method === 'textDocument/didSave') {
      const td = params.textDocument || {};
      const uri = td.uri;
      if (typeof uri === 'string') {
        const prev = documents.get(uri);
        let text = typeof params.text === 'string' ? params.text : prev?.text;
        if (text === undefined) {
          const fp = uriToFilePath(uri);
          text = existsSync(fp) ? readFileSync(fp, 'utf8') : '';
        }
        const version = td.version ?? prev?.version ?? 0;
        const analysis = await analyzeAndPublish(uri, version, text);
        notifications.push({
          jsonrpc: '2.0',
          method: 'textDocument/publishDiagnostics',
          params: { uri, version, diagnostics: analysis.diagnostics },
        });
      }
      return { response: null, notifications, shouldExit: false };
    }

    if (method === 'textDocument/didClose') {
      const uri = params.textDocument?.uri;
      if (typeof uri === 'string') {
        documents.delete(uri);
        const clearPayload = {
          jsonrpc: '2.0',
          method: 'textDocument/publishDiagnostics',
          params: { uri, diagnostics: [] },
        };
        if (typeof sendNotification === 'function') sendNotification(clearPayload);
        notifications.push(clearPayload);
      }
      return { response: null, notifications, shouldExit: false };
    }

    if (method === 'textDocument/hover') {
      const uri = params.textDocument?.uri;
      let doc = typeof uri === 'string' ? documents.get(uri) : null;
      if (!doc && typeof uri === 'string') {
        const fp = uriToFilePath(uri);
        if (existsSync(fp)) {
          const text = readFileSync(fp, 'utf8');
          const analysis = await analyzeAndPublish(uri, 0, text);
          doc = { uri, version: 0, text, analysis };
        }
      }
      const hover = doc ? buildHoverForAnalysis(doc.analysis, params.position || { line: 0, character: 0 }) : null;
      return { response: hasId ? jsonRpcResult(id, hover) : null, notifications, shouldExit: false };
    }

    if (method === 'textDocument/codeAction') {
      const uri = params.textDocument?.uri;
      const doc = typeof uri === 'string' ? documents.get(uri) : null;
      const actions = doc ? buildCodeActionsForAnalysis(doc.analysis, params) : [];
      return { response: hasId ? jsonRpcResult(id, actions) : null, notifications, shouldExit: false };
    }

    if (method === '$/cancelRequest' || method.startsWith('$/') || !hasId) {
      return { response: null, notifications, shouldExit: false };
    }

    return {
      response: jsonRpcError(id, -32601, `Method not found: ${method}`),
      notifications,
      shouldExit: false,
    };
  }

  return {
    serverInfo: SERVER_INFO,
    get initialized() {
      return initialized;
    },
    get shutdownRequested() {
      return shutdownRequested;
    },
    getDocument(uri) {
      return documents.get(uri) || null;
    },
    analyzeText(text, uri = 'untitled.islx') {
      return analyzeAndPublish(uri, 0, text);
    },
    handleMessage,
  };
}

export function encodeLspMessage(payload) {
  const json = JSON.stringify(payload);
  const byteLength = Buffer.byteLength(json, 'utf8');
  return `Content-Length: ${byteLength}\r\n\r\n${json}`;
}

export function drainLspMessages(buffer) {
  const messages = [];
  let buf = buffer;

  while (buf.length > 0) {
    // Skip leading whitespace before header
    let ws = 0;
    while (ws < buf.length && (buf[ws] === 0x0d || buf[ws] === 0x0a || buf[ws] === 0x20 || buf[ws] === 0x09)) {
      ws += 1;
    }
    if (ws > 0) buf = buf.subarray(ws);
    if (buf.length === 0) break;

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
    if (headerEnd === -1) break;

    const headerStr = buf.subarray(0, headerEnd).toString('ascii');
    const match = /content-length\s*:\s*(\d+)/i.exec(headerStr);
    if (!match) {
      throw new Error(`Malformed LSP Content-Length header: ${headerStr}`);
    }
    const contentLength = Number.parseInt(match[1], 10);
    const bodyStart = headerEnd + sepLen;
    const bodyEnd = bodyStart + contentLength;
    if (buf.length < bodyEnd) break;

    const rawText = buf.subarray(bodyStart, bodyEnd).toString('utf8');
    messages.push(rawText);
    buf = buf.subarray(bodyEnd);
  }

  return { messages, remaining: buf };
}

/**
 * Starts the `.islx` JSON-RPC 2.0 Language Server on stdio using Content-Length framing.
 */
export function startStdioLspServer({
  stdin = process.stdin,
  stdout = process.stdout,
  stderr = process.stderr,
  redirectConsoleLog = true,
  exitOnExitNotification = false,
} = {}) {
  const originalConsoleLog = console.log;
  if (redirectConsoleLog) {
    console.log = (...args) => {
      stderr.write(`${args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ')}\n`);
    };
  }

  let buffer = Buffer.alloc(0);
  let ended = false;
  let closed = false;
  let pendingQueue = Promise.resolve();
  let resolveDone;
  const donePromise = new Promise((res) => {
    resolveDone = res;
  });

  function writeFrame(payload) {
    if (payload === null || payload === undefined) return;
    stdout.write(encodeLspMessage(payload));
  }

  let stopFn = () => {};
  const service = createIslxLspService({
    sendNotification: (note) => writeFrame(note),
    onExit: (code) => {
      stopFn();
      if (exitOnExitNotification) {
        process.exit(code);
      }
    },
  });

  function maybeClose() {
    if (!closed && ended) {
      closed = true;
      if (redirectConsoleLog) {
        console.log = originalConsoleLog;
      }
      resolveDone();
    }
  }

  function enqueueRawMessage(rawText) {
    pendingQueue = pendingQueue.then(async () => {
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch (err) {
        writeFrame(jsonRpcError(null, -32700, `Parse error: ${err instanceof Error ? err.message : String(err)}`));
        return;
      }

      try {
        const res = await service.handleMessage(parsed);
        if (res.response !== null && res.response !== undefined) {
          writeFrame(res.response);
        }
        if (res.shouldExit) {
          ended = true;
          maybeClose();
        }
      } catch (err) {
        stderr.write(`[islx-lsp] internal error: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
        const reqId =
          parsed && typeof parsed === 'object' && Object.prototype.hasOwnProperty.call(parsed, 'id')
            ? parsed.id
            : null;
        if (reqId !== null && reqId !== undefined) {
          writeFrame(jsonRpcError(reqId, -32603, err instanceof Error ? err.message : String(err)));
        }
      }
    });
  }

  const onData = (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    buffer = Buffer.concat([buffer, bufChunk]);
    try {
      const { messages, remaining } = drainLspMessages(buffer);
      buffer = remaining;
      for (const raw of messages) {
        enqueueRawMessage(raw);
      }
    } catch (err) {
      stderr.write(`[islx-lsp] framing error: ${err instanceof Error ? err.message : String(err)}\n`);
      buffer = Buffer.alloc(0);
      writeFrame(jsonRpcError(null, -32700, err instanceof Error ? err.message : String(err)));
    }
  };

  const onEnd = () => {
    pendingQueue.finally(() => {
      ended = true;
      maybeClose();
    });
  };

  const onError = (err) => {
    stderr.write(`[islx-lsp] stdin error: ${err instanceof Error ? err.message : String(err)}\n`);
    ended = true;
    maybeClose();
  };

  stopFn = () => {
    stdin.off('data', onData);
    stdin.off('end', onEnd);
    stdin.off('error', onError);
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
    service,
    done: donePromise,
    stop: stopFn,
  };
}

/**
 * Self-test helper (used by `islx lsp --check`).
 */
export async function runLspSelfCheck() {
  const notifications = [];
  const svc = createIslxLspService({
    sendNotification: (n) => notifications.push(n),
  });
  const initRes = await svc.handleMessage({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { processId: process.pid, rootUri: null, capabilities: {} },
  });

  const samplePath = resolve(__dirname, '..', '..', 'examples', 'transfer-underspecified.islx');
  const sampleText = readFileSync(samplePath, 'utf8');
  const uri = pathToFileURL(samplePath).href;
  await svc.handleMessage({
    jsonrpc: '2.0',
    method: 'textDocument/didOpen',
    params: { textDocument: { uri, languageId: 'islx', version: 1, text: sampleText } },
  });
  const hoverRes = await svc.handleMessage({
    jsonrpc: '2.0',
    id: 2,
    method: 'textDocument/hover',
    params: { textDocument: { uri }, position: { line: 0, character: 2 } },
  });
  const diagNote = notifications[notifications.length - 1];
  const actionsRes = await svc.handleMessage({
    jsonrpc: '2.0',
    id: 3,
    method: 'textDocument/codeAction',
    params: {
      textDocument: { uri },
      range: diagNote.params.diagnostics[0]?.range || { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } },
      context: { diagnostics: diagNote.params.diagnostics },
    },
  });

  return {
    ok:
      Boolean(initRes.response?.result?.capabilities?.hoverProvider) &&
      diagNote.params.diagnostics.length > 0 &&
      Boolean(hoverRes.response?.result?.contents?.value) &&
      (actionsRes.response?.result || []).length > 0,
    serverInfo: initRes.response?.result?.serverInfo,
    diagnosticsCount: diagNote.params.diagnostics.length,
    hoverLength: hoverRes.response?.result?.contents?.value?.length ?? 0,
    codeActionsCount: (actionsRes.response?.result || []).length,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.includes('--check')) {
    const res = await runLspSelfCheck();
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    process.exit(res.ok ? 0 : 1);
  } else {
    const srv = startStdioLspServer({ exitOnExitNotification: true });
    await srv.done;
  }
}
