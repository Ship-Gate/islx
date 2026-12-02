#!/usr/bin/env node
// Deterministic zero-dependency bundler producing `site/play/islx-browser.bundle.js`.
// Strips/shims all `node:*` APIs and dynamic WholeStack file imports while preserving
// 100% SHA-256 and canonicalGraph parity with Node.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const PACKAGES_DIR = resolve(REPO_ROOT, 'packages');
const DEFAULT_OUT_FILE = resolve(REPO_ROOT, 'site', 'play', 'islx-browser.bundle.js');
const ISL_PARSER_CANDIDATE = resolve(PACKAGES_DIR, 'core/vendor/isl-parser/index.mjs');

const MODULE_ORDER = [
  'browser-sdk/sha256-pure.mjs',
  'kernel/ir.mjs',
  'kernel/intrinsics.mjs',
  'kernel/lexer.mjs',
  'kernel/parser.mjs',
  'kernel/typechecker.mjs',
  'kernel/interpreter.mjs',
  'kernel/index.mjs',
  'core/isl-bridge.mjs',
  'core/trust-root.mjs',
  'core/decisions.mjs',
  'core/graph.mjs',
  'core/challenger.mjs',
  'core/index.mjs',
  'lens/lineage.mjs',
  'lens/diff.mjs',
  'lens/lens.mjs',
  'lens/html.mjs',
  'lens/index.mjs',
  'codegen-rust/index.mjs',
  'codegen-targets/typescript.mjs',
  'codegen-targets/python.mjs',
  'codegen-targets/index.mjs',
  'codegen-wasm/leb128.mjs',
  'codegen-wasm/wasm-emitter.mjs',
  'codegen-wasm/index.mjs',
  'absorb/analyzers.mjs',
  'absorb/synthesizer.mjs',
  'browser-sdk/index.mjs',
];

function modVarName(relPath) {
  return '__mod_' + relPath.replace(/[^A-Za-z0-9]/g, '_');
}

function resolveImportTarget(fromRel, spec) {
  if (spec.startsWith('node:')) return spec;
  if (!spec.startsWith('.')) return spec;
  const fromDir = posix.dirname(fromRel);
  const resolved = posix.normalize(posix.join(fromDir, spec));
  return resolved;
}

function parseBindingList(rawList) {
  return rawList
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((part) => {
      const m = part.match(/^([A-Za-z0-9_$]+)\s+as\s+([A-Za-z0-9_$]+)$/);
      if (m) return { imported: m[1], local: m[2] };
      return { imported: part, local: part };
    });
}

function buildImportReplacement(fromRel, spec, clause) {
  const target = resolveImportTarget(fromRel, spec);
  const srcExpr = target.startsWith('node:')
    ? `__nodeShims[${JSON.stringify(target)}]`
    : modVarName(target);

  const trimmed = clause.trim();
  if (trimmed.startsWith('* as ')) {
    const local = trimmed.slice(5).trim();
    return `const ${local} = ${srcExpr};`;
  }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const items = parseBindingList(trimmed.slice(1, -1));
    const lines = items.map((it) =>
      it.imported === it.local
        ? it.local
        : `${it.imported}: ${it.local}`,
    );
    return `const { ${lines.join(', ')} } = ${srcExpr};`;
  }
  throw new Error(`Unsupported import clause in ${fromRel}: ${clause}`);
}

function transformModuleSource(relPath, rawSource) {
  let src = rawSource.replace(/\r\n/g, '\n');

  // Module-specific Node-API shims and pure-JS replacements
  if (relPath === 'core/isl-bridge.mjs') {
    // Replace dynamic kernel & isl-core filesystem imports with bundled equivalents
    src = src
      .replace(
        /const CORE_DIR = dirname\(fileURLToPath\(import\.meta\.url\)\);\nexport const ISLX_KERNEL_PATH = resolve\(CORE_DIR, '\.\.\/kernel\/index\.mjs'\);/,
        "export const ISLX_KERNEL_PATH = 'bundled://islx/kernel/index.mjs';",
      )
      .replace(
        /let preloadedKernel = null;[\s\S]*?export function getKernelBridgeStatus\(\) \{[\s\S]*?\n\}/,
        `let preloadedKernel = ${modVarName('kernel/index.mjs')};
let kernelLoadError = null;
export async function ensureKernelLoaded() { return preloadedKernel; }
export function getKernelBridgeStatus() {
  return { available: Boolean(preloadedKernel?.compileExecutableIslx), path: ISLX_KERNEL_PATH, error: null };
}`,
      )
      .replace(
        /\/\/ Dynamic lazy-loaded bridge to WholeStack isl-core[\s\S]*?export function getIslCoreBridgeStatus\(\) \{[\s\S]*?\n\}/,
        `const preloadedIslCore = __islParser ? { parseIslDomain: __islParser.parse } : null;
let cachedIslCore = preloadedIslCore;
let islCoreLoadError = preloadedIslCore ? null : 'Bundled without @isl-lang/parser; using fallback parser';
async function loadIslCoreModule() { return cachedIslCore; }
export function getIslCoreBridgeStatus() {
  return { available: Boolean(preloadedIslCore?.parseIslDomain), path: WHOLESTACK_ISL_CORE_PATH, error: islCoreLoadError };
}`,
      );
  }

  if (relPath === 'lens/index.mjs') {
    src = src.replace(/export\s*\{[^}]*\}\s*from\s*'\.\/review-corpus\.mjs';\s*/g, '');
  }

  if (relPath === 'codegen-rust/index.mjs') {
    const preludeSrc = readFileSync(resolve(PACKAGES_DIR, 'codegen-rust/runtime_prelude.rs'), 'utf8');
    src = src
      .replace(
        /const __dirname = dirname\(fileURLToPath\(import\.meta\.url\)\);\nconst PRELUDE_PATH = join\(__dirname, 'runtime_prelude\.rs'\);/,
        `const RUST_RUNTIME_PRELUDE = ${JSON.stringify(preludeSrc)};`,
      )
      .replace(/readFileSync\(PRELUDE_PATH,\s*'utf8'\)/g, 'RUST_RUNTIME_PRELUDE');
  }

  if (relPath === 'codegen-targets/python.mjs') {
    src = src.replace(
      /\.\.\.process\.env,/g,
      "...(typeof process !== 'undefined' && process.env ? process.env : {}),",
    );
  }

  if (relPath === 'core/trust-root.mjs') {
    // trust-root and decisions import each other. Bundled modules evaluate in order, so this
    // one binding is looked up when it is called instead of when the module loads.
    src = src
      .replace(/import \{ verifyDecisionApproval \} from '\.\/decisions\.mjs';\n/, '')
      .replace(/\bverifyDecisionApproval\(/g, `${modVarName('core/decisions.mjs')}.verifyDecisionApproval(`);
  }

  if (relPath === 'codegen-targets/typescript.mjs') {
    // There is no local tsc in the browser, and import.meta is unavailable in the bundle.
    src = src.replace(
      /const LOCAL_TSC_BIN[\s\S]*?export const TSC_BIN = resolveTscBin\(\);/,
      "function resolveTscBin() { return 'tsc'; }\nexport const TSC_BIN = resolveTscBin();",
    );
  }

  // The bundle runs as one classic script: any import.meta left here breaks it at load time.
  if (src.includes('import.meta')) {
    throw new Error(`${relPath}: import.meta survives bundling; add a transform for it in build-bundle.mjs`);
  }

  const exportedNames = new Map(); // exportedName -> localName
  const reExportLines = [];

  // 1. Rewrite `export { ... } from '...';`
  src = src.replace(
    /^export\s*\{([^}]*)\}\s*from\s*(['"])([^'"]+)\2\s*;?\s*$/gm,
    (_, list, _q, spec) => {
      const target = resolveImportTarget(relPath, spec);
      const targetVar = modVarName(target);
      const bindings = parseBindingList(list);
      for (const b of bindings) {
        reExportLines.push(`__exports[${JSON.stringify(b.local)}] = ${targetVar}[${JSON.stringify(b.imported)}];`);
      }
      return '';
    },
  );

  // 2. Rewrite top-level ESM `import ... from '...';`
  src = src.replace(
    /^import\s+([\s\S]*?)\s+from\s+(['"])([^'"]+)\2\s*;?\s*$/gm,
    (_, clause, _q, spec) => buildImportReplacement(relPath, spec, clause),
  );

  // 3. Rewrite `export { a, b as c };`
  src = src.replace(/^export\s*\{([^}]*)\}\s*;?\s*$/gm, (_, list) => {
    const bindings = parseBindingList(list);
    for (const b of bindings) {
      exportedNames.set(b.local, b.imported);
    }
    return '';
  });

  // 4. Rewrite `export async function name` / `export function name` / `export class Name`
  src = src.replace(/^export\s+(async\s+)?function\s+([A-Za-z0-9_$]+)/gm, (_, asyncKw, name) => {
    exportedNames.set(name, name);
    return `${asyncKw || ''}function ${name}`;
  });
  src = src.replace(/^export\s+class\s+([A-Za-z0-9_$]+)/gm, (_, name) => {
    exportedNames.set(name, name);
    return `class ${name}`;
  });

  // 5. Rewrite `export const NAME` / `export let NAME`
  src = src.replace(/^export\s+(const|let|var)\s+([A-Za-z0-9_$]+)/gm, (_, decl, name) => {
    exportedNames.set(name, name);
    return `${decl} ${name}`;
  });

  // Inject `Buffer` shim cleanly inside modules that reference Buffer directly
  const needsBuffer = /\bBuffer\b/.test(src) && relPath !== 'browser-sdk/sha256-pure.mjs';
  const bufferHeader = needsBuffer ? 'const Buffer = __nodeShims["buffer"].Buffer;\n' : '';

  const exportLines = [];
  for (const [expName, localName] of exportedNames.entries()) {
    exportLines.push(`  __exports[${JSON.stringify(expName)}] = ${localName};`);
  }
  for (const line of reExportLines) {
    exportLines.push(`  ${line}`);
  }

  return `const ${modVarName(relPath)} = (() => {\n${bufferHeader}${src}\n  const __exports = {};\n${exportLines.join('\n')}\n  return __exports;\n})();\n`;
}

function buildBundledIslParser() {
  if (!existsSync(ISL_PARSER_CANDIDATE)) {
    return 'const __islParser = null;\n';
  }
  let parserSrc = readFileSync(ISL_PARSER_CANDIDATE, 'utf8').replace(/\r\n/g, '\n');
  parserSrc = parserSrc
    .replace(/^import\s+.*?;?\s*$/gm, '')
    .replace(/await import\(['"]fs\/promises['"]\)/g, '({})')
    .replace(/^export\s+\{[\s\S]*?\};?/m, '');
  return `const __islParser = (() => {\n  const readdir = async () => [];\n  const readFile = async () => '';\n  const join = (...parts) => parts.join('/');\n  const extname = (p) => { const i = String(p).lastIndexOf('.'); return i >= 0 ? p.slice(i) : ''; };\n  const fs = { readFile };\n${parserSrc}\n  return { parse: parse2 };\n})();\n`;
}

export function buildBrowserBundle({ outFile = DEFAULT_OUT_FILE } = {}) {
  const chunks = [];
  chunks.push('// @generated by packages/browser-sdk/build-bundle.mjs');
  chunks.push('// Self-contained zero-Node-API ISLX Browser ES Module.');
  chunks.push('');

  const shaSrc = readFileSync(resolve(PACKAGES_DIR, 'browser-sdk/sha256-pure.mjs'), 'utf8');
  chunks.push(transformModuleSource('browser-sdk/sha256-pure.mjs', shaSrc));

  chunks.push(`const __nodeShims = (() => {
  const { createHash, createHmac, timingSafeEqual, BufferShim } = ${modVarName('browser-sdk/sha256-pure.mjs')};
  const notInBrowser = (name) => () => {
    throw new Error(name + ' is unavailable in zero-Node browser runtime');
  };
  return {
    'node:crypto': {
      createHash,
      createHmac,
      timingSafeEqual,
      createPrivateKey: notInBrowser('createPrivateKey'),
      createPublicKey: notInBrowser('createPublicKey'),
      generateKeyPairSync: notInBrowser('generateKeyPairSync'),
      sign: notInBrowser('crypto.sign'),
      verify: notInBrowser('crypto.verify'),
    },
    'node:fs': {
      existsSync: () => false,
      mkdirSync: () => {},
      readFileSync: notInBrowser('readFileSync'),
      writeFileSync: notInBrowser('writeFileSync'),
      renameSync: notInBrowser('renameSync'),
      readdirSync: () => [],
    },
    'node:path': {
      basename: (p, ext = '') => {
        const s = String(p ?? '').replace(/\\\\/g, '/');
        const idx = s.lastIndexOf('/');
        let base = idx >= 0 ? s.slice(idx + 1) : s;
        if (ext && base.endsWith(ext)) {
          base = base.slice(0, base.length - ext.length);
        }
        return base;
      },
      dirname: (p) => String(p).split('/').slice(0, -1).join('/') || '.',
      extname: (p) => {
        const s = String(p ?? '').replace(/\\\\/g, '/');
        const slash = s.lastIndexOf('/');
        const base = slash >= 0 ? s.slice(slash + 1) : s;
        const dot = base.lastIndexOf('.');
        return dot > 0 ? base.slice(dot) : '';
      },
      join: (...parts) => parts.filter(Boolean).join('/'),
      resolve: (...parts) => parts.filter(Boolean).join('/'),
    },
    'node:os': {
      tmpdir: () => '/tmp',
    },
    'node:url': {
      fileURLToPath: (u) => String(u),
      pathToFileURL: (p) => ({ href: String(p) }),
    },
    'node:child_process': {
      spawnSync: notInBrowser('spawnSync'),
      execFileSync: notInBrowser('execFileSync'),
    },
    buffer: {
      Buffer: BufferShim,
    },
  };
})();
`);

  chunks.push(buildBundledIslParser());

  for (const relPath of MODULE_ORDER) {
    if (relPath === 'browser-sdk/sha256-pure.mjs') continue;
    const absPath = resolve(PACKAGES_DIR, relPath);
    const modSrc = readFileSync(absPath, 'utf8');
    chunks.push(transformModuleSource(relPath, modSrc));
  }

  const sdkMod = modVarName('browser-sdk/index.mjs');
  chunks.push(`export const {
  PRESETS,
  LEGACY_SNIPPETS,
  compileInBrowser,
  challengeInBrowser,
  renderLensInBrowser,
  diffInBrowser,
  emitTargetsInBrowser,
  runKernelInBrowser,
  createKernelSessionInBrowser,
  compileAndRunWasmInBrowser,
  absorbCodeInBrowser,
  detectLanguage,
  analyzeLegacySource,
  synthesizeIslxMigration,
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  SILENT_ASSUMPTION_CATEGORIES,
  DEFECT_CATALOG,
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
} = ${sdkMod};
`);

  const bundleText = chunks.join('\n');
  mkdirSync(dirname(outFile), { recursive: true });
  writeFileSync(outFile, bundleText, 'utf8');
  return { outFile, byteLength: Buffer.byteLength(bundleText, 'utf8') };
}

const isCli =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCli) {
  const res = buildBrowserBundle();
  console.log(`Built ${res.outFile} (${res.byteLength} bytes)`);
}
