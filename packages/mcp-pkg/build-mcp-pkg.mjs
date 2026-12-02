import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '../..');
const DIST_DIR = join(__dirname, 'dist');

const REQUIRED_PACKAGES = [
  'mcp',
  'core',
  'kernel',
  'codegen-rust',
  'codegen-targets',
  'codegen-wasm',
  'forge',
  'lens',
  'realizations',
  'worlds',
  'absorb',
  'prover-smt',
];

function shouldIncludeFile(srcPath) {
  const norm = srcPath.replace(/\\/g, '/');
  if (norm.endsWith('.DS_Store') || norm.endsWith('.o')) return false;
  if (norm.includes('/examples/') && norm.endsWith('.mjs')) return false;
  if (norm.includes('/packages/realizations/rust/bin')) return false;
  if (norm.includes('/packages/realizations/rust/target')) return false;
  return true;
}

export function buildMcpPackageDist() {
  rmSync(DIST_DIR, { recursive: true, force: true });
  mkdirSync(join(DIST_DIR, 'packages'), { recursive: true });

  writeFileSync(
    join(DIST_DIR, 'package.json'),
    `${JSON.stringify({ name: '@ship-gate/islx-mcp-runtime', private: true, type: 'module' }, null, 2)}\n`,
    'utf8',
  );

  for (const pkg of REQUIRED_PACKAGES) {
    const src = join(REPO_ROOT, 'packages', pkg);
    const dst = join(DIST_DIR, 'packages', pkg);
    if (!existsSync(src)) {
      throw new Error(`Missing required ISLX package for MCP bundle: ${src}`);
    }
    cpSync(src, dst, { recursive: true, filter: shouldIncludeFile });
  }

  for (const dirName of ['examples', 'docs']) {
    const src = join(REPO_ROOT, dirName);
    if (existsSync(src)) {
      cpSync(src, join(DIST_DIR, dirName), { recursive: true, filter: shouldIncludeFile });
    }
  }

  for (const evidenceFile of ['RELEASE-EVIDENCE-2.0.md', 'RELEASE-EVIDENCE-2.1.md', 'RELEASE-EVIDENCE-1.0.md']) {
    const src = join(REPO_ROOT, evidenceFile);
    if (existsSync(src)) {
      cpSync(src, join(DIST_DIR, evidenceFile));
    }
  }

  return { distDir: DIST_DIR, packages: REQUIRED_PACKAGES };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = buildMcpPackageDist();
  console.log(`Built standalone @ship-gate/islx-mcp dist at ${res.distDir} (${res.packages.length} packages).`);
}
