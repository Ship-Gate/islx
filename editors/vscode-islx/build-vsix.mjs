import { spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '../..');
const DEFAULT_OUT_PATH = join(REPO_ROOT, 'dist', 'packages', 'islx-language-2.1.0.vsix');

const RUNTIME_PACKAGES = [
  'cli',
  'core',
  'kernel',
  'forge',
  'codegen-rust',
  'codegen-targets',
  'codegen-wasm',
  'codegen-evm',
  'prover-smt',
  'lens',
  'worlds',
  'realizations',
  'absorb',
  'mcp',
  'github-action',
  'challenges',
];

function escapeXml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function shouldIncludeFile(srcPath) {
  const norm = srcPath.replace(/\\/g, '/');
  if (norm.endsWith('.DS_Store') || norm.endsWith('.o')) return false;
  if (norm.includes('/packages/realizations/rust/bin')) return false;
  if (norm.includes('/packages/realizations/rust/target')) return false;
  if (norm.includes('/packages/mcp-pkg')) return false;
  return true;
}

function buildContentTypesXml() {
  return `<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="json" ContentType="application/json" />
  <Default Extension="mjs" ContentType="application/javascript" />
  <Default Extension="js" ContentType="application/javascript" />
  <Default Extension="islx" ContentType="text/plain" />
  <Default Extension="isl" ContentType="text/plain" />
  <Default Extension="md" ContentType="text/markdown" />
  <Default Extension="txt" ContentType="text/plain" />
  <Default Extension="ts" ContentType="text/plain" />
  <Default Extension="py" ContentType="text/plain" />
  <Default Extension="rs" ContentType="text/plain" />
  <Default Extension="sol" ContentType="text/plain" />
  <Default Extension="wasm" ContentType="application/wasm" />
  <Default Extension="vsixmanifest" ContentType="text/xml" />
  <Override PartName="/extension/LICENSE" ContentType="text/plain" />
</Types>
`;
}

function buildVsixManifest(pkg) {
  return `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="${escapeXml(pkg.name)}" Version="${escapeXml(pkg.version)}" Publisher="${escapeXml(pkg.publisher)}" />
    <DisplayName>${escapeXml(pkg.displayName)}</DisplayName>
    <Description xml:space="preserve">${escapeXml(pkg.description)}</Description>
    <Categories>${escapeXml((pkg.categories || []).join(','))}</Categories>
    <Tags>${escapeXml((pkg.keywords || []).join(','))}</Tags>
    <License>extension/LICENSE</License>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="${escapeXml(pkg.engines?.vscode || '^1.85.0')}" />
      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${escapeXml(pkg.repository?.url || '')}" />
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true" />
  </Assets>
</PackageManifest>
`;
}

export function buildVsix({ outPath = DEFAULT_OUT_PATH } = {}) {
  const pkg = JSON.parse(readFileSync(join(__dirname, 'package.json'), 'utf8'));
  const stageDir = mkdtempSync(join(tmpdir(), 'islx-vsix-stage-'));
  const extDir = join(stageDir, 'extension');
  const runtimeDir = join(extDir, '_runtime');

  try {
    mkdirSync(join(extDir, 'syntaxes'), { recursive: true });
    mkdirSync(join(extDir, 'snippets'), { recursive: true });
    mkdirSync(join(runtimeDir, 'packages'), { recursive: true });
    mkdirSync(join(runtimeDir, 'bin'), { recursive: true });

    // Static extension metadata & assets
    for (const rel of [
      'package.json',
      'LICENSE',
      'README.md',
      'language-configuration.json',
      'syntaxes/islx.tmLanguage.json',
      'snippets/islx.code-snippets',
    ]) {
      cpSync(join(__dirname, rel), join(extDir, rel));
    }

    // Self-contained runtime payload inside extension/_runtime/
    writeFileSync(
      join(runtimeDir, 'package.json'),
      `${JSON.stringify({ name: '@ship-gate/islx-vscode-runtime', private: true, type: 'module' }, null, 2)}\n`,
      'utf8',
    );
    cpSync(join(REPO_ROOT, 'bin', 'islx.mjs'), join(runtimeDir, 'bin', 'islx.mjs'));

    for (const pkgName of RUNTIME_PACKAGES) {
      const src = join(REPO_ROOT, 'packages', pkgName);
      if (existsSync(src)) {
        cpSync(src, join(runtimeDir, 'packages', pkgName), {
          recursive: true,
          filter: shouldIncludeFile,
        });
      }
    }

    for (const dirName of ['examples', 'docs']) {
      const src = join(REPO_ROOT, dirName);
      if (existsSync(src)) {
        cpSync(src, join(runtimeDir, dirName), { recursive: true, filter: shouldIncludeFile });
      }
    }

    // Rewrite relative repo paths in staged extension.mjs and lsp-server.mjs only
    const extJs = readFileSync(join(__dirname, 'extension.mjs'), 'utf8')
      .replaceAll('../../packages/', './_runtime/packages/')
      .replaceAll("resolve(__dirname, '..', '..')", "resolve(__dirname, '_runtime')");
    writeFileSync(join(extDir, 'extension.mjs'), extJs, 'utf8');

    const lspJs = readFileSync(join(__dirname, 'lsp-server.mjs'), 'utf8')
      .replaceAll('../../packages/', './_runtime/packages/');
    writeFileSync(join(extDir, 'lsp-server.mjs'), lspJs, 'utf8');

    // Verify staged LSP self-check works standalone from stageDir/extension before packing
    const check = spawnSync(process.execPath, [join(extDir, 'lsp-server.mjs'), '--check'], {
      cwd: extDir,
      encoding: 'utf8',
      timeout: 15000,
    });
    if (check.status !== 0) {
      throw new Error(`Staged VSIX LSP self-check failed (exit ${check.status}): ${check.stderr || check.stdout}`);
    }

    // Open-VSIX manifest & Content_Types
    writeFileSync(join(stageDir, '[Content_Types].xml'), buildContentTypesXml(), 'utf8');
    writeFileSync(join(stageDir, 'extension.vsixmanifest'), buildVsixManifest(pkg), 'utf8');

    const absOut = resolve(process.cwd(), outPath);
    mkdirSync(dirname(absOut), { recursive: true });
    rmSync(absOut, { force: true });

    const zipRes = spawnSync('/usr/bin/zip', ['-rq', absOut, '.'], {
      cwd: stageDir,
      encoding: 'utf8',
      timeout: 30000,
    });
    if (zipRes.error || zipRes.status !== 0) {
      throw new Error(`zip failed creating VSIX: ${zipRes.error?.message || zipRes.stderr}`);
    }

    return { outPath: absOut, id: `${pkg.publisher}.${pkg.name}`, version: pkg.version };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = buildVsix();
  console.log(`Built VSIX: ${res.outPath} (${res.id}@${res.version})`);
}
