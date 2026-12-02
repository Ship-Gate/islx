#!/usr/bin/env node
// Checks a public release asset folder the way a new user meets it, before anything is uploaded.
//
//   node scripts/verify-release-assets.mjs dist/public-release-assets-v3.0.1
//
// 1. SHA256SUMS.txt lists every asset and every digest matches.
// 2. islx-cli-<v>.tgz and islx-mcp-<v>.tgz carry the same version, and so do `islx --version`
//    and the MCP server's serverInfo.version.
// 3. Both tarballs install with npm into an empty prefix, and the README quickstart works:
//    islx init, test, run add 19 23 (= 42), build (build/main.wasm).
// 4. The MCP server answers initialize and tools/list, and islx_compile_decisions returns the same
//    graph hash as `islx check` for the starter. A stale MCP bundle fails here.
// 5. The MCP server refuses a file outside the project it runs in.
// Exits non-zero on the first failed check.

import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

function fail(message) {
  console.error(`FAIL ${message}`);
  process.exit(1);
}

function pass(message) {
  console.log(`PASS ${message}`);
}

function run(cmd, args, cwd) {
  const res = spawnSync(cmd, args, { cwd, encoding: 'utf8', timeout: 120_000 });
  if (res.status !== 0) fail(`${[cmd, ...args].join(' ')}\n${res.stderr || res.stdout}`);
  return res.stdout.trim();
}

function checkSums(dir) {
  const sumsPath = join(dir, 'SHA256SUMS.txt');
  if (!existsSync(sumsPath)) fail(`${sumsPath} is missing`);
  const listed = new Map();
  for (const line of readFileSync(sumsPath, 'utf8').split('\n').filter((l) => l.trim())) {
    const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line.trim());
    if (!m) fail(`malformed SHA256SUMS line: ${line}`);
    listed.set(m[2], m[1]);
  }
  const assets = readdirSync(dir).filter((f) => /\.(tgz|vsix)$/.test(f));
  for (const name of assets) {
    if (!listed.has(name)) fail(`${name} is not listed in SHA256SUMS.txt`);
  }
  for (const [name, digest] of listed) {
    const abs = join(dir, name);
    if (!existsSync(abs)) fail(`SHA256SUMS.txt lists ${name}, which is missing`);
    const actual = createHash('sha256').update(readFileSync(abs)).digest('hex');
    if (actual !== digest) fail(`${name}: SHA256SUMS.txt says ${digest}, file is ${actual}`);
  }
  pass(`SHA256SUMS.txt matches ${listed.size} asset(s)`);
  return assets;
}

function mcpSession(bin, cwd, calls) {
  return new Promise((resolveSession, rejectSession) => {
    const child = spawn(bin, [], { cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    const replies = new Map();
    let buf = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      rejectSession(new Error(`MCP server timed out. stderr: ${stderr.slice(0, 500)}`));
    }, 60_000);
    child.stderr.on('data', (d) => { stderr += d; });
    child.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        if (msg.id != null) replies.set(msg.id, msg);
      }
      if (replies.size === calls.length) {
        clearTimeout(timer);
        child.stdin.end();
        child.kill();
        resolveSession(calls.map((_, idx) => replies.get(idx + 1)));
      }
    });
    calls.forEach(([method, params], idx) => {
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: idx + 1, method, params })}\n`);
      if (method === 'initialize') {
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
      }
    });
  });
}

const assetsDir = resolve(process.argv[2] ?? '');
if (!process.argv[2] || !existsSync(assetsDir)) {
  fail('usage: node scripts/verify-release-assets.mjs <release-assets-dir>');
}

const assets = checkSums(assetsDir);
const cliTgz = assets.find((f) => /^islx-cli-.+\.tgz$/.test(f));
const mcpTgz = assets.find((f) => /^islx-mcp-.+\.tgz$/.test(f));
if (!cliTgz || !mcpTgz) fail('expected islx-cli-<version>.tgz and islx-mcp-<version>.tgz');
const version = cliTgz.slice('islx-cli-'.length, -'.tgz'.length);
if (mcpTgz !== `islx-mcp-${version}.tgz`) fail(`${cliTgz} and ${mcpTgz} carry different versions`);

const scratch = mkdtempSync(join(tmpdir(), 'islx-release-verify-'));
try {
  const prefix = join(scratch, 'prefix');
  run('npm', ['install', '-g', '--prefix', prefix, '--ignore-scripts', '--no-audit', '--no-fund',
    join(assetsDir, cliTgz), join(assetsDir, mcpTgz)], scratch);
  const binDir = process.platform === 'win32' ? prefix : join(prefix, 'bin');
  const islx = join(binDir, 'islx');
  const islxMcp = join(binDir, 'islx-mcp');
  pass(`npm installs ${cliTgz} and ${mcpTgz}`);

  const reported = run(islx, ['--version'], scratch);
  if (reported !== `islx ${version}`) fail(`islx --version printed "${reported}", expected "islx ${version}"`);

  run(islx, ['init', 'demo'], scratch);
  const project = join(scratch, 'demo');
  run(islx, ['test'], project);
  const sum = run(islx, ['run', 'add', '19', '23'], project);
  if (sum !== '42') fail(`islx run add 19 23 printed "${sum}"`);
  run(islx, ['build'], project);
  if (!existsSync(join(project, 'build', 'main.wasm'))) fail('islx build did not write build/main.wasm');
  const cliHash = JSON.parse(run(islx, ['check', '--json'], project)).graphHash;
  if (!/^[0-9a-f]{64}$/.test(cliHash ?? '')) fail('islx check --json returned no graphHash');
  pass(`quickstart works with islx ${version}: init, test, run, build, check`);

  const outside = join(scratch, 'outside.islx');
  copyFileSync(join(project, 'src', 'main.islx'), outside);
  const [init, list, call, escape] = await mcpSession(islxMcp, project, [
    ['initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'release-verify', version } }],
    ['tools/list', {}],
    ['tools/call', { name: 'islx_compile_decisions', arguments: { filePath: 'src/main.islx' } }],
    ['tools/call', { name: 'islx_compile_decisions', arguments: { filePath: outside } }],
  ]);
  const serverVersion = init?.result?.serverInfo?.version;
  if (serverVersion !== version) fail(`islx-mcp reports version ${serverVersion}, expected ${version}`);
  const toolCount = list?.result?.tools?.length ?? 0;
  if (toolCount === 0) fail('islx-mcp tools/list returned no tools');
  const compiled = JSON.parse(call?.result?.content?.[0]?.text ?? '{}');
  if (compiled.graphHash !== cliHash) {
    fail(`islx-mcp graph hash ${compiled.graphHash} differs from islx check ${cliHash}; rebuild the MCP package from the same tree`);
  }
  if (escape?.result?.isError !== true) fail(`islx-mcp read ${outside}, which is outside the project`);
  pass(`islx-mcp ${version}: ${toolCount} tools, graph hash matches the CLI, files outside the project refused`);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
