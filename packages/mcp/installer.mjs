// 1-Command Agent MCP Configurator for ISLX (`packages/mcp/installer.mjs`).
// Zero external npm dependencies; Node >= 20.20.2 ESM.
// Safely generates and merges `mcpServers.islx` ONLY at an explicit `targetPath`.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_REPO_ROOT = resolve(__dirname, '..', '..');

// An npm or npx install lives under node_modules. Its absolute path differs on every machine and
// moves when Node is upgraded, so a config that names it breaks; point clients at the published
// @islx/mcp package instead, pinned to this version so every teammate verifies with the same parser.
function isPackageInstall(root) {
  return root.split(sep).includes('node_modules');
}

function publishedServerEntry(root) {
  let version = null;
  try {
    version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version ?? null;
  } catch {
    // Unpinned is still portable.
  }
  const spec = version ? `@islx/mcp@${version}` : '@islx/mcp';
  // Native Windows clients cannot spawn npx (a .cmd shim) directly.
  return platform() === 'win32'
    ? { command: 'cmd', args: ['/c', 'npx', '-y', spec] }
    : { command: 'npx', args: ['-y', spec] };
}

export const SUPPORTED_MCP_CLIENTS = Object.freeze([
  'claude-code',
  'cursor',
  'claude-desktop',
  'antigravity',
  'codex',
]);

function normalizeClient(client = 'claude-code') {
  const normalized = String(client || 'claude-code').trim().toLowerCase();
  if (!SUPPORTED_MCP_CLIENTS.includes(normalized)) {
    throw new Error(
      `Unsupported MCP client "${client}". Supported clients: ${SUPPORTED_MCP_CLIENTS.join(', ')}`,
    );
  }
  return normalized;
}

function resolveSuggestedTargetPath(client, repoRoot) {
  const home = homedir();
  switch (client) {
    case 'claude-code':
      return {
        defaultRelativePath: '.mcp.json',
        suggestedTargetPath: join(repoRoot, '.mcp.json'),
      };
    case 'cursor':
      return {
        defaultRelativePath: '.cursor/mcp.json',
        suggestedTargetPath: join(repoRoot, '.cursor', 'mcp.json'),
      };
    case 'claude-desktop': {
      const osPlatform = platform();
      let desktopPath;
      if (osPlatform === 'darwin') {
        desktopPath = join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
      } else if (osPlatform === 'win32') {
        desktopPath = join(
          process.env.APPDATA || join(home, 'AppData', 'Roaming'),
          'Claude',
          'claude_desktop_config.json',
        );
      } else {
        desktopPath = join(home, '.config', 'Claude', 'claude_desktop_config.json');
      }
      return {
        defaultRelativePath: null,
        suggestedTargetPath: desktopPath,
      };
    }
    case 'antigravity':
      return {
        defaultRelativePath: null,
        suggestedTargetPath: join(home, '.gemini', 'antigravity', 'mcp_config.json'),
        configFormat: 'json',
      };
    case 'codex':
      return {
        defaultRelativePath: '.codex/config.toml',
        suggestedTargetPath: join(repoRoot, '.codex', 'config.toml'),
        configFormat: 'toml',
      };
    default:
      return { defaultRelativePath: '.mcp.json', suggestedTargetPath: join(repoRoot, '.mcp.json'), configFormat: 'json' };
  }
}

function escapeTomlString(str) {
  return String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function renderCodexTomlBlock(islxServerEntry) {
  const argsList = (islxServerEntry.args || []).map((a) => `"${escapeTomlString(a)}"`).join(', ');
  const lines = [
    '[mcp_servers.islx]',
    `command = "${escapeTomlString(islxServerEntry.command)}"`,
    `args = [${argsList}]`,
  ];
  const envEntries = Object.entries(islxServerEntry.env || {});
  if (envEntries.length > 0) {
    lines.push('', '[mcp_servers.islx.env]');
    for (const [k, v] of envEntries) {
      lines.push(`${k} = "${escapeTomlString(v)}"`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function mergeCodexToml(existingToml, islxServerEntry) {
  const block = renderCodexTomlBlock(islxServerEntry).trimEnd();
  if (!existingToml || existingToml.trim().length === 0) {
    return `${block}\n`;
  }
  // Strip any preexisting [mcp_servers.islx] or [mcp_servers.islx.env] sections cleanly while keeping all other sections
  const lines = existingToml.replace(/\r\n/g, '\n').split('\n');
  const kept = [];
  let skippingIslxSection = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^\[.+\]$/.test(trimmed)) {
      skippingIslxSection = /^\[mcp_servers\.islx(?:\..+)?\]$/.test(trimmed);
    }
    if (!skippingIslxSection) {
      kept.push(line);
    }
  }
  const prefix = kept.join('\n').trimEnd();
  return prefix.length > 0 ? `${prefix}\n\n${block}\n` : `${block}\n`;
}

/**
 * Generates an MCP client configuration payload for the ISLX stdio MCP server.
 * Supports `'claude-code'` (`.mcp.json`), `'cursor'` (`.cursor/mcp.json`),
 * `'claude-desktop'`, `'antigravity'`, and `'codex'` (`.codex/config.toml`).
 */
export function generateMcpClientConfig(client = 'claude-code', { repoRoot } = {}) {
  const normalizedClient = normalizeClient(client);
  const resolvedRepoRoot = repoRoot ? resolve(String(repoRoot)) : DEFAULT_REPO_ROOT;
  const serverEntryPath = resolve(resolvedRepoRoot, 'packages', 'mcp', 'server.mjs');
  const installed = isPackageInstall(resolvedRepoRoot);
  // Project-level configs belong in the user's project, not inside node_modules.
  const { defaultRelativePath, suggestedTargetPath, configFormat = 'json' } = resolveSuggestedTargetPath(
    normalizedClient,
    installed ? process.cwd() : resolvedRepoRoot,
  );

  const islxServerEntry = installed
    ? publishedServerEntry(resolvedRepoRoot)
    : {
        command: 'node',
        args: [serverEntryPath],
        env: {
          ISLX_REPO_ROOT: resolvedRepoRoot,
        },
      };

  const config = {
    mcpServers: {
      islx: islxServerEntry,
    },
  };

  return {
    client: normalizedClient,
    configFormat,
    repoRoot: resolvedRepoRoot,
    serverEntryPath,
    defaultRelativePath,
    suggestedTargetPath,
    mcpServers: config.mcpServers,
    config,
    ...(configFormat === 'toml' ? { tomlSnippet: renderCodexTomlBlock(islxServerEntry) } : {}),
  };
}

/**
 * Safely merges `mcpServers.islx` into an existing JSON file ONLY at explicit `targetPath`.
 * Never reads or writes global home config files unless `targetPath` is explicitly passed.
 */
export function writeMcpClientConfig({
  client = 'claude-code',
  targetPath,
  repoRoot,
} = {}) {
  if (!targetPath || typeof targetPath !== 'string' || targetPath.trim().length === 0) {
    throw new Error(
      'writeMcpClientConfig requires an explicit non-empty targetPath; global home configs are never touched implicitly.',
    );
  }

  const generated = generateMcpClientConfig(client, { repoRoot });
  const resolvedTargetPath = resolve(targetPath);
  const existed = existsSync(resolvedTargetPath);

  if (generated.configFormat === 'toml') {
    const existingRaw = existed ? readFileSync(resolvedTargetPath, 'utf8') : '';
    const mergedToml = mergeCodexToml(existingRaw, generated.mcpServers.islx);
    mkdirSync(dirname(resolvedTargetPath), { recursive: true });
    writeFileSync(resolvedTargetPath, mergedToml, 'utf8');
    const serverMatches = [...mergedToml.matchAll(/^\[mcp_servers\.([A-Za-z0-9_-]+)\]\s*$/gm)].map((m) => m[1]);
    return {
      ok: true,
      client: generated.client,
      configFormat: 'toml',
      targetPath: resolvedTargetPath,
      created: !existed,
      mergedServerKeys: [...new Set(serverMatches)],
      toml: mergedToml,
      config: generated.config,
    };
  }

  let baseConfig = {};
  if (existed) {
    const raw = readFileSync(resolvedTargetPath, 'utf8');
    if (raw.trim().length > 0) {
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        throw new Error(
          `Existing MCP config at ${resolvedTargetPath} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error(`Existing MCP config at ${resolvedTargetPath} must be a JSON object.`);
      }
      baseConfig = parsed;
    }
  }

  const existingServers =
    baseConfig.mcpServers && typeof baseConfig.mcpServers === 'object' && !Array.isArray(baseConfig.mcpServers)
      ? baseConfig.mcpServers
      : {};

  const mergedConfig = {
    ...baseConfig,
    mcpServers: {
      ...existingServers,
      islx: generated.mcpServers.islx,
    },
  };

  mkdirSync(dirname(resolvedTargetPath), { recursive: true });
  writeFileSync(resolvedTargetPath, `${JSON.stringify(mergedConfig, null, 2)}\n`, 'utf8');

  return {
    ok: true,
    client: generated.client,
    targetPath: resolvedTargetPath,
    created: !existed,
    mergedServerKeys: Object.keys(mergedConfig.mcpServers),
    config: mergedConfig,
  };
}
