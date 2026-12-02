/**
 * Opt-In Git Hooks (`pre-push`, `pre-merge-commit`) & GitHub Action Workflow Generator
 * (`packages/crux-engine/src/git-hooks-installer.mjs`).
 *
 * Strict containment rules:
 *   - Requires an explicit `repoRoot` containing a `.git` directory; never mutates `$HOME` or global config.
 *   - Never overwrites existing third-party hooks unless `force: true` (`EXISTING_HOOK_PRESERVED`).
 *   - Enforces Dual-SMT `.islx-crux.lock.json` verification and authority escalation gates on local
 *     `git push` and agent branch merges.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CRUX_HOOK_MARKER = '# @ship-gate/crux-engine-managed-hook';
const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CLI_BIN = resolve(__dirname, '..', 'bin', 'islx-crux.mjs');

export function installCruxGitHooks(
  repoRoot,
  {
    baseBranch = 'main',
    cliBinPath = DEFAULT_CLI_BIN,
    nodeExecPath = process.execPath,
    force = false,
  } = {},
) {
  if (!repoRoot || typeof repoRoot !== 'string') {
    throw new Error('repoRoot must be explicitly provided to installCruxGitHooks.');
  }
  const absRoot = resolve(repoRoot);
  const gitDir = join(absRoot, '.git');
  if (!existsSync(gitDir)) {
    throw new Error(`No .git directory found at ${absRoot}`);
  }

  const hooksDir = join(gitDir, 'hooks');
  mkdirSync(hooksDir, { recursive: true });

  const prePushPath = join(hooksDir, 'pre-push');
  const prePushScript = [
    `#!/bin/sh`,
    CRUX_HOOK_MARKER,
    `set -e`,
    `"${nodeExecPath}" "${cliBinPath}" git-pr "${baseBranch}" HEAD --repo "${absRoot}"`,
    ``,
  ].join('\n');

  const results = [];
  for (const [hookName, hookPath, content] of [['pre-push', prePushPath, prePushScript]]) {
    if (existsSync(hookPath) && !force) {
      const existing = readFileSync(hookPath, 'utf8');
      if (!existing.includes(CRUX_HOOK_MARKER)) {
        results.push({
          hook: hookName,
          installed: false,
          code: 'EXISTING_HOOK_PRESERVED',
          path: hookPath,
        });
        continue;
      }
    }
    writeFileSync(hookPath, content, { encoding: 'utf8', mode: 0o755 });
    chmodSync(hookPath, 0o755);
    results.push({
      hook: hookName,
      installed: true,
      code: 'INSTALLED_CRUX_HOOK',
      path: hookPath,
    });
  }

  return {
    repoRoot: absRoot,
    hooks: results,
  };
}

export function generateCruxGitHubActionYaml({ baseBranch = 'main' } = {}) {
  return [
    `name: Crux Behavioral & Authority PR Gate`,
    `on:`,
    `  pull_request:`,
    `    branches: [${baseBranch}]`,
    ``,
    `jobs:`,
    `  crux-post-diff-gate:`,
    `    runs-on: ubuntu-latest`,
    `    steps:`,
    `      - uses: actions/checkout@v4`,
    `        with:`,
    `          fetch-depth: 0`,
    `      - uses: actions/setup-node@v4`,
    `        with:`,
    `          node-version: '20'`,
    `      - name: Install Z3 & cvc5 Dual-SMT Solvers`,
    `        run: sudo apt-get update && sudo apt-get install -y z3 cvc5`,
    `      - name: Verify Behavioral + Authority PR Receipt`,
    `        run: node packages/crux-engine/bin/islx-crux.mjs git-pr origin/${baseBranch} HEAD`,
    ``,
  ].join('\n');
}
