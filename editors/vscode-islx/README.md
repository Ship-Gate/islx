# ISLX Language Extension for VS Code, Cursor & Antigravity

Zero-dependency language support, live formal diagnostics, hover intelligence, 1-click quick-fixes, and MCP integration for `.islx` (Executable Intent Specification Language).

## Features

- **TextMate Syntax Highlighting & Folding (`syntaxes/islx.tmLanguage.json`, `language-configuration.json`)**
  - Highlights `domain`, `entity`, `behavior`, `invariants`, `preconditions`, `postconditions`, `decisions`, `implementation`, `fn`, `use capability`, `perform`, types (`String`, `Int`, `Address`, `Boolean`, `Bytes`, `List`, `Map`), and operators.
- **Zero-Dependency `.islx` Language Server (`lsp-server.mjs`)**
  - **Parse / Syntax Diagnostics (`severity: 1`)**: Exact line/column diagnostics from the ISL parser and executable kernel parser.
  - **Unresolved Decision Compiler Hazards (`severity: 2`)**: Plain-English warnings explaining unlocked business choices and valid policy options.
  - **Challenger Loophole Detection (`severity: 1`, `CHALLENGER_LOOPHOLE`)**: Names the exact degenerate or fuzzed exploit witness that escaped weak contracts.
  - **Algebraic Effect Verification (`severity: 1`)**: Catches undeclared `perform <effect>` calls in `implementation { ... }` functions.
  - **Rich Hover (`textDocument/hover`)**: Hover `domain`, `entity`, `behavior`, `decisions`, `invariants`, or `implementation` for plain-English safety guarantees, resolved vs. unresolved decisions, Challenger status, and Rust/TypeScript/Python/WebAssembly/Solidity target readiness.
  - **1-Click Quick-Fix Code Actions (`textDocument/codeAction`)**: Inserts `decisions { ... }` blocks locking each recommended policy option.
- **Commands (`package.json`)**
  - `ISLX: Challenge Current File` (`islx.challengeCurrentFile`)
  - `ISLX: Prove Current File (Dual-SMT Z3 + cvc5)` (`islx.proveCurrentFileSmt`)
  - `ISLX: Copy Agent MCP Config` (`islx.copyMcpConfig`)

## Running the Language Server Directly

```bash
node editors/vscode-islx/lsp-server.mjs
# or run the built-in self-check:
node editors/vscode-islx/lsp-server.mjs --check
```

## 1-Command Agent MCP Setup

Generate or merge `mcpServers.islx` for Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`), Claude Desktop, or Antigravity using `packages/mcp/installer.mjs`:

```js
import { generateMcpClientConfig, writeMcpClientConfig } from './packages/mcp/index.mjs';

const cfg = generateMcpClientConfig('claude-code');
writeMcpClientConfig({ client: 'claude-code', targetPath: './.mcp.json' });
```
