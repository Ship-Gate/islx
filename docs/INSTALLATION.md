# ISLX Open-Core Installation & Usage Guide (`v3.0.0`)

> **Licensing:** Core language, compiler, target generators, CLI, MCP server, and VS Code/LSP extension are open-source under **`Apache-2.0`**. Advanced legacy absorption (`absorb`), Dual-SMT (`prover-smt`), CEGIS repair, and `crux-engine` modules are source-available under **`Elastic-2.0`** (free for local, CI, and internal company use; see [`LICENSE`](../LICENSE) and [`TRADEMARK.md`](../TRADEMARK.md)).

---

## 1. Install CLI & Standalone MCP Server from GitHub Releases

Requires **Node.js `>= 20.20.2`** (`0` third-party npm runtime dependencies):

```bash
# Install ISLX CLI (@ship-gate/islx) and Standalone MCP Server (@ship-gate/islx-mcp)
npm install -g https://github.com/Ship-Gate/islx/releases/download/v3.0.0/ship-gate-islx-3.0.0.tgz
npm install -g https://github.com/Ship-Gate/islx/releases/download/v3.0.0/ship-gate-islx-mcp-2.1.0.tgz

# Verify CLI & LSP self-check
islx check examples/transfer.islx --decisions examples/decisions.json
islx lsp --check
```

Or download the release assets and verify `SHA256SUMS.txt` offline before installing:

```bash
shasum -a 256 -c SHA256SUMS.txt
npm install -g --offline ./ship-gate-islx-3.0.0.tgz ./ship-gate-islx-mcp-2.1.0.tgz
```

Optional host toolchains invoked via child processes when running unbounded proofs or native builds:
- **Dual-SMT Prover (`islx prove`, `islx gate`):** `z3` (`4.16.0+`) and `cvc5` (`1.3.4+`) on `PATH`
- **Native Target Compilers (`islx build`, `islx evm`):** `rustc`, `tsc`, `python3`, `solc` (`^0.8.24`)

---

## 2. Editor Extension (`.vsix`) & 1-Command MCP Client Setup

### 2.1 Install the Editor Extension (`VS Code`, `Cursor`, `Antigravity`)

Download `islx-language-2.1.0.vsix` from the [`v3.0.0` GitHub Release](https://github.com/Ship-Gate/islx/releases/tag/v3.0.0) (or build from source via `node editors/vscode-islx/build-vsix.mjs`):

```bash
cursor --install-extension islx-language-2.1.0.vsix
code --install-extension islx-language-2.1.0.vsix
agy --install-extension islx-language-2.1.0.vsix
```

### 2.2 Configure MCP (`islx-mcp`)

```bash
# Print config without modifying any files
islx mcp --print-config --client claude-code
islx mcp --print-config --client codex
islx mcp --print-config --client cursor
islx mcp --print-config --client antigravity
islx mcp --print-config --client claude-desktop

# Or opt-in to write into an explicit config file
islx mcp --write-config .mcp.json --client claude-code
```

---

## 3. Self-Hosted CI Pull Request Gate (`islx-gate`)

```yaml
name: ISLX PR Gate

on:
  pull_request:

jobs:
  islx-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - name: Install ISLX Open-Core CLI
        run: npm install -g https://github.com/Ship-Gate/islx/releases/download/v3.0.0/ship-gate-islx-3.0.0.tgz
      - name: Run ISLX Behavioral & Safety Gate
        run: |
          islx gate \
            examples/escrow-vault-evm.islx \
            examples/escrow-vault-v2-safe.islx \
            --owner-approved \
            --evm-upgrade \
            --no-smt
```
