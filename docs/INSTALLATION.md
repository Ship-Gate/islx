# ISLX Installation & Usage Guide

> **Note on Licensing & Distribution:** This public repository (`Ship-Gate/islx`) provides the language overview, declarative `.islx` specimens, and benchmark data and a standalone verifier under the MIT License. The ISLX compiler, Challenger, Dual-SMT Prover, `absorb` engine, MCP server, LSP server, and multi-target generators (`@ship-gate/islx`, `@ship-gate/islx-mcp`, `islx-language`, `Ship-Gate/islx-core`) are proprietary software distributed privately to authorized users via GitHub Packages (`https://npm.pkg.github.com`).

---

## 1. Instant Zero-Install Browser Playground & Legacy Code Scanner

You can try ISLX immediately in your browser with **zero installation** at:

- **[https://islx.dev/play](https://islx.dev/play)**

The playground executes the client-side compiler, Tier-1 Challenger, Behavioral Lens, multi-target lowering preview, and native `WebAssembly.instantiate` kernel runner directly in your browser. It also includes **"Check Your Own Code" (`absorb`)** to scan TypeScript, Python, or Rust snippets for silent financial/concurrency/bounds assumptions and synthesize a verified `.islx` specification.

---

## 2. Authorized Private Package Installation (GitHub Packages)

Authorized teams install the ISLX CLI (`@ship-gate/islx`) and standalone MCP server (`@ship-gate/islx-mcp`) from the private `@ship-gate` scope on **GitHub Packages** (`https://npm.pkg.github.com`).

> **Need access?** Request Early Access on **[https://islx.dev](https://islx.dev)**.

### 2.1 Configure `.npmrc`

Add this registry mapping to your user `~/.npmrc`. Set `NODE_AUTH_TOKEN` in your shell to a GitHub personal access token (classic) with `read:packages` and a GitHub account authorized to read the packages.

```ini
@ship-gate:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

### 2.2 Install Globally

Requires **Node.js >= 20.20.2** (ESM, zero third-party npm runtime dependencies):

```bash
npm install -g @ship-gate/islx@2.1.0 @ship-gate/islx-mcp@2.1.0
```

Authorized users can also download both npm tarballs and the SHA-256 manifest from the [private 2.1 release](https://github.com/Ship-Gate/islx-core/releases/tag/islx-v2.1.0). Download the VSIX alongside the tarballs so the checksum command can verify all three files.

```bash
shasum -a 256 -c SHA256SUMS.txt
npm install -g --offline ./ship-gate-islx-2.1.0.tgz ./ship-gate-islx-mcp-2.1.0.tgz
islx lsp --check
```

Optional host toolchains used by specific compilation/verification subcommands:
- **Dual-SMT Prover (`islx prove`, `islx gate`):** `z3` (`4.16.0+`) and `cvc5` (`1.3.4+`) on `PATH`
- **Native Targets (`islx build`, `islx evm`):** `rustc` (for ARM64 Rust), `tsc` (for Strict TypeScript), `python3`, `solc` (for Solidity `^0.8.24`)

### 2.3 CLI Command Reference

| Command | Purpose |
|---|---|
| `islx check <file.islx> [--decisions file.json] [--approvals file.json] [--json]` | Parse `.islx`, detect structural hazards, and verify Ed25519 approvals & SHA-256 lineage. |
| `islx decisions <file.islx> [--decisions file.json] [--strict] [--json]` | Inspect resolved vs. unresolved blocking structural decisions. |
| `islx challenge <file.islx> [--decisions file.json] [--json]` | Run the zero-token Tier-1 Challenger & 64-trial boundary fuzzer (`0` loopholes required). |
| `islx prove [<file.islx>] [--decisions file.json] [--timeout 5000] [--json]` | Run unbounded Dual-SMT verification (**Z3 4.16 + cvc5 1.3.4** fail-closed quorum). |
| `islx absorb <file.ts\|.py\|.rs> [--lock-recommended] [--decisions file.json] [--out dir] [--targets rust,typescript,python,wasm] [--json]` | Analyze legacy TS/Python/Rust code for silent assumptions and synthesize verified `.islx` + drop-in replacements. |
| `islx build <file.islx> [--targets rust,typescript,python] [--out build] [--decisions file.json] [--json]` | Lower deterministically (`0` target-codegen LLM tokens) across ARM64 Rust, Strict TypeScript, and Python 3. |
| `islx wasm [--file examples/wasm-kernels.islx] [--out file.wasm] [--json]` | Compile deterministic W3C `.wasm` binary and verify bit-exact parity against the Reference Kernel. |
| `islx evm [<file.islx>] [--upgrade after.islx] [--decisions file.json] [--after-decisions file.json] [--owner-approved] [--out file.sol] [--json]` | Emit Solidity `^0.8.24` (ERC-7201 namespaced storage) and run the GuardeFi storage/invariant upgrade gate. |
| `islx gate [<before.islx>] [<after.islx>] [--owner-approved] [--evm-upgrade] [--decisions file.json] [--comment-out file] [--no-smt] [--json]` | Run the `islx-gate` CI PR behavioral, Challenger, SMT, and EVM upgrade gate. |
| `islx mcp [--print-config [--client claude-code\|cursor\|claude-desktop\|antigravity]] [--write-config path] [--json]` | Start the zero-dependency JSON-RPC 2.0 stdio MCP server (`islx-mcp`) or print/merge client configs. |
| `islx lsp [--check] [--json]` | Start the `.islx` JSON-RPC 2.0 Language Server over stdio (diagnostics, hover, quick-fixes). |

Additional ecosystem & benchmark commands: `islx worlds`, `islx lens`, `islx diff`, `islx replay`, `islx run`, `islx forge`, `islx vault`, `islx dogfood`, `islx falsify`, `islx jargonaut`, `islx wholestack`.

---

## 3. Editor Extension (`.vsix`) & 1-Command MCP Setup

### 3.1 Install the `.vsix` Extension

Download `islx-language-2.1.0.vsix` from the [private 2.1 release](https://github.com/Ship-Gate/islx-core/releases/tag/islx-v2.1.0). The extension provides syntax highlighting, snippets, live diagnostics, hover, and quick fixes for `.islx` files.

```bash
# Cursor
cursor --install-extension islx-language-2.1.0.vsix

# VS Code
code --install-extension islx-language-2.1.0.vsix

# Antigravity
agy --install-extension islx-language-2.1.0.vsix
```

### 3.2 Configure MCP (`islx-mcp`)

Generate or merge the `mcpServers.islx` entry cleanly with one command:

```bash
# Print config for your client
islx mcp --print-config --client claude-code
islx mcp --print-config --client cursor
islx mcp --print-config --client antigravity
islx mcp --print-config --client claude-desktop

# Or merge directly into a target config file
islx mcp --write-config .mcp.json --client claude-code
islx mcp --write-config .cursor/mcp.json --client cursor
```

When using the globally installed `@ship-gate/islx-mcp` package, `.mcp.json` (Claude Code) or `.cursor/mcp.json` (Cursor) or `~/.gemini/antigravity/mcp_config.json` (Antigravity) can invoke `islx-mcp` directly:

```json
{
  "mcpServers": {
    "islx": {
      "command": "islx-mcp",
      "args": []
    }
  }
}
```

Available MCP tools (`8` total): `islx_absorb_legacy`, `islx_compile_decisions`, `islx_challenge_spec`, `islx_prove_smt`, `islx_simulate_worlds`, `islx_build_targets`, `islx_behavioral_diff`, `islx_forge_discover`.

---

## 4. CI Pull Request Gate (`islx-gate`)

Run `islx gate` in CI to block unapproved normative changes, Challenger loopholes, Dual-SMT falsifications, or unsafe ERC-7201 storage slot reorderings on pull requests:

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
          node-version: "20.20.2"
          registry-url: "https://npm.pkg.github.com"
          scope: "@ship-gate"

      - name: Install ISLX CLI
        env:
          NODE_AUTH_TOKEN: ${{ secrets.ISLX_PACKAGES_TOKEN }}
        run: npm install -g @ship-gate/islx@2.1.0

      - name: Run ISLX Behavioral & Safety Gate
        run: |
          islx gate \
            examples/escrow-vault-evm.islx \
            examples/escrow-vault-v2-safe.islx \
            --owner-approved \
            --evm-upgrade \
            --no-smt \
            --comment-out islx-pr-comment.md
```

Exit codes: `0` (`PASS`) or `1` (`BLOCK` — fails closed on unresolved structural hazards, Challenger loopholes, safety axiom violations, ERC-7201 slot collisions, or Dual-SMT `FALSIFIED_SMT` counterexamples).
