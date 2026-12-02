# Quickstart & MCP Client Setup (`≤5 Minutes`)

> **Default Security Posture:** All ISLX MCP tools run **read-only and untrusted by default** (`islx.mcp.wire/v1`). Tool descriptions never grant write, spend, network, or secret access; global home configs (`$HOME`) are never modified unless you pass an explicit `--write-config <path>`.

---

## 1. Five-Minute First-Receipt Walkthrough

```bash
# 1. Verify Node.js >= 20.20.2
node --version

# 2. Scan an existing code file or underspecified spec read-only to surface blocking ambiguities
node bin/islx.mjs decisions examples/transfer-underspecified.islx

# 3. Challenge & formally prove a resolved specification (Challenger + Z3/cvc5 Dual-SMT)
node bin/islx.mjs check examples/transfer.islx --decisions examples/decisions.json
node bin/islx.mjs prove meridian-escrow/specs/meridian-guard.islx

# 4. Run the 60-second Refusal -> Reviewed Approval -> Receipt Replay + 5-Target Lowering Demo
pnpm run demo:wedge

# 5. Launch the local browser playground & code scanner
node bin/islx.mjs play --port 4173
```

---

## 2. Opt-In MCP Setup Across Supported Clients

Generate or merge configuration for your coding agent **only at an explicit path**:

### Claude Code (`.mcp.json`)
```bash
node bin/islx.mjs mcp --client claude-code --write-config ./.mcp.json
```

### Cursor (`.cursor/mcp.json`)
```bash
node bin/islx.mjs mcp --client cursor --write-config ./.cursor/mcp.json
```

### OpenAI Codex (`.codex/config.toml`)
```bash
# Print TOML block without writing:
node bin/islx.mjs mcp --print-config --client codex

# Or merge [mcp_servers.islx] into a project-local .codex/config.toml:
node bin/islx.mjs mcp --client codex --write-config ./.codex/config.toml
```

### Claude Desktop & Antigravity (Explicit User Opt-In Only)
```bash
# Preview JSON first:
node bin/islx.mjs mcp --print-config --client claude-desktop
node bin/islx.mjs mcp --print-config --client antigravity
```

---

## 3. Published MCP Tools (`packages/mcp/`)

| Tool | Purpose | Default Authority |
| :--- | :--- | :--- |
| `islx_absorb_legacy` | Read-only scan of TS/JS/Py/Rust files to extract silent assumptions & hazards | Read-only |
| `islx_compile_decisions` | Extract blocking structural hazards and allowed decision options | Read-only |
| `islx_challenge_spec` | Run Challenger degenerate-realization checks | Read-only |
| `islx_prove_smt` | Check `QF_LIA` obligations across `Z3` + `cvc5` quorum + non-vacuity | Read-only |
| `islx_simulate_worlds` | Run deterministic multi-seed fault simulation worlds | Seatbelt read-only |
| `islx_build_targets` | Deterministically emit Rust, Strict TS, Python 3, and W3C `.wasm` | Read-only / scratch |
| `islx_behavioral_diff` | Compute semantic & authority behavioral diff across spec revisions | Read-only |
| `islx_forge_discover` | Inspect versioned `.islxpkg` capabilities and provenance envelopes | Read-only |
