# Quickstart & MCP Client Setup (`≤5 Minutes`)

> **Default Security Posture:** All ISLX MCP tools run **read-only and untrusted by default** (`islx.mcp.wire/v1`). Tool descriptions never grant write, spend, network, or secret access; global home configs (`$HOME`) are never modified unless you pass an explicit `--write-config <path>`.

---

## Create your first project

With this build of `islx` on your PATH, create and run the starter project.

```sh
islx init my-law
cd my-law
islx test
islx run add 19 23
islx build
```

The starter contains `src/main.islx` and two runnable cases in `tests/main.test.json`. The function call prints `42`. The build writes `build/main.wasm`. These commands need Node.js 20.20.2 or newer. From a checkout, you can use `node /path/to/islx/bin/islx.mjs` in place of `islx`.

Edit the implementation in `src/main.islx` and run `islx test` again. Use `islx check` to surface decisions. The Open-Core edition includes `islx prove` to check the implementation against its contracts. When a failed proof gives concrete integer inputs for an exported function, `islx prove` shows a command to replay them. Proofs require Z3 and cvc5. `islx doctor` shows which tools are available.

### Write a test case

Each case names an exported function, passes positional arguments, and specifies its expected result. ISLX reports exact `i64` results as decimal strings. Pass integers outside JavaScript's safe range as quoted decimal strings in JSON.

```json
{
  "cases": [
    { "name": "adds two numbers", "method": "add", "args": [19, 23], "expect": "42" }
  ]
}
```

Use `"throws": "message fragment"` in place of `expect` for a case that should trap. Run `islx test --match negative` to filter by case name or `islx test --json` for CI. Failed cases return exit code 1.

### Project settings

Commands find the nearest `islx.json` in the current directory or its parents. The starter sets `source`, `tests`, and `targets`. Set `decisions` to load a decisions file automatically or `outDir` to change the build directory. Paths in `islx.json` are relative to that file. Use `--targets`, `--out`, `--cases`, or `--decisions` for a one-run override.

Pass a source file explicitly for one-off work, for example `islx build spec.islx --targets wasm`. With an explicit source, `islx test` looks for a sibling `spec.test.json` unless you pass `--cases`.

## Review a TypeScript branch

Run `islx pr` from an existing Git checkout with the Open-Core CLI. Boundary replay needs Node.js and Git and uses committed source directly.

```sh
islx pr
islx pr origin/main HEAD --json
```

By default, review starts at the merge base of the default branch and `HEAD`. On the default branch itself, it checks the latest commit against its parent. Passing two refs compares those exact snapshots. The receipt records both commit hashes.

When a refund cutoff changes from `> 30` to `>= 30`, tests at day 29 and day 31 can still pass. Boundary replay finds day 30 and shows the changed result, such as `refundCents(10000, 30)` returning `10000` on base and `0` on head. Use the reported file, line, and inputs to add a regression test.

Review checks changed, exported functions it can isolate, including loop-free integer calculations and simple boolean or string decisions. A replay confirms a difference at one concrete input. Inconclusive and unsupported changes stay visible as review items. `REVIEW_REQUIRED` and `NO_SHIP` return exit code 1. Add `--no-smt` to disable optional SMT and worktree merge checks.

### Three-stage workflow by edition

The Tier 1 Community export contains the project CLI, compiler, and core MCP server. Open-Core includes Tier 2 policy and review tools. Tier 3 adds the commercial registry.

1. **Decide before coding (Open-Core).** Use `islx crux` to surface policy choices. A human decision can be captured in a signed `.islx-crux.lock.json`.
2. **Review the code change (Open-Core).** Use `islx pr` to compare commits and replay concrete differences with Node.js and Git. When a signed lock is present, dual SMT checks the reviewed implementation against that policy.
3. **Promote proven code (Commercial).** VIC promotion requires an approved review, a human-approved signed lock, and dual-SMT verification of the capability in that review. Bounded replay feeds review and regression tests. Registry eligibility comes from the signed law and proof.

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
