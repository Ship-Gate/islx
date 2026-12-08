<p align="center">
  <a href="https://islx.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://islx.dev/logo-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="https://islx.dev/logo.png">
      <img alt="ISLX" src="https://islx.dev/logo.png" width="290">
    </picture>
  </a>
</p>

<h1 align="center">ISLX — Intelligence That Accumulates</h1>

<p align="center">
  <strong>Tests check the inputs you thought of. ISLX checks every input you allow.</strong><br>
  Stop paying AI models to re-solve the same logic. Write critical business rules once, prove them with dual SMT solvers (Z3 + cvc5), compile deterministically to 5 languages with 0 LLM tokens, scan existing code &amp; TypeScript PRs, and give AI coding agents a verified execution layer.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@islx/cli"><img src="https://img.shields.io/npm/v/@islx/cli?label=%40islx%2Fcli&color=cb3837" alt="@islx/cli" height="20"></a>&nbsp;<a href="https://www.npmjs.com/package/@islx/mcp"><img src="https://img.shields.io/npm/v/@islx/mcp?label=%40islx%2Fmcp&color=cb3837" alt="@islx/mcp" height="20"></a>&nbsp;<a href="https://github.com/Ship-Gate/islx/actions/workflows/verify-benchmarks.yml"><img src="https://github.com/Ship-Gate/islx/actions/workflows/verify-benchmarks.yml/badge.svg" alt="CI" height="20"></a>&nbsp;<a href="https://nodejs.org"><img src="https://img.shields.io/badge/node-%3E%3D20.20.2-339933" alt="Node.js >=20.20.2" height="20"></a>&nbsp;<a href="package.json"><img src="https://img.shields.io/badge/dependencies-0-2ea44f" alt="0 Dependencies" height="20"></a>&nbsp;<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0%20%2F%20Elastic--2.0-blue" alt="License" height="20"></a>
</p>

<p align="center">
  <a href="https://islx.dev"><strong>Website</strong></a> ·
  <a href="https://islx.dev/play"><strong>Playground</strong></a> ·
  <a href="#quickstart-5-minutes"><strong>Quickstart</strong></a> ·
  <a href="#already-have-code"><strong>Existing Code</strong></a> ·
  <a href="#connect-your-coding-agent-mcp"><strong>Coding Agents (MCP)</strong></a> ·
  <a href="#faq"><strong>FAQ</strong></a> ·
  <a href="#benchmarks"><strong>Benchmarks</strong></a>
</p>

<p align="center">
  <img src="docs/assets/islx-demo.gif" alt="islx test passes 2 of 2, then islx prove finds the input a=1000000, b=-62 that breaks add()" width="880">
</p>

---

## Why ISLX?

- **Tests sample. Proofs cover.** A test suite checks a handful of inputs. `islx prove` asks two independent SMT solvers (**Z3** and **cvc5**) whether *any* allowed input breaks the contract. If one does, you get the exact counterexample as a one-line replay command.
- **Stop renting the same intelligence.** AI coding agents re-read codebases, re-derive rules, and loop on compiler errors every session. ISLX turns solved work into verified assets you own, prove once, and execute at **0 model tokens** with offline-verifiable Ed25519 receipts.
- **Adopt one module, not a new stack.** Run `islx absorb` on an existing `.ts`, `.py`, or `.rs` file to find defects and draft a contract, or run `islx pr` inside a TypeScript Git repo to catch boundary regressions on pull requests. Keep the rest of your codebase as it is.
- **Zero runtime bloat.** `0` third-party npm dependencies (`"dependencies": {}`). Runs on **Node.js `>= 20.20.2`**.

```mermaid
flowchart LR
  subgraph Entry["Start Where You Already Work"]
    A["AI Coding Agents<br/>Claude Code · Cursor · Codex · Antigravity"]
    B["Existing Repos<br/>islx absorb · islx pr"]
    C["Critical Logic<br/>.islx Contracts"]
  end

  subgraph Core["ISLX Verification & Compilation Layer"]
    D["Challenger &<br/>Human Decisions"]
    E["Dual-SMT Prover<br/>Z3 + cvc5 Must Agree"]
    F["Deterministic ProgramIR<br/>+ Ed25519 Receipts"]
    D --> E --> F
  end

  subgraph Out["Owned Outputs (0 Target LLM Tokens)"]
    G["5 Targets<br/>Wasm · TS · Rust · Python · Solidity"]
    H["0-Token Capabilities<br/>& Verified MCP Execution"]
    I["CI PR Gate<br/>GitHub Action"]
  end

  A --> Core
  B --> Core
  C --> Core
  F --> G
  F --> H
  F --> I
```

---

## Quickstart (5 Minutes)

Requires **Node.js `>= 20.20.2`** (`0` npm dependencies):

```bash
npx @islx/cli init my-app && cd my-app
npx @islx/cli test            # 2 passed, 0 failed
npx @islx/cli prove           # PROVEN_DUAL_SMT
npx @islx/cli run add 19 23   # 42
npx @islx/cli build           # build/main.wasm
```

*(Install globally with `npm install -g @islx/cli` to use `islx` directly, or try zero-install in the **[Browser Playground](https://islx.dev/play)**.)*

`init` scaffolds both a runnable starter project (`islx.json`, `src/main.islx`, `tests/main.test.json`) and an `.islx/` workspace (Ed25519 keys, state runtime, and authority ledger). The contract lives right next to the code in `src/main.islx`:

```islx
export fn add(a, b)
  requires a >= -1000000n && a <= 1000000n && b >= -1000000n && b <= 1000000n
  ensures result == a + b
{
  return i64(a) + i64(b);
}
```

`requires` is what callers promise. `ensures` is what the function promises back. Plant the edge-case bug from the demo above (`if (i64(a) > i64(999999)) return i64(a);`) and run both commands again:

```console
$ npx @islx/cli test
2 passed, 0 failed

$ npx @islx/cli prove
ISLX Dual-SMT Prover (Starter): FALSIFIED_SMT
    FALSIFIED_SMT add: ensures result == a + b counterexample: {"param_a__0":1000000,"param_b__1":-62}
    Replay: islx run add 1000000 -62
```

Everything except `prove` runs on Node alone; `prove` uses [Z3](https://github.com/Z3Prover/z3) and [cvc5](https://cvc5.github.io). Run `npx @islx/cli doctor` to check your setup.

---

## Already Have Code? Adopt in 60 Seconds (Zero Rewrite)

You don't need to rewrite anything or start from a blank `.islx` file. Drop ISLX into an existing repo in whichever way helps you today:

### 1. Catch TypeScript PR regressions (`islx pr`) — 0 config

Run `islx pr` inside any existing TypeScript Git repo (needs only Node.js and Git). When a refund cutoff shifts from `> 30` to `>= 30`, unit tests at day `29` and day `31` still pass — `islx pr` catches day `30` in milliseconds with an exact replayable input:

```console
$ npx @islx/cli pr
## Post-Diff PR Receipt · REVIEW_REQUIRED
> Compared commits: f52cce6eb67e -> 0b3167e1f624 (14.46ms)

### 1. Behavioral Surface Delta
- src/refund.ts:1 [CRITICAL] — Boundary replay refundCents(10000, 30) returned 10000 on base and 0 on head.
```

See the [TypeScript review guide](docs/QUICKSTART-AND-MCP-SETUP.md#review-a-typescript-branch) for policy locks (`islx crux`) and CI usage.

### 2. Scan one critical `.ts`, `.py`, or `.rs` file (`islx absorb`)

```console
$ npx @islx/cli absorb src/transfer.ts
  Defects found (3):
    critical  transfer.ts:1  IEEE-754 Floating-Point Currency Arithmetic
    critical  transfer.ts:4  IEEE-754 Floating-Point Currency Arithmetic
    critical  transfer.ts:4  Missing Actor == Sender Authorization Check

  Next: islx absorb transfer.ts --lock-recommended --out islx-out
```

`absorb` reads your file, reports defects with `file:line`, snippets, and fixes, and drafts an `.islx` contract plus replacement code (Rust, TypeScript, Python, and a Wasm guard) into a separate folder without touching your existing files.

### 3. Initialize `.islx/` safely inside an existing repo (`islx init`)

```bash
cd your-existing-repo
npx @islx/cli init          # Detects package.json / Cargo.toml / pyproject.toml / src/ — leaves your files untouched
npx @islx/cli hook install  # Wires Claude Code, Cursor, Codex & Antigravity MCP + PreToolUse hooks
npx @islx/cli test-agent    # Runs a 3-probe canary to verify agent enforcement
```

---

## Connect Your Coding Agent (MCP)

ISLX ships [`@islx/mcp`](https://www.npmjs.com/package/@islx/mcp) — a zero-dependency, dual-framed (`NDJSON` + `Content-Length`) stdio Model Context Protocol server with **19 tools**, **7 live resources**, and **4 guided prompts** for **Claude Code, Cursor, OpenAI Codex, Windsurf, Claude Desktop, and Antigravity**:

```bash
# Claude Code (one command)
claude mcp add islx -- npx -y @islx/mcp

# Print ready-to-paste config for any client (never modifies $HOME implicitly)
npx @islx/cli mcp config --client cursor
npx @islx/cli mcp config --client codex
npx @islx/cli mcp config --client antigravity
```

Or add directly to `.mcp.json` / `.cursor/mcp.json` / `mcp_config.json`:

```json
{
  "mcpServers": {
    "islx": {
      "command": "npx",
      "args": ["-y", "@islx/mcp"]
    }
  }
}
```

With `@islx/mcp` and `@islx/cli`, your coding agent can:
- **Prove and crystallize pure JS into 0-token WebAssembly** before reusing it (`islx_crystallize_js`)
- **Resolve and execute verified capabilities at 0 model tokens** with offline-verifiable Ed25519 receipts (`islx_resolve`, `islx_execute`, `islx_verify_receipt`)
- **Enforce single-use approval grants & PreToolUse hooks** (`islx_authority_gate`, `islx hook install`, `islx test-agent`)
- **Track contract-gated, hash-chained state** with bit-exact deterministic replay (`islx_state_query`, `islx_state_transition`, `islx_state_replay`)

> **Default Security Posture:** Offline-first and fail-closed. Experimental Commons sync and external telemetry are **disabled by default**. MCP tool calls cannot mint owner approval grants silently.

---

## How It Works & Supported Targets

An `.islx` artifact separates software cleanly into two planes:

1. **Normative Plane (Permanent):** Entities, state invariants, role permissions, lifecycle transitions, `requires`/`ensures` contracts (`old(...)`, quantifiers), explicit human hazard resolutions (`decisions.json`), and effect bounds — content-addressed with SHA-256.
2. **Executable Plane (Disposable):** Bounded deterministic `ProgramIR` (`islx-ir/v1`) with signed 64-bit two's-complement (`i64`) arithmetic and 64 KiB linear memory — compiled deterministically with **0 target-codegen LLM tokens**.

- A result counts as proven **only when both Z3 and cvc5 agree**; any disagreement fails closed.
- If a target compiler (`tsc`, `rustc`, `python3`) is missing during `islx build`, ISLX still writes the emitted source file and prints an install hint instead of crashing.
- Every build defaults to `DEVELOPMENT ONLY / NO_SHIP` until every open design decision carries explicit owner approval and all checks pass.

| Target / Feature | Command | What You Need Installed |
| :--- | :--- | :--- |
| **Init, Test, Run, Check, Absorb, PR Replay, Wasm Build, MCP** | `islx init\|test\|run\|absorb\|pr\|build` | **Node.js `>= 20.20.2` only** |
| **Dual-SMT Proofs** | `islx prove` | [Z3](https://github.com/Z3Prover/z3) (`4.16.0+`) + [cvc5](https://cvc5.github.io) (`1.3.4+`) |
| **Strict TypeScript** | `islx build --targets typescript` | `tsc` (`npm i -D typescript`) |
| **ARM64 / x86_64 Rust** | `islx build --targets rust` | `rustc` ([rustup.rs](https://rustup.rs)) |
| **Python 3 (stdlib-only)** | `islx build --targets python` | `python3` |
| **Solidity (`^0.8.24` / ERC-7201)** | `islx evm` | `solc` |

---

## CI Pull Request Gate (GitHub Actions)

Add deterministic specification checks, behavioral diffs, dual-SMT proofs, and Solidity storage-slot upgrade checks directly to pull requests using [`action.yml`](action.yml):

```yaml
name: ISLX PR Gate

on: [pull_request]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Ship-Gate/islx@main
        with:
          spec: specs/escrow-v2.islx
          baseline: specs/escrow-v1.islx
          evm-upgrade: "false"
```

---

## FAQ

**Do I have to learn a new language?**
Only a small one. Contracts are `requires` / `ensures` expressions, and function bodies use a TypeScript-like subset. `islx absorb` can draft the first version from code you already have, and `islx pr` works on plain TypeScript repos without writing `.islx` at all. The entire grammar fits on one short reference card: [grammar card](docs/ISLX-COMPACT-GRAMMAR-CARD.md).

**Can I eject?**
Yes. The generated `.wasm`, `.ts`, `.rs`, `.py`, and `.sol` files are 100% yours and self-contained, with no runtime dependency on ISLX. They are machine-generated, so review them like any generated code.

**What can't it express?**
ISLX targets deterministic integer logic with bounded memory: money math, authorization checks, codecs, ledgers, and state machines. It refuses — rather than approximates — floating-point transcendentals (`Math.sin`, `Math.exp`) and unbounded or cyclic heaps where cross-language bit parity does not hold. Keep that logic in your normal code. Details: [semantic subset](docs/COMPATIBILITY-AND-SEMANTIC-SUBSET.md).

**Is the prover a black box?**
No. The compiler, kernel, and code generators are Apache-2.0 under [`packages/`](packages/). The prover and `absorb` are source-available under Elastic-2.0, so you can read, audit, and run them locally. Proofs verify partial correctness (termination is not proved, and the prover output states this explicitly).

---

## Benchmarks

Every metric below comes from **host-metered execution logs** and sealed datasets verified cryptographically by [`scripts/verify-benchmarks.mjs`](scripts/verify-benchmarks.mjs) against [`manifests/PUBLIC-BENCHMARKS.sha256`](manifests/PUBLIC-BENCHMARKS.sha256).

### Headline Host-Metered Results (`ISLX 2.1` – `3.0`)

- **57.4% fewer generated tokens** across 5 targets (`35,230` ISLX vs `82,774` conventional multi-target generation)
- **84.8% fewer compiler retry loops** (`7` automated build repairs vs `46` conventional trial-and-error loops)
- **1.91× faster wall-clock build & evolution** (`475.0s` vs `906.0s`) and **24.9% lower real API USD cost** (`$0.087435` vs `$0.116427`)
- **12.19× smaller PR review payloads** (`4,300 B` vs `52,412 B`) and **9.67× faster recorded review time** (`13.6s` vs `131.6s`) on `1,000`-LOC diffs, with **`0` false approvals**

<details>
<summary><strong>View full verified benchmark table & artifact links</strong></summary>

| Experimental Metric / Study | Result | Benchmark Artifact |
| :--- | :--- | :--- |
| **5-Target Output Token Generation** | **`57.4%` fewer generated tokens** (`35,230` ISLX vs `82,774` conventional) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Compiler Trial-and-Error Retries** | **`84.8%` fewer compiler retry loops** (`7` vs `46` repairs) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Wall-Clock Build & Evolution Speedup** | **`1.91×` faster wall-clock execution** (`475.0s` vs `906.0s` across 5 targets) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **API Cost Reduction** | **`24.9%` lower real API USD cost** (`$0.087435` vs `$0.116427`) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Formal SMT Obligations** | **`19/19` proven by both solvers**, `4/4` expected counterexamples found, `0` disagreements | [`benchmarks/formal-smt/smt-proof-report.json`](benchmarks/formal-smt/smt-proof-report.json) |
| **Single-Shot Zero-Retry Cold Pass@1** | **`100.0%` Pass@1 across 2,700 held-out vectors** (`turns === 1`, `compileToolCalls === 0`) | [`evidence/RELEASE-EVIDENCE-METERED.md`](evidence/RELEASE-EVIDENCE-METERED.md) |
| **Proof-Carrying Reuse Drift Defense** | Ordinary TS library silently accepted `4,120 B` overread; `.islxpkg` failed closed (`FALSIFIED_SMT`) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **SPKI Cryptographic Trust Root** | `100%` fail-closed defense against attacker Ed25519 forgery, downgrades, and replays | [`benchmarks/metered-gauntlet/redteam-audit-report.json`](benchmarks/metered-gauntlet/redteam-audit-report.json) |
| **Historical 4-Arm Modeled VCY** | **`4.03×` modeled VCY** (`$14,639.57/$` Arm C vs `$3,631.21/$` Arm A) | [`benchmarks/vcy-4arm/empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json) |
| **Blinded `1,000`-LOC PR Review** | **`12.19×` payload compression** & **`9.67×` faster recorded review time**, `0` false approvals | [`benchmarks/blinded-review/scale-review-report.json`](benchmarks/blinded-review/scale-review-report.json) |
| **W3C `.wasm` & Multi-Target Parity** | **`1,394 B` valid `.wasm`**, **`500/500` 7-engine VM parity**, **`49/49` codec interop** | [`benchmarks/targets-and-forge/wasm-kernels.wasm`](benchmarks/targets-and-forge/wasm-kernels.wasm) |

</details>

*(Losses, ties, and known limits — including the Cold Pass@1 tie with full PRDs, `12/12` short-diff review tie, `SCALE-G04` synthetic hunk disclosure, and Challenge `#04` `DOCUMENTED_BOUNDARY_HALT` on IEEE-754 transcendentals and cyclic heaps — are published in [`docs/PUBLIC-FALSIFICATION-LEDGER.md`](docs/PUBLIC-FALSIFICATION-LEDGER.md).)*

---

## Reproduce Benchmark Calculations

Run the full standalone benchmark, WebAssembly, compiler, and MCP verification suite with **0 npm dependencies**:

```bash
git clone https://github.com/Ship-Gate/islx.git
cd islx
npm test
```

---

## Editor Support & Open-Core Licensing

- **CLI & Runtime:** [`@islx/cli`](https://www.npmjs.com/package/@islx/cli) · **MCP Server:** [`@islx/mcp`](https://www.npmjs.com/package/@islx/mcp)
- **VS Code / Cursor / Antigravity Extension:** [`editors/vscode-islx/`](editors/vscode-islx/) (syntax highlighting, diagnostics, and LSP via `islx lsp --check`)
- **Zero-Install Playground:** [islx.dev/play](https://islx.dev/play) · **Economic Thesis:** [islx.dev/thesis/#computational-capital](https://islx.dev/thesis/#computational-capital)

**License: `(Apache-2.0 AND Elastic-2.0)`** (see [`LICENSE`](LICENSE) and [`TRADEMARK.md`](TRADEMARK.md)):

| Tier | License | What It Covers | Terms Summary |
| :--- | :--- | :--- | :--- |
| **Open Standard** | **`Apache-2.0`** | Language, compiler, kernel, code generators (`codegen-*`), Forge, Lens, Worlds, CLI, MCP server, VS Code extension, examples, docs | Permissive OSI open source. Code generated from your specs is 100% yours. |
| **Source-Available Engine** | **`Elastic-2.0`** | Dual-SMT prover (`prover-smt`), `absorb`, repair loop, migration pipeline, GitHub Action (`action.yml`), browser SDK, `crux-engine` | Read, modify, and run locally, in CI, or inside your company. May not be offered to third parties as a competing hosted service. |
| **Benchmarks & Evidence** | **`Apache-2.0` / `MIT`** | `benchmarks/`, `evidence/`, `manifests/`, `scripts/verify-benchmarks.mjs` | Reuse and verify freely. |

> **Commercial Editions ([islx.dev](https://islx.dev)):** **ISLX Living Desktop (`ISLX.app`)**, **ShipGate Team Cloud**, and **ISLX Enterprise Control Plane (`islx-enterprise`)** are licensed commercially by WholeStack / Ship-Gate.

---

## Documentation & Governance

[Install & MCP Setup](docs/QUICKSTART-AND-MCP-SETUP.md) · [Installation Guide](docs/INSTALLATION.md) · [Language Overview](docs/LANGUAGE-OVERVIEW.md) · [Spec](docs/ISLX-1.0-SPEC.md) · [Grammar Card](docs/ISLX-COMPACT-GRAMMAR-CARD.md) · [Architecture](docs/ARCHITECTURE.md) · [Semantic Subset](docs/COMPATIBILITY-AND-SEMANTIC-SUBSET.md) · [Threat Model](docs/THREAT-MODEL-AND-AUTHORITY-CONTAINMENT.md) · [Examples](examples/) · [Security](SECURITY.md) · [Contributing & CLA](CLA.md)

---

<p align="center">
  If ISLX catches a bug for you or saves your team tokens, a <strong>Star</strong> helps other developers find it.<br>
  Found a counterexample worth sharing? <a href="https://github.com/Ship-Gate/islx/issues/new">Open an issue</a>.
</p>
