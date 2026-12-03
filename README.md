# `@islx/cli` — Executable Intent Specification Language, Deterministic Compiler & MCP Verification Layer

> **Version:** `3.0.4` (Open-Core Release) · **License:** `(Apache-2.0 AND Elastic-2.0)` (see [`LICENSE`](LICENSE) & [`TRADEMARK.md`](TRADEMARK.md))
> **npm:** [`@islx/cli`](https://www.npmjs.com/package/@islx/cli) & [`@islx/mcp`](https://www.npmjs.com/package/@islx/mcp) · **Runtime:** Node.js `>=20.20.2` ESM · **Dependencies:** `0` (`"dependencies": {}`)
> **Live Monograph:** **[https://islx.dev](https://islx.dev)** · **Browser Playground:** **[https://islx.dev/play](https://islx.dev/play)**

**ISLX** separates software into a permanent **Normative Plane** (entities, invariants, permissions, pre/postconditions, explicit human hazard resolutions, and algebraic effect bounds) and a disposable **Executable Plane** (`islx-ir/v1` `ProgramIR`), lowering supported specifications with **`0` target-codegen LLM tokens** to **W3C WebAssembly 1.0 (`.wasm`), ARM64/x86_64 Rust, Strict TypeScript, Python 3, and Solidity (`^0.8.24` / ERC-7201)** while emitting independently replayable cryptographic receipts (`islx.verification-receipt/v1`).

---

## Start an ISLX project

Requires **Node.js `>= 20.20.2`** (`0` third-party npm runtime dependencies):

```bash
npm install -g @islx/cli
islx init my-law
cd my-law
islx test
islx run add 19 23
islx build
```

The starter builds `build/main.wasm`. Use `islx help build` to discover other targets or `islx doctor` to check optional tools. See [project settings and test cases](docs/QUICKSTART-AND-MCP-SETUP.md).

In Open-Core, run `islx pr` inside a TypeScript Git checkout to find behavior changes and get concrete inputs to replay. [TypeScript review quickstart](docs/QUICKSTART-AND-MCP-SETUP.md#review-a-typescript-branch)

### Connect to Your Coding Agent via MCP (`Claude Code`, `Codex`, `Cursor`, `Claude Desktop`, `Antigravity`)

```bash
# Claude Code: add the ISLX MCP server to the current project
claude mcp add islx -- npx -y @islx/mcp

# Other clients: print ready-to-paste MCP client configuration (never modifies $HOME implicitly)
islx mcp --print-config --client claude-code
islx mcp --print-config --client codex
islx mcp --print-config --client cursor
```

---

## Open-Core Architecture & Licensing

ISLX uses a transparent open-core structure so anyone can adopt the `.islx` standard, compiler, MCP server, and receipt verifier freely, while protecting advanced synthesis/proving modules from third-party SaaS strip-mining:

| Tier | License | Included Directories | Terms Summary |
| :--- | :--- | :--- | :--- |
| **Tier 1 · Open Standard** | **`Apache-2.0`** | `packages/core`, `packages/kernel`, `packages/codegen-*`, `packages/forge`, `packages/lens`, `packages/realizations`, `packages/worlds`, `packages/cli`, `packages/mcp`, `packages/mcp-pkg`, `packages/telemetry`, `editors/vscode-islx`, `scripts/verify-receipts.mjs`, `examples/`, `docs/` | Permissive OSI open source with patent-retaliation protection. Generated `.wasm`/`.rs`/`.ts`/`.py`/`.sol` code from your own specs belongs 100% to you. |
| **Tier 2 · Source-Available Engine** | **`Elastic-2.0`** | `packages/absorb`, `packages/prover-smt`, `packages/repair-loop`, `packages/migration-pipeline`, `packages/github-action`, `packages/browser-sdk`, `packages/formal-proofs`, `packages/challenges`, `packages/crux-engine`, `action.yml`, `site/` | Free to inspect, modify, and run locally, in CI, or internally within your company. **May not be offered to third parties as a competing hosted/managed service.** |
| **Benchmarks & Evidence** | **`Apache-2.0` / `MIT`** | `benchmarks/`, `evidence/`, `manifests/`, `scripts/verify-benchmarks.mjs` | Reproducible empirical datasets, SHA-256 manifests, and zero-dependency standalone verifier. |

> **Commercial Editions ([islx.dev](https://islx.dev)):** **ISLX Living Desktop (`ISLX.app`)**, **ShipGate Team Cloud** (hosted private `.islxpkg` capability registry & PR Gate app), and **ISLX Enterprise Control Plane (`islx-enterprise`)** (OIDC RBAC, org Agent Constitutions, spend governors, dual-key waivers, and DSSE audit exports) are licensed commercially by WholeStack / Ship-Gate. See [`LICENSE`](LICENSE) and [`TRADEMARK.md`](TRADEMARK.md).

---

## Real Host-Metered Empirical Results (`ISLX 2.1` – `3.0`)

All metrics below are verified cryptographically by [`scripts/verify-benchmarks.mjs`](scripts/verify-benchmarks.mjs) against [`manifests/PUBLIC-BENCHMARKS.sha256`](manifests/PUBLIC-BENCHMARKS.sha256):

| Experimental Metric / Study | Result | Benchmark Artifact |
| :--- | :--- | :--- |
| **5-Target Output Token Generation** | **`57.4%` fewer generated tokens** (`35,230` ISLX vs `82,774` conventional) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Compiler Trial-and-Error Retries** | **`84.8%` fewer compiler retry loops** (`7` vs `46` repairs) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Wall-Clock Build & Evolution Speedup** | **`1.91×` faster wall-clock execution** (`475.0s` vs `906.0s` across 5 targets) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **API Cost Reduction** | **`24.9%` lower real API USD cost** (`\$0.087435` vs `\$0.116427`) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Single-Shot Zero-Retry Cold Pass@1** | **`100.0%` Pass@1 across 2,700 held-out vectors** (`turns === 1`, `compileToolCalls === 0`) | [`evidence/RELEASE-EVIDENCE-METERED.md`](evidence/RELEASE-EVIDENCE-METERED.md) |
| **Proof-Carrying Reuse Drift Defense** | Ordinary TS library silently accepted `4,120 B` overread; `.islxpkg` failed closed (`FALSIFIED_SMT`) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **SPKI Cryptographic Trust Root** | `100%` fail-closed defense against attacker Ed25519 forgery, downgrades, and replays | [`benchmarks/metered-gauntlet/redteam-audit-report.json`](benchmarks/metered-gauntlet/redteam-audit-report.json) |
| **Historical 4-Arm Modeled VCY** | **`4.03×` modeled VCY** (`\$14,639.57/\$` Arm C vs `\$3,631.21/\$` Arm A) | [`benchmarks/vcy-4arm/empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json) |
| **Blinded `1,000`-LOC PR Review** | **`12.19×` payload compression** & **`9.67×` faster recorded review time**, `0` false approvals | [`benchmarks/blinded-review/scale-review-report.json`](benchmarks/blinded-review/scale-review-report.json) |
| **W3C `.wasm` & Multi-Target Parity** | **`1,394 B` valid `.wasm`**, **`500/500` 7-engine VM parity**, **`49/49` codec interop** | [`benchmarks/targets-and-forge/wasm-kernels.wasm`](benchmarks/targets-and-forge/wasm-kernels.wasm) |

*(Includes full negative/tie disclosures: Cold Pass@1 tie with complete PRDs, `12/12` short-diff review accuracy tie, `SCALE-G04` synthetic hunk caveat, and Challenge `#04` `DOCUMENTED_BOUNDARY_HALT` on IEEE-754 transcendentals and unbounded cyclic heaps; see [`docs/PUBLIC-FALSIFICATION-LEDGER.md`](docs/PUBLIC-FALSIFICATION-LEDGER.md).)*

---

## Reproduce Benchmark Calculations

Run the full standalone benchmark, Wasm, compiler, and MCP verification suite (`0` npm dependencies):

```bash
git clone https://github.com/Ship-Gate/islx.git && cd islx && npm test
```

---

## Documentation & Governance

- **Installation & MCP Setup:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md) · [`docs/QUICKSTART-AND-MCP-SETUP.md`](docs/QUICKSTART-AND-MCP-SETUP.md)
- **Language Specification & Grammar:** [`docs/ISLX-1.0-SPEC.md`](docs/ISLX-1.0-SPEC.md) · [`docs/ISLX-COMPACT-GRAMMAR-CARD.md`](docs/ISLX-COMPACT-GRAMMAR-CARD.md) · [`docs/LANGUAGE-OVERVIEW.md`](docs/LANGUAGE-OVERVIEW.md)
- **Semantic Subset & Threat Model:** [`docs/COMPATIBILITY-AND-SEMANTIC-SUBSET.md`](docs/COMPATIBILITY-AND-SEMANTIC-SUBSET.md) · [`docs/THREAT-MODEL-AND-AUTHORITY-CONTAINMENT.md`](docs/THREAT-MODEL-AND-AUTHORITY-CONTAINMENT.md)
- **Contributing & CLA:** [`CLA.md`](CLA.md) · **Trademark Policy:** [`TRADEMARK.md`](TRADEMARK.md) · **Security:** [`SECURITY.md`](SECURITY.md)
