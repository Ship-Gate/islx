# ISLX — Executable Intent Specification Language

> **Public overview and benchmark evidence**
> Live Archival Monograph: **[https://islx.dev](https://islx.dev)** · Zero-Install Browser Playground & Legacy Code Scanner: **[https://islx.dev/play](https://islx.dev/play)**

---

## What ISLX Is

**ISLX** is a machine-native programming language that cleanly separates software into two planes inside a single `.islx` artifact:

1. **The Normative Plane (Permanent):** Domain entities, state invariants, role permissions, lifecycle transitions, pre/postconditions (`old(...)`, quantifiers), explicit human hazard resolutions (`decisions.json`), and declared algebraic effect bounds—content-addressed via SHA-256 (`intentHash`, `contractsHash`, `graphHash`) and amended only through owner-approved semantic patches.
2. **The Executable Plane (Disposable):** Bounded deterministic `ProgramIR` (`islx-ir/v1`) with signed 64-bit two's-complement (`i64`) arithmetic, explicit capability linking (`use capability`), and 64 KiB linear memory—compiled **deterministically with `0` target-codegen LLM tokens** across:
   - **ARM64 Rust** (`std`-only native binary via `rustc -O`)
   - **Strict TypeScript** (`tsc --strict --types []`)
   - **Python 3** (stdlib-only)
   - **W3C WebAssembly 1.0** (`.wasm` binary)
   - **Solidity `^0.8.24`** (ERC-7201 namespaced proxy storage & runtime invariant guards)
   - **PostgreSQL `CHECK` DDL** (strict integer columns, `row_version` optimistic concurrency, and transactional services)

---

## Headline Empirical Results (`ISLX 2.1`)

Recorded metrics below are backed by datasets in [`benchmarks/`](benchmarks/) and verified by [`scripts/verify-benchmarks.mjs`](scripts/verify-benchmarks.mjs):

| Metric / Study | Result | Benchmark Source |
|---|---|---|
| **Value-to-Cost Yield (VCY)** | **`4.03×` VCY in this recorded run** (`$14,639.57/$` Arm C vs `$3,631.21/$` Arm A; `$0` Arm B rejected; `$4,095.54/$` Arm D) | [`benchmarks/vcy-4arm/empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json) |
| **Authored Source Footprint** | **`4.32×` smaller source** (`14,886 B` / `647 LOC` vs `64,319 B` / `2,046 LOC`), **`0` target-codegen LLM tokens** | [`benchmarks/vcy-4arm/empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json) |
| **Clean-Room Resurrection** | **`9/9` Cold Pass@1** across Python 3, ARM64 Rust, and Strict TypeScript (`IslxLedger` `1001..2000`, `IslxCodec` `500/500`, `IslxVM` `500/500`) | [`benchmarks/resurrection/resurrection-v0.3-report.json`](benchmarks/resurrection/resurrection-v0.3-report.json) |
| **Forge `.islxpkg` Reuse** | **`82.83%` LOC reduction** (`108` composed LOC vs `629` monolithic LOC; `73.0%` token reduction) | [`benchmarks/targets-and-forge/forge-wasm-report.json`](benchmarks/targets-and-forge/forge-wasm-report.json) |
| **Dual-Solver Formal SMT** | **`19/19` `PROVEN_DUAL_SMT`** (Z3 `4.16.0` + cvc5 `1.3.4` quorum, `0` disagreements) + `4/4` `FALSIFIED_SMT` counterexamples + `19/19` non-vacuity checks | [`benchmarks/formal-smt/smt-proof-report.json`](benchmarks/formal-smt/smt-proof-report.json) |
| **Blinded `1,000`-LOC PR Review** | **`12.19×` payload compression** (`4,300 B` / `1,075` tokens vs `52,412 B` / `13,103` tokens) & **`9.67×` wall-clock ratio in this run** (`13.6s` vs `131.6s`), `0` false approvals | [`benchmarks/blinded-review/scale-review-report.json`](benchmarks/blinded-review/scale-review-report.json) |
| **Production Dogfooding** | **`3/3` ecosystems verified read-only** (`Jargonaut Desktop`, `GuardeFi V2`, `WholeStack Core`; `14` production files hashed, `3,484` lines scanned) | [`benchmarks/falsification-and-dogfood/dogfood-report.json`](benchmarks/falsification-and-dogfood/dogfood-report.json) |
| **W3C `.wasm` & Multi-Target Parity** | **`1,394 B` valid `.wasm`** (`WebAssembly.validate === true`), **`500/500` 7-engine VM parity**, **`49/49` codec wire interop** | [`benchmarks/targets-and-forge/wasm-kernels.wasm`](benchmarks/targets-and-forge/wasm-kernels.wasm) |

---

## Scientific Candor & Explicit Boundaries

ISLX publishes negative controls, neutral ties, and architectural limits alongside headline gains:

1. **12-Case Short-Diff Accuracy Tie:** On focused `10–15`-line excerpts paired with equalized summaries ([`empirical-review-report.json`](benchmarks/blinded-review/empirical-review-report.json)), both `@reviewer-git` (`16.2s`) and `@reviewer-lens` (`24.2s`) scored **`12/12` (`100%`)** accuracy. Lens compression and review-speed gains emerge at multi-module `~1,000`-LOC scale ([`scale-review-report.json`](benchmarks/blinded-review/scale-review-report.json)), not on short diffs.
2. **`SCALE-G04` Synthetic TS Hunk Disclosure:** In the `1,000`-LOC blinded review study (`SCALE-02`), `@scale-rev-git` rejected `SCALE-G04` (`RingBufferLedger`) because the generated synthetic TypeScript hunk in `abortTransfer` genuinely omitted a reservation release—meaning that single divergence reflected a real defect in the synthetic TS diff rather than reviewer hallucination. The clean, unambiguous advantage established by the study is **`12.19×` payload compression** and **`9.67×` latency speedup** with **`0` false approvals**.
3. **Challenge `#04` — `DOCUMENTED_BOUNDARY_HALT`:** In the public falsification suite ([`falsification-challenges.json`](benchmarks/falsification-and-dogfood/falsification-challenges.json)), Challenges `#01`–`#03` pass adversarially (500-race double-spend/webhook storm, 2 GiB decompression bomb + tamper, EVM slot collision + stealth fee-skim), while **Challenge `#04` (`NON_DETERMINISTIC_FLOAT_OR_UNBOUNDED_HEAP`)** intentionally halts fail-closed on IEEE-754 transcendentals (`Math.sin`, `Math.exp`) and cyclic heap pointers because cross-language bit parity is outside the supported workload.
4. **Fail-Closed `NO_SHIP` Default:** Every compiled graph and simulation suite defaults to `DEVELOPMENT ONLY / NO_SHIP` unless every structural hazard carries explicit cryptographic owner authority and all verification gates pass.

---

## Reproduce benchmark calculations

Requires Node.js 20.20.2 or newer. The verifier recomputes published metrics from the supplied data and executes the included Wasm specimen. A fresh run of the compiler, solvers, model reviewers, or private production corpus requires separate access and tooling.

```bash
git clone https://github.com/Ship-Gate/islx.git && cd islx && npm test
```

`npm test` runs [`scripts/verify-benchmarks.mjs`](scripts/verify-benchmarks.mjs), which independently:
1. Verifies every SHA-256 entry in [`manifests/PUBLIC-BENCHMARKS.sha256`](manifests/PUBLIC-BENCHMARKS.sha256) (`100%` match),
2. Recomputes the 4-Arm VCY (`4.03×`) and source footprint (`4.32×`) directly from [`empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json),
3. Recomputes the blinded `1,000`-LOC review payload compression (`12.19×`), wall-clock speedup (`9.67×`), and `0` false approvals directly from the raw [`git-1000loc-*`](benchmarks/blinded-review/git-1000loc-packets.json) and [`lens-1000loc-*`](benchmarks/blinded-review/lens-1000loc-packets.json) packet & decision files,
4. Checks the recorded verdicts in [`smt-proof-report.json`](benchmarks/formal-smt/smt-proof-report.json) (`19/19` `PROVEN_DUAL_SMT` + `4/4` `FALSIFIED_SMT`) and [`falsification-challenges.json`](benchmarks/falsification-and-dogfood/falsification-challenges.json) (`3` `PASS` + Challenge `#04` `DOCUMENTED_BOUNDARY_HALT`),
5. Validates and executes the `1,394`-byte [`wasm-kernels.wasm`](benchmarks/targets-and-forge/wasm-kernels.wasm) binary via Node's native `WebAssembly` engine (`fib_iter(92)`, `fact_rec(20)`, `sieve_primes(1000)`).

---

## Documentation, Playground & Access

- **Live Archival Monograph:** [https://islx.dev](https://islx.dev)
- **Zero-Install Browser Playground & Legacy Code Scanner:** [https://islx.dev/play](https://islx.dev/play)
- **Early Access Waitlist:** [https://islx.dev](https://islx.dev)
- **Installation Guide (GitHub Packages, `.vsix`, MCP, CI Gate):** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)
- **Language & Verification Overview:** [`docs/LANGUAGE-OVERVIEW.md`](docs/LANGUAGE-OVERVIEW.md)
- **Declarative `.islx` Specimens:** [`examples/`](examples/)

---

## Repository Layout & Licensing

| Directory | Contents | License |
|---|---|---|
| [`examples/`](examples/) | Declarative `.islx` domain specimens & `decisions.json` | MIT |
| [`docs/`](docs/) | [`INSTALLATION.md`](docs/INSTALLATION.md), [`LANGUAGE-OVERVIEW.md`](docs/LANGUAGE-OVERVIEW.md) | MIT |
| [`benchmarks/`](benchmarks/) | Sealed JSON benchmark reports, blinded 1,000-LOC corpora, `wasm-kernels.wasm` | MIT |
| [`manifests/`](manifests/) | SHA-256 checksums for public artifacts | MIT |
| [`scripts/`](scripts/) | Standalone zero-dependency verifier (`verify-benchmarks.mjs`) | MIT |

See [`LICENSE`](LICENSE) for the MIT License covering the public artifacts in this repository and the **Proprietary Toolchain & Compiler Notice** covering `@ship-gate/islx`, `@ship-gate/islx-mcp`, `islx-language`, and `Ship-Gate/islx-core` (`Copyright © 2026 Gentian Louis Mevlani / WholeStack / Ship-Gate. All Rights Reserved.`).
