# ISLX — Executable Intent Specification Language

> **Authoritative Public Overview, Specification Specimens & Host-Metered Empirical Benchmarks**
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

## Real Host-Metered Empirical Results (`ISLX 2.1`)

All metrics below are derived from **unforgeable host-recorded OS telemetry logs** (`.system_generated/logs/transcript.jsonl`) with **$0 synthetic multipliers**, zero heuristic `bytes / 4` approximations, zero mock/simulated checks, and verified cryptographically by [`scripts/verify-benchmarks.mjs`](scripts/verify-benchmarks.mjs):

| Experimental Metric / Study | Result | Host-Metered Benchmark Source |
|---|---|---|
| **5-Target Output Token Generation** | **`57.4%` reduction in generated tokens** (`35,230` tokens ISLX vs `82,774` conventional multi-target) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Compiler Trial-and-Error Retries** | **`84.8%` fewer compiler retry loops** (`7` automated build calls vs `46` conventional compiler repairs) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Wall-Clock Build & Evolution Speedup** | **`1.91×` faster wall-clock execution** (`475.0s` vs `906.0s` across 5 real targets) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **API Cost Reduction** | **`24.9%` real API USD cost savings** ($0.087435 vs $0.116427) at published rates | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **Single-Shot Zero-Retry Cold Pass@1** | **`100.0%` Pass@1 across 2,700 held-out vectors** (900 Python, 900 TS, 900 Rust; `turns === 1`, `compileToolCalls === 0`) | [`evidence/RELEASE-EVIDENCE-METERED.md`](evidence/RELEASE-EVIDENCE-METERED.md) |
| **Zero-Strawman Library Reuse** | **Silent drift blocked**: ordinary TS library (`tsc --strict`) silently accepted 4,120 B exploit overread; proof-carrying `.islxpkg` failed closed (`FALSIFIED_SMT`) | [`benchmarks/metered-gauntlet/metered-gauntlet-report.json`](benchmarks/metered-gauntlet/metered-gauntlet-report.json) |
| **SPKI Cryptographic Trust Root** | **100% fail-closed defense**: blocked unpinned attacker Ed25519 forgery, embedded secrets, v1 downgrades, cross-revision replays, and intentHash alteration | [`benchmarks/metered-gauntlet/redteam-audit-report.json`](benchmarks/metered-gauntlet/redteam-audit-report.json) |
| **Turing / Presburger QF_LIA Boundary** | **100% agreement**: Z3 `4.16.0` + cvc5 `1.3.4` dual-SMT quorum; Minsky 2-counter universal machine & Rule 110 bit-exact parity; Rice's theorem fuel trap at step 50 | [`benchmarks/metered-gauntlet/redteam-audit-report.json`](benchmarks/metered-gauntlet/redteam-audit-report.json) |
| **Historical 4-Arm Modeled VCY** | **`4.03×` modeled VCY** (`$14,639.57/$` Arm C vs `$3,631.21/$` Arm A; `4.32×` Task 1 byte ratio; 0 codegen LLM tokens) | [`benchmarks/vcy-4arm/empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json) |
| **Blinded `1,000`-LOC PR Review** | **`12.19×` payload compression** (`4,300 B` vs `52,412 B`) & **`9.67×` faster recorded review time** (`13.6s` vs `131.6s`), `0` false approvals | [`benchmarks/blinded-review/scale-review-report.json`](benchmarks/blinded-review/scale-review-report.json) |
| **Production Dogfooding** | **`3/3` real production slices verified read-only** (`Jargonaut Desktop`, `GuardeFi V2`, `WholeStack Core`; `14` production files hashed, `3,484` lines scanned) | [`benchmarks/falsification-and-dogfood/dogfood-report.json`](benchmarks/falsification-and-dogfood/dogfood-report.json) |
| **W3C `.wasm` & Multi-Target Parity** | **`1,394 B` valid `.wasm`** (`WebAssembly.validate === true`), **`500/500` 7-engine VM parity**, **`49/49` codec wire interop** | [`benchmarks/targets-and-forge/wasm-kernels.wasm`](benchmarks/targets-and-forge/wasm-kernels.wasm) |

---

## Scientific Candor & Explicit Boundaries

ISLX publishes negative controls, neutral ties, and architectural limits alongside headline gains:

1. **Cold Pass@1 Parity:** When provided with complete wire schemas and explicit error templates, frontier LLMs can achieve 100% Cold Pass@1 (2,700/2,700 vectors) from both natural-language PRDs and declarative `.islx` specifications. The empirical advantage of ISLX emerges during **multi-target lowering, cross-language evolution patches, and formal contract enforcement**, where it saves 57.4% of generated tokens and eliminates 84.8% of compiler retries.
2. **Short-Diff Review Accuracy Tie:** On focused `10–15`-line excerpts paired with equalized summaries ([`empirical-review-report.json`](benchmarks/blinded-review/empirical-review-report.json)), both `@reviewer-git` (`16.2s`) and `@reviewer-lens` (`24.2s`) scored **`12/12` (`100%`)** accuracy. Lens compression (`12.19×`) and review speedup (`9.67×`) appear at multi-module `~1,000`-LOC scale ([`scale-review-report.json`](benchmarks/blinded-review/scale-review-report.json)).
3. **`SCALE-G04` Synthetic TS Hunk Disclosure:** In the `1,000`-LOC blinded review study (`SCALE-02`), `@scale-rev-git` rejected `SCALE-G04` (`RingBufferLedger`) because the generated synthetic TypeScript hunk in `abortTransfer` genuinely omitted a reservation release. The measured, unambiguous finding is **`12.19×` payload compression** and **`9.67×` latency speedup** with **`0` false approvals**.
4. **Challenge `#04` — `DOCUMENTED_BOUNDARY_HALT`:** In the public falsification suite ([`falsification-challenges.json`](benchmarks/falsification-and-dogfood/falsification-challenges.json)), Challenges `#01`–`#03` pass adversarially (500-race double-spend/webhook storm, 2 GiB decompression bomb + tamper, EVM slot collision + stealth fee-skim), while **Challenge `#04` (`NON_DETERMINISTIC_FLOAT_OR_UNBOUNDED_HEAP`)** intentionally halts fail-closed on IEEE-754 transcendentals (`Math.sin`, `Math.exp`) and cyclic heap pointers because cross-language bit parity is outside the supported workload.
5. **Decidability Boundary & Rice's Theorem:** While the Presburger integer subset (`QF_LIA`) is decidable and dual-proven via Z3 + cvc5, general Turing-complete logic (demonstrated via Minsky 2-counter machines and Wolfram Rule 110) cannot be proven halting; ISLX enforces deterministic halting via strict fuel limits (`KERNEL_FUEL_EXHAUSTED` at step 50).
6. **Fail-Closed `NO_SHIP` Default:** Every compiled graph and simulation suite defaults to `DEVELOPMENT ONLY / NO_SHIP` unless every structural hazard carries explicit cryptographic owner authority (`owner-signed`) and all release gates pass.

---

## 2-Second Reproducible Verification

Requires only **Node.js >= 20.20.2** (`0` external npm dependencies):

```bash
git clone https://github.com/Ship-Gate/islx.git && cd islx && npm test
```

`npm test` runs [`scripts/verify-benchmarks.mjs`](scripts/verify-benchmarks.mjs), which independently:
1. Verifies every SHA-256 entry in [`manifests/PUBLIC-BENCHMARKS.sha256`](manifests/PUBLIC-BENCHMARKS.sha256) (`100%` match across all public benchmark files and frozen manifests),
2. Recomputes the 4-Arm VCY (`4.03×`) and source footprint (`4.32×`) directly from [`empirical-4arm-report.json`](benchmarks/vcy-4arm/empirical-4arm-report.json),
3. Recomputes the blinded `1,000`-LOC review payload compression (`12.19×`), wall-clock speedup (`9.67×`), and `0` false approvals directly from raw packet & decision files,
4. Checks the recorded verdicts in [`smt-proof-report.json`](benchmarks/formal-smt/smt-proof-report.json) (`19/19` `PROVEN_DUAL_SMT` + `4/4` `FALSIFIED_SMT`) and [`falsification-challenges.json`](benchmarks/falsification-and-dogfood/falsification-challenges.json) (`3` `PASS` + Challenge `#04` `DOCUMENTED_BOUNDARY_HALT`),
5. Validates and executes the `1,394`-byte [`wasm-kernels.wasm`](benchmarks/targets-and-forge/wasm-kernels.wasm) binary via Node's native `WebAssembly` engine (`fib_iter(92)`, `fact_rec(20)`, `sieve_primes(1000)`),
6. Verifies the **Host-Metered Empirical Gauntlet** (`57.4%` token reduction, `84.8%` retry reduction, `1.91×` speedup, `2,700/2,700` Pass@1) and **Red-Team Security Audit** (SPKI trust root defense, Minsky/QF_LIA decidability boundary).

---

## Documentation, Playground & Access

- **Live Archival Monograph:** [https://islx.dev](https://islx.dev)
- **Zero-Install Browser Playground & Legacy Code Scanner:** [https://islx.dev/play](https://islx.dev/play)
- **Early Access Waitlist:** [https://islx.dev](https://islx.dev)
- **Installation Guide (GitHub Packages, `.vsix`, MCP, CI Gate):** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)
- **Language & Verification Overview:** [`docs/LANGUAGE-OVERVIEW.md`](docs/LANGUAGE-OVERVIEW.md)
- **Release Evidence Dossiers:**
  - [`evidence/RELEASE-EVIDENCE-METERED.md`](evidence/RELEASE-EVIDENCE-METERED.md) (Host-Metered Telemetry & Zero-Strawman Suite)
  - [`evidence/RELEASE-EVIDENCE-2.1.md`](evidence/RELEASE-EVIDENCE-2.1.md)
  - [`evidence/RELEASE-EVIDENCE-2.0.md`](evidence/RELEASE-EVIDENCE-2.0.md)
  - [`evidence/RELEASE-EVIDENCE-1.0.md`](evidence/RELEASE-EVIDENCE-1.0.md)
- **Declarative `.islx` Specimens:** [`examples/`](examples/)

---

## Repository Layout & Licensing

| Directory | Contents | License |
|---|---|---|
| [`examples/`](examples/) | Declarative `.islx` domain specimens & `decisions.json` | MIT |
| [`docs/`](docs/) | [`INSTALLATION.md`](docs/INSTALLATION.md), [`LANGUAGE-OVERVIEW.md`](docs/LANGUAGE-OVERVIEW.md) | MIT |
| [`evidence/`](evidence/) | Independent release evidence dossiers (`METERED`, `2.1`, `2.0`, `1.0`) | MIT |
| [`benchmarks/`](benchmarks/) | Host-metered gauntlet datasets, telemetry traces, blinded 1,000-LOC corpora, `wasm-kernels.wasm` | MIT |
| [`manifests/`](manifests/) | SHA-256 checksums for public artifacts & frozen milestone manifests (`v0.1`–`v2.1`) | MIT |
| [`scripts/`](scripts/) | Standalone zero-dependency verifier (`verify-benchmarks.mjs`) | MIT |

See [`LICENSE`](LICENSE) for the MIT License covering the public artifacts in this repository and the **Proprietary Toolchain & Compiler Notice** covering `@ship-gate/islx`, `@ship-gate/islx-mcp`, `islx-language`, and `Ship-Gate/islx-core` (`Copyright © 2026 Gentian Louis Mevlani / WholeStack / Ship-Gate. All Rights Reserved.`).
