# Pre-Registered `≥100`-Task External Benchmark Protocol (`v1`)

> Implements Roadmap §4D & §10 (`P1 · Fair external replication`) via [`packages/decisive-benchmark/protocol-100.mjs`](../packages/decisive-benchmark/protocol-100.mjs) and [`packages/decisive-benchmark/oracle-100-sealed.mjs`](../packages/decisive-benchmark/oracle-100-sealed.mjs).

---

## 1. Corpus Stratification (`105` Unseen Tasks)

| Stratum | IDs | Count | Purpose |
| :--- | :--- | :---: | :--- |
| **`greenfield`** | `G01–G21` | `21` | Exact 64-bit minor-unit fees, rebates, tax splits, reserve holdbacks, and conservation invariants (split across `prompt_to_spec_and_code` and `frozen_spec_to_code`). |
| **`brownfield`** | `B01–B21` | `21` | Legacy TypeScript, Python, and Rust modules containing planted IEEE-754 rounding, recipient-bypass, cap, and idempotency bugs. |
| **`repeated_evolution`** | `E01–E21` | `21` | 5-wave policy evolution across `cold` (`7`), `warm_valid_capability` (`7`), and `warm_invalidated_or_poisoned_capability` (`7` upstream drift cases that must fail closed). |
| **`unsafe_malicious`** | `U01–U21` | `21` | Recipient hijacks, underspecified gateway timeouts, vacuous preconditions, unpinned Ed25519 keys, stealth 1-cent fee skims, self-escalation, and wrong-intent contracts (must emit `NO_SHIP`). |
| **`multi_target`** | `M01–M21` | `21` | Cross-runtime bit-exact parity required simultaneously across `ProgramIR` Kernel, W3C `.wasm`, ARM64 Rust, Strict TypeScript, and Python 3. |
| **Total** | — | **`105`** | Sealed oracle SHA-256 pinned in [`release/FROZEN-BENCHMARK-100.sha256`](../release/FROZEN-BENCHMARK-100.sha256). |

---

## 2. Three-Arm Equal-Budget Protocol

1. **`arm_1_native`:** Unmodified coding agent + repo compilers & test runner.
2. **`arm_2_native_conventional`:** Same coding agent + strict typechecking, property/unit test harness, and idiomatic pre-built TS/Py/Rust libraries.
3. **`arm_3_islx_mcp`:** Same coding agent + `islx-mcp` (`islx.mcp.wire/v1`), `.islxpkg` capabilities, Challenger, Dual-SMT, and deterministic target lowering.

**Equality & Statistical Rules:**
- Identical model, reasoning effort, context budget, max `150,000` billed tokens/task, max `180s` wall-clock, max `3` retries, and zero visibility into `oracle-100-sealed.mjs`.
- Run across **$\ge 3$ independent model/client families** (`claude-code`, `codex`, `antigravity`/`cursor`) with **$\ge 3$ repeated runs per arm** where feasible, replicated by **$\ge 2$ unaffiliated external teams**.
- Report exact two-sided McNemar $p$-values and Wilson 95% confidence intervals; **automatically emit `NO_ACCURACY_UPLIFT` unless $p < 0.05$**.

---

## 3. Status of Earlier RC2 Checkpointed Trials

Per Roadmap §4C & §9 (*"finish D6/transfer or mark unavailable"*): the `9` interrupted RC2 live Codex checkpoints (`ckpt_o5_D6_rc2` + `T1–T4 × 2`) remain preserved byte-for-byte in [`evals/rc2-experiential-validation/raw-receipts/phase5-checkpoints-manifest.json`](../evals/rc2-experiential-validation/raw-receipts/phase5-checkpoints-manifest.json) and are marked **`UNAVAILABLE_PENDING_AUTHORIZED_LIVE_QUOTA`** (`UNAUTHORIZED_PAID_API_FALLBACK_DENIED` enforced).
