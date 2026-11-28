# ISLX Language & Verification Overview

> **Document Scope:** Conceptual and syntactic overview of `.islx` Two-Plane specifications, structural hazard classes, immutable safety axioms, `ProgramIR` (`islx-ir/v1`), and the deterministic verification/lowering pipeline.
> **Declarative Specimens:** See [`../examples/`](../examples/) for runnable domain specifications (`IslxLedger`, `IslxCodec`, `IslxVM`, `IslxKV`, `IslxAuditVault`, `GuardeFiEscrowVault`, `WasmKernels`).

---

## 1. The 6 Frozen Principles

1. **Intent is permanent** — Normative specifications are content-addressed (`intentHash`, `contractsHash`, `graphHash`) and amended only via audited semantic patches with optimistic concurrency guards.
2. **Implementation is replaceable** — Any realization (Reference Kernel, ARM64 Rust, Strict TypeScript, Python 3, WebAssembly `.wasm`, Solidity, or clean-room candidates) is interchangeable if and only if it passes observational + external-effect equivalence and contract verification against the frozen oracle.
3. **Ambiguity is explicit** — Structural hazards are deterministically derived from typed AST features and block shipping (`DECISIONS_REQUIRED` / `NO_SHIP`) until resolved by an authorized owner.
4. **Authority is enforced** — Declared effects, actor/owner permissions, reviewed-recipient bindings, and Ed25519/HMAC owner-signed approvals are enforced by the host runtime—never trusted to candidate code.
5. **Evidence is independent** — Verification executes against frozen graphs, Tier-1 Challenger loopholes, dual-solver SMT provers (Z3 + cvc5), seeded fault worlds, durable WALs, and replayable witness capsules.
6. **Knowledge compounds** — Specifications, verified `.islxpkg` capability envelopes, Challenger audits, and semantic patches append to a tamper-evident SHA-256 causal lineage chain.

---

## 2. Two-Plane `.islx` Source Anatomy

A single `.islx` file binds two strictly separated planes:

1. **Normative Plane (`domain <Name> { ... }`):**
   - `version: "1.0.0"`
   - `entity <Entity> { ... }`: typed fields, `invariants { ... }`, `permissions { read|write|delete: Role }`, and `lifecycle { StateA -> StateB | forbid StateX -> StateY }`.
   - `behavior <Action> { ... }`: `actors`, `input`, `output { success, errors }`, `effects { ... }`, `preconditions { ... }`, and `postconditions { ... }` supporting `old(...)` pre-state references, `implies`, and quantifiers (`all`, `any`, `none`, `count`, `sum`, `filter`).
   - Domain-wide `invariants` and `policy` declarations.
2. **Executable Plane (`implementation { ... }`):**
   - Extracted via a comment- and string-aware balanced-brace scanner before normative parsing.
   - `use capability "<capId>" as <alias>;` for linking proof-carrying `.islxpkg` capabilities.
   - `state <name> = <expr>;` for deterministic module state.
   - `[export] fn <name>(params) [effects { ... }] { ... }` with immutable `let`/`const`/param bindings (`let mut` required for reassignment), exact signed 64-bit two's-complement (`i64`) semantics, checked vs. wrapping arithmetic intrinsics, `bytes_*` / endian ops, 64 KiB linear memory ops (`wasm_load8_u`, `wasm_store8`, `wasm_load64`, `wasm_store64`), and explicit `perform <effect>(arg)` algebraic effect invocations.

---

## 3. Structural Decision Compiler (`HAZARD_RULES`)

The Decision Compiler deterministically derives blocking structural hazards from typed AST features—with **zero LLM calls** and **zero filename hardcoding**:

| Archetype | Hazard ID | Canonical Policy Options |
|---|---|---|
| **Fault-Tolerant Ledger** (`IslxLedger`) | `scarcity-contention` | `first-atomic-reservation-wins` \| `optimistic-abort-on-conflict` |
| **Fault-Tolerant Ledger** | `indeterminate-external-effect` | `reconcile-before-retry` \| `hold-pending-webhook` |
| **Fault-Tolerant Ledger** | `referential-lifecycle-deletion` | `block-while-pending` \| `freeze-and-drain` |
| **Fault-Tolerant Ledger** | `late-or-duplicate-webhook` | `idempotent-monotonic-settlement` \| `strict-dedup-by-provider-tx` |
| **Lossless Byte Codec** (`IslxCodec`) | `corrupt-frame-policy` | `fail-closed-checksum-error` \| `best-effort-partial-decode` |
| **Lossless Byte Codec** | `decompression-bomb-policy` | `enforce-max-output-budget` \| `stream-chunked-without-header-cap` |
| **Deterministic Bytecode VM** (`IslxVM`) | `signed-overflow-policy` | `trap-integer-overflow` \| `wrap-i64` |
| **Deterministic Bytecode VM** | `division-by-zero-policy` | `trap-div-by-zero` \| `saturate-zero` |
| **Deterministic Bytecode VM** | `execution-budget-policy` | `enforce-fuel-and-callstack-bounds` \| `unbounded-step-execution` |
| **Durable CAS/TTL KV** (`IslxKV`) | `cas-conflict-policy` | `reject-version-mismatch` \| `last-write-wins` |
| **Durable CAS/TTL KV** | `ttl-expiration-policy` | `strict-at-or-after-expiry` \| `lazy-read-only-filter` |
| **Durable CAS/TTL KV** | `delete-tombstone-policy` | `monotonic-version-across-deletes` \| `hard-erase-reset-version` |

Unresolved hazards fail closed (`DECISIONS_REQUIRED` / `NO_SHIP`) until resolved in `decisions.json` or via cryptographic owner approval.

---

## 4. Immutable Safety Axioms

Semantic patches (`diff` / `gate`) unconditionally reject removing, weakening, or bypassing any contract protected by an immutable domain safety axiom (`SAFETY_AXIOM_VIOLATION`), even when accompanied by an owner signature:

- **Ledger:** `owner-authority`, `reviewed-recipient-binding`, `nonnegative-balances`, `conserve-available-plus-reserved`
- **Codec:** `lossless-roundtrip-fidelity`, `fail-closed-crc32-integrity`, `bounded-output-memory-safety`, `isx1-envelope-magic-integrity`
- **VM:** `ivm1-header-magic-integrity`, `bounded-fuel-and-callstack`, `bounded-linear-memory-64k`, `deterministic-syscall-authority`
- **KV:** `kv-monotonic-version-watermarks`, `kv-positive-live-versions`, `kv-strict-ttl-non-exposure`, `kv-cas-optimistic-integrity`

---

## 5. Verification & Multi-Target Compilation Pipeline

```text
  spec.islx + decisions.json
     ├──▶ Normative Plane ──▶ Structural Hazard Check ──▶ Canonical Graph (islx.graph.v1)
     │                                                          │
     │         ┌────────────────────────────────────────────────┴────────────────────┐
     │         ▼                                                ▼                    ▼
     │   Tier-1 Challenger + 64-trial Fuzzer        Dual-SMT Quorum           Behavioral Lens
     │   (0 LLM tokens; degenerate witnesses)       (Z3 4.16 + cvc5 1.3.4)    & PR Diff Gate
     │
     └──▶ Executable Plane (ProgramIR: islx-ir/v1)
               ├──▶ Capability Linker (.islxpkg SHA-256 + HMAC verified)
               ├──▶ Static Mutability & Transitive Algebraic-Effect Checker
               └──▶ Deterministic Zero-Token Target Lowering:
                      ├── Reference Kernel (BigInt i64 + fuel/call-depth limits)
                      ├── ARM64 Rust (std-only native binary)
                      ├── Strict TypeScript (tsc --strict --types [])
                      ├── Python 3 (stdlib-only)
                      ├── W3C WebAssembly 1.0 (.wasm)
                      ├── Solidity ^0.8.24 (ERC-7201 storage layout)
                      └── PostgreSQL CHECK DDL + transactional services
```

### Explicit Discipline Boundaries

As documented in Challenge `#04` ([`../benchmarks/falsification-and-dogfood/falsification-challenges.json`](../benchmarks/falsification-and-dogfood/falsification-challenges.json)), `islx-ir/v1` intentionally restricts arithmetic to exact signed `i64` integers and bounded 64 KiB linear memory/budgets. It rejects IEEE-754 floating-point transcendentals (`Math.sin`, `Math.exp`) and unbounded cyclic heap pointer graphs fail-closed (`DOCUMENTED_BOUNDARY_HALT`) rather than faking cross-language bit-parity.
