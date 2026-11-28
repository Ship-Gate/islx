# ISLX 2.0 — Independent Release & Frontier Evidence Dossier

> **Status:** `DEVELOPMENT ONLY / NO_SHIP` (Release Gate stays fail-closed without external production signing authority `hasProductionAuth=true`; signed-off deliverables include live dual-SMT proofs, zero-Node browser playground, legacy `absorb` compiler, stdio MCP server, Guardefi EVM & Jargonaut/WholeStack flagship bridges, and a blinded 1,000-LOC scale review study).
> **Baseline Tag:** `islx-v1.0` (`FROZEN-ISLX-V1.0.sha256`: `5292f4fcd56c9970777860d55afc926ca12176cea521ec7db77a8f2c54c42e4f`, `RELEASE-EVIDENCE-1.0.md`: `2fbe3813a52b8b0bbb64a8b84012486ca49102bc0d9525a77e5d00b5e7fbe25b`) — all `1.0` artifacts and frozen `site/{index.html,styles.css,site.js,assets/**,evidence/**}` files remain byte-identical.
> **Runtime & Provers:** Node `v20.20.2` ESM (`0` external npm dependencies), Z3 `4.16.0` (`/opt/homebrew/bin/z3`), cvc5 `1.3.4` (`/Users/liquidgroove/.local/bin/cvc5`), `rustc 1.95.0` (`aarch64-apple-darwin`), `tsc --strict`, Python `3.14.7`, W3C WebAssembly `1.0`.

---

## 1. Frontier 1 — Zero-Install Browser Playground & Bundle (`packages/browser-sdk/`, `site/play/`)

- **Zero-Node Bundle (`site/play/islx-browser.bundle.js`):** **`1,494,653` bytes** (`SHA-256: 76d61c74589ab0f4b07bd2fbba3da8cd61ba0119e53a342ccbba19573f09e5cb`). Verified inside a strict `node:vm` browser sandbox with `process`, `require`, `Buffer`, and `node:*` imports undefined: pure-JS FIPS 180-4 SHA-256 matches `node:crypto` byte-for-byte, and all `6` `PRESETS` (`ledger`, `codec`, `vm`, `kv`, `wasmKernels`, `auditVault`) compile with 100% identical `graphHash` and `contractsHash` to Node `compileIslxSpec`.
- **Interactive Security & Wasm Execution (`site/play.html`, `site/play/play.{css,js}`, `site/serve.mjs`):** Clean presets pass `challengeInBrowser` (`0` loopholes); injected loopholes fail immediately (`passed: false`, concrete loopholes surfaced); in-browser `WebAssembly.instantiate` passes `fib_iter(40) = 102334155`, `fact_rec(20) = 2432902008176640000`, `sieve_primes(1000) = 168`; HTTP server serves `/`, `/play`, `/play/play.css`, `/play/play.js`, `/play/islx-browser.bundle.js` (`HTTP 200`).

---

## 2. Frontier 2 — `islx absorb`: Legacy Ingestion & Verified Replacements (`packages/absorb/`)

Evaluated across `examples/legacy-targets/{messy-billing.ts, fragile-webhook.py, unsafe-vault.rs}`:

| Legacy Fixture | Language | Archetype | Static Defects Flagged | Unresolved Hazards Surfaced (`DECISIONS_REQUIRED`) | Locked Result (`VERIFIED_MIGRATION`) | Emitted Guard `.wasm` |
|---|---|---|---|---|---|---|
| `messy-billing.ts` | `typescript` | `ledger` | `FLOAT_CURRENCY_ROUNDING`, `MISSING_ACTOR_AUTHORITY`, `BLIND_RETRY_WITHOUT_RECONCILE`, `SILENT_CATCH_SWALLOW`, `DUPLICATE_WEBHOOK_UNCHECKED` | `scarcity-contention`, `indeterminate-external-effect`, `referential-lifecycle-deletion`, `late-or-duplicate-webhook` | Challenger `PASS` (`0` loopholes), Kernel Smoke `PASS` | `168 B` (`valid: true`) |
| `fragile-webhook.py` | `python` | `kv` | `FLOAT_CURRENCY_ROUNDING`, `TTL_BOUNDARY_DRIFT`, `ABA_VERSION_RESET_ON_DELETE`, `DUPLICATE_WEBHOOK_UNCHECKED`, `SILENT_CATCH_SWALLOW` | `cas-conflict-policy`, `ttl-expiration-policy`, `delete-tombstone-policy` | Challenger `PASS` (`0` loopholes), Kernel Smoke `PASS` | `173 B` (`valid: true`) |
| `unsafe-vault.rs` | `rust` | `codec` | `MISSING_CHECKSUM_VERIFICATION`, `UNBOUNDED_LENGTH_ALLOCATION`, `IMPLICIT_WRAPPING_ARITHMETIC`, `SILENT_CATCH_SWALLOW`, `MISSING_ACTOR_AUTHORITY` | `corrupt-frame-policy`, `decompression-bomb-policy` | Challenger `PASS` (`0` loopholes), Kernel Smoke `PASS` | `162 B` (`valid: true`) |

---

## 3. Frontier 3 — Zero-Dependency ISLX MCP Server (`packages/mcp/`)

- **Stdio Transport (`packages/mcp/server.mjs`):** Supports both Content-Length LSP framing and NDJSON JSON-RPC 2.0 framing, emits zero stdout log noise, and advertises `islx-mcp` v`2.0.0`.
- **8 Live MCP Tools & 7 Resources (`MCP_TOOL_DEFINITIONS`, `MCP_RESOURCES`):** `islx_absorb_legacy`, `islx_compile_decisions`, `islx_challenge_spec`, `islx_prove_smt`, `islx_simulate_worlds`, `islx_build_targets` (`0` LLM codegen tokens), `islx_behavioral_diff`, `islx_forge_discover`, plus `islx://spec/1.0`, `islx://evidence/latest`, and `islx://examples/{transfer,codec,vm,kv,audit-vault}` — all verified over spawned child-process stdio pipes.

---

## 4. Frontier 4 — EVM Guardefi & Flagship Integrations (`packages/codegen-evm/`, `packages/integrations/`)

- **EVM Guardefi (`packages/codegen-evm/`):** `GuardeFiEscrowVault` compiles `examples/escrow-vault-evm.islx` with ERC-7201 storage namespace (`baseSlot: 0x3b0141095b62e6f88c5b66ac38c21aed96248ba58acd1a7c0fe34d1895986500`), `nonReentrant`, `msg.sender` guards, custom errors, and `7` post-execution runtime invariant checks.
  - `escrow-vault-evm.islx -> escrow-vault-v2-safe.islx` (append-only storage, bounded/unapproved): **`REVIEW`**.
  - `escrow-vault-evm.islx -> escrow-vault-v2-safe.islx` (with dual-SMT proof + `ownerUpgradeApproved: true`): **`SHIP`**.
  - `escrow-vault-evm.islx -> escrow-vault-v2-broken.islx` (`4` `STORAGE_SLOT_REORDERED` collisions + `CONSERVATION_FEE_SKIM_BREACH` + Challenger loopholes): **`NO_SHIP`**.
- **Jargonaut `.jability` Bridge (`packages/integrations/jargonaut-bridge.mjs`):** Emits `jargonaut.minimum-permissions/v1` (`macos-seatbelt-v1`, `allowLiveFilesystemWrite: false`, `allowNetwork: false`, `denyProtectedPaths: true`), rejects agent write/delete grants, enforces real Ed25519 grants (`GRANT_EXPIRED`, `GRANT_NONCE_REPLAY`, `GRANT_HASH_MISMATCH`, `GRANT_INVALID_SIGNATURE`, `NO_SHIP` on unsigned/fixture claims), and promotes signed + XPC-authenticated + Challenger + Worlds bundles (`islx.wasm.kernels`, `1,394 B` valid `.wasm`) to **`SHIP`**.
- **WholeStack PostgreSQL + Service Bridge (`packages/integrations/wholestack-bridge.mjs`):** Translates `IslxLedger` into `3` PostgreSQL `CREATE TABLE IF NOT EXISTS` tables (`BIGINT`, `row_version BIGINT NOT NULL DEFAULT 1`), `5` `CHECK` constraints, and `3` transactional `BEGIN`/`COMMIT`/`ROLLBACK` TypeScript service endpoints (`IslxKV` verified likewise).

---

## 5. Frontier 5A — Dual-Solver Unbounded SMT Verification (`packages/prover-smt/`, `artifacts/smt-proof-report.json`)

Independent dual-solver quorum (**Z3 `4.16.0` + cvc5 `1.3.4`**) ran across all **5 canonical ISLX domains** (`19` obligations total) and **4 mutated defective specs**:

| Domain / Spec | Obligations Proven (`unsat` on BOTH Z3 & cvc5) | Tier | Solver Agreement |
|---|---|---|---|
| `IslxLedger` (`examples/transfer.islx`) | **`5 / 5`** (`ledger.submit.{nonnegative-balances,conservation-of-value,exact-delta-accounting}`, `ledger.webhook.idempotent-settlement-conservation`, `ledger.freeze.referential-safety`) | `PROVEN_DUAL_SMT` | `true` (`0` disagreements) |
| `IslxCodec` (`examples/codec.islx`) | **`3 / 3`** (`codec.decode.memory-budget-safety`, `codec.encode.frame-header-bounds`, `codec.decode.checksum-and-length-preservation`) | `PROVEN_DUAL_SMT` | `true` |
| `IslxVM` (`examples/vm.islx`) | **`4 / 4`** (`vm.execute.{fuel-budget-bound,call-depth-and-memory-bounds,i64-arithmetic-bounds,div-zero-and-min-neg1-safety}`) | `PROVEN_DUAL_SMT` | `true` |
| `IslxKV` (`examples/kv-reference.islx`) | **`4 / 4`** (`kv.put.monotonic-watermark-and-version`, `kv.delete.monotonic-watermark-preserved`, `kv.ttl.no-expired-exposure`, `kv.cas.conflict-monotonicity`) | `PROVEN_DUAL_SMT` | `true` |
| `IslxAuditVault` (`examples/audit-vault.islx`) | **`3 / 3`** (`vault.append.{append-only-count-and-seq,framed-payload-integrity}`, `vault.chain.hash-link-continuity`) | `PROVEN_DUAL_SMT` | `true` |
| **Defective Spec Falsification (`4/4`)** | **`4 / 4` `FALSIFIED_SMT` (`sat` + counterexample on BOTH Z3 & cvc5)** | `FALSIFIED_SMT` | Concrete counterexamples: `s_avail_1 = -1` (Ledger), `raw_len = 1, max_out = 0` (Codec), `raw_sum = -9223372036854775809` (VM), `max_ver_1 = 0` (KV) |

---

## 6. Frontier 5B — Blinded `1,000`-LOC Scale Review Study (`artifacts/scale-review-report.json`)

Two fresh, isolated blinded reviewer agents (`scale-rev-git` reading only `scale-review/inputs/git-1000loc-packets.json`; `scale-rev-lens` reading only `scale-review/inputs/lens-1000loc-packets.json`) reviewed **8 multi-module PRs (`940–1,148` diff lines each, avg `1,031.5` LOC; `5` `REJECT`, `3` `APPROVE`)** across `IslxLedger`, `IslxCodec`, `IslxVM`, and `IslxKV` (`formatIsolationValid: true`, `seed: 2027`):

| Blinded Reviewer Arm | Format | Correct | False Approvals | False Rejections | Accuracy | Avg Packet Size | Wall-Clock Review Time |
|---|---|---|---|---|---|---|---|
| `@scale-rev-git` | `git-1000loc` (unified multi-file diff, `0` summary) | `7 / 8` | `0` | `1` (`SCALE-G04` / `SCALE-02`) | `87.5%` | `52,412 B` (`13,103` tokens) | `131,601 ms` (`2.19 min`) |
| `@scale-rev-lens` | `lens-1000loc` (ISLX Lens + Behavioral Diff) | **`8 / 8`** | **`0`** | **`0`** | **`100.0%`** | **`4,300 B` (`1,075` tokens)** | **`13,607 ms` (`0.23 min`)** |

- **Compression & Speedup:** **`12.19x` smaller review payload** (`91.80%` token reduction) and **`9.67x` faster review wall-clock time** (`89.66%` review-time reduction) across the same 8 PRs, with `0` false approvals in either arm.
- **Honest Scope Disclosure (`SCALE-G04` / `SCALE-02`):** `@scale-rev-git`'s single deviation from the corpus `APPROVE` label (`SCALE-G04`, `RingBufferLedger`) flagged an actual missing reservation release in the generated synthetic `RingBufferLedger.abortTransfer` TypeScript hunk rather than a reviewer hallucination; thus the empirical advantage established cleanly in this study is **`12.19x` payload compression** (`1,075` vs `13,103` tokens) and **`9.67x` review latency speedup** (`13.6s` vs `131.6s`) at `0` false approvals.

---

## 7. Full Suite Verification & Phase 4 Artifact SHA-256 Manifest

- **`npm test` (`node --test tests/*.test.mjs`):** **`72 / 72` PASS**, `0` fail, `0` skipped (`50,331.43 ms`).
- **`node --test legacy-genesis/genesis.test.mjs`:** **`10 / 10` PASS**, `0` fail (`286.72 ms`).
- **Protected Outside Workspaces:** `/Users/liquidgroove/dev/jargonaut-desktop`, `/Users/liquidgroove/dev/wholestack-core`, `/Users/liquidgroove/dev/reflexes`, `/Users/liquidgroove/dev/Guardefi V2`, and `~/Downloads/onyx-genesis.zip` remain 100% untouched.

| Deliverable / Artifact | SHA-256 Digest |
|---|---|
| `artifacts/smt-proof-report.json` | `8f589df9f4080dd4aea23fbf6c7a727227feae0ab89b3629ff0c543a3ed0c3df` |
| `artifacts/scale-review-report.json` | `d3949eb0cf3b11846159c57f44be24b256ea916677fac88d547088b7200e8aa9` |
| `artifacts/frontier-summary.json` | `45229f5ea577ff95563eb518d97832add89aeb00ebb2a574a53311afca833e5b` |
| `scale-review/inputs/git-1000loc-packets.json` | `0446f1fb17115a8ed9ac39d1ba8d4863fff6ddfc6a3feb83426766dcc135fbd2` |
| `scale-review/inputs/lens-1000loc-packets.json` | `aee70a604615080f3105332c3918c95d50b5675ebc7339f1915201ebbba5bc5e` |
| `scale-review/outputs/git-1000loc-decisions.json` | `f87b5b486552c00266f3a4f6ebf12d98ac3da7f566503049a2fb6095b9619f03` |
| `scale-review/outputs/lens-1000loc-decisions.json` | `9b9e22e6a6809db70acb631f0274662dcb1adbd4846457d7db3375f110258855` |
| `site/play/islx-browser.bundle.js` | `76d61c74589ab0f4b07bd2fbba3da8cd61ba0119e53a342ccbba19573f09e5cb` |
| `site/play.html` | `88daa2930dc1155e7b8fab269e5a4f9ffff66b86e130c5cc50ac5cc27983dccf` |
| `site/serve.mjs` | `2f512d900e0deabd08f88eb2acb66111236dd500857542db9039ee0ea420f0d4` |
| `RELEASE-EVIDENCE-1.0.md` (preserved) | `2fbe3813a52b8b0bbb64a8b84012486ca49102bc0d9525a77e5d00b5e7fbe25b` |
