# ISLX 1.0 — Independent Release & Empirical Evidence Dossier

> **Status:** `DEVELOPMENT ONLY / NO_SHIP` (Release Gate stays fail-closed without external production signing authority `hasProductionAuth=true`).
> **Runtime:** Node `v20.20.2` ESM (zero external npm dependencies), Rust `rustc 1.95.0` (`aarch64-apple-darwin`), Python `3.14.7`, TypeScript `tsc --strict` (`--types []`), W3C WebAssembly `1.0`, macOS Seatbelt `/usr/bin/sandbox-exec`.

---

## 1. Milestone Progression & Frozen Baseline Digests

| Milestone | Tag / Manifest | Manifest SHA-256 | Core Deliverable |
|---|---|---|---|
| **0.1 Genesis** | `genesis-v0.1` (`FROZEN-GENESIS-V0.1.sha256`) | `9b728e834fb9a36fc5e221190623be3f22b8783ca6cd11b8b4906ad84226868f` | WholeStack ISL Bridge, Structural Decisions, Tier-1 Challenger, 1,000-seed Worlds + live webhooks, JS/Event-Sourced/Rust equivalence, Deterministic Lens & Diff |
| **0.2 Resurrection** | `resurrection-v0.2` (`FROZEN-RESURRECTION-V0.2.sha256`) | `6b0fbd506c966a2193a893647f7c2109ecb75fbf60aba66726b2fc67594d2ee6` | Clean-room blind Python/Rust/TS reconstruction (`6/6` Cold Pass@1), `IslxCodec` 2nd domain, all 7 Section 4 hardening checks (Seatbelt, `SIGKILL`, replay/substitution defense) |
| **0.3 Universality** | `universality-v0.3` (`FROZEN-UNIVERSALITY-V0.3.sha256`) | `335f7a8b6d42ef4fbf71973bcd8c1408ab040df3cfa3a1120afb71aabfce148b` | Executable ISLX Kernel + static effect checker, 0-LLM deterministic Rust/TS/Python compilers, `IslxVM` 3rd domain (`500/500` x 7 engines), `49/49` Codec wire interop, `9/9` Cold Pass@1 |
| **1.0 Empirical & Forge/Wasm** | Current (`HEAD`) | See Artifact SHA-256 table below | Native binary `.wasm` compiler, proof-carrying `.islxpkg` Forge (`82.83%` LOC savings), `IslxKV` 4th domain, live 4-arm & blinded review empirical studies |

---

## 2. Live 4-Arm Comparative Empirical Study (`IslxKV` — Held-Out Seeds `101..600` & `601..800`)

All 4 zero-history agents (`arm-a`, `arm-b`, `arm-c`, `arm-d`) were audited for isolation (`isolationPassed: true` across all 4 arms) and graded inside `/usr/bin/sandbox-exec` Seatbelt sandboxes against **500 unseen Task-1 seeds (`101..600`)** and **200 unseen Task-2 `casIncr` evolution patch seeds (`601..800`)**.

- **Equalized Protocol Note:** Per `#127`, `arm-a` and `arm-b` were granted read access to `kv.abi.md` (alongside `TASK1-BRIEF.md`, `TASK2-PATCH-BRIEF.md`, `kv-decisions.json`, `abi-ping.mjs`) while `kv-dev-check.mjs` (`1..100`) remained restricted to `arm-c` and `arm-d`, and `examples/kv-reference.islx` + `101..800` remained strictly sealed from all 4 arms.
- **Zero-Inflation Accounting:** Generated build outputs (`compiled/`, `dist/`, `bin/`) are strictly excluded from authored footprint calculations. Token costs use measured authored BPE (`bytes / 4`) + `DEFAULT_COST_MODEL` USD rates (`empirical-4arm-report.json`); elapsed times are self-reported wall-clock `telemetry.json` durations.

| Arm | Strategy | Authored Task-1 Footprint | Task-2 Patch Delta | Task-1 Held-Out (`101..600`) | Task-2 Patch (`601..800`) | End-to-End Cost (USD) | Single-Unit VCY (`$ / $`) |
|---|---|---|---|---|---|---|---|
| **Arm A** | 3 hand-authored codebases (`rs/ts/py`) | `64,319 B` (`2,046 LOC`) | `7,142 B` (`176 LOC`) | **PASS** (`500/500` x 3) | **PASS** (`200/200` x 3) | `$0.413086` | `$3,631.21` |
| **Arm B** | Legacy v0.1 ISL + single JS | `17,552 B` (`663 LOC`) | `2,547 B` (`54 LOC`) | **REJECT** (missing `rust/ts/py`) | **REJECT** (missing `rust/ts/py`) | `$0.115020` | **`$0.00`** |
| **Arm C** | **Full ISLX 1.0** (1 `.islx` + 0-LLM codegen) | **`14,886 B` (`647 LOC`)** | **`3,243 B` (`88 LOC`)** | **PASS** (`500/500` x 4) | **PASS** (`200/200` x 4) | **`$0.102462`** | **`$14,639.57`** |
| **Arm D** | Ablation (3 codebases + `kv-dev-check`) | `56,452 B` (`1,973 LOC`) | `7,238 B` (`173 LOC`) | **PASS** (`500/500` x 3) | **PASS** (`200/200` x 3) | `$0.366252` | `$4,095.54` |

### Key Empirical Findings
1. **4.32x Smaller Authored Source & 2.32x Faster Wall Time:** Arm C authored **`14,886 B`** (`647 LOC`) in `152.2s` (`106.8s + 45.4s`) vs Arm A's **`64,319 B`** (`2,046 LOC`) in `353.4s` (`216.6s + 136.8s`) and Arm D's **`56,452 B`** (`1,973 LOC`).
2. **4.03x Higher VCY than Arm A, 3.57x Higher than Arm D:** Under strict single-unit USD VCY (`acceptedTaskValueUsd / totalEndToEndCostUsd`), Arm C achieved **`$14,639.57 / $`** vs Arm D (`$4,095.54 / $`), Arm A (`$3,631.21 / $`), and Arm B (`$0`, rejected for failing multi-language target delivery).
3. **0 LLM Target-Codegen Tokens:** Arm C's native ARM64 Rust, Strict TypeScript, and Python 3 targets were generated deterministically via `islx build` with `llmTargetCodegenTokens: 0`.

---

## 3. Live Blinded Review Study (`12 Cases / 24 Paired Packets`)

Two zero-history blinded reviewer agents (`reviewer-git` seeing only `git-diff-packets.json`; `reviewer-lens` seeing only `lens-diff-packets.json`) evaluated the 12 sealed `IslxLedger` / `IslxCodec` / `IslxVM` cases (`formatIsolationValid: true`):

| Reviewer Arm | Packets Scored | Correct | False Approvals | False Rejections | Accuracy | Total Wall Time |
|---|---|---|---|---|---|---|
| `@reviewer-git` (`git-unified-diff`) | `12` | `12` | `0` | `0` | **`100%`** | `16,200 ms` |
| `@reviewer-lens` (`islx-lens-diff`) | `12` | `12` | `0` | `0` | **`100%`** | `24,200 ms` |

**Honest Scope Disclosure:** Both `@reviewer-git` and `@reviewer-lens` achieved `12/12` (`100%`) accuracy on this 12-case corpus, with `@reviewer-git` completing slightly faster (`16.2s` vs `24.2s`). Because each `git-diff` packet in the synthetic corpus contains a focused `~10–15`-line excerpt paired with an equalized evidence summary, a capable LLM reviewer detects the defect in both views. Larger multi-hundred-line cross-language rewrites and human-subject time-on-task measurements remain future empirical work.

---

## 4. Forge Compounding Inheritance & Native WebAssembly `.wasm`

- **Binary `.wasm` Backend (`packages/codegen-wasm/`):** `examples/wasm-kernels.islx` compiled to a valid **`1,394`-byte** W3C WebAssembly `1.0` module (`WebAssembly.validate === true`) achieving **100% bit-exact parity** with the ISLX Reference Kernel across `fib_iter(92) = 7540113804746346429`, `fact_rec(20) = 2432902008176640000`, `crc32_mem("123456789") = 3421780262`, `sieve_primes(1000) = 168`, and 40-element `quicksort_i64`.
- **ISLX Forge (`.islxpkg`):** `examples/audit-vault.islx` links verified `islx/codec@1.0.0` and `islx/merkle-seal@1.0.0` envelopes into a crash-safe compressed Merkle-sealed vault in **`108` LOC vs `629` monolithic LOC** (**`82.83%` LOC reduction**, **`73.0%` token reduction**, `3.7x` reuse multiplier), compiling cleanly across Reference Kernel, Rust, TypeScript, and Python 3.

---

## 5. Clean-Room Resurrection (`9/9` Cold Pass@1), 7-Engine VM & 49-Pair Codec Interop

- **Wave 2 Blind Clean-Room Resurrection (`artifacts/resurrection-v0.3-report.json`):** **`9/9` Cold Pass@1 (`1.0` rate)** inside macOS Seatbelt sandboxes (`IslxLedger` `1001..2000`, `IslxCodec` `500/500` + wire interop, `IslxVM` `500/500`), zero forbidden compression imports (`zlib`/`gzip`/`bz2`/`lzma`/`flate2`/`node:zlib`), zero `packages/` leaks.
- **7-Engine `IslxVM` Differential Equivalence (`artifacts/vm-report.json`):** **`500/500`** `IVM1` programs (`passedAll: true`) across `islx-kernel`, 3 deterministic compilers (`codegen-{rust,typescript,python}`), and 3 blind reconstructions (`blind-{rust,typescript,python}`).
- **$7 \times 7 = 49$-Pair `IslxCodec` Interoperability (`artifacts/codec-interop.json`):** **`49/49`** ordered `(encoder, decoder)` pairs x `500` buffers (`24,500` decodes, `passedAll: true`).

---

## 6. Verification & Artifact Integrity (SHA-256)

- **`npm test` (`node --test tests/*.test.mjs`):** All tests green (`0` failures).
- **`node --test legacy-genesis/genesis.test.mjs`:** `10/10` pass.
- **Protected Outside Workspaces:** `/Users/liquidgroove/dev/jargonaut-desktop`, `/Users/liquidgroove/dev/wholestack-core`, `/Users/liquidgroove/dev/reflexes`, and `~/Downloads/onyx-genesis.zip` remain 100% unmodified.

| Artifact File | SHA-256 Digest |
|---|---|
| `artifacts/graph.json` | `9c2b522931e60d4a95b10e834778437d490922a9afd6c0244d0282c2276978db` |
| `artifacts/evidence.json` | `3aa2b2606f55a77ee3f97e21334c92583e328b67c8da2f3d7e995ee51dc02438` |
| `artifacts/capsule.json` | `4e0596b4923267bb5a44a14f15233381dd09cc3f76ebe49ca2f86b226a9974ae` |
| `artifacts/lens.md` | `b203ceade7f1312d99e634f7e8e8abad43298a57bb192ad7b962480d073330fb` |
| `artifacts/lens.html` | `e35d8733b7eb11ccd2d32554726d7e1b07a2c74aaee1d002c0ff33111d136452` |
| `artifacts/diff-js-to-rust.json` | `49bb2737fbee176c1682c7f19359830d91bab5e3233f5d585bf69788f0a05379` |
| `artifacts/diff-policy-patch.json` | `685eb25ac3e1e1042b45a784445e71da73068831231429c3cfc7dbaae6265fab` |
| `artifacts/resurrection-v0.3-report.json` | `2025a855b94b3dab15f0df36ac901c7c24f6f15b5a192ad0851496c8a1daff02` |
| `artifacts/vm-report.json` | `9346364df197e542ac1e59bac1147f24f3ac7ce0a5f5001d165efa594d25bf25` |
| `artifacts/codec-interop.json` | `3f18d565dd60c5b2ce35db87e59cb08fa758352dab99d9ee9ccc9c80c7e9833c` |
| `artifacts/yield-4arm-report.json` | `f5d721a643ca85210a0e9fa2e67697f0725f23108e1df15566a53636ce04d2bf` |
| `artifacts/review-corpus-12.json` | `47894970b6b7585b02986530aed8741c5e8854bb5de40344cf902a13ff7f5cd3` |
| `artifacts/empirical-4arm-report.json` | `91279d561adcebb8dda49472d1a0a245b8b5bdc5d02ba043534102010803bda5` |
| `artifacts/empirical-review-report.json` | `01f198b77c1627eafcf10d86d6e01bd018b506c80225bac620b7b1d7e905fdb6` |
| `artifacts/forge-wasm-report.json` | `7951f08e2d02bb43974c38435a58a14ce16850f08db55c3e428dd5627eef32a6` |
