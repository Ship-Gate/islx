# ISLX 1.0 Platform Architecture

> **Status: `DEVELOPMENT ONLY / NO_SHIP`**
> Simulation-bound verification environment. Fixture `decisions.json` files and development harnesses do not constitute production owner authorization unless cryptographically signed and independently verified through the release gate.

**ISLX** (*Executable Intent Specification Language*) separates **permanent normative software intent** from **disposable multi-language implementations**, binding every release claim to deterministic canonical graphs, algebraic-effect authority enforcement, seeded fault worlds, and cryptographic lineage.

---

## 1. The 6 Frozen Principles

1. **Intent is permanent** — Normative domain semantics, safety axioms, and behavior contracts are content-addressed and versioned; mutations require explicit semantic patches with optimistic concurrency guards.
2. **Implementation is replaceable** — Any realization (Reference Kernel, ARM64 Rust, Strict TypeScript, Python 3, WebAssembly `.wasm`, Stateful/Event-Sourced JS, or clean-room candidates) is interchangeable if and only if it passes observational + external-effect equivalence and contract verification.
3. **Ambiguity is explicit** — Structural hazards (scarcity contention, indeterminate external effects, referential lifecycle deletion, duplicate webhooks, corrupt frames, decompression bombs, integer overflow/div-by-zero, execution budgets, CAS conflicts, TTL expiry boundaries, ABA tombstones) are derived deterministically from typed AST features and block shipping until resolved.
4. **Authority is enforced** — Declared effects, actor/owner permissions, reviewed-recipient bindings, and owner-signed approvals are enforced by the platform host and effect authority gate—never trusted to candidate code.
5. **Evidence is independent** — Verification executes against deep-frozen normative graphs, independent reference oracles, deterministic seeded fault schedules, durable WAL crash recovery, and replayable witness capsules.
6. **Knowledge compounds** — Specifications, verified capability packages (`.islxpkg`), Challenger loophole checks, verification runs, and semantic patches append to a tamper-evident SHA-256 hash chain.

---

## 2. The 4-Layer Architecture

| Layer | Name | Core Responsibilities | Primary Packages |
| :--- | :--- | :--- | :--- |
| **01** | **Normative** | Human intent, immutable safety axioms, Structural Decision Compiler (`HAZARD_RULES`), Ed25519 / HMAC-SHA256 replay-resistant approvals, Semantic Patch Engine | `packages/core` |
| **02** | **Semantic Graph + Executable IR** | Balanced-brace `implementation { ... }` extraction, WholeStack `parseIslDomain` lossless AST bridge, canonical SHA-256 graph (`islx.graph.v1`), `ProgramIR` (`islx-ir/v1`), `linkCapabilities`, static & transitive algebraic-effect checking, declarative `islx-stdio/v1` `interfaceAbi`, SHA-256 lineage chain | `packages/core`, `packages/kernel` |
| **03** | **Disposable Realizations** | Reference Kernel interpreter, 4 deterministic zero-token compilers (ARM64 Rust, Strict TypeScript, Python 3, WebAssembly `.wasm`), proof-carrying `.islxpkg` Forge, Stateful/Event-Sourced/Rust realizations, clean-room blind candidates, negative-control defective candidates | `packages/kernel`, `packages/codegen-rust`, `packages/codegen-targets`, `packages/forge`, `packages/realizations`, `resurrection-cleanroom/` |
| **04** | **Independent Evidence** | Seeded fault-world suites (`IslxLedger`, `IslxCodec`, `IslxVM`, `IslxKV`, `IslxAuditVault`), live re-entrant webhooks, `O_CREAT\|O_EXCL` + `fsync` durable WAL (`SIGKILL` & torn-WAL recovery), macOS Seatbelt (`/usr/bin/sandbox-exec`), Tier-1 Challenger + boundary fuzzer, Lens & Behavioral Diff, VCY benchmark engine | `packages/worlds`, `packages/lens`, `packages/benchmark`, `packages/cli` |

---

## 3. End-to-End Compilation & Verification Pipeline

```mermaid
flowchart LR
  SRC["spec.islx + decisions.json"] --> SPLIT["extractImplementationBlock"]
  SPLIT -->|"pureIslSource"| ISL["WholeStack parseIslDomain / Fallback AST"]
  SPLIT -->|"implementationSource"| KERNEL["Kernel Lexer + Parser -> ProgramIR (islx-ir/v1)"]
  ISL --> DEC["Structural Decision Compiler (HAZARD_RULES)"]
  DEC --> GRAPH["Canonical Graph (islx.graph.v1) + SHA-256 Lineage"]
  KERNEL --> LINK["linkCapabilities (.islxpkg)"]
  LINK --> TC["typecheckProgramIr (Effects + Mutability)"]
  TC --> GRAPH

  GRAPH --> CH["Tier-1 Challenger + Boundary Fuzzer (0 LLM tokens)"]
  GRAPH --> LENS["Lens MD/HTML + Behavioral Diff"]
  GRAPH --> CLEAN["exportCleanRoomGraph (Declarative Only)"]

  TC --> T1["Target 1: Reference Kernel"]
  TC --> T2["Target 2: ARM64 Rust (rustc -O)"]
  TC --> T3["Target 3: Strict TypeScript (tsc --strict)"]
  TC --> T4["Target 4: Python 3 (stdlib-only)"]
  TC --> T5["Target 5: WebAssembly (.wasm)"]

  T1 & T2 & T3 & T4 & T5 -->|"islx-stdio/v1 or WASM exports"| WORLDS["Seeded Fault Worlds + Seatbelt + WAL + Oracle"]
  CH & WORLDS & GRAPH --> GATE["Release Gate + Evidence Binding"]
```

---

## 4. `islx-stdio/v1` Host–Candidate Wire Architecture

All standalone compiled realizations (ARM64 Rust, Strict TypeScript, Python 3) and clean-room candidates execute as isolated child processes communicating over newline-delimited UTF-8 JSON (`islx-stdio/v1`).

```mermaid
sequenceDiagram
  participant Host as Simulation World + Effect Authority
  participant SB as Seatbelt (/usr/bin/sandbox-exec)
  participant Cand as Candidate Process (Rust / TS / Py / Kernel)

  Host->>SB: spawn candidate with deny network*, file-write*, packages/*
  Host->>Cand: {"type":"call","callId":1,"method":"put","params":{...}}
  Cand->>Host: {"type":"effect","callId":1,"effectId":1,"effect":"writeJournal","args":{...}}
  Host->>Host: Verify effect in declaredEffects + Volition authority
  alt Re-entrant event (e.g., Ledger webhook while submit suspended)
    Host->>Cand: {"type":"call","callId":2,"method":"onWebhook","params":{...}}
    Cand-->>Host: {"type":"result","callId":2,"result":{...}}
  end
  Host->>Cand: {"type":"effect_result","callId":1,"effectId":1,"result":{...}}
  Cand-->>Host: {"type":"result","callId":1,"result":{...}}
```

Security controls enforced by `packages/worlds/stdio-sandbox.mjs`:
- **macOS Seatbelt SBPL (`buildSeatbeltProfile`)**: Denies `network*`, `process-fork`, `file-write*` (except `/dev/null` and `/dev/zero`), global `process-exec` (restricted to the resolved candidate runtime binary), and `file-read-data` on `/etc/passwd`, `~/.ssh`, `~/.aws`, `.env*` files, and this install's ISLX `packages/` directory (kernel subpath blocking prevents symlink traversal).
- **Frame Flooding & Malformed Output Defense**: `DEFAULT_MAX_FRAME_BYTES = 4 * 1024 * 1024` (4 MiB). Exceeding this buffer immediately triggers `SIGKILL` and records an `oversized-stdout-frame` security violation; non-JSON stdout lines record `malformed-json-line`.
- **Effect Authority Gate**: Any `effect` frame not present in `DECLARED_STDIO_EFFECTS` (`reserve`, `submit`, `lookup`, `settle`, `readJournal`, `writeJournal`, `now`, `vm_syscall`) or absent from the graph's `declaredEffects` is rejected with `{ ok: false, status: "blocked", code: "undeclared-effect" }` and logged as a security violation.

---

## 5. Package Topology

| Package | Path | Key Exports & Responsibilities |
| :--- | :--- | :--- |
| **Core** | `packages/core/` | `compileIslxSpec`, `verifySpecRoundTrip`, `detectStructuralHazards`, `compileDecisions`, `signDecisionApproval`, `verifyDecisionApproval`, `signPatchApproval`, `verifyPatchApproval`, `buildCanonicalGraph`, `exportCleanRoomGraph`, `applySemanticPatch`, `runChallenger` |
| **Kernel** | `packages/kernel/` | `extractImplementationBlock`, `tokenize`, `parseImplementation`, `linkCapabilities`, `typecheckProgramIr`, `compileExecutableIslx`, `canonicalizeProgramIr`, `computeIrHash`, `createKernelInstance`, `createKernelRealizationFactory`, `stdio-entry.mjs` |
| **Rust Codegen** | `packages/codegen-rust/` | `emitRustSource`, `compileIrToRustBinary`, `runtime_prelude.rs` (zero-dependency `std`-only ARM64 `rustc -O` binary emitter) |
| **TS & Python Codegen** | `packages/codegen-targets/` | `emitTypeScriptSource`, `compileIrToTypeScript` (`tsc --strict`), `emitPythonSource`, `compileIrToPython` (stdlib-only Python 3) |
| **Forge & Wasm** | `packages/forge/` | `.islxpkg` proof-carrying capability builder, `CapabilityRegistry`, and deterministic WebAssembly binary (`.wasm`) compiler |
| **Worlds** | `packages/worlds/` | `runWorldSuite`, `runCodecSuite`, `runVmSuite`, `runKvSuite`, `runKvHeldOutSuite`, `runKvTask2PatchSuite`, `createJournal`, `runSigkillAndConcurrencyAudit`, `createSandboxedStdioRealization`, `createEffectAuthority`, `evaluateReleaseGate`, `replayWitnessCapsule` |
| **Realizations** | `packages/realizations/` | `stateful-js`, `eventsourced-js`, `rust-realization.mjs` (`packages/realizations/rust/`), and 6 `DEFECTIVE_REALIZATIONS` negative controls |
| **Lens & Diff** | `packages/lens/` | `renderLensMarkdown`, `renderLensHtml`, `computeBehavioralDiff`, `verifyLineageChain`, `assertEvidenceBinding`, `generateBlindedReviewCorpus`, `exportReviewerPackets` |
| **Benchmark** | `packages/benchmark/` | `evaluateRunVcy`, `DEFAULT_COST_MODEL`, `evaluateResurrection`, `runYieldStudy`, `generateReviewPacket` |
| **CLI** | `packages/cli/`, `bin/islx.mjs` | Unified `islx` command router (`check`, `decisions`, `challenge`, `worlds`, `lens`, `diff`, `replay`, `genesis`, `codec`, `vm`, `kv`, `harden`, `resurrect`, `run`, `build`, `interop`, `yield`, `review-corpus`, `forge`, `wasm`, `vault`, `study-4arm`, `study-review`) |

---

## 6. Durable WAL & Crash Recovery Architecture

`packages/worlds/journal.mjs` implements deterministic checksum-verified persistence with both in-memory and durable filesystem modes:

1. **Cross-Process Lockfile**: `withFileLock` uses `openSync(lockPath, 'wx')` (`O_CREAT | O_EXCL`) with PID/timestamp metadata and stale-lock recovery (`staleMs = 30000`).
2. **Append-Only Checksummed WAL**: Each write computes `checksum = sha256(canonicalJson(data))` and appends `{ seq, checksum, data }\n` to `journal.wal.jsonl`.
3. **Atomic Latest Snapshot**: Writes to a temporary file, calls `fsyncSync(fd)`, closes the descriptor, and atomically renames (`renameSync`) over `journal.latest.json`.
4. **Torn-Tail Recovery (`read` / `repairTornWal`)**: If `journal.latest.json` is corrupt or truncated (e.g., after `SIGKILL`), `read()` falls back to scanning `journal.wal.jsonl` backward for the highest-`seq` frame whose `sha256(canonicalJson(frame.data)) === frame.checksum`.

---

## 7. Cryptographic Lineage & Anti-Replay Bindings

1. **Canonical Content Addressing**: Every graph computes `intentHash`, `decisionsHash`, `contractsHash`, optional `executableIrHash`, and `graphHash` over sorted-key canonical JSON (`canonicalJson`).
2. **Causal Hash Chain (`lineage`)**: Each lifecycle step (`intent`, `decisions` / `unresolved-hazards`, `contract-lock`, `policy-patch`, `evidence`) computes `nodeHash = sha256(canonicalJson({ step, kind, summary, parentHash }))`. `verifyLineageChain` rejects broken links, duplicate hashes, or non-null genesis parents.
3. **Replay-Resistant Approval Tuple**: `signDecisionApproval` (`islx.decision.approval.v2`, Ed25519 or HMAC-SHA256) binds `(kind, domain, version, intentHash, revision, hazardId, choice, approver)`. Replaying a valid signature across domains, revisions, intents, hazards, or options fails closed with `SIGNATURE_REPLAY_DETECTED`.
4. **Evidence Binding (`assertEvidenceBinding`)**: World and Challenger reports must bind the exact `graphHash` of the target canonical graph; substituted evidence fails closed with `EVIDENCE_SUBSTITUTION_DETECTED`.
5. **Proof-Carrying `.islxpkg` Envelopes**: Packaged capabilities bundle `manifest`, `programIr`, `contractHash`, `graphHash`, `declaredEffects`, `exportedFunctions`, `evidenceDigest`, `envelopeSha256`, and HMAC signature so tampered packages are rejected before linking.

---

## 8. Honest Assurance & Environment Boundaries

- **Simulated Hosts**: Ledger providers, settlement webhooks, logical clocks (`nowMs`), and VM syscalls are deterministic host simulations operating on integer units; there are no live payment rails, external sockets, or HSMs.
- **Fixture vs. Owner Authority**: `decisions.json` fixtures allow deterministic development and testing, but `determineReleaseGate` and `evaluateReleaseGate` refuse `SHIP` authorization (`DEVELOPMENT ONLY / NO_SHIP`) unless all hazards have verified cryptographic owner signatures and passing evidence.
- **Platform Sandbox Scope**: Kernel-enforced Seatbelt isolation relies on `/usr/bin/sandbox-exec` on macOS (`process.platform === 'darwin'`). On non-macOS hosts, `seatbeltActive` evaluates to `false` and isolation falls back to process/stdio protocol boundaries only.
- **Bounded Empirical Evidence**: Passing 100–1,000+ seeded scenarios, held-out suites, and Tier-1 + fuzzer Challenger sweeps provides strong empirical evidence over the modeled fault universe, not exhaustive formal proof over unmodeled hardware or OS faults.
