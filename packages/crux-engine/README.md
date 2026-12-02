# `@ship-gate/crux-engine` — Post-Diff PR & Crux Engine

**Spec-by-Disagreement, Single-Draft Silent-Decision X-Ray, Unbounded Symbolic Induction, Bidirectional Law-to-Code Synthesis, Distributed Choreography Verification & Polyglot Lockfiles.**

`@ship-gate/crux-engine` surfaces hidden policy assumptions *before* code ships and replaces syntax-diff review *after* code changes—operating standalone across **TypeScript (`.ts`), JavaScript (`.js`), Python (`.py`), and Rust (`.rs`)** repositories, or lowering scalar behavioral laws at `0` target-codegen LLM tokens into ISLX, 0-import W3C `.wasm`, TypeScript, Python 3, and ARM64 Rust.

---

## Architecture Across Waves 1–5

| Wave | Capability Pillar | Core Modules & Public APIs | Formal / Cryptographic Mechanism |
| :--- | :--- | :--- | :--- |
| **Wave 1** | **Scalar Spec-by-Disagreement & Post-Diff PRs** | `startCruxSession`, `verifyImplementationAgainstCruxLock`, `generatePostDiffPrReceipt`, `verifyConcurrentAgentMerge`, `scanTypeScriptRepo` | Dual-SMT (`Z3` + `cvc5`) safety pruning, `severityWeight × informationGainBits` ranking, Ed25519-signed `.islx-crux.lock.json`, `islx.pr-receipt/v1` Authority + Behavioral Deltas, and 0-token VIC auto-promotion. |
| **Wave 2** | **Causal Git VCS, Zero-Trust Commons & Reality Sentinels** | `generateGitBranchPrReceipt`, `verifyGitConcurrentBranchMerge`, `verifyWasmZeroAmbientAuthority`, `publishProofCarryingPackage`, `importAndVerifyCapabilityPackage`, `createRealityMonitoredCapability`, `evolveLockFromRealitySeed` | Cross-file ES/TS `import` call-chain collision detection across 0-git-conflict branches, 0-host-import `.cruxpkg` Wasm verification, and live domain-breach capture with signed `islx.crux-revocation/v1` certificates. |
| **Wave 3** | **Structured TypeScript (`String` + `Bool` + `Int`), CEGIS & Git Hooks** | `compileStructuredTsCandidate`, `startStructuredCruxSession`, `verifyStructuredTsAgainstLock`, `synthesizeCandidatesWithCegisRepair`, `installCruxGitHooks`, `generateCruxGitHubActionYaml` | SMT-LIB 2.6 `(set-logic ALL)` symbolic compilation over objects, string unions, and booleans; Field-Projected Impact Severity (`CRITICAL` vs `LOW` diagnostic string diffs); compiler-guided CEGIS repair. |
| **Wave 4** | **Stateful Protocol `k`-Step BMC & Empirical Benchmark Suite** | `startStatefulProtocolCruxSession`, `verifyStatefulProtocolAgainstLock`, `unrollProtocolBmc`, `runCruxBenchmarkSuite` | Shortest-horizon multi-step trace witnesses (`k = 1..maxSteps`), temporal safety pruning (`TEMPORAL_SAFETY_INVARIANT_PRUNED`), and deterministic 10-workload benchmark verification (`reportSha256`). |
| **Wave 5** | **Post-Syntax Paradigm Shifts & Polyglot Equivalence** | `xraySingleDraftForSilentDecisions`, `proveInductiveInvariantUnbounded`, `proveUnboundedProtocolBisimulation`, `resynthesizeFromUpdatedLaws`, `verifyDistributedChoreography`, `proveCrossLanguageEquivalence`, `scanPolyglotRepo` | Single-draft `UNSAT` dead-branch suppression; unbounded symbolic induction ($k \to \infty$); Zero-Blast-Radius bidirectional synthesis; multi-service DAG enum/conservation proofs; Python/Rust/TS Dual-SMT equivalence. |

---

## Wave 5 Paradigm Capabilities

1. **Single-Draft Silent-Decision X-Ray (`universal-boundary-mutator.mjs`):**
   Eliminates the need for multiple hand-supplied candidate drafts. Given *any single* AI-written TypeScript function, `xraySingleDraftForSilentDecisions` extracts relational (`<`/`<=`, `>`/`>=`), rounding (`Math.floor`/`Math.ceil`), compound-logic (`&&`/`||`), and underflow-clamp (`Math.max(0, a - b)`) perturbations, proves unreachable or algebraically equivalent mutations `UNSAT` in `Z3` + `cvc5` (`0` dead-code noise), and surfaces only live policy assumptions as ranked Crux Cards.
2. **Infinite-Horizon Symbolic Induction & Bisimulation (`inductive-prover.mjs`):**
   Upgrades finite bounded model checking to unbounded mathematical induction (`UNBOUNDED_ALL_STEPS_INFINITY`, all $t \in [0, \infty)$) via Base Case + unconstrained symbolic Inductive Step in Dual-SMT (`proveInductiveInvariantUnbounded`), and proves infinite-trace reducer equivalence across state-machine refactors (`proveUnboundedProtocolBisimulation`).
3. **Bidirectional Law-to-Code Synthesis (`bidirectional-synthesizer.mjs`):**
   Humans toggle or append concrete scenario laws in `.islx-crux.lock.json` rather than editing raw code. `resynthesizeFromUpdatedLaws` searches a 1- and 2-edit semantic AST lattice for idiomatic switch rewrites (Strategy A) or synthesizes a typed guard clause with a Dual-SMT **Zero Collateral Blast-Radius Proof** (`zeroBlastRadiusProofSha256`, Strategy B), recompiles `.wasm`/`.ts`/`.py`/`.rs`, signs `v2.0.0`, revokes `v1.0.0`, and refuses unsafe laws (`UNSAFE_LAW_UPDATE_REFUSED`).
4. **Distributed Multi-Service Choreography (`distributed-choreography.mjs`):**
   `verifyDistributedChoreography` composes topological DAGs of independent microservice handlers (e.g. `auth-svc -> checkout-svc -> ledger-svc`) into one unified `(set-logic ALL)` formula, catching cross-service wire enum drift (such as upstream emitting `"partially_refunded"` while downstream only checks `"settled"` vs `else`) with full multi-service payload counterexample traces.
5. **Polyglot Python & Rust AST Equivalence (`polyglot-repo-scanner.mjs`):**
   Zero-dependency deterministic compilers (`transpilePythonFunctionToTs`, `transpileRustFunctionToTs`, `proveCrossLanguageEquivalence`, `scanPolyglotRepo`) translate loop-free typed Python (`.py`) and Rust (`.rs`) functions into Dual-SMT, proving cross-language equivalence or pinpointing subtle runtime divergences (such as Python `//` floor division vs Rust `/` truncating division on negative dividends).

---

## MCP Tools (`packages/crux-engine/mcp/server.mjs`)

Dual-framed (`NDJSON` + `Content-Length`) JSON-RPC 2.0 stdio server exposing 13 tools to Claude Code, Codex, Cursor, and Antigravity:

| MCP Tool | Stage | Purpose |
| :--- | :--- | :--- |
| `crux_discover` | Pre-Code | Surface severity-weighted scenario disagreements from an intent or candidate set. |
| `crux_resolve` | Pre-Code | Pin human choices into an Ed25519-signed `.islx-crux.lock.json` (+ optional Wasm/TS/Py/Rust). |
| `crux_xray_draft` | Pre-Code / Review | X-Ray a single TypeScript draft to surface live silent policy assumptions (`UNSAT` noise filtered). |
| `crux_scan_repo` | Audit | Scan standalone repositories to surface `OBSERVED_UNAPPROVED_CODE_BEHAVIOR` cruxes. |
| `crux_prove_inductive` | Stateful Proof | Prove unbounded $k \to \infty$ state invariants or unbounded protocol bisimulation in Dual-SMT. |
| `crux_resynthesize_laws` | Bidirectional | Toggle/append behavioral laws to synthesize updated code, Wasm, `v2.0.0` lock, and `v1.0.0` revocation. |
| `crux_verify_choreography` | Distributed | Prove global invariants across a multi-service handler DAG (`auth -> checkout -> ledger`). |
| `crux_pr_receipt` | Post-Code | Compress multi-file diffs into signed Behavioral + Authority Delta receipts (+ VIC promotion). |
| `crux_semantic_merge` | Merge Gate | Block 0-git-conflict semantic merge collisions across concurrent agent worktrees. |
| `crux_verify_lock` | CI Gate | Verify candidate compliance and cryptographic revocation status against `.islx-crux.lock.json`. |
| `crux_git_pr` | Git VCS | Generate Behavioral + Authority PR Receipts directly from Git refs (`baseRef..headRef`). |
| `crux_git_merge_guard` | Git VCS | Trace cross-file ES/TS `import` pipelines across two Git branches to block semantic collisions. |
| `crux_import_commons_pkg` | Supply Chain | Verify 0 Wasm host imports, revocations, and local Dual-SMT proofs on `.cruxpkg` envelopes. |

---

## Enforced Epistemic & Engineering Guardrails

1. **Candidate & Perturbation Completeness (`MODELED_CANDIDATE_SUBSPACE_ONLY`):** Every session, Single-Draft X-Ray, and lockfile explicitly discloses `unmodeledDimensions`. Dual-SMT `UNSAT` proves equivalence or safety *strictly within the modeled candidate/perturbation subspace and declared input bounds*—it never claims universal natural-language completeness or coverage of unmodeled external side effects.
2. **Scope of Formal Proofs & Empirical Benchmarks:** Formal guarantees apply strictly to the deterministic, loop-free scalar and structured TypeScript, Python, and Rust AST subsets accepted by the compiler (unsupported constructs fail closed with `UnsupportedCandidateSyntaxError`). `islx-crux benchmark` verifies a deterministic 10-task internal benchmark suite; no external engineering uplift is claimed without independent external replication.
3. **Cross-Runtime Semantic Fidelity (`±(2^53 - 1)`):** Rejects ambiguous bare JS `/` or Python `/` float division and proves in `Z3` + `cvc5` that all reachable intermediate integer arithmetic stays within IEEE-754 `MAX_SAFE_INTEGER`, preserving exact parity across TypeScript, Wasm `i64`, Rust `i64`, and Python `int`.
4. **Severity-Weighted & Field-Projected Ranking:** Ranks cruxes by `severityWeight × informationGainBits`, surfacing `CRITICAL` authorization/eligibility/financial flips ahead of `MEDIUM` 1-cent rounding tie-breakers and `LOW` diagnostic reason-string differences.
5. **Mandatory Human Authority:** Rejects `autoApprove` or empty `approvedBy` across crystallization, reality evolution, and bidirectional resynthesis; unresolved business cruxes never silently self-approve.
6. **Repository Epistemic Separation & Cryptographic Revocation:** Existing repository code is marked `OBSERVED_UNAPPROVED_CODE_BEHAVIOR` (descriptive of current execution, never assumed normative policy), and superseded lockfiles emit signed `islx.crux-revocation/v1` certificates enforced fail-closed.
7. **Receipt Completeness:** Unmodeled changes stay visible in the PR receipt. Boundary replay confirms a concrete difference. `SHIP (PROVEN)` requires equivalence or a verified lock for every review item. Commercial VIC promotion also requires a human-approved review and dual-SMT proof against a human-approved signed lock for the promoted capability.

---

## Quickstart & Verification Commands

```bash
# 0. From the main CLI, inside any repo:
#    cruxes for the exported functions the prompt is about (falls back to a disclosed builtin template)
islx crux "Customers can receive a refund within 30 days." [--fn calculateWindowRefundCents --choose option-b --approve-by you --out crux/refund]
#    review committed changes with replayable inputs and a merge guard for other worktrees
islx pr
islx pr [main] [HEAD] [--approve-by you] [--allow net:egress:api.example.com]
#    commercial builds can opt in to VIC promotion with --vic-registry .vic

# 1. Surface scenario cruxes from a natural-language prompt
node packages/crux-engine/bin/islx-crux.mjs crux "Customers can receive a refund within 30 days."

# 2. X-Ray a single TypeScript file for silent boundary/rounding/guard assumptions
node packages/crux-engine/bin/islx-crux.mjs xray ./path/to/module.ts

# 3. Run unbounded k -> infinity symbolic induction demo & 10-task benchmark suite
node packages/crux-engine/bin/islx-crux.mjs inductive-demo
node packages/crux-engine/bin/islx-crux.mjs benchmark

# 4. Launch Crux Studio v2 Post-Syntax Engineering Command Center
node packages/crux-engine/bin/islx-crux.mjs studio --port 4180

# 5. Run end-to-end showcase demos
node examples/paradigm-shift-demo.mjs
node examples/enterprise-typescript-crux-demo.mjs
node examples/full-trilogy-demo.mjs
node examples/crux-post-diff-pr-demo.mjs

# 6. Run full Dual-SMT adversarial test suites
node --test tests/crux-*.test.mjs
```
