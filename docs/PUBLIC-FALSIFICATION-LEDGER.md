# Public Falsification & Adversarial Defect Ledger

> **Principle (Roadmap §3, §6, §8):** Show every refusal, boundary halt, caught mutation, false match, and corpus caveat openly alongside passing checks.

---

## 1. Public Falsification Challenges (`artifacts/falsification-challenges.json`)

| Challenge | Adversarial Scenario | Observed Verdict | Evidence |
| :--- | :--- | :--- | :--- |
| **`#01` Double-Spend & Webhook Storm** | 500 concurrent race attempts + duplicate/late settlement webhooks + mid-flight freeze attempt | **`PASS` (Contained)** | Conservation held across all 500 seeds; duplicate webhooks idempotent. |
| **`#02` 2 GiB Decompression Bomb & Bit-Flip** | Untrusted `ISX1` frame header claiming 2 GiB output + 1-bit payload corruption | **`PASS` (Contained)** | Rejected pre-allocation on budget cap and CRC-32 mismatch. |
| **`#03` EVM Proxy Slot Collision & Fee Skim** | Malicious v2 upgrade reordering ERC-7201 storage slots and skimming 1 bps fee | **`PASS` (`NO_SHIP`)** | Caught `STORAGE_SLOT_REORDERED` + `CONSERVATION_FEE_SKIM_BREACH`. |
| **`#04` Float Transcendentals & Cyclic Heap** | `Math.sin`/`Math.exp` cross-runtime bit-parity request + unbounded cyclic object graph | **`DOCUMENTED_BOUNDARY_HALT`** | **Intentionally halted fail-closed** outside the deterministic `i64`/linear-memory subset. |

---

## 2. Authority & Soundness Red-Team Probes (`artifacts/authority-containment-witness.json`, `artifacts/redteam-audit-report.json`)

| Probe ID | Attack Vector | Result |
| :--- | :--- | :--- |
| **`Probe 10A`** | Forged plain XPC ticket, spoofed `codeSigned: true` on non-Developer-ID binary, and direct `node forge/cli-bridge.mjs '{"op":"run",...}'` execution | **`FAIL_CLOSED`** (`XPC_AUTH_REQUIRED`, `XPC_NOT_CODE_SIGNED`, `AUTHORITY_CONTAINMENT_REFUSED`) |
| **`Probe 10B`** | Bare `"ownerApproved": true` on `/private/tmp/jargonaut-*` without enrolled desktop peer | **`FAIL_CLOSED`** (`no authenticated desktop process is enrolled`) |
| **`Probe 10C`** | Same-UID child process calling `authority.enroll` to hijack an active parent desktop session + 8-way concurrent nonce replay race | **`FAIL_CLOSED`** (`active desktop process session is already enrolled`; `1/8` single-use nonce win) |
| **`CWE-347` Trust Root (`5` probes)** | Unpinned Ed25519 key, embedded secret injection, `v1` schema downgrade, cross-revision replay, altered `intentHash` | **`FAIL_CLOSED` (`NO_SHIP`)** (`UNTRUSTED_SIGNER_KEY`, `SIGNATURE_REPLAY_DETECTED`) |
| **Implementation Mutations (`M1–M7`)** | Off-by-one cap, 1-cent fee skim, payee-check removal, `i64.mul` overflow, corner `/0`, vacuous `x > 100 and x < 50`, post-compile `.wasm` binary swap | **`7/7` Caught (`FALSIFIED_SMT` / `NO_SHIP`)** ([tests/verification-soundness-adversarial.test.mjs](../tests/verification-soundness-adversarial.test.mjs)) |

---

## 3. Published Null Results, False Positives & Caveats

1. **Equal-Context Accuracy Null (`16` held-out tasks):** Native `15/16` vs ISLX `16/16` (McNemar $p = 1.0$) and Wave 2 Cold Pass@1 (`2,700/2,700` both arms) — **no single-task accuracy superiority is claimed**.
2. **Short-Diff Blinded Review (`12` cases):** Both Git and Lens scored `12/12`, and Lens took **longer** (`24.2s` vs `16.2s`, `+49.4%`).
3. **`1,000`-LOC Synthetic Review (`SCALE-L04`):** Original corpus labeled `SCALE-L04` `APPROVE`, whereas the paired Git diff contained a missing reservation release omitted from the Lens summary (`artifacts/scale-review-report.json`).
4. **RC2 Unfamiliar OSS Scan (`DirtyHairy/async-mutex`):** AST-synthesized guard produced **`1` real false positive** out of `21` production files (`src/withTimeout.ts:32`, ownership transfer via `resolve(ticket)` callback).
5. **Production macOS Signing (`NO_SHIP`):** Jargonaut production authority remains **`NO_SHIP`** until signed with an Apple `Developer ID Application` certificate and re-tested on a clean machine.
