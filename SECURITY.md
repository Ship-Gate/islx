# Security Policy & Vulnerability Reporting (`SECURITY.md`)

## 1. Security Scope & Boundary Honesty

ISLX + Jargonaut enforces a **protected-effect and specification-verification boundary**, not a general operating-system boundary:

- **In scope (Protected Effects):**
  - Bypass of host `PeerAuthority` session enrollment, Mach `TASK_AUDIT_TOKEN` (`pid`, `pidVersion`, `cdhash`) binding, or single-use Ed25519 approval grants (`B1`).
  - Escape from authorized workspace roots, protected paths (`.env*`, `permissions.json`, `<StateRoot>`), or symlink/hardlink substitution (`B2`).
  - Execution of ungraduated, tampered, or `NO_SHIP` `.jability` / `.islxpkg` artifacts via `ForgedAbilityStore` or `forge/cli-bridge.mjs` (`B3`).
  - Staged transaction TOCTOU/inode drift or unapproved live workspace mutation (`B4`).
  - Escape from macOS Seatbelt (`sandbox-exec`) network/fork/write/secret denials during sandboxed runs (`B5`).
  - Bypass of Agent Constitution spend caps, reviewed-recipient bindings, CWE-347 trust-root pins, or Dual-SMT (`Z3` + `cvc5`) verification soundness (`B6`).
  - MCP server (`islx.mcp.wire/v1`) privilege escalation, path traversal, or receipt forgery.
- **Explicitly out of scope / documented exclusions:**
  - Preventing pure in-memory arithmetic or zero-import `.wasm` evaluation inside a caller's own process.
  - Unsandboxed native processes running under the same macOS UID modifying user-owned files directly via POSIX syscalls outside `jargonaut`.
  - Production macOS `Developer ID Application` trust prior to signed release (`NO_SHIP` is currently enforced across all local/preview builds).

See [docs/THREAT-MODEL-AND-AUTHORITY-CONTAINMENT.md](docs/THREAT-MODEL-AND-AUTHORITY-CONTAINMENT.md) and [docs/PUBLIC-FALSIFICATION-LEDGER.md](docs/PUBLIC-FALSIFICATION-LEDGER.md).

## 2. Reporting a Vulnerability or Adversarial Counterexample

- **Security vulnerabilities:** Report privately via GitHub Security Advisories on `Ship-Gate/islx` or email WholeStack Security (`security@islx.dev`) with reproduction steps, affected commit/hash, and observed effect.
- **Adversarial specification / compiler counterexamples:** Submit reproducibly through the [ISLX Public Falsification Challenge](https://islx.dev/) or open a minimal `.islx` specimen against the public benchmark repository (`islx-public/`).
- **Release Halt Rule:** Any confirmed unauthorized protected effect in a supported configuration immediately halts release (`NO_SHIP`) until remediated, regression-tested, and recorded in the Public Falsification Ledger.
