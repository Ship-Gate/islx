# Compatibility Matrix, Shared Receipt Schema & Supported Semantic Subset

> Defines the exact supported semantic subset, wire/manifest schemas, and ecosystem compatibility matrix required by Roadmap §2, §5, §7, and §8. Anything outside this subset **fails closed** (`NO_SHIP` / `DOCUMENTED_BOUNDARY_HALT` / `IMPLEMENTATION_PROOF_UNSUPPORTED`).

---

## 1. Versioned Wire, Capability & Receipt Schemas

| Contract | Schema Identifier | Producer / Verifier | Fail-Closed Rule |
| :--- | :--- | :--- | :--- |
| **MCP Wire Contract** | `islx.mcp.wire/v1` | `packages/mcp/server.mjs` | Rejects privileged flags (`PERMISSION_REFUSED`), null bytes, oversized frames (`>4 MiB`), and unknown tools. |
| **Verification Receipt** | `islx.verification-receipt/v1` | `createMcpVerificationReceipt` / `verifyMcpVerificationReceipt` | Rejects unknown major schemas (`UNSUPPORTED_RECEIPT_SCHEMA`), digest tampering, and `authorityGranted !== false`. |
| **Ecosystem Gate Receipt** | `islx.ecosystem-receipt/v1` | `packages/integrations/ecosystem-flagships.mjs` | Binds `graphHash`, `irHash`, solver versions, ShipGate verdict (`SHIP`/`REVIEW`/`NO_SHIP`), and artifact digests. |
| **Forge Capability Package** | `islxpkg/v1` | `packages/forge/envelope.mjs` | Rejects altered contracts, tampered `.wasm`/`.mjs` payloads (`CAPABILITY_TAMPERED`), or drifted upstream bounds. |
| **Jargonaut Vault Chain** | `Vault/receipts.jsonl` (`Ed25519`) | `Engine.swift` / `scripts/verify-receipts.mjs` | Zero-dependency offline replay checks sequence, `prev` hash chain, `receipt-head.json`, and Ed25519 signature. |

---

## 2. Supported Semantic Subset vs. Explicit Exclusions

| Dimension | Supported Deterministic Subset | Explicit Fail-Closed Exclusions |
| :--- | :--- | :--- |
| **Scalars & Arithmetic** | Signed 64-bit two's-complement integers (`Int` / `i64`), booleans, bounded byte slices, ASCII/UTF-8 strings | IEEE-754 floating-point transcendentals (`Math.sin`, `Math.exp`, platform-divergent NaN/rounding) → `DOCUMENTED_BOUNDARY_HALT` (Challenge `#04`). |
| **Memory & State** | Explicit `64 KiB` linear memory, flat/keyed entity tables, bounded loops with deterministic fuel ceiling | Unbounded cyclic heap pointer graphs & unbounded recursion → `KERNEL_FUEL_EXHAUSTED` / `DOCUMENTED_BOUNDARY_HALT`. |
| **Formal Proof (`Dual-SMT`)** | Decidable `QF_LIA` (quantifier-free linear integer arithmetic / Presburger) + bounded division/i64 overflow guards + non-vacuity checks (`Z3 4.16.0` + `cvc5 1.3.4`) | Nonlinear/looping kernels (e.g. `wasm-kernels.islx` sieve/LZSS loops) → `IMPLEMENTATION_PROOF_UNSUPPORTED` (tested via bounded differential simulation, never claimed as unbounded proof). |
| **Effects & Authority** | Declared algebraic effects (`perform <effect>`), host-mediated Jargonaut/Volition capabilities | Candidate Wasm/JS/Py/Rust code has **zero** ambient authority; unapproved/replayed/hijacked effects fail closed. |

---

## 3. Target & Client Compatibility Matrix

| Surface | Status | Verification Scope |
| :--- | :--- | :--- |
| **`ProgramIR` Kernel** | Supported (`v2.1` / `v3.0-rc1`) | Reference deterministic interpreter with fuel & effect enforcement |
| **W3C WebAssembly 1.0 (`.wasm`)** | Supported | Zero-import pure `i64`/linear-memory modules (`WebAssembly.validate`) |
| **ARM64 Rust (`rustc -O`)** | Supported | `std`-only binary inside macOS Seatbelt `islx-stdio/v1` |
| **Strict TypeScript (`tsc --strict`)** | Supported | `--types []` zero-dependency ESM inside Seatbelt `islx-stdio/v1` |
| **Python 3 (`stdlib`)** | Supported | Pure stdlib runner inside Seatbelt `islx-stdio/v1` |
| **Solidity `^0.8.24` (ERC-7201)** | Modeled Vault Subset | Proxy storage slot layout + runtime invariant guards (`GuardeFi`) |
| **PostgreSQL DDL + Service** | Modeled Entity Subset | `BIGINT` / `CHECK` constraints + optimistic `row_version` (`WholeStack`) |
| **MCP Clients** | Tested (`5` clients) | Claude Code, Cursor, Claude Desktop, Antigravity, OpenAI Codex (`.codex/config.toml`) |
| **Jargonaut Production Auth** | **`NO_SHIP` (Preview Only)** | Containment verified in Debug mode; blocked on Apple `Developer ID Application` signing |
