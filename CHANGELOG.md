# Changelog

All notable milestones, security remediations, and evidence updates are tracked here with links to their frozen SHA-256 manifests.

## `3.0.0-rc1` — Working Roadmap, P0 Containment & P1 MCP Wedge (`2026-11-28`)
- **Strategy & Governance:** Installed [ROADMAP.md](ROADMAP.md), machine-verified [docs/CLAIM-LEDGER.md](docs/CLAIM-LEDGER.md) (`release/claim-ledger.json` + `scripts/verify-claim-ledger.mjs`), [SECURITY.md](SECURITY.md), [docs/PUBLIC-FALSIFICATION-LEDGER.md](docs/PUBLIC-FALSIFICATION-LEDGER.md), and opt-in zero-PII scorecard telemetry (`packages/telemetry/adoption-funnel.mjs`).
- **P0 Authority Containment (`NO_SHIP` Production Gate Enforced):** Remediated and captured exact executable witnesses (`artifacts/authority-containment-witness.json`) for Probes `10A` (spoofed XPC tickets & direct `forge/cli-bridge.mjs` runner), `10B` (`/private/tmp/jargonaut-*` bare flag), and `10C` (live peer session takeover + 8-way nonce race), plus CWE-347 pinned trust-root checks and `ProgramIR`-to-contract Dual-SMT soundness (`05331b4`).
- **P1 MCP Wedge & Standalone RC Tarballs:** Versioned `islx.mcp.wire/v1` + `islx.verification-receipt/v1`, added OpenAI Codex `.codex/config.toml` client support alongside Claude Code/Cursor/Claude Desktop/Antigravity, hardened timeout/cancellation/disconnect/permission-refusal behavior, and packaged standalone `dist/release-rc/` tarballs verified on a clean temp directory (`tests/fresh-install-wedge-e2e.test.mjs`).
- **P1 Replication & Ecosystem Slices:** Pre-registered and sealed the 105-task external benchmark protocol (`packages/decisive-benchmark/protocol-100.mjs`) and shipped self-contained disposable WholeStack → ISLX → ShipGate → Jargonaut and GuardeFi upgrade slices (`packages/integrations/ecosystem-flagships.mjs`).

## `2.1.0` — Frozen Ecosystem & Metered Telemetry Baseline (`2026-11-27` / `2026-11-28`, tag `islx-v2.1.0`)
- Preserved immutably in [FROZEN-ISLX-V2.1.sha256](FROZEN-ISLX-V2.1.sha256) (`322/322` entries) and [islx-public/manifests/PUBLIC-BENCHMARKS.sha256](islx-public/manifests/PUBLIC-BENCHMARKS.sha256) (`33/33` entries).
- Added `.islx` LSP, MCP installer, `islx-gate` GitHub Action, browser code scanner (`/play`), and Wave 2 host-transcript metered benchmarks ([RELEASE-EVIDENCE-METERED.md](RELEASE-EVIDENCE-METERED.md)).

## `2.0.0` — Dual-SMT, Legacy Absorb & Browser Playground (`2026-11-27`, tag `islx-v2.0`)
- Preserved in [FROZEN-ISLX-V2.0.sha256](FROZEN-ISLX-V2.0.sha256): `Z3` + `cvc5` Dual-SMT (`19/19` proven, `4/4` falsified), `packages/absorb/`, 8-tool stdio MCP server, and EVM/Jargonaut/WholeStack bridges.

## `1.0.0` (`0.1`–`1.0`) — Genesis, Clean-Room Resurrection, Universality & Wasm (`2026-11-27`, tag `islx-v1.0`)
- Preserved in [FROZEN-GENESIS-V0.1.sha256](FROZEN-GENESIS-V0.1.sha256), [FROZEN-RESURRECTION-V0.2.sha256](FROZEN-RESURRECTION-V0.2.sha256), [FROZEN-UNIVERSALITY-V0.3.sha256](FROZEN-UNIVERSALITY-V0.3.sha256), and [FROZEN-ISLX-V1.0.sha256](FROZEN-ISLX-V1.0.sha256).
