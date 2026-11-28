# ISLX 2.1 — Release & Ecosystem Evidence Dossier

> **Status:** `DEVELOPMENT ONLY / NO_SHIP` (no external production signing authority; nothing was published, pushed, or deployed by this dossier's tests).
> **Baseline:** tag `islx-v2.0` (`FROZEN-ISLX-V2.0.sha256` SHA-256 `2fda3983216381ecad4c7021493fa85d8136f119b6fcf4d250d7a533eb144149`; `RELEASE-EVIDENCE-2.0.md` SHA-256 `37be7e7025570b56157d562ea483fe30178c1150e8d8aecd409b0c82c925e9f5`). All ISLX 2.0 evidence stays valid; 2.1 adds the five ecosystem tracks below.
> **Runtime:** Node `v20.20.2` ESM, zero external npm dependencies; Z3 `4.16.0`, cvc5 `1.3.4`; `package.json` version `2.1.0`.

---

## 1. Track 1A — "Paste Your Own Code" in the browser (`packages/browser-sdk/`, `site/play/islx-browser.bundle.js`)

`tests/browser-absorb.test.mjs` (2/2 pass) runs the bundle in a strict `node:vm` context (no `process`, `require`, `Buffer`; no `node:*` imports):

- All 3 `LEGACY_SNIPPETS` (`billingTs`, `webhookPy`, `vaultRs`) go `DECISIONS_REQUIRED` (≥ 2 unresolved hazards, expected defect codes `FLOAT_CURRENCY_ROUNDING` / `ABA_VERSION_RESET_ON_DELETE` / `UNBOUNDED_LENGTH_ALLOCATION` found) → `VERIFIED_MIGRATION` (Challenger `0` loopholes, smoke test pass, Rust/TS/Python sources emitted, `.wasm` guard validated by `WebAssembly.validate`).
- Raw unlabeled TypeScript, Python, and Rust snippets are language-detected from content alone and also reach `VERIFIED_MIGRATION`.
- Bundle SHA-256 (current): `0a0c315509ed19adb3127148881428aa24019d00c720fdba2bb974f56c9d28d7`.

## 2. Track 2 — Dogfood on real production code (`packages/dogfood/`, `artifacts/dogfood-report.json`)

`tests/dogfood-ecosystem.test.mjs` (1/1 pass) calls `runEcosystemDogfoodSuite({ writeArtifact: false })` live, so the committed artifact is not rewritten. Asserted: `ok: true`, `3/3` ecosystems, `14` real production files hashed, ≥ 3,000 lines scanned.

- **Jargonaut Desktop:** Dual-SMT `PROVEN_DUAL_SMT`; `.jability` fixture grant → `NO_SHIP`, Ed25519 + XPC + Worlds → `SHIP`; `.wasm` executed under macOS Seatbelt with bit-exact kernel parity.
- **GuardeFi V2:** v1 and v2-safe `PROVEN_DUAL_SMT` (`5/5` each, `5/5` hypothesis-only SAT non-vacuity each); real EVM bytecode via `solc`; safe upgrade `SHIP`, adversarial upgrade `NO_SHIP`.
- **WholeStack Core:** one `.islx` → `3` Postgres tables / ≥ 5 `CHECK` constraints, `tsc --strict` exit `0`, `.wasm` validator `100/100` bit-exact vs the Reference Kernel.
- The test re-hashes every recorded source file in the three outside repos against the artifact's SHA-256 values (all match, i.e. files unchanged since the report was written); this test only reads them.

## 3. Track 3 — `.islx` Language Server & MCP installer (`editors/vscode-islx/`, `packages/mcp/installer.mjs`)

`tests/lsp-mcp-install.test.mjs` (2/2 pass), over a spawned stdio child process (`Content-Length` framing): `initialize` (`islx-lsp` `2.1.0`), `publishDiagnostics` for a syntax error (severity 1), unresolved hazards (severity 2), and a Challenger loophole (`CHALLENGER_LOOPHOLE`, severity 1); `hover`; `codeAction` returning a `WorkspaceEdit`; clean `shutdown`/`exit` (exit code `0`). `generateMcpClientConfig` covers `claude-code`, `cursor`, `claude-desktop`, `antigravity`; `writeMcpClientConfig` throws without an explicit `targetPath` and merges `mcpServers.islx` without clobbering other servers.

## 4. Track 4 — `islx-gate` PR gate & tarball (`packages/github-action/`, `action.yml`, `.github/workflows/islx-ci.yml`, `.npmignore`)

`tests/ci-gate-pack.test.mjs` (2/2 pass): single resolved spec → `PASS` (`PROVEN_DUAL_SMT`); v1→v2-safe with owner approval + EVM upgrade → `PASS` (GuardeFi `SHIP`, compression ratio > 1); v1→v2-broken → `BLOCK` (exit 1); underspecified spec → `BLOCK`; PR comment and step-summary files written. Per `#207` (reported by `@ci-packager`, not re-run here): `npm pack` → `islx-2.1.0.tgz`, `819,181` bytes, `121` files, no `node_modules`/`tests`/`artifacts`/`site`; CLI smoke checks from the extracted tarball exit as expected.

## 5. Track 5 — Public falsification (`packages/challenges/`, `artifacts/falsification-challenges.json`)

`tests/falsification-challenges.test.mjs` (2/2 pass; live run uses `races: 100`, persisted artifact records `500`): Challenges `#01`–`#03` `PASS` (double-spend/webhook storm; 2 GiB decompression bomb + tamper; EVM slot collision + stealth fee-skim → `NO_SHIP`, Dual-SMT `FALSIFIED_SMT`); Challenge `#04` `DOCUMENTED_BOUNDARY_HALT` (`NON_DETERMINISTIC_FLOAT_OR_UNBOUNDED_HEAP`) — a published limitation: ISLX refuses IEEE-754 transcendental and unbounded cyclic-heap workloads rather than faking cross-language bit-parity.

---

## 6. Verification

- `npm test` (`node --test tests/*.test.mjs`): **81 / 81 pass**, `0` fail, `0` skipped (`52,516 ms`).
- `node --test legacy-genesis/genesis.test.mjs`: **10 / 10 pass**, `0` fail (`271 ms`).
- Frozen landing assets (`site/index.html`, `styles.css`, `site.js`) are checked byte-identical against `FROZEN-ISLX-V1.0.sha256` by `tests/browser-play.test.mjs` (passes in the 81/81 run).

| File | SHA-256 |
|---|---|
| `artifacts/dogfood-report.json` | `ec537911ac30117c1b3505667d33bc136be3d1409da535517e2caaae108fd843` |
| `artifacts/falsification-challenges.json` | `ef1d6851e4ac039c9c69de644fcca870324e29502f8f131e646969119fc550fc` |
| `site/play/islx-browser.bundle.js` | `0a0c315509ed19adb3127148881428aa24019d00c720fdba2bb974f56c9d28d7` |
| `action.yml` | `d5d91d0e608e67d5bf545e714329cefc455809228b100ce249ac6a7b54f84662` |
| `.github/workflows/islx-ci.yml` | `83296c5b2c93b76ffeea000fd0bbfe9e38ea500f5f5b085a5db9ef99bef74ffa` |
| `editors/vscode-islx/lsp-server.mjs` | `038d47cd34d8b5f5211f9613474b00029636dc259faac2fa6b9ff0648edbdcb2` |
| `packages/mcp/installer.mjs` | `809d11978f31122d0e5846a238a8887baa0a98f5c3b5fbf8371a04f8c0d7c183` |

**Honest scope notes:** the `.islx` LSP and PR gate are verified through spawned-process / in-process tests, not inside a real VS Code or GitHub Actions runner. Live `islx.dev` deployment is outside this dossier. The `#207` tarball figures come from `@ci-packager`'s run.
