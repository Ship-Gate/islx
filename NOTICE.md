# Third-Party Dependencies & External Toolchain Notice

## Zero Bundled npm Runtime Dependencies

`@islx/cli` and `@islx/mcp` ship with **zero (`0`) third-party npm runtime dependencies** (`"dependencies": {}`). All core parsing, canonical graph hashing, Decision Compilation, Tier-1 Challenger auditing, Reference Kernel execution, WebAssembly binary emission, Solidity ERC-7201 emission, MCP JSON-RPC 2.0 stdio transport, and LSP JSON-RPC 2.0 stdio transport are implemented in standalone Node.js ESM (`>=20.20.2`).

## Vendored Source

- **`@isl-lang/parser` 1.0.0** (`packages/core/vendor/isl-parser/`, the ISL domain parser): MIT License — Copyright (c) ISL Team. A built copy is checked in rather than installed from npm, so the packages still declare no npm runtime dependencies. Provenance and checksum: [`packages/core/vendor/isl-parser/SOURCE.md`](packages/core/vendor/isl-parser/SOURCE.md).

## External Host CLI Interfaces (Separate Processes Only)

When optionally invoked on a host machine for unbounded formal proof checking or native target compilation, ISLX communicates with external binaries strictly via separate operating-system child processes (`node:child_process`) over standard pipes or temporary source files. No external solver or compiler library is statically linked or bundled inside ISLX distributions:

- **Z3 Theorem Prover** (`z3`, invoked via `-smt2 -in`): MIT License — Copyright (c) Microsoft Corporation.
- **cvc5 SMT Solver** (`cvc5`, invoked via `--lang smt2 --produce-models -`): BSD-3-Clause License — Copyright (c) Stanford University, University of Iowa, and contributors.
- **Solidity Compiler** (`solc`, optional bytecode verification): GPL-3.0-or-later License — Copyright (c) Ethereum contributors.
- **Rust Compiler** (`rustc`, optional native ARM64/x86_64 target compilation): Dual-licensed under MIT and Apache-2.0 — Copyright (c) The Rust Project Developers.
- **Node.js Runtime** (`node >=20.20.2`): MIT License — Copyright (c) OpenJS Foundation and Node.js contributors.
