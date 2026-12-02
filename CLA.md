# Contributor License Agreement (CLA) & Contribution Guide

Thank you for contributing to **ISLX** (`Ship-Gate/islx`). Because ISLX is maintained under an open-core model (combining `Apache-2.0`, `Elastic-2.0`, and commercial `ISLX Enterprise` / `ISLX Living Desktop` distributions), every external pull request requires assent to the Contributor License Agreement below before merge.

---

## 1. Contributor License Grant

By submitting a pull request, patch, specification, or documentation change ("Contribution") to any `Ship-Gate` repository and including the sign-off statement below, you represent and agree that:

1. **Originality & Authority:** The Contribution is your original creation (or you have full legal authority from your employer or copyright owner to submit it), and submitting it does not violate any third-party obligation or intellectual property right.
2. **Perpetual Copyright Grant:** You grant **Gentian Louis Mevlani / WholeStack / Ship-Gate** (and its successors and assigns) a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute your Contribution and derivative works under **any license terms** (including open-source `Apache-2.0`, source-available `Elastic-2.0`, and commercial/enterprise licenses).
3. **Patent Grant:** You grant **Gentian Louis Mevlani / WholeStack / Ship-Gate** and all recipients of software distributed by Ship-Gate a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable patent license to make, use, sell, offer to sell, import, and transfer your Contribution, where such patent claims are necessarily infringed by your Contribution alone or by combination of your Contribution with the project to which it was submitted (subject to defensive termination if patent litigation is initiated against ISLX).
4. **Retained Ownership:** You retain full copyright ownership of your own Contribution and remain free to use it for any other purpose.

---

## 2. How to Sign Off a Pull Request

Every PR description must include the explicit CLA confirmation line:

```text
CLA-Agreed: I have read CLA.md and agree to its terms on behalf of myself (or my employer).
```

Commits should also carry standard Git `Signed-off-by:` trailers (`git commit -s`).

---

## 3. Technical Verification Bar for Pull Requests

- Zero third-party runtime npm dependencies in core compiler and MCP packages (`"dependencies": {}`).
- Determinism preserved across `ProgramIR`, `.wasm`, Rust, TypeScript, and Python lowering.
- No weakening of fail-closed Challenger, SMT, or authority-containment checks.
