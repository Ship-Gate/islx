# Vendored: `@isl-lang/parser` 1.0.0

`index.mjs` is a byte-for-byte copy of the package's built ESM entry (`dist/index.js`).
ISLX uses one export, `parse`, as its ISL domain parser (see `packages/core/isl-bridge.mjs`).
It is vendored so every machine parses identically and computes the same graph hash.

| | |
|---|---|
| Package | `@isl-lang/parser` 1.0.0 |
| Upstream | https://github.com/isl-lang/isl |
| Built from | `wholestack-core`, `packages/isl/parser`, sources last changed in commit `c7699d26db4d35a5de570a322bfd988b1c2681e6` (build of 2026-11-26) |
| SHA-256 of `index.mjs` | `cc921b22fea32477b629c824ee14261a840f1e0383b3b7ca569ca997ea2efe7a` |
| License | MIT, as declared in the package's `package.json` (author "ISL Team"). The package ships no license file; the standard MIT text is in `LICENSE`. |

## Updating

Rebuild the parser, copy `dist/index.js` over `index.mjs`, update the commit and SHA-256 above, and run `npm test`.
A parser change can change graph hashes, so treat it as a versioned language change.
