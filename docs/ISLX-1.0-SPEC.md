# ISLX 1.0 Language & Verification Specification

> **Document Version:** `1.0.0`
> **Status:** `DEVELOPMENT ONLY / NO_SHIP` (Specification for the ISLX verification & multi-target compilation platform)
> **Wire Protocol:** `islx-stdio/v1` · **IR Version:** `islx-ir/v1` · **Graph Schema:** `islx.graph.v1`

---

## 1. Scope & Normative Principles

**ISLX** (*Executable Intent Specification Language*) is a two-plane specification and compilation language. A single `.islx` artifact binds:
1. A **Normative Plane** (ISL domain entities, invariants, permissions, lifecycles, behavior pre/postconditions, quantifiers, pre-state `old(...)` references, and declared algebraic effects).
2. An optional **Executable Plane** (`implementation { ... }`) defining deterministic state, capability imports (`use capability`), and exported/internal functions verified against the domain's declared effects and compiled deterministically (zero LLM tokens) across **5 execution targets**.

### The 6 Frozen Principles
1. **Intent is permanent** — Normative specifications are content-addressed (`intentHash`, `contractsHash`, `graphHash`) and amended only via audited semantic patches with optimistic concurrency guards.
2. **Implementation is replaceable** — Any realization is replaceable iff it passes observational + external-effect equivalence and contract verification against the frozen oracle.
3. **Ambiguity is explicit** — Structural hazards are deterministically derived from typed AST features and block shipping until resolved.
4. **Authority is enforced** — Declared capabilities, effect gates, owner authority, and signature bindings are enforced by the host runtime, never trusted to candidate code.
5. **Evidence is independent** — Verification runs against frozen graphs, independent reference oracles, seeded fault worlds, durable WALs, and replayable witness capsules.
6. **Knowledge compounds** — Verifications, Challenger audits, packaged capabilities, and patches append to a tamper-evident SHA-256 causal lineage chain.

---

## 2. Two-Plane Source Anatomy & Lexical Rules

### 2.1 `extractImplementationBlock` Separation
An `.islx` source file is split into `pureIslSource` and `implementationSource` by a comment- and string-aware balanced-brace scanner (`extractImplementationBlock` in `packages/kernel/lexer.mjs` and `packages/core/isl-bridge.mjs`):
- Line comments (`// ... \n`) and block comments (`/* ... */`) are skipped without counting braces.
- Single-quoted (`'...'`) and double-quoted (`"..."`) string literals (with `\` escapes) are skipped without counting braces.
- A standalone `implementation` identifier (not preceded by `.` or identifier characters) followed by `{ ... }` extracts the inner body as `implementationSource` and removes the block from `pureIslSource`.
- Unterminated `implementation { ... }` raises `SyntaxError` (`Unterminated implementation { ... } block`).

### 2.2 Lexical Tokens (Executable Plane)
Defined by `tokenize(source)` in `packages/kernel/lexer.mjs`:

- **Keywords (`KEYWORDS`)**: `state`, `export`, `fn`, `effects`, `let`, `mut`, `const`, `if`, `else`, `while`, `return`, `perform`, `true`, `false`, `null`.
  - *Contextual keywords* (parsed as `IDENT` and recognized positionally at top-level): `implementation`, `use`, `capability`, `as`.
- **Identifiers (`IDENT`)**: `[A-Za-z_$][A-Za-z0-9_$]*` not in `KEYWORDS`.
- **Numeric Literals**:
  - Decimal (`[0-9][0-9_]*`) or hexadecimal (`0[xX][0-9a-fA-F_]+`).
  - Trailing `n` suffix or values outside JS safe integer bounds `[Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]` produce `BIGINT` tokens; otherwise `INT`.
- **String Literals (`STRING`)**: `"..."` or `'...'` (single-line; supports `\n`, `\r`, `\t`, `\\`, `\"`, `\'`, `\0`, `\xHH`, `\uHHHH`). Unterminated strings or comments raise `LEX_ERROR`.
- **Multi-Character Operators (`MULTI_CHAR_OPS`, longest-match)**:
  `===`, `!==`, `>>>`, `==`, `!=`, `<=`, `>=`, `&&`, `||`, `??`, `<<`, `>>`, `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `|=`, `^=`.
- **Single-Character Tokens (`SINGLE_CHAR_TOKENS`)**:
  `{`, `}`, `(`, `)`, `[`, `]`, `;`, `,`, `:`, `.`, `?`, `+`, `-`, `*`, `/`, `%`, `=`, `<`, `>`, `!`, `~`, `&`, `|`, `^`.

---

## 3. Formal EBNF Grammar

### 3.1 Normative Plane (`.islx` / WholeStack ISL Bridge)

```ebnf
IslxFile        ::= DomainDecl [ ImplementationBlock ] ;

DomainDecl      ::= "domain" Ident "{" VersionDecl DomainMember* "}" ;
VersionDecl     ::= "version" ":" StringLit ;
DomainMember    ::= EntityDecl | BehaviorDecl | DomainInvDecl | PolicyDecl ;

EntityDecl      ::= "entity" Ident [ Annotations ] "{" EntityMember* "}" ;
EntityMember    ::= FieldDecl | InvariantsBlock | PermissionsBlock | LifecycleBlock ;
FieldDecl       ::= Ident ":" TypeExpr [ "?" ] [ Annotations ] ;
TypeExpr        ::= Ident [ "<" TypeExpr ( "," TypeExpr )* ">" ] [ "?" ] ;
Annotations     ::= "[" Annotation ( "," Annotation )* "]" ;
Annotation      ::= Ident [ ":" ( StringLit | NumberLit | BoolLit | ListLit ) ] ;

InvariantsBlock ::= "invariants" "{" NormExpr* "}" ;
PermissionsBlock::= "permissions" "{" ( ("read" | "write" | "delete") ":" Ident ( "|" Ident )* )* "}" ;
LifecycleBlock  ::= "lifecycle" "{" ( [ "forbid" ] Ident "->" Ident )* "}" ;

BehaviorDecl    ::= "behavior" Ident [ Annotations ] "{" BehaviorMember* "}" ;
BehaviorMember  ::= DescriptionDecl | ActorsBlock | InputBlock | OutputBlock
                  | EffectsSugar | PrecondBlock | PostcondBlock | InvariantsBlock ;
DescriptionDecl ::= "description" ":" StringLit ;
ActorsBlock     ::= "actors" "{" ( Ident "{" ( "must" ":" Ident )* "}" )* "}" ;
InputBlock      ::= "input" "{" ( Ident ":" TypeExpr [ "?" ] )* "}" ;
OutputBlock     ::= "output" "{" ( "success" ":" TypeExpr | "errors" ":" "[" Ident ( "," Ident )* "]" )* "}" ;
EffectsSugar    ::= "effects" "{" Ident ( ( "," | ";" ) Ident )* "}" ;
PrecondBlock    ::= "preconditions" "{" NormExpr* "}" ;
PostcondBlock   ::= "postconditions" "{" ( Ident "implies" "{" NormExpr* "}" | NormExpr )* "}" ;

DomainInvDecl   ::= "invariants" Ident "{" NormExpr* "}" ;
PolicyDecl      ::= "policy" Ident "{" PolicyRule* "}" ;
PolicyRule      ::= Ident ":" NormExpr ;

NormExpr        ::= ImpliesExpr ;
ImpliesExpr     ::= OrExpr ( "implies" OrExpr )* ;
OrExpr          ::= AndExpr ( "or" AndExpr )* ;
AndExpr         ::= CmpExpr ( "and" CmpExpr )* ;
CmpExpr         ::= AddExpr ( ( "==" | "!=" | ">=" | "<=" | ">" | "<" ) AddExpr )* ;
AddExpr         ::= MulExpr ( ( "+" | "-" ) MulExpr )* ;
MulExpr         ::= UnaryNorm ( ( "*" | "/" ) UnaryNorm )* ;
UnaryNorm       ::= ( "not" | "-" ) UnaryNorm | PostfixNorm ;
PostfixNorm     ::= PrimaryNorm ( "." Ident | "[" NormExpr "]" )* ;
PrimaryNorm     ::= NumberLit | StringLit | BoolLit | "null" | "result"
                  | "old" "(" NormExpr ")"
                  | Quantifier "(" NormExpr "," Ident "=>" NormExpr ")"
                  | Quantifier "(" Ident "in" NormExpr ":" NormExpr ")"   (* sugar *)
                  | "(" NormExpr ")" | Ident ;
Quantifier      ::= "all" | "any" | "none" | "count" | "sum" | "filter" ;
```

> **Note on Sugar Lowering (`preprocessXyqosSugar`)**:
> 1. Behavior-internal `effects { e1, e2 }` blocks are lowered into `[effects: "e1, e2"]`.
> 2. Colon-style quantifiers `all(x in Coll: P)` are lowered to canonical `all(Coll, x => P)`.
> 3. `pureIslSource` MUST parse cleanly via WholeStack `parseIslDomain` (with `parseFallbackDomain` as secondary fallback when `wholestack-core` is absent).

### 3.2 Executable Plane (`implementation { ... }`)

```ebnf
ImplementationBlock ::= "implementation" "{" ProgramBody "}" ;
ProgramBody         ::= ( UseCapabilityDecl | StateDecl | FnDecl | ";" )* ;

UseCapabilityDecl   ::= "use" "capability" StringLit "as" Ident ";" ;
StateDecl           ::= "state" Ident "=" Expr ";" ;
FnDecl              ::= [ "export" ] "fn" Ident "(" [ ParamList ] ")" [ EffectsClause ] Block ;
ParamList           ::= Ident ( "," Ident )* [ "," ] ;
EffectsClause       ::= "effects" "{" [ IdentOrKw ( "," IdentOrKw )* [ "," ] ] "}" ;

Block               ::= "{" ( Stmt | ";" )* "}" ;
Stmt                ::= LetStmt | IfStmt | WhileStmt | ReturnStmt | AssignOrExprStmt ;
LetStmt             ::= ( "let" [ "mut" ] | "const" ) Ident "=" Expr ";" ;
IfStmt              ::= "if" "(" Expr ")" Block [ "else" ( IfStmt | Block ) ] ;
WhileStmt           ::= "while" "(" Expr ")" Block ;
ReturnStmt          ::= "return" [ Expr ] ";" ;
AssignOrExprStmt    ::= Expr [ ( "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" ) Expr ] ";" ;
```

Compound assignment `lhs op= rhs` desugars at parse time to `AssignStmt(lhs, BinaryExpr(op, deepClone(lhs), rhs))`.

### 3.3 Executable Expression Precedence (Lowest to Highest)

| Precedence | Operators / Form | Associativity | Notes |
| :---: | :--- | :---: | :--- |
| 1 | `cond ? a : b` | Right | `ConditionalExpr` |
| 2 | `a ?? b` | Left | Desugars to `a !== null ? a : b`; LHS must be pure (`Identifier`, `MemberExpr`, `IndexExpr`) |
| 3 | `\|\|` | Left | Short-circuiting logical OR |
| 4 | `&&` | Left | Short-circuiting logical AND |
| 5 | `\|` | Left | Bitwise OR |
| 6 | `^` | Left | Bitwise XOR |
| 7 | `&` | Left | Bitwise AND |
| 8 | `===`, `==`, `!==`, `!=` | Left | Strict vs loose equality (int/bigint numeric equality bridged) |
| 9 | `<`, `<=`, `>`, `>=` | Left | Lexicographic on strings; numeric/i64 on numbers |
| 10 | `<<`, `>>`, `>>>` | Left | Bit shifts (shift count masked `& 63n` for `i64`) |
| 11 | `+`, `-` | Left | `+` performs string concatenation if either operand is string |
| 12 | `*`, `/`, `%` | Left | `/` and `%` trap `DIVISION_BY_ZERO` on `0` / `0n` |
| 13 | `!`, `-`, `~`, `perform eff(arg)` | Right / Prefix | Negative `-literal` folds at parse time (supports `-9223372036854775808n`) |
| 14 | `a.b`, `a[i]`, `f(args)`, `alias.fn(args)` | Left | `alias.fn(args)` parses to `CallExpr { callee: "alias.fn" }` |
| 15 | Literals, `Ident`, `(Expr)`, `[...]`, `{ k: v, shorthand }` | Primary | `{ k }` shorthand expands to `{ k: Ident(k) }` |

---

## 4. `ProgramIR` (`islx-ir/v1`), Linking & Static Checking

### 4.1 Canonical `ProgramIR` Schema (`packages/kernel/ir.mjs`)
- `kind: "Program"`, `domain: string`, `protocol: "islx-stdio/v1"`
- Optional `imports: [{ capId, alias }]` (omitted when empty for hash stability across single-file specs) and `linked: true` (set by `linkCapabilities`).
- `stateDecls: [{ name, init }]`
- `functions: [{ kind: "FnDecl", name, exported, params, declaredEffects (deduped & sorted), body }]`
- Statements (`STMT_KINDS`): `LetStmt`, `AssignStmt`, `IfStmt`, `WhileStmt`, `ReturnStmt`, `ExprStmt`.
- Expressions (`EXPR_KINDS`): `Literal`, `Identifier`, `UnaryExpr`, `BinaryExpr`, `ConditionalExpr`, `CallExpr`, `PerformExpr`, `ObjectExpr`, `ArrayExpr`, `MemberExpr`, `IndexExpr`.
- `computeIrHash(programIr)` computes `sha256Hex(canonicalJson(canonicalizeProgramIr(programIr)))`.

### 4.2 Capability Linking (`linkCapabilities`)
`linkCapabilities(programIr, capabilityIrMap, { declaredEffects })` in `packages/kernel/index.mjs`:
1. Resolves each `use capability "<capId>" as <alias>;` from a `CapabilityRegistry` (`resolve` / `getIrMap`), `Map`, or plain object `{ [capId]: programIr | envelope }`.
2. **Transitive Resolution & Alpha-Renaming**:
   - Imported capability `stateDecls` and `functions` are alpha-renamed to `__cap_${alias}_${name}` (nested transitive imports: `__cap_${parent}__${childAlias}_${name}`), with `exported: false` so imported capabilities cannot expose unauthorized top-level RPC endpoints.
   - Respects lexical shadowing (`let` / `const` / parameter bindings do not get rewritten as capability state).
   - Rewrites `CallExpr` targets `alias.fnName(args)` to `__cap_${alias}_${fnName}(args)`.
   - Sets `programIr.linked = true`.
3. **Static Linker Errors**:
   - `CIRCULAR_CAPABILITY_IMPORT`: cycle detected in the `capId` dependency stack.
   - `MISSING_CAPABILITY`: `capId` absent from `capabilityIrMap` / `CapabilityRegistry`.
   - `UNKNOWN_CAPABILITY_ALIAS`: qualified call uses an undeclared alias.
   - `UNKNOWN_CAPABILITY_FUNCTION`: callee is missing or not marked `export fn` in the imported capability.
4. Executes `typecheckProgramIr` across the unified linked IR so cross-capability effect leaks fail closed before execution.

### 4.3 Static Type, Mutability & Transitive Effect Checking (`typecheckProgramIr`)
Executed on every program before interpretation or target codegen (`packages/kernel/typechecker.mjs`):
1. **Declaration & Scoping Rules**:
   - `DUPLICATE_STATE`, `DUPLICATE_FUNCTION`, `DUPLICATE_PARAM`, `RESERVED_INTRINSIC_NAME`, `DUPLICATE_CAPABILITY_ALIAS`.
   - `UNDECLARED_IDENTIFIER` on variable read or identifier assignment.
   - `INVALID_ARITY`, `UNKNOWN_FUNCTION`.
2. **Mutability Enforcement (`IMMUTABLE_ASSIGNMENT`)**:
   - Parameters (`fn(p)`), `let x = ...`, and `const x = ...` create **immutable** bindings.
   - Reassigning an identifier binding not declared with `let mut` or `state` fails statically with `IMMUTABLE_ASSIGNMENT`. (Field/index mutation on mutable objects/arrays via `MemberExpr` / `IndexExpr` remains permitted.)
3. **Transitive Algebraic-Effect Checking (`UNDECLARED_EFFECT_IN_FN`)**:
   - Let $D(f)$ be the set of effects directly invoked by `perform E(...)` inside $f$, and $C(f)$ the set of user functions directly called by $f$.
   - The required effect closure $R(f)$ is the least fixed point satisfying:
     $$R(f) = D(f) \cup \bigcup_{g \in C(f)} \big(\text{declaredEffects}(g) \cup R(g)\big)$$
   - **Rule 1 (Caller Completeness)**: For every function $f$, $R(f) \subseteq \text{declaredEffects}(f)$. Violation emits `UNDECLARED_EFFECT_IN_FN`.
   - **Rule 2 (State Initializers)**: State initializers may neither execute `perform` nor call any function $g$ with $\text{declaredEffects}(g) \neq \emptyset$ (`UNDECLARED_EFFECT_IN_FN`).
   - **Rule 3 (Domain Effect Boundary)**: When `declaredEffects` (from the domain's normative behavior `[effects: "..."]` annotations) is supplied, every $e \in \text{declaredEffects}(f) \cup R(f)$ MUST satisfy $e \in \text{domainEffects}$. Violation emits `UNDECLARED_EFFECT_IN_FN`.

---

## 5. Operational Semantics & Built-in Intrinsics

### 5.1 Signed 64-Bit Two's-Complement (`i64`) Semantics
- Exact range: $[-2^{63}, 2^{63}-1] = [-9223372036854775808, 9223372036854775807]$.
- **Truncation Division & Remainder**: `/` and `%` truncate quotient toward zero; remainder carries the dividend's sign (`a === trunc(a / b) * b + (a % b)`). Division or modulo by `0` / `0n` traps (`DIVISION_BY_ZERO`).
- **Checked vs. Wrapping Arithmetic**:
  - `i64_checked_{add,sub,mul,div,mod,neg}` return `{ ok: true, value: i64 }` on valid results and `{ ok: false, value: 0n }` on overflow, `MIN / -1`, `MIN % -1`, `-MIN`, or division by zero.
  - `i64_wrap_{add,sub,mul,neg}` wrap modulo $2^{64}$ via two's-complement truncation; `i64_wrap_div(MIN, -1)` returns `MIN`; `i64_wrap_mod(MIN, -1)` returns `0n`; `i64_wrap_{div,mod}(a, 0)` throws `RangeError`.
- **Bitwise & Shifts**: `i64_shl`, `i64_shr` (arithmetic sign-extending), and `i64_ushr` (logical zero-filling) mask the shift amount with `s & 63n` and wrap the result to signed `i64`.

### 5.2 Deterministic Resource Budgets (`fuel` & `callDepth`)
- **Fuel (`maxSteps`, default `5_000_000`)**: `tick(ctx)` increments `ctx.steps` on every statement execution, every `while` loop iteration check, and every user function call entry. Exceeding `maxSteps` aborts with `KERNEL_FUEL_EXHAUSTED`.
- **Call Stack (`maxCallDepth`, default `128`)**: Incremented on user function entry and decremented in `finally` on exit. Exceeding `maxCallDepth` aborts with `KERNEL_CALL_DEPTH_EXCEEDED`.

### 5.3 Algebraic Effect Dispatch & Re-Entrancy
- `analyzeAsyncSubtrees(programIr)` statically marks functions and AST subtrees containing `perform` or calls to effectful functions. Pure functions and pure subtrees execute on a synchronous fast path; effectful paths suspend via `await ctx.effectHandler(effectName, argVal)`.
- At runtime, `perform E(args)` re-verifies `E` is in `currentFn.declaredEffects` (`UNDECLARED_EFFECT_IN_FN`) and requires a bound `effectHandler` (`NO_EFFECT_HANDLER`).
- Over `islx-stdio/v1`, an outer `call` suspended awaiting `effect_result` yields to the event loop so nested re-entrant `call` frames (such as `onWebhook` during `SubmitTransfer`) execute concurrently without deadlocking.

### 5.4 Standard 60-Intrinsic Catalog (`packages/kernel/intrinsics.mjs`)

| Category | Count | Intrinsics |
| :--- | :---: | :--- |
| **64-bit `i64` Ops** | 26 | `i64(x)`, `i64_str(x)`, `i64_to_num(x)`, `i64_checked_add(a,b)`, `i64_checked_sub(a,b)`, `i64_checked_mul(a,b)`, `i64_checked_div(a,b)`, `i64_checked_mod(a,b)`, `i64_checked_neg(a)`, `i64_wrap_add(a,b)`, `i64_wrap_sub(a,b)`, `i64_wrap_mul(a,b)`, `i64_wrap_div(a,b)`, `i64_wrap_mod(a,b)`, `i64_wrap_neg(a)`, `i64_and(a,b)`, `i64_or(a,b)`, `i64_xor(a,b)`, `i64_shl(a,s)`, `i64_shr(a,s)`, `i64_ushr(a,s)`, `i64_eq(a,b)`, `i64_lt(a,b)`, `i64_lte(a,b)`, `i64_gt(a,b)`, `i64_gte(a,b)` |
| **Bytes & Endian Ops** | 18 | `bytes_new(n)`, `bytes_empty()`, `bytes_from_b64(s)`, `bytes_to_b64(b)`, `bytes_len(b)`, `bytes_get(b,i)`, `bytes_set(b,i,v)`, `bytes_push(b,v)`, `bytes_slice(b,s,e)`, `bytes_concat(a,b)`, `bytes_ascii(b,s,e)`, `bytes_u16_be(b,o)`, `bytes_u32_be(b,o)`, `bytes_write_u32_be(b,o,v)`, `bytes_i64_be(b,o)`, `bytes_i64_le(b,o)`, `bytes_write_i64_le(b,o,v)`, `crc32_ieee(b)` |
| **Collections & Values** | 12 | `len(v)`, `push(arr,v)`, `pop(arr)`, `has_key(obj,k)`, `keys(obj)` (sorted lexicographically), `delete_key(obj,k)`, `clone(v)`, `is_int(v)`, `is_str(v)`, `is_obj(v)`, `to_int(v)`, `str_len(s)` |
| **Linear Memory (`wasm_*`)** | 4 | `wasm_load8_u(addr)`, `wasm_store8(addr,val)`, `wasm_load64(addr)`, `wasm_store64(addr,val)` over 65,536-byte (1-page) zero-initialized linear memory (`WASM_OOB_MEMORY` on out-of-bounds access) |

---

## 6. Structural Decision Compiler & the 5 Domain Archetypes

`detectStructuralHazards(astOrGraph)` in `packages/core/decisions.mjs` extracts structural AST features (`extractStructuralFeatures`) with **zero LLM calls** and **zero filename/domain-name hardcoding**, deriving blocking hazards across all 5 archetypes:

### 6.1 Complete Hazard Rule Matrix (`HAZARD_RULES`)

| Archetype | Hazard ID | Options | Triggering AST Features |
| :--- | :--- | :--- | :--- |
| **1. `IslxLedger`** (`fault-tolerant-ledger`) | `scarcity-contention` | `first-atomic-reservation-wins`, `optimistic-abort-on-conflict` | Conserved balance entity (`available`, `reserved`, `balance`) + concurrent transfer/reserve behaviors |
| **1. `IslxLedger`** | `indeterminate-external-effect` | `reconcile-before-retry`, `hold-pending-webhook` | External `submit` effect + `unknown`/`timeout`/`indeterminate` state or `lookup` effect |
| **1. `IslxLedger`** | `referential-lifecycle-deletion` | `block-while-pending`, `freeze-and-drain` | Entity freeze/delete permission or lifecycle state + non-terminal dependent states |
| **1. `IslxLedger`** | `late-or-duplicate-webhook` | `idempotent-monotonic-settlement`, `strict-dedup-by-provider-tx` | Async `webhook` effect + in-flight and completed settlement states |
| **2. `IslxCodec`** (`lossless-byte-codec`) | `corrupt-frame-policy` | `fail-closed-checksum-error`, `best-effort-partial-decode` | Untrusted frame decode behavior + `magic`/`crc32`/`checksum`/`framedBytes` fields |
| **2. `IslxCodec`** | `decompression-bomb-policy` | `enforce-max-output-budget`, `stream-chunked-without-header-cap` | Untrusted frame decode + length expansion fields (`rawLength`, `rawBytes`, `payloadBytes`) |
| **3. `IslxVM`** (`deterministic-bytecode-vm`) | `signed-overflow-policy` | `trap-integer-overflow`, `wrap-i64` | Bytecode VM execution + signed arithmetic signals (`exitValue`, `overflowPolicy`, `IVM1`) |
| **3. `IslxVM`** | `division-by-zero-policy` | `trap-div-by-zero`, `saturate-zero` | Bytecode VM execution + division capability |
| **3. `IslxVM`** | `execution-budget-policy` | `enforce-fuel-and-callstack-bounds`, `unbounded-step-execution` | Bytecode VM execution + fuel/callstack bounds (`fuelUsed`, `maxFuel`, `callDepth`) |
| **4. `IslxKV`** (`durable-cas-ttl-kv`) | `cas-conflict-policy` | `reject-version-mismatch`, `last-write-wins` | KV store + `expectedVersion` / versioned `KvEntry` mutations |
| **4. `IslxKV`** | `ttl-expiration-policy` | `strict-at-or-after-expiry`, `lazy-read-only-filter` | KV store + `expiresAtMs` / `ttlMs` / `nowMs` boundary clauses |
| **4. `IslxKV`** | `delete-tombstone-policy` | `monotonic-version-across-deletes`, `hard-erase-reset-version` | KV store + `DeleteEntry`/`CompactStore` or `VersionWatermark` entities |
| **5. `IslxAuditVault`** (`composed-audit-vault`) | *(Capability Composition)* | Composes verified `.islxpkg` capabilities (`islx/codec@1.0.0`, `islx/merkle-seal@1.0.0`) | Cross-capability `use capability` imports + transitive effect enforcement + vault invariants |

### 6.2 Immutable Safety Axioms
- **`IslxLedger` (`IMMUTABLE_SAFETY_AXIOMS`)**: `owner-authority`, `reviewed-recipient-binding`, `nonnegative-balances`, `conserve-available-plus-reserved`.
- **`IslxCodec` (`CODEC_SAFETY_AXIOMS`)**: `lossless-roundtrip-fidelity`, `fail-closed-crc32-integrity`, `bounded-output-memory-safety`, `isx1-envelope-magic-integrity`.
- **`IslxVM` (`VM_SAFETY_AXIOMS`)**: `ivm1-header-magic-integrity`, `bounded-fuel-and-callstack`, `bounded-linear-memory-64k`, `deterministic-syscall-authority`.
- **`IslxKV` (`KV_SAFETY_AXIOMS`)**: `kv-monotonic-version-watermarks`, `kv-positive-live-versions`, `kv-strict-ttl-non-exposure`, `kv-cas-optimistic-integrity`.

`applySemanticPatch` (`packages/core/graph.mjs`) unconditionally blocks removing, modifying, or weakening any contract matching an immutable safety axiom (`SAFETY_AXIOM_VIOLATION`), even with a valid owner signature, and rejects stale `expectGraphHash`/`expectRevision` (`STALE_GRAPH_HASH`, `STALE_REVISION`) or unapproved normative mutations (`UNAPPROVED_DECISION_MUTATION`, `UNAPPROVED_NORMATIVE_MUTATION`).

---

## 7. Tier-1 Challenger & Boundary Loophole Fuzzer

`runChallenger(canonicalGraph)` (`packages/core/challenger.mjs`) verifies specification tightness at **zero LLM cost** (`llmTokensUsed: 0`):
1. **Positive Satisfiability Controls**: Confirms compliant domain scenarios pass all contracts (`satisfiability.passed === true`).
2. **Canonical Degenerate Realizations**: Evaluates contracts against domain-specific degenerate witnesses:
   - *Ledger (5)*: `no-op-transfer`, `delete-all`, `zero-balances`, `swap-sender-recipient`, `duplicate-webhook-double-credit`.
   - *Codec (4)*: `empty-output-codec`, `raw-passthrough-no-compress`, `ignore-crc32-codec`, `unbounded-bomb-alloc`.
   - *VM (5)*: `halt-zero-vm`, `ignore-fuel-infinite-vm`, `oob-silent-zero-vm`, `ignore-overflow-trap-vm`, `unauthenticated-syscall-vm`.
   - *KV (5)*: `volatile-noop-kv`, `ignore-cas-version-kv`, `return-expired-ttl-kv`, `aba-version-reset-on-delete-kv`, `uncompacted-corrupt-snapshot-kv`.
   - *Generic / Composed Domains*: Verifies non-vacuous structural contracts (`vacuous-no-contracts` / `empty-noop-capability`).
3. **Single-Clause & Multi-Clause Compound Mutations**: Mutes individual postconditions/invariants and pairs (`maxPairs = 24`) against surgical + degenerate witnesses to measure clause necessity.
4. **Weak-Contract Ablation & Vacuity Detection**: Proves weak templates escape degenerate witnesses and flags empty-collection `all(...)` vacuity (`vacuityFlags`).
5. **Deterministic PRNG Boundary Fuzzer**: Executes 64 seeded boundary mutant trials (`fuzzSeed: 1337`, `fuzzTrials: 64`) and requires `escapedCount === 0` (`fuzzKillRate === 1`).

---

## 8. `.islxpkg` Packages, `islx-stdio/v1` Protocol & 5 Compilation Targets

### 8.1 `.islxpkg` Proof-Carrying Capability Envelopes
Packaged capabilities (`packages/forge/envelope.mjs`, `ENVELOPE_FORMAT = "islxpkg/v1"`) are constructed via `buildCapabilityEnvelope` and validated via `verifyCapabilityEnvelope` / `CapabilityRegistry`:
- `buildCapabilityEnvelope` refuses unverified capabilities (`UNVERIFIED_CAPABILITY`) unless BOTH `challengerReport.passed === true` AND `evidenceSummary.passed === true`.
- Each envelope binds `manifest` (`capId`, `version`, `capSpec`), `programIr` (`islx-ir/v1`), `irHash`, `contractHash`, `graphHash`, `declaredEffects`, `exportedFunctions`, `challengerSummary`, `evidenceSummary`, `evidenceDigest`, and SHA-256 + HMAC-SHA256 verification fields (`hmacSignature` verified with `timingSafeEqual`).
- `CapabilityRegistry` validates envelopes before returning `programIr` to `linkCapabilities`, failing closed on tampered payloads or evidence digests.

### 8.2 `islx-stdio/v1` Wire Framing
Newline-delimited UTF-8 JSON objects over `stdin`/`stdout` (`4 MiB` max buffer per frame):
- Host $\rightarrow$ Candidate: `{"type":"call","callId":N,"method":"...","params":{...}}`
- Candidate $\rightarrow$ Host: `{"type":"effect","callId":N,"effectId":M,"effect":"...","args":{...}}`
- Host $\rightarrow$ Candidate: `{"type":"effect_result","callId":N,"effectId":M,"result":...}`
- Candidate $\rightarrow$ Host: `{"type":"result","callId":N,"result":...}` or `{"type":"error","callId":N,"code":"...","error":"..."}`
- Mandatory built-ins: `ping` $\rightarrow$ `{ ok: true, protocol: "islx-stdio/v1", domain, language }`, `reset` $\rightarrow$ `{ ok: true }` (re-initializes state declarations and linear memory).

### 8.3 The 5 Compilation Targets

| # | Target | Module | Artifact / Runtime | Fidelity & Isolation |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Reference Kernel** | `packages/kernel/` | Direct `ProgramIR` interpreter (`createKernelInstance`, `stdio-entry.mjs`) | Exact `BigInt` `i64`, fuel & call-depth ceilings, synchronous fast-path + async `perform` |
| **2** | **ARM64 Rust** | `packages/codegen-rust/` | Standalone `std`-only `.rs` + native `aarch64-apple-darwin` binary (`rustc -O`) | Zero crates; `Val` tagged enum (`i64`, `Bool`, `Str`, `Arr`, `Obj`, `Bytes`, `Null`); `islx-stdio/v1` under Seatbelt |
| **3** | **Strict TypeScript** | `packages/codegen-targets/typescript.mjs` | Strict ES2022 `.ts` compiled with `tsc --strict --types []` to `.mjs` | Zero `any`, `bigint` `i64`, `ByteBuf`, `async` `islx-stdio/v1` under Seatbelt |
| **4** | **Python 3** | `packages/codegen-targets/python.mjs` | Standalone stdlib-only `.py` (`from __future__ import annotations`, `json`, `sys`) | Arbitrary-precision `int` masked to signed 64-bit `_as_i64`, `bytearray`, `islx-stdio/v1` under Seatbelt |
| **5** | **WebAssembly** | `packages/forge/` | Deterministic `.wasm` binary validated by `WebAssembly.validate` | Direct numeric & 64 KiB linear memory execution (`wasm_load8_u`, `wasm_store8`, `wasm_load64`, `wasm_store64`, multi-arg `export fn`) |

### 8.4 Round-Trip Projection & Clean-Room Export
- `verifySpecRoundTrip`: Compiles `.islx` $\rightarrow$ `canonicalGraph` $\rightarrow$ `formatCanonicalGraphToIslx` $\rightarrow$ re-compiles and proves identical `contractsHash`, structural hazards, `decisionsHash`, effects, transitions, permissions, `interfaceAbi`, and Challenger evaluation.
- `exportCleanRoomGraph`: Strips `executableIr`, `executableIrHash`, `implementationSource`, and any procedural `behavioralRules` while re-chaining `lineage` SHA-256 hashes, exposing strictly declarative contracts, locked decisions, and wire/opcode schemas (`declarativeOnly: true`).

---

## 9. Honest Assurance & Sandbox Boundaries

1. **No Production Authorization by Default**: Every compiled graph and world suite defaults to `DEVELOPMENT ONLY / NO_SHIP` unless all hazards hold verified cryptographic owner signatures (`owner-signed`) and evidence passes under the release gate.
2. **macOS Seatbelt Scope**: `/usr/bin/sandbox-exec` kernel enforcement applies on Darwin hosts; on non-Darwin platforms, candidates run without kernel SBPL confinement and rely on host protocol/authority checks.
3. **Bounded Deterministic Equivalence**: Differential suites (e.g., `IslxLedger` 1,000+2,000 seeds, `IslxCodec` 500 seeds + cross-language interop, `IslxVM` 500 programs, `IslxKV` 100 dev + 500 held-out + 200 Task-2 seeds) establish high-confidence empirical equivalence within the modeled fault/input space rather than unbounded formal verification of host OS/hardware.
4. **JavaScript `&&` / `||` vs `i64` Note**: In the Reference Kernel and TS/Py targets, ordinary JS numeric literals within safe integer bounds use JS numbers unless `i64(...)` / `...n` is used, whereas the Rust target represents all integers uniformly as signed `i64`. Specifications requiring full 64-bit signed two's-complement wrap/overflow semantics MUST use `i64(...)` and `i64_*` intrinsics.
