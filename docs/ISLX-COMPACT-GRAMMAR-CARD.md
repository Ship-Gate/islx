# ISLX Compact Grammar & Authoring Reference Card

> Authoritative specification card for `.islx`. Use this card to author 100% valid multi-target `.islx` specifications targeting the Reference Kernel, WebAssembly, ARM64 Rust, Strict TypeScript, and Python 3 on the very first pass.

---

## 1. Top-Level Specification Layout

An `.islx` file contains a single top-level `domain` enclosing declarative entities, behaviors, decisions, and an optional executable `implementation` block:

```islx
domain DomainName {
  version: "1.0.0"

  // 1. Declarative Entities & Invariants
  entity Account {
    id: String [immutable]
    balance: Int
    invariants {
      balance >= 0
    }
  }

  // 2. Behavioral Contracts
  behavior SubmitTransfer [effects: "pure-numeric"] {
    description: "Transfers amount between accounts."
    input {
      amount: Int
    }
    output {
      success: Account
    }
    preconditions {
      input.amount > 0
    }
    postconditions {
      success implies {
        result.balance >= 0
      }
    }
  }

  // 3. Locked Structural Decisions
  decisions {
    "scarcity-contention": "first-atomic-reservation-wins"
  }

  // 4. Executable Implementation Block
  implementation {
    state total = 0n;

    export fn run(amount) {
      let a = i64(amount);
      total = total + a;
      return total;
    }
  }
}
```

---

## 2. Declarative Grammar (Zero Semicolons)

Declarative sections define normative invariants verified by Dual-SMT (Z3 + cvc5). **Never put semicolons in declarative blocks.**

- **Types**: `Int`, `String`, `Boolean`, `Bytes`.
- **Field Modifiers**: `[immutable]` prevents field mutation after creation.
- **Predicates**: Standard boolean logic: `and`, `or`, `not`, `implies`, `==`, `!=`, `<`, `<=`, `>`, `>=`.
- **Invariants**: Declared inside `entity { invariants { ... } }`.
- **Preconditions**: Declared inside `behavior { preconditions { ... } }`. Access inputs via `input.<field>`.
- **Postconditions**: Declared inside `behavior { postconditions { ... } }`. Access return via `result.<field>`, pre-state via `old(...)`. Use `success implies { ... }`.

---

## 3. Imperative `implementation { ... }` Grammar (Strict Semicolons)

Every statement inside `implementation { ... }` **must end with a semicolon `;`**.

### Variables & State
- Module state: `state <name> = <initial_expr>;`
- Immutable local: `let <name> = <expr>;`
- Mutable local: `let mut <name> = <expr>;`
- Reassignment: `<name> = <expr>;` (variable must be declared `mut` or `state`).
- Compound assignment: `+=`, `-=`, `*=`, `/=`, `%=`, `&=`, `|=`, `^=`.

### Functions
- Public API: `export fn <name>(<param1>, <param2>) { ... }`
- Internal helper: `fn <name>(<param1>, <param2>) { ... }`
- Effects declaration (optional): `export fn <name>(p) effects { <effect_name> } { ... }`

### Control Flow
- Conditionals: `if (<cond>) { ... } else if (<cond>) { ... } else { ... }`
- Loops: `while (<cond>) { ... }`
- Returns: `return <expr>;` or `return;`

---

## 4. Arithmetic & `i64` Operations

All numeric kernel logic uses explicit 64-bit signed arithmetic:
- **Literals**: BigInt literals require `n` suffix: `0n`, `1n`, `42n`, `-1n`.
- **Type Coercion**: `i64(<expr>)` converts input numbers, BigInts, or numeric strings to `i64`.
- **Basic Operators**: `+`, `-`, `*`, `/`, `%`.
- **Bitwise Operators**: `&`, `|`, `^`.
- **Shifts**: `i64_ushr(val, shiftBits)` (unsigned right shift), `i64_shl(val, shiftBits)`.
- **Safe Wrappers**: `i64_wrap_div(a, b)`, `i64_wrap_mod(a, b)`, `i64_checked_div(a, b)`.

---

## 5. Linear Memory Intrinsics (64 KiB W3C WebAssembly Page)

Linear memory intrinsics read and write raw bytes and 64-bit words at byte offset `addr`:
- `wasm_store8(addr, byteVal)`: Stores low 8 bits of `byteVal` at byte offset `addr`.
- `wasm_load8_u(addr)`: Loads unsigned 8-bit byte at `addr` (returns `0n..255n`).
- `wasm_store64(addr, i64Val)`: Stores 64-bit integer at `addr` (8 bytes, little-endian).
- `wasm_load64(addr)`: Loads 64-bit signed integer at `addr`.

*Note: Addresses must be non-negative and satisfy `addr + size <= 65536`.*

---

## 6. Zero-Defect Pass@1 Checklist

1. **Semicolons**: Mandatory on every statement in `implementation { ... }`. Forbidden in declarative `invariants`, `preconditions`, `postconditions`.
2. **Reassignment**: Always declare `let mut x = ...;` if variable `x` is later reassigned (`x = ...;`).
3. **BigInt Suffix**: Use `0n`, `1n`, `10n` for all integer literals inside `implementation`.
4. **Comparisons**: Use `===` and `!==` in `implementation`, `==` and `!=` in declarative contracts.
5. **Purity**: For pure algorithmic/numeric kernels, specify `[effects: "pure-numeric"]` on behaviors and omit `effects { ... }` on implementation functions.
