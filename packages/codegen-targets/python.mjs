import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import * as kernelModule from '../kernel/index.mjs';

// First interpreter that exists, else `python3` on PATH. An absolute path keeps the
// Seatbelt exec allow-rule exact and works for processes started without a login PATH.
export const PYTHON_BIN =
  ['/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python3'].find((p) => existsSync(p)) ?? 'python3';

function resolveLinkedProgramIr(programIr, options = {}) {
  if (!programIr || programIr.kind !== 'Program') {
    throw new Error('Expected a valid ProgramIR with kind === "Program"');
  }
  const hasImports = Array.isArray(programIr.imports) && programIr.imports.length > 0;
  if (!hasImports || programIr.linked === true) {
    return { ok: true, programIr, errors: [] };
  }
  const capSource = options?.capabilityIrMap ?? options?.capabilityRegistry ?? null;
  if (typeof kernelModule.linkCapabilities !== 'function') {
    if (!capSource) return { ok: true, programIr, errors: [] };
    throw new Error('packages/kernel/index.mjs does not export linkCapabilities yet');
  }
  const linked = kernelModule.linkCapabilities(programIr, capSource, {
    declaredEffects: options?.declaredEffects ?? null,
  });
  if (!linked || !linked.ok) {
    const errs = (linked?.errors ?? []).map((e) =>
      typeof e === 'string' ? e : `[${e.code ?? 'LINK_ERROR'}] ${e.message ?? JSON.stringify(e)}`
    );
    return { ok: false, programIr: null, errors: errs.length > 0 ? errs : ['Capability linking failed'] };
  }
  return { ok: true, programIr: linked.programIr, errors: [] };
}

const PY_RUNTIME_PRELUDE = `#!/usr/bin/env python3
"""Generated deterministically by ISLX codegen-targets (Standalone Python 3, stdlib only)."""

from __future__ import annotations

import json
import math
import re
import sys
from typing import Any

I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
MASK64 = (1 << 64) - 1
SIGN_BIT64 = 1 << 63
TWO64 = 1 << 64

_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_B64_DECODE = [-1] * 256
for _idx, _ch in enumerate(_B64_ALPHABET):
    _B64_DECODE[ord(_ch)] = _idx

_CRC32_TABLE: list[int] = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (0xEDB88320 ^ (_c >> 1)) if (_c & 1) else (_c >> 1)
    _CRC32_TABLE.append(_c & 0xFFFFFFFF)


def _as_i64(x: int) -> int:
    u = x & MASK64
    return u - TWO64 if u >= SIGN_BIT64 else u


def _as_u64(x: int) -> int:
    return x & MASK64


def _to_int(v: Any) -> int:
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v)
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return 0
        try:
            return int(s, 10)
        except ValueError:
            try:
                return int(float(s))
            except ValueError:
                return 0
    return 0


def _to_i64(v: Any) -> int:
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, int):
        return _as_i64(v)
    if isinstance(v, float):
        return _as_i64(int(v))
    if isinstance(v, str):
        s = v.strip()
        if s.endswith("n") and len(s) > 1:
            s = s[:-1]
        if not s:
            raise ValueError("Invalid empty i64 string")
        return _as_i64(int(s, 0))
    raise ValueError("Cannot convert value to i64")


def _trunc_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("Division by zero")
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _trunc_mod(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("Modulo by zero")
    return a - _trunc_div(a, b) * b


def _truthy(v: Any) -> bool:
    if v is None or v is False:
        return False
    if v is True:
        return True
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return len(v) > 0
    return True


def _to_str(v: Any) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return v
    return str(v)


def _rt_add(a: Any, b: Any) -> Any:
    if isinstance(a, str) or isinstance(b, str):
        return _to_str(a) + _to_str(b)
    return _as_i64(_to_int(a) + _to_int(b))


def _rt_sub(a: Any, b: Any) -> int:
    return _as_i64(_to_int(a) - _to_int(b))


def _rt_mul(a: Any, b: Any) -> int:
    return _as_i64(_to_int(a) * _to_int(b))


def _rt_div(a: Any, b: Any) -> int:
    return _as_i64(_trunc_div(_to_int(a), _to_int(b)))


def _rt_mod(a: Any, b: Any) -> int:
    return _as_i64(_trunc_mod(_to_int(a), _to_int(b)))


def _rt_neg(a: Any) -> int:
    return _as_i64(-_to_int(a))


def _rt_bnot(a: Any) -> int:
    return _as_i64(~_to_int(a))


def _rt_band(a: Any, b: Any) -> int:
    return _as_i64(_to_int(a) & _to_int(b))


def _rt_bor(a: Any, b: Any) -> int:
    return _as_i64(_to_int(a) | _to_int(b))


def _rt_bxor(a: Any, b: Any) -> int:
    return _as_i64(_to_int(a) ^ _to_int(b))


def _rt_shl(a: Any, b: Any) -> int:
    return _as_i64(_as_u64(_to_int(a)) << (_to_int(b) & 63))


def _rt_shr(a: Any, b: Any) -> int:
    return _as_i64(_as_i64(_to_int(a)) >> (_to_int(b) & 63))


def _rt_ushr(a: Any, b: Any) -> int:
    return (_to_int(a) & 0xFFFFFFFF) >> (_to_int(b) & 31)


def _rt_eq(a: Any, b: Any) -> bool:
    if a is None or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and (a is b)
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return a is b


def _rt_lt(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a < b
    return _to_int(a) < _to_int(b)


def _rt_lte(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a <= b
    return _to_int(a) <= _to_int(b)


def _rt_gt(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a > b
    return _to_int(a) > _to_int(b)


def _rt_gte(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a >= b
    return _to_int(a) >= _to_int(b)


def _get_prop(obj: Any, prop: str) -> Any:
    if obj is None:
        raise TypeError(f"Cannot read property '{prop}' of null")
    if isinstance(obj, dict):
        return obj.get(prop, None)
    raise TypeError(f"Cannot read property '{prop}' of non-object")


def _set_prop(obj: Any, prop: str, val: Any) -> None:
    if not isinstance(obj, dict):
        raise TypeError(f"Cannot set property '{prop}' on non-dict")
    obj[prop] = val


def _get_index(obj: Any, idx: Any) -> Any:
    if isinstance(obj, list):
        i = _to_int(idx)
        return obj[i] if 0 <= i < len(obj) else None
    if isinstance(obj, dict):
        return obj.get(_to_str(idx), None)
    if isinstance(obj, str):
        i = _to_int(idx)
        return obj[i] if 0 <= i < len(obj) else None
    if isinstance(obj, bytearray):
        i = _to_int(idx)
        return obj[i] if 0 <= i < len(obj) else None
    return None


def _set_index(obj: Any, idx: Any, val: Any) -> None:
    if isinstance(obj, list):
        i = _to_int(idx)
        if i < 0:
            raise IndexError("List index out of bounds")
        while len(obj) <= i:
            obj.append(None)
        obj[i] = val
        return
    if isinstance(obj, dict):
        obj[_to_str(idx)] = val
        return
    if isinstance(obj, bytearray):
        i = _to_int(idx)
        if i < 0 or i >= len(obj):
            raise IndexError("bytearray index out of bounds")
        obj[i] = _to_int(val) & 0xFF
        return
    raise TypeError("Cannot index-assign on value")


# ---- i64 Intrinsics ----
def _intr_i64(x: Any) -> int:
    return _to_i64(x)


def _intr_i64_str(x: Any) -> str:
    return str(_to_i64(x))


def _intr_i64_to_num(x: Any) -> int:
    return _to_i64(x)


def _intr_i64_checked_add(a: Any, b: Any) -> dict[str, Any]:
    r = _to_i64(a) + _to_i64(b)
    if r < I64_MIN or r > I64_MAX:
        return {"ok": False, "value": 0}
    return {"ok": True, "value": r}


def _intr_i64_checked_sub(a: Any, b: Any) -> dict[str, Any]:
    r = _to_i64(a) - _to_i64(b)
    if r < I64_MIN or r > I64_MAX:
        return {"ok": False, "value": 0}
    return {"ok": True, "value": r}


def _intr_i64_checked_mul(a: Any, b: Any) -> dict[str, Any]:
    r = _to_i64(a) * _to_i64(b)
    if r < I64_MIN or r > I64_MAX:
        return {"ok": False, "value": 0}
    return {"ok": True, "value": r}


def _intr_i64_checked_div(a: Any, b: Any) -> dict[str, Any]:
    x = _to_i64(a)
    y = _to_i64(b)
    if y == 0 or (x == I64_MIN and y == -1):
        return {"ok": False, "value": 0}
    return {"ok": True, "value": _trunc_div(x, y)}


def _intr_i64_checked_mod(a: Any, b: Any) -> dict[str, Any]:
    x = _to_i64(a)
    y = _to_i64(b)
    if y == 0 or (x == I64_MIN and y == -1):
        return {"ok": False, "value": 0}
    return {"ok": True, "value": _trunc_mod(x, y)}


def _intr_i64_parse(x: Any) -> dict[str, Any]:
    fail = {"ok": False, "value": 0}
    if isinstance(x, bool):
        return fail
    if isinstance(x, int):
        return {"ok": True, "value": x} if I64_MIN <= x <= I64_MAX else fail
    if isinstance(x, float):
        if not math.isfinite(x) or not x.is_integer():
            return fail
        v = int(x)
        return {"ok": True, "value": v} if I64_MIN <= v <= I64_MAX else fail
    if isinstance(x, str) and re.fullmatch(r"[+-]?[0-9]+", x, flags=re.ASCII):
        v = int(x, 10)
        return {"ok": True, "value": v} if I64_MIN <= v <= I64_MAX else fail
    return fail


def _intr_i64_checked_neg(a: Any) -> dict[str, Any]:
    x = _to_i64(a)
    if x == I64_MIN:
        return {"ok": False, "value": 0}
    return {"ok": True, "value": -x}


def _intr_i64_wrap_add(a: Any, b: Any) -> int:
    return _as_i64(_to_i64(a) + _to_i64(b))


def _intr_i64_wrap_sub(a: Any, b: Any) -> int:
    return _as_i64(_to_i64(a) - _to_i64(b))


def _intr_i64_wrap_mul(a: Any, b: Any) -> int:
    return _as_i64(_to_i64(a) * _to_i64(b))


def _intr_i64_wrap_div(a: Any, b: Any) -> int:
    x = _to_i64(a)
    y = _to_i64(b)
    if y == 0:
        raise ZeroDivisionError("Division by zero")
    if x == I64_MIN and y == -1:
        return I64_MIN
    return _as_i64(_trunc_div(x, y))


def _intr_i64_wrap_mod(a: Any, b: Any) -> int:
    x = _to_i64(a)
    y = _to_i64(b)
    if y == 0:
        raise ZeroDivisionError("Modulo by zero")
    if x == I64_MIN and y == -1:
        return 0
    return _as_i64(_trunc_mod(x, y))


def _intr_i64_wrap_neg(a: Any) -> int:
    return _as_i64(-_to_i64(a))


def _intr_i64_and(a: Any, b: Any) -> int:
    return _as_i64(_to_i64(a) & _to_i64(b))


def _intr_i64_or(a: Any, b: Any) -> int:
    return _as_i64(_to_i64(a) | _to_i64(b))


def _intr_i64_xor(a: Any, b: Any) -> int:
    return _as_i64(_to_i64(a) ^ _to_i64(b))


def _intr_i64_shl(a: Any, s: Any) -> int:
    sh = _to_i64(s) & 63
    return _as_i64(_as_u64(_to_i64(a)) << sh)


def _intr_i64_shr(a: Any, s: Any) -> int:
    sh = _to_i64(s) & 63
    return _as_i64(_to_i64(a) >> sh)


def _intr_i64_ushr(a: Any, s: Any) -> int:
    sh = _to_i64(s) & 63
    return _as_i64(_as_u64(_to_i64(a)) >> sh)


def _intr_i64_eq(a: Any, b: Any) -> bool:
    return _to_i64(a) == _to_i64(b)


def _intr_i64_lt(a: Any, b: Any) -> bool:
    return _to_i64(a) < _to_i64(b)


def _intr_i64_lte(a: Any, b: Any) -> bool:
    return _to_i64(a) <= _to_i64(b)


def _intr_i64_gt(a: Any, b: Any) -> bool:
    return _to_i64(a) > _to_i64(b)


def _intr_i64_gte(a: Any, b: Any) -> bool:
    return _to_i64(a) >= _to_i64(b)


# ---- Byte Buffer, Strict RFC 4648 Base64, Endian & CRC-32 Intrinsics ----
def _intr_bytes_new(length: Any) -> bytearray:
    n = _to_int(length)
    if n < 0:
        raise ValueError("bytes_new negative length")
    return bytearray(n)


def _intr_bytes_empty() -> bytearray:
    return bytearray()


def _intr_bytes_from_b64(s: Any) -> dict[str, Any]:
    if not isinstance(s, str):
        return {"ok": False, "data": bytearray()}
    length = len(s)
    if length == 0:
        return {"ok": True, "data": bytearray()}
    if (length & 3) != 0:
        return {"ok": False, "data": bytearray()}
    pad = 0
    if s[-1] == "=":
        pad += 1
        if s[-2] == "=":
            pad += 1
    out_len = (length >> 2) * 3 - pad
    out = bytearray(out_len)
    out_pos = 0
    groups = length >> 2
    for g in range(groups):
        idx = g * 4
        c0 = ord(s[idx])
        c1 = ord(s[idx + 1])
        c2 = ord(s[idx + 2])
        c3 = ord(s[idx + 3])
        if c0 > 255 or c1 > 255 or c2 > 255 or c3 > 255:
            return {"ok": False, "data": bytearray()}
        v0 = _B64_DECODE[c0]
        v1 = _B64_DECODE[c1]
        if v0 < 0 or v1 < 0:
            return {"ok": False, "data": bytearray()}
        if g == groups - 1 and pad > 0:
            if pad == 2:
                if c2 != 61 or c3 != 61 or (v1 & 0x0F) != 0:
                    return {"ok": False, "data": bytearray()}
                out[out_pos] = ((v0 << 2) | (v1 >> 4)) & 0xFF
                out_pos += 1
            else:
                v2 = _B64_DECODE[c2]
                if v2 < 0 or c3 != 61 or (v2 & 0x03) != 0:
                    return {"ok": False, "data": bytearray()}
                n = (v0 << 12) | (v1 << 6) | v2
                out[out_pos] = (n >> 10) & 0xFF
                out[out_pos + 1] = (n >> 2) & 0xFF
                out_pos += 2
        else:
            v2 = _B64_DECODE[c2]
            v3 = _B64_DECODE[c3]
            if v2 < 0 or v3 < 0:
                return {"ok": False, "data": bytearray()}
            n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3
            out[out_pos] = (n >> 16) & 0xFF
            out[out_pos + 1] = (n >> 8) & 0xFF
            out[out_pos + 2] = n & 0xFF
            out_pos += 3
    return {"ok": True, "data": out}


def _intr_bytes_to_b64(b: Any) -> str:
    if not isinstance(b, (bytearray, bytes)):
        raise TypeError("Expected bytearray")
    n = len(b)
    if n == 0:
        return ""
    chunks: list[str] = []
    i = 0
    while i + 2 < n:
        val = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2]
        chunks.append(
            _B64_ALPHABET[(val >> 18) & 63]
            + _B64_ALPHABET[(val >> 12) & 63]
            + _B64_ALPHABET[(val >> 6) & 63]
            + _B64_ALPHABET[val & 63]
        )
        i += 3
    rem = n - i
    if rem == 1:
        val = b[i]
        chunks.append(_B64_ALPHABET[(val >> 2) & 63] + _B64_ALPHABET[(val & 3) << 4] + "==")
    elif rem == 2:
        val = (b[i] << 8) | b[i + 1]
        chunks.append(
            _B64_ALPHABET[(val >> 10) & 63]
            + _B64_ALPHABET[(val >> 4) & 63]
            + _B64_ALPHABET[(val & 15) << 2]
            + "="
        )
    return "".join(chunks)


def _intr_bytes_len(b: Any) -> int:
    return len(b)


def _intr_bytes_get(b: Any, idx: Any) -> int:
    i = _to_int(idx)
    if i < 0 or i >= len(b):
        raise IndexError("bytes_get out of bounds")
    return b[i]


def _intr_bytes_set(b: Any, idx: Any, val: Any) -> None:
    i = _to_int(idx)
    if i < 0 or i >= len(b):
        raise IndexError("bytes_set out of bounds")
    b[i] = _to_int(val) & 0xFF
    return None


def _intr_bytes_push(b: Any, val: Any) -> None:
    b.append(_to_int(val) & 0xFF)
    return None


def _intr_bytes_slice(b: Any, start: Any, end: Any) -> bytearray:
    n = len(b)
    s = max(0, min(n, _to_int(start)))
    e = max(s, min(n, _to_int(end)))
    return bytearray(b[s:e])


def _intr_bytes_concat(a: Any, b: Any) -> bytearray:
    return bytearray(a) + bytearray(b)


def _intr_bytes_ascii(b: Any, start: Any, end: Any) -> str:
    n = len(b)
    s = max(0, min(n, _to_int(start)))
    e = max(s, min(n, _to_int(end)))
    return bytes(b[s:e]).decode("latin-1")


def _intr_bytes_u16_be(b: Any, off: Any) -> int:
    o = _to_int(off)
    if o < 0 or o + 2 > len(b):
        raise IndexError("bytes_u16_be out of bounds")
    return (b[o] << 8) | b[o + 1]


def _intr_bytes_u32_be(b: Any, off: Any) -> int:
    o = _to_int(off)
    if o < 0 or o + 4 > len(b):
        raise IndexError("bytes_u32_be out of bounds")
    return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]


def _intr_bytes_write_u32_be(b: Any, off: Any, val: Any) -> None:
    o = _to_int(off)
    if o < 0 or o + 4 > len(b):
        raise IndexError("bytes_write_u32_be out of bounds")
    u = _to_int(val) & 0xFFFFFFFF
    b[o] = (u >> 24) & 0xFF
    b[o + 1] = (u >> 16) & 0xFF
    b[o + 2] = (u >> 8) & 0xFF
    b[o + 3] = u & 0xFF
    return None


def _intr_bytes_i64_be(b: Any, off: Any) -> int:
    o = _to_int(off)
    if o < 0 or o + 8 > len(b):
        raise IndexError("bytes_i64_be out of bounds")
    return int.from_bytes(b[o : o + 8], "big", signed=True)


def _intr_bytes_i64_le(b: Any, off: Any) -> int:
    o = _to_int(off)
    if o < 0 or o + 8 > len(b):
        raise IndexError("bytes_i64_le out of bounds")
    return int.from_bytes(b[o : o + 8], "little", signed=True)


def _intr_bytes_write_i64_le(b: Any, off: Any, val: Any) -> None:
    o = _to_int(off)
    if o < 0 or o + 8 > len(b):
        raise IndexError("bytes_write_i64_le out of bounds")
    b[o : o + 8] = _to_i64(val).to_bytes(8, "little", signed=True)
    return None


def _intr_crc32_ieee(b: Any) -> int:
    crc = 0xFFFFFFFF
    for byte in b:
        crc = _CRC32_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


# ---- Value / Collection Intrinsics ----
def _intr_len(v: Any) -> int:
    if isinstance(v, (list, str, bytearray, bytes, dict)):
        return len(v)
    raise TypeError(f"len: unsupported value of type {type(v).__name__}")


def _intr_push(arr: Any, item: Any) -> int:
    if not isinstance(arr, list):
        raise TypeError("push requires a list")
    arr.append(item)
    return len(arr)


def _intr_pop(arr: Any) -> Any:
    if not isinstance(arr, list):
        raise TypeError("pop requires a list")
    return arr.pop() if len(arr) > 0 else None


def _intr_has_key(obj: Any, key: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return _to_str(key) in obj


def _intr_keys(obj: Any) -> list[str]:
    if not isinstance(obj, dict):
        return []
    return sorted(obj.keys())


def _intr_delete_key(obj: Any, key: Any) -> None:
    if isinstance(obj, dict):
        obj.pop(_to_str(key), None)
    return None


def _intr_clone(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, bytearray):
        return bytearray(v)
    if isinstance(v, list):
        return [_intr_clone(x) for x in v]
    if isinstance(v, dict):
        return {k: _intr_clone(val) for k, val in v.items()}
    return v


def _intr_is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _intr_is_str(v: Any) -> bool:
    return isinstance(v, str)


def _intr_is_obj(v: Any) -> bool:
    return isinstance(v, dict)


def _intr_to_int(v: Any) -> int:
    return _to_int(v)


def _intr_str_len(v: Any) -> int:
    return len(_to_str(v))


def _to_json_safe(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytearray, bytes)):
        return _intr_bytes_to_b64(v)
    if isinstance(v, list):
        return [_to_json_safe(item) for item in v]
    if isinstance(v, dict):
        return {str(k): _to_json_safe(val) for k, val in v.items()}
    return None
`;

const INTRINSIC_FN_MAP = new Map([
  ['i64', '_intr_i64'],
  ['i64_str', '_intr_i64_str'],
  ['i64_to_num', '_intr_i64_to_num'],
  ['i64_checked_add', '_intr_i64_checked_add'],
  ['i64_checked_sub', '_intr_i64_checked_sub'],
  ['i64_checked_mul', '_intr_i64_checked_mul'],
  ['i64_checked_div', '_intr_i64_checked_div'],
  ['i64_checked_mod', '_intr_i64_checked_mod'],
  ['i64_checked_neg', '_intr_i64_checked_neg'],
  ['i64_parse', '_intr_i64_parse'],
  ['i64_wrap_add', '_intr_i64_wrap_add'],
  ['i64_wrap_sub', '_intr_i64_wrap_sub'],
  ['i64_wrap_mul', '_intr_i64_wrap_mul'],
  ['i64_wrap_div', '_intr_i64_wrap_div'],
  ['i64_wrap_mod', '_intr_i64_wrap_mod'],
  ['i64_wrap_neg', '_intr_i64_wrap_neg'],
  ['i64_and', '_intr_i64_and'],
  ['i64_or', '_intr_i64_or'],
  ['i64_xor', '_intr_i64_xor'],
  ['i64_shl', '_intr_i64_shl'],
  ['i64_shr', '_intr_i64_shr'],
  ['i64_ushr', '_intr_i64_ushr'],
  ['i64_eq', '_intr_i64_eq'],
  ['i64_lt', '_intr_i64_lt'],
  ['i64_lte', '_intr_i64_lte'],
  ['i64_gt', '_intr_i64_gt'],
  ['i64_gte', '_intr_i64_gte'],
  ['bytes_new', '_intr_bytes_new'],
  ['bytes_empty', '_intr_bytes_empty'],
  ['bytes_from_b64', '_intr_bytes_from_b64'],
  ['bytes_to_b64', '_intr_bytes_to_b64'],
  ['bytes_len', '_intr_bytes_len'],
  ['bytes_get', '_intr_bytes_get'],
  ['bytes_set', '_intr_bytes_set'],
  ['bytes_push', '_intr_bytes_push'],
  ['bytes_slice', '_intr_bytes_slice'],
  ['bytes_concat', '_intr_bytes_concat'],
  ['bytes_ascii', '_intr_bytes_ascii'],
  ['bytes_u16_be', '_intr_bytes_u16_be'],
  ['bytes_u32_be', '_intr_bytes_u32_be'],
  ['bytes_write_u32_be', '_intr_bytes_write_u32_be'],
  ['bytes_i64_be', '_intr_bytes_i64_be'],
  ['bytes_i64_le', '_intr_bytes_i64_le'],
  ['bytes_write_i64_le', '_intr_bytes_write_i64_le'],
  ['crc32_ieee', '_intr_crc32_ieee'],
  ['len', '_intr_len'],
  ['push', '_intr_push'],
  ['pop', '_intr_pop'],
  ['has_key', '_intr_has_key'],
  ['keys', '_intr_keys'],
  ['delete_key', '_intr_delete_key'],
  ['clone', '_intr_clone'],
  ['is_int', '_intr_is_int'],
  ['is_str', '_intr_is_str'],
  ['is_obj', '_intr_is_obj'],
  ['to_int', '_intr_to_int'],
  ['str_len', '_intr_str_len'],
]);

const WASM_INTRINSIC_MAP = new Map([
  ['wasm_load8_u', 'self._wasm_load8_u'],
  ['wasm_store8', 'self._wasm_store8'],
  ['wasm_load64', 'self._wasm_load64'],
  ['wasm_store64', 'self._wasm_store64'],
]);

function sanitizeIdent(raw) {
  return String(raw).replace(/[^A-Za-z0-9_]/g, '_');
}

function formatPyIntLiteral(val) {
  let s = typeof val === 'bigint' ? val.toString(10) : String(val).trim();
  if (s.endsWith('n') && s.length > 1) s = s.slice(0, -1);
  return BigInt(s).toString(10);
}

class PyEmitter {
  constructor(programIr) {
    this.programIr = programIr;
    this.stateNames = new Set((programIr.stateDecls ?? []).map((s) => s.name));
    this.fnMap = new Map((programIr.functions ?? []).map((f) => [f.name, f]));
    this.scopes = [];
    this.varCounter = 0;
    this.tempCounter = 0;
  }

  pushScope() {
    this.scopes.push(new Map());
  }

  popScope() {
    this.scopes.pop();
  }

  declareVar(name) {
    const id = ++this.varCounter;
    const mangled = `v_${sanitizeIdent(name)}_${id}`;
    this.scopes[this.scopes.length - 1].set(name, mangled);
    return mangled;
  }

  resolveVar(name) {
    for (let i = this.scopes.length - 1; i >= 0; i -= 1) {
      if (this.scopes[i].has(name)) {
        return this.scopes[i].get(name);
      }
    }
    if (this.stateNames.has(name)) {
      return `self._st_${sanitizeIdent(name)}`;
    }
    throw new Error(`Unresolved identifier '${name}' in ProgramIR`);
  }

  emitExpr(expr) {
    if (!expr || typeof expr !== 'object') {
      return 'None';
    }
    switch (expr.kind) {
      case 'Literal': {
        switch (expr.literalType) {
          case 'bigint':
            return formatPyIntLiteral(expr.value);
          case 'int':
            return String(Math.trunc(Number(expr.value)));
          case 'string':
            return JSON.stringify(String(expr.value));
          case 'bool':
            return expr.value ? 'True' : 'False';
          case 'null':
            return 'None';
          default:
            return expr.value === null || expr.value === undefined
              ? 'None'
              : JSON.stringify(expr.value);
        }
      }
      case 'Identifier':
        return this.resolveVar(expr.name);
      case 'UnaryExpr': {
        const arg = this.emitExpr(expr.argument);
        if (expr.op === '-') return `_rt_neg(${arg})`;
        if (expr.op === '!') return `(not _truthy(${arg}))`;
        if (expr.op === '~') return `_rt_bnot(${arg})`;
        throw new Error(`Unsupported unary op: ${expr.op}`);
      }
      case 'BinaryExpr': {
        const left = this.emitExpr(expr.left);
        const right = this.emitExpr(expr.right);
        switch (expr.op) {
          case '+': return `_rt_add(${left}, ${right})`;
          case '-': return `_rt_sub(${left}, ${right})`;
          case '*': return `_rt_mul(${left}, ${right})`;
          case '/': return `_rt_div(${left}, ${right})`;
          case '%': return `_rt_mod(${left}, ${right})`;
          case '===':
          case '==': return `_rt_eq(${left}, ${right})`;
          case '!==':
          case '!=': return `(not _rt_eq(${left}, ${right}))`;
          case '<': return `_rt_lt(${left}, ${right})`;
          case '<=': return `_rt_lte(${left}, ${right})`;
          case '>': return `_rt_gt(${left}, ${right})`;
          case '>=': return `_rt_gte(${left}, ${right})`;
          case '&': return `_rt_band(${left}, ${right})`;
          case '|': return `_rt_bor(${left}, ${right})`;
          case '^': return `_rt_bxor(${left}, ${right})`;
          case '<<': return `_rt_shl(${left}, ${right})`;
          case '>>': return `_rt_shr(${left}, ${right})`;
          case '>>>': return `_rt_ushr(${left}, ${right})`;
          case '&&': {
            const tmp = `_sc_${++this.tempCounter}`;
            return `((${right}) if _truthy(${tmp} := (${left})) else ${tmp})`;
          }
          case '||': {
            const tmp = `_sc_${++this.tempCounter}`;
            return `(${tmp} if _truthy(${tmp} := (${left})) else (${right}))`;
          }
          case '??': {
            const tmp = `_sc_${++this.tempCounter}`;
            return `(${tmp} if (${tmp} := (${left})) is not None else (${right}))`;
          }
          default:
            throw new Error(`Unsupported binary op: ${expr.op}`);
        }
      }
      case 'ConditionalExpr': {
        const test = this.emitExpr(expr.test);
        const cons = this.emitExpr(expr.consequent);
        const alt = this.emitExpr(expr.alternate);
        return `((${cons}) if _truthy(${test}) else (${alt}))`;
      }
      case 'CallExpr': {
        const args = (expr.args ?? []).map((a) => this.emitExpr(a));
        if (WASM_INTRINSIC_MAP.has(expr.callee)) {
          return `${WASM_INTRINSIC_MAP.get(expr.callee)}(${args.join(', ')})`;
        }
        if (INTRINSIC_FN_MAP.has(expr.callee)) {
          return `${INTRINSIC_FN_MAP.get(expr.callee)}(${args.join(', ')})`;
        }
        if (this.fnMap.has(expr.callee)) {
          const fnArgs = ['_call_id', ...args].join(', ');
          return `self._fn_${sanitizeIdent(expr.callee)}(${fnArgs})`;
        }
        throw new Error(`Unknown callee '${expr.callee}' in ProgramIR`);
      }
      case 'PerformExpr': {
        const argCode = expr.args ? this.emitExpr(expr.args) : '{}';
        return `self._perform(_call_id, ${JSON.stringify(expr.effect)}, ${argCode})`;
      }
      case 'ObjectExpr': {
        const props = (expr.properties ?? []).map(
          (p) => `${JSON.stringify(p.key)}: (${this.emitExpr(p.value)})`
        );
        return `{${props.join(', ')}}`;
      }
      case 'ArrayExpr': {
        const elems = (expr.elements ?? []).map((e) => this.emitExpr(e));
        return `[${elems.join(', ')}]`;
      }
      case 'MemberExpr':
        return `_get_prop(${this.emitExpr(expr.object)}, ${JSON.stringify(expr.property)})`;
      case 'IndexExpr':
        return `_get_index(${this.emitExpr(expr.object)}, ${this.emitExpr(expr.index)})`;
      default:
        throw new Error(`Unsupported Expr kind: ${expr.kind}`);
    }
  }

  emitStmtList(stmts, indent) {
    const lines = [];
    for (const stmt of stmts ?? []) {
      lines.push(this.emitStmt(stmt, indent));
    }
    if (lines.length === 0) {
      lines.push(`${' '.repeat(indent)}pass`);
    }
    return lines.join('\n');
  }

  emitStmt(stmt, indent) {
    const pad = ' '.repeat(indent);
    switch (stmt.kind) {
      case 'LetStmt': {
        const initCode = this.emitExpr(stmt.init);
        const mangled = this.declareVar(stmt.name);
        return `${pad}${mangled} = ${initCode}`;
      }
      case 'AssignStmt': {
        const valCode = this.emitExpr(stmt.value);
        const target = stmt.target;
        if (target.kind === 'Identifier') {
          return `${pad}${this.resolveVar(target.name)} = ${valCode}`;
        }
        if (target.kind === 'MemberExpr') {
          return `${pad}_set_prop(${this.emitExpr(target.object)}, ${JSON.stringify(target.property)}, ${valCode})`;
        }
        if (target.kind === 'IndexExpr') {
          return `${pad}_set_index(${this.emitExpr(target.object)}, ${this.emitExpr(target.index)}, ${valCode})`;
        }
        throw new Error(`Unsupported AssignStmt target kind: ${target?.kind}`);
      }
      case 'IfStmt': {
        const testCode = this.emitExpr(stmt.test);
        this.pushScope();
        const consBody = this.emitStmtList(stmt.consequent, indent + 4);
        this.popScope();
        let out = `${pad}if _truthy(${testCode}):\n${consBody}`;
        if (stmt.alternate) {
          this.pushScope();
          const altList = Array.isArray(stmt.alternate) ? stmt.alternate : [stmt.alternate];
          const altBody = this.emitStmtList(altList, indent + 4);
          this.popScope();
          out += `\n${pad}else:\n${altBody}`;
        }
        return out;
      }
      case 'WhileStmt': {
        const testCode = this.emitExpr(stmt.test);
        this.pushScope();
        const bodyCode = this.emitStmtList(stmt.body, indent + 4);
        this.popScope();
        return `${pad}while _truthy(${testCode}):\n${bodyCode}`;
      }
      case 'ReturnStmt': {
        const argCode = stmt.argument ? this.emitExpr(stmt.argument) : 'None';
        return `${pad}return ${argCode}`;
      }
      case 'ExprStmt':
        return `${pad}${this.emitExpr(stmt.expression)}`;
      case 'BreakStmt':
        return `${pad}break`;
      case 'ContinueStmt':
        return `${pad}continue`;
      default:
        throw new Error(`Unsupported Stmt kind: ${stmt.kind}`);
    }
  }

  emitProgram() {
    const domainName = String(this.programIr.domain || 'Unknown');
    const stateDecls = this.programIr.stateDecls ?? [];
    const functions = this.programIr.functions ?? [];
    const exportedFns = functions.filter((f) => f.exported);
    const hasCustomReset = exportedFns.some((f) => f.name === 'reset');

    const lines = [];
    lines.push('class IslxApp:');
    lines.push('    def __init__(self) -> None:');
    lines.push('        self._next_effect_id = 0');
    lines.push('        self._buffered_effect_results: dict[tuple[int, int], Any] = {}');
    lines.push('        self._wasm_mem = bytearray(65536)');
    for (const st of stateDecls) {
      lines.push(`        self._st_${sanitizeIdent(st.name)}: Any = None`);
    }
    lines.push('        self._reset_state()');
    lines.push('');
    lines.push('    def _reset_state(self) -> None:');
    lines.push('        self._wasm_mem = bytearray(65536)');
    this.scopes = [];
    for (const st of stateDecls) {
      const initExpr = st.init ? this.emitExpr(st.init) : 'None';
      lines.push(`        self._st_${sanitizeIdent(st.name)} = ${initExpr}`);
    }
    lines.push('');
    lines.push('    def _wasm_load8_u(self, addr: Any) -> int:');
    lines.push('        a = _to_int(addr)');
    lines.push('        if a < 0 or a + 1 > 65536:');
    lines.push('            raise IndexError("wasm_load8_u out of bounds")');
    lines.push('        return self._wasm_mem[a]');
    lines.push('');
    lines.push('    def _wasm_store8(self, addr: Any, val: Any) -> int:');
    lines.push('        a = _to_int(addr)');
    lines.push('        if a < 0 or a + 1 > 65536:');
    lines.push('            raise IndexError("wasm_store8 out of bounds")');
    lines.push('        self._wasm_mem[a] = _to_int(val) & 0xFF');
    lines.push('        return 0');
    lines.push('');
    lines.push('    def _wasm_load64(self, addr: Any) -> int:');
    lines.push('        a = _to_int(addr)');
    lines.push('        if a < 0 or a + 8 > 65536:');
    lines.push('            raise IndexError("wasm_load64 out of bounds")');
    lines.push('        return int.from_bytes(self._wasm_mem[a : a + 8], "little", signed=True)');
    lines.push('');
    lines.push('    def _wasm_store64(self, addr: Any, val: Any) -> int:');
    lines.push('        a = _to_int(addr)');
    lines.push('        if a < 0 or a + 8 > 65536:');
    lines.push('            raise IndexError("wasm_store64 out of bounds")');
    lines.push('        self._wasm_mem[a : a + 8] = _to_i64(val).to_bytes(8, "little", signed=True)');
    lines.push('        return 0');
    lines.push('');
    lines.push('    def _write_frame(self, frame: dict[str, Any]) -> None:');
    lines.push('        sys.stdout.write(json.dumps(_to_json_safe(frame), separators=(",", ":")) + "\\n")');
    lines.push('        sys.stdout.flush()');
    lines.push('');
    lines.push('    def _read_frame(self) -> dict[str, Any] | None:');
    lines.push('        while True:');
    lines.push('            line = sys.stdin.readline()');
    lines.push('            if line == "":');
    lines.push('                return None');
    lines.push('            stripped = line.strip()');
    lines.push('            if not stripped:');
    lines.push('                continue');
    lines.push('            try:');
    lines.push('                parsed = json.loads(stripped)');
    lines.push('                if isinstance(parsed, dict):');
    lines.push('                    return parsed');
    lines.push('            except json.JSONDecodeError:');
    lines.push('                continue');
    lines.push('');
    lines.push('    def _perform(self, call_id: int, effect: str, args: Any) -> Any:');
    lines.push('        self._next_effect_id += 1');
    lines.push('        effect_id = self._next_effect_id');
    lines.push('        self._write_frame({');
    lines.push('            "type": "effect",');
    lines.push('            "callId": call_id,');
    lines.push('            "effectId": effect_id,');
    lines.push('            "effect": effect,');
    lines.push('            "args": args,');
    lines.push('        })');
    lines.push('        target = (call_id, effect_id)');
    lines.push('        while True:');
    lines.push('            if target in self._buffered_effect_results:');
    lines.push('                return self._buffered_effect_results.pop(target)');
    lines.push('            msg = self._read_frame()');
    lines.push('            if msg is None:');
    lines.push('                raise EOFError("stdin closed while awaiting effect_result")');
    lines.push('            msg_type = msg.get("type")');
    lines.push('            if msg_type == "call":');
    lines.push('                nested_id = _to_int(msg.get("callId"))');
    lines.push('                nested_method = msg.get("method") if isinstance(msg.get("method"), str) else ""');
    lines.push('                nested_params = msg.get("params") if msg.get("params") is not None else {}');
    lines.push('                try:');
    lines.push('                    nested_res = self._dispatch_call(nested_id, nested_method, nested_params)');
    lines.push('                    self._write_frame({"type": "result", "callId": nested_id, "result": nested_res})');
    lines.push('                except Exception as exc:');
    lines.push('                    self._write_frame({"type": "error", "callId": nested_id, "error": str(exc)})');
    lines.push('            elif msg_type == "effect_result":');
    lines.push('                key = (_to_int(msg.get("callId")), _to_int(msg.get("effectId")))');
    lines.push('                if key == target:');
    lines.push('                    return msg.get("result")');
    lines.push('                self._buffered_effect_results[key] = msg.get("result")');

    for (const fn of functions) {
      this.scopes = [];
      this.varCounter = 0;
      this.tempCounter = 0;
      this.pushScope();
      const paramDecls = ['self', '_call_id: int'];
      for (const p of fn.params ?? []) {
        const mangled = this.declareVar(p);
        paramDecls.push(`${mangled}: Any`);
      }
      const bodyCode = this.emitStmtList(fn.body, 8);
      this.popScope();

      lines.push('');
      lines.push(`    def _fn_${sanitizeIdent(fn.name)}(${paramDecls.join(', ')}) -> Any:`);
      lines.push(bodyCode);
      lines.push('        return None');
    }

    lines.push('');
    lines.push('    def _unpack_args(self, params: Any, param_names: list[str]) -> list[Any]:');
    lines.push('        n = len(param_names)');
    lines.push('        if n == 0:');
    lines.push('            return []');
    lines.push('        if n == 1:');
    lines.push('            p0 = param_names[0]');
    lines.push('            if p0 != "params" and isinstance(params, dict) and p0 in params:');
    lines.push('                return [params[p0]]');
    lines.push('            return [params]');
    lines.push('        if isinstance(params, list):');
    lines.push('            return [params[i] if i < len(params) else None for i in range(n)]');
    lines.push('        if isinstance(params, dict):');
    lines.push('            return [params.get(name, None) for name in param_names]');
    lines.push('        return [params if i == 0 else None for i in range(n)]');
    lines.push('');
    lines.push('    def _dispatch_call(self, call_id: int, method: str, params: Any) -> Any:');
    lines.push('        if method == "ping":');
    lines.push(`            return {"ok": True, "protocol": "islx-stdio/v1", "domain": ${JSON.stringify(domainName)}, "language": "python"}`);
    lines.push('        if method == "reset":');
    lines.push('            self._reset_state()');
    if (hasCustomReset) {
      const resetFn = exportedFns.find((f) => f.name === 'reset');
      const resetParams = resetFn?.params ?? [];
      if (resetParams.length === 0) {
        lines.push('            return self._fn_reset(call_id)');
      } else {
        lines.push(`            args = self._unpack_args(params, ${JSON.stringify(resetParams)})`);
        const callExprs = resetParams.map((_, i) => `args[${i}]`);
        lines.push(`            return self._fn_reset(call_id, ${callExprs.join(', ')})`);
      }
    } else {
      lines.push('            return {"ok": True}');
    }
    for (const fn of exportedFns) {
      if (fn.name === 'reset') continue;
      const fnParams = fn.params ?? [];
      lines.push(`        if method == ${JSON.stringify(fn.name)}:`);
      if (fnParams.length === 0) {
        lines.push(`            return self._fn_${sanitizeIdent(fn.name)}(call_id)`);
      } else {
        lines.push(`            args = self._unpack_args(params, ${JSON.stringify(fnParams)})`);
        const callExprs = fnParams.map((_, i) => `args[${i}]`);
        lines.push(`            return self._fn_${sanitizeIdent(fn.name)}(call_id, ${callExprs.join(', ')})`);
      }
    }
    lines.push('        return {"ok": False, "status": "rejected", "code": "unknown-method", "method": method}');
    lines.push('');
    lines.push('    def run(self) -> None:');
    lines.push('        while True:');
    lines.push('            msg = self._read_frame()');
    lines.push('            if msg is None:');
    lines.push('                break');
    lines.push('            if msg.get("type") == "call":');
    lines.push('                call_id = _to_int(msg.get("callId"))');
    lines.push('                method = msg.get("method") if isinstance(msg.get("method"), str) else ""');
    lines.push('                params = msg.get("params") if msg.get("params") is not None else {}');
    lines.push('                try:');
    lines.push('                    res = self._dispatch_call(call_id, method, params)');
    lines.push('                    self._write_frame({"type": "result", "callId": call_id, "result": res})');
    lines.push('                except Exception as exc:');
    lines.push('                    self._write_frame({"type": "error", "callId": call_id, "error": str(exc)})');
    lines.push('');
    lines.push('');
    lines.push('def main() -> None:');
    lines.push('    app = IslxApp()');
    lines.push('    app.run()');
    lines.push('');
    lines.push('');
    lines.push('if __name__ == "__main__":');
    lines.push('    main()');

    return `${PY_RUNTIME_PRELUDE}\n${lines.join('\n')}\n`;
  }
}

export function emitPythonSource(programIr, options = {}) {
  const resolved = resolveLinkedProgramIr(programIr, options);
  if (!resolved.ok) {
    throw new Error(resolved.errors.join('\n'));
  }
  const emitter = new PyEmitter(resolved.programIr);
  const pySource = emitter.emitProgram();
  return { ok: true, pySource };
}

export function compileIrToPython(
  programIr,
  { outDir, fileStem = 'islx_app_py', capabilityRegistry = null, capabilityIrMap = null, declaredEffects = null } = {}
) {
  if (!outDir) {
    throw new Error('compileIrToPython requires { outDir }');
  }
  const startMs = Date.now();
  const absOutDir = resolve(outDir);
  mkdirSync(absOutDir, { recursive: true });

  const pyPath = join(absOutDir, `${fileStem}.py`);
  const hashMarkerPath = join(absOutDir, `.${fileStem}.py.sha256`);

  let pySource;
  try {
    ({ pySource } = emitPythonSource(programIr, {
      capabilityRegistry,
      capabilityIrMap,
      declaredEffects,
    }));
  } catch (err) {
    return {
      ok: false,
      pyPath,
      compileMs: Date.now() - startMs,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  const sourceHash = createHash('sha256').update(pySource).digest('hex');
  if (
    existsSync(pyPath) &&
    existsSync(hashMarkerPath) &&
    readFileSync(hashMarkerPath, 'utf8').trim() === sourceHash
  ) {
    return {
      ok: true,
      pyPath,
      compileMs: Date.now() - startMs,
      errors: [],
    };
  }

  writeFileSync(pyPath, pySource, 'utf8');

  try {
    execFileSync(PYTHON_BIN, ['-m', 'py_compile', pyPath], {
      cwd: absOutDir,
      env: {
        ...process.env,
        PYTHONPYCACHEPREFIX: join(tmpdir(), 'islx_pycache'),
      },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    writeFileSync(hashMarkerPath, `${sourceHash}\n`, 'utf8');
    return {
      ok: true,
      pyPath,
      compileMs: Date.now() - startMs,
      errors: [],
    };
  } catch (err) {
    const stdout = err && typeof err === 'object' && 'stdout' in err ? String(err.stdout || '') : '';
    const stderr = err && typeof err === 'object' && 'stderr' in err ? String(err.stderr || '') : '';
    const detail = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n') || (err instanceof Error ? err.message : String(err));
    return {
      ok: false,
      pyPath,
      compileMs: Date.now() - startMs,
      errors: detail.split('\n').filter(Boolean),
    };
  }
}
