// Pure-JS LEB128 & WebAssembly Binary Section Encoding Utilities (zero external dependencies).

/**
 * Encodes an unsigned 32-bit integer as unsigned LEB128 bytes.
 */
export function encodeU32(value) {
  let v = typeof value === 'bigint' ? Number(value) : Number(value);
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) {
    throw new RangeError(`encodeU32: value ${value} out of u32 range [0, 4294967295]`);
  }
  const out = [];
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) {
      byte |= 0x80;
    }
    out.push(byte);
  } while (v !== 0);
  return out;
}

/**
 * Encodes a signed 32-bit integer as signed LEB128 bytes.
 */
export function encodeS32(value) {
  let v = typeof value === 'bigint' ? Number(value) : Number(value);
  if (!Number.isInteger(v) || v < -0x80000000 || v > 0x7fffffff) {
    throw new RangeError(`encodeS32: value ${value} out of i32 range`);
  }
  const out = [];
  let more = true;
  while (more) {
    let byte = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

/**
 * Encodes a signed 64-bit integer (BigInt or safe integer) as signed LEB128 bytes.
 * Wraps to exact 64-bit two's-complement signed range [-2^63, 2^63 - 1].
 */
export function encodeS64(value) {
  let v;
  if (typeof value === 'bigint') {
    v = BigInt.asIntN(64, value);
  } else if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new RangeError(`encodeS64: non-finite number ${value}`);
    }
    v = BigInt.asIntN(64, BigInt(Math.trunc(value)));
  } else if (typeof value === 'string') {
    v = BigInt.asIntN(64, BigInt(value.trim()));
  } else {
    throw new TypeError(`encodeS64: unsupported value type ${typeof value}`);
  }

  const out = [];
  let more = true;
  while (more) {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if ((v === 0n && (byte & 0x40) === 0) || (v === -1n && (byte & 0x40) !== 0)) {
      more = false;
    } else {
      byte |= 0x80;
    }
    out.push(byte);
  }
  return out;
}

/**
 * Encodes a UTF-8 string as a Wasm `name` (byte length u32 + UTF-8 bytes).
 */
export function encodeString(str) {
  const bytes = new TextEncoder().encode(String(str));
  return [...encodeU32(bytes.length), ...bytes];
}

/**
 * Encodes a Wasm vector: count (u32 LEB128) followed by each item's byte sequence.
 */
export function encodeVec(itemByteArrays) {
  const out = encodeU32(itemByteArrays.length);
  for (const item of itemByteArrays) {
    for (let i = 0; i < item.length; i += 1) {
      out.push(item[i]);
    }
  }
  return out;
}

/**
 * Encodes a Wasm section: section id byte + payload byte length (u32 LEB128) + payload bytes.
 */
export function encodeSection(sectionId, payloadBytes) {
  return [sectionId & 0xff, ...encodeU32(payloadBytes.length), ...payloadBytes];
}
