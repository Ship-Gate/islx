// Pure-JS synchronous FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, UTF-8, Hex, Base64,
// and zero-Node-API shims for browser and sandboxed VM execution.

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const HEX_DIGITS = '0123456789abcdef';
const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i += 1) {
  B64_DECODE[B64_CHARS.charCodeAt(i)] = i;
}

const textEncoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
const textDecoder = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8', { fatal: false }) : null;

export function utf8ToBytes(str) {
  const s = String(str ?? '');
  if (textEncoder) {
    return textEncoder.encode(s);
  }
  const out = [];
  for (let i = 0; i < s.length; i += 1) {
    let code = s.charCodeAt(i);
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = 0x10000 + (((code - 0xd800) << 10) | (next - 0xdc00));
        out.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f),
        );
        i += 1;
      } else {
        out.push(0xef, 0xbf, 0xbd);
      }
    } else if (code >= 0xd800 && code <= 0xdfff) {
      out.push(0xef, 0xbf, 0xbd);
    } else {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return new Uint8Array(out);
}

export function bytesToUtf8(bytes) {
  const arr = toUint8Array(bytes);
  if (textDecoder) {
    return textDecoder.decode(arr);
  }
  let out = '';
  let i = 0;
  while (i < arr.length) {
    const b0 = arr[i];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
    } else if ((b0 & 0xe0) === 0xc0 && i + 1 < arr.length) {
      const cp = ((b0 & 0x1f) << 6) | (arr[i + 1] & 0x3f);
      out += String.fromCharCode(cp);
      i += 2;
    } else if ((b0 & 0xf0) === 0xe0 && i + 2 < arr.length) {
      const cp = ((b0 & 0x0f) << 12) | ((arr[i + 1] & 0x3f) << 6) | (arr[i + 2] & 0x3f);
      out += String.fromCharCode(cp);
      i += 3;
    } else if ((b0 & 0xf8) === 0xf0 && i + 3 < arr.length) {
      let cp =
        ((b0 & 0x07) << 18) |
        ((arr[i + 1] & 0x3f) << 12) |
        ((arr[i + 2] & 0x3f) << 6) |
        (arr[i + 3] & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      i += 4;
    } else {
      out += '\ufffd';
      i += 1;
    }
  }
  return out;
}

export function bytesToHex(bytes) {
  const arr = toUint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i += 1) {
    const b = arr[i];
    out += HEX_DIGITS[b >>> 4] + HEX_DIGITS[b & 0x0f];
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex ?? '').trim();
  const len = Math.floor(clean.length / 2);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) & 0xff;
  }
  return out;
}

export function bytesToBase64(bytes) {
  const arr = toUint8Array(bytes);
  const len = arr.length;
  let out = '';
  for (let i = 0; i < len; i += 3) {
    const b0 = arr[i];
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? arr[i + 1] : 0;
    const b2 = has2 ? arr[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += B64_CHARS[(n >>> 18) & 63];
    out += B64_CHARS[(n >>> 12) & 63];
    out += has1 ? B64_CHARS[(n >>> 6) & 63] : '=';
    out += has2 ? B64_CHARS[n & 63] : '=';
  }
  return out;
}

export function base64ToBytes(b64) {
  const clean = String(b64 ?? '').replace(/[\r\n\s]/g, '');
  if (clean.length === 0) return new Uint8Array(0);
  const pad = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0;
  const outLen = Math.floor((clean.length * 3) / 4) - pad;
  const out = new Uint8Array(Math.max(0, outLen));
  let oi = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = clean.charCodeAt(i + 2);
    const c3 = clean.charCodeAt(i + 3);
    const v0 = c0 < 128 ? B64_DECODE[c0] : -1;
    const v1 = c1 < 128 ? B64_DECODE[c1] : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? B64_DECODE[c2] : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? B64_DECODE[c3] : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error('Invalid base64 character');
    }
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (oi < outLen) out[oi++] = (n >>> 16) & 0xff;
    if (oi < outLen) out[oi++] = (n >>> 8) & 0xff;
    if (oi < outLen) out[oi++] = n & 0xff;
  }
  return out;
}

export function toUint8Array(input, encoding = 'utf8') {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (Array.isArray(input)) {
    return Uint8Array.from(input);
  }
  const str = String(input ?? '');
  const enc = String(encoding || 'utf8').toLowerCase();
  if (enc === 'base64') return base64ToBytes(str);
  if (enc === 'hex') return hexToBytes(str);
  return utf8ToBytes(str);
}

/**
 * Synchronous FIPS 180-4 SHA-256 returning a 32-byte Uint8Array.
 */
export function sha256Bytes(input) {
  const msg = toUint8Array(input);
  const msgLen = msg.length;
  const bitLenHi = Math.floor((msgLen * 8) / 0x100000000);
  const bitLenLo = (msgLen * 8) >>> 0;

  // Pad to 64-byte (512-bit) block boundary with 0x80, zeros, and 64-bit big-endian length
  const paddedLen = ((msgLen + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = SHA256_IV[0];
  let h1 = SHA256_IV[1];
  let h2 = SHA256_IV[2];
  let h3 = SHA256_IV[3];
  let h4 = SHA256_IV[4];
  let h5 = SHA256_IV[5];
  let h6 = SHA256_IV[6];
  let h7 = SHA256_IV[7];

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ ((~e) & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const digest = new Uint8Array(32);
  const outView = new DataView(digest.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return digest;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hmacSha256Bytes(key, message) {
  let keyBytes = toUint8Array(key);
  if (keyBytes.length > 64) {
    keyBytes = sha256Bytes(keyBytes);
  }
  const blockKey = new Uint8Array(64);
  blockKey.set(keyBytes, 0);

  const oKeyPad = new Uint8Array(64);
  const iKeyPad = new Uint8Array(64);
  for (let i = 0; i < 64; i += 1) {
    oKeyPad[i] = blockKey[i] ^ 0x5c;
    iKeyPad[i] = blockKey[i] ^ 0x36;
  }

  const msgBytes = toUint8Array(message);
  const inner = new Uint8Array(64 + msgBytes.length);
  inner.set(iKeyPad, 0);
  inner.set(msgBytes, 64);
  const innerHash = sha256Bytes(inner);

  const outer = new Uint8Array(64 + 32);
  outer.set(oKeyPad, 0);
  outer.set(innerHash, 64);
  return sha256Bytes(outer);
}

export function hmacSha256Hex(key, message) {
  return bytesToHex(hmacSha256Bytes(key, message));
}

export function timingSafeEqual(a, b) {
  const ua = toUint8Array(a);
  const ub = toUint8Array(b);
  if (ua.length !== ub.length) {
    throw new RangeError('Input buffers must have the same byte length');
  }
  let diff = 0;
  for (let i = 0; i < ua.length; i += 1) {
    diff |= ua[i] ^ ub[i];
  }
  return diff === 0;
}

function concatUint8(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export function createHash(algorithm) {
  const alg = String(algorithm || '').toLowerCase();
  if (alg !== 'sha256' && alg !== 'sha-256') {
    throw new Error(`Unsupported browser hash algorithm: ${algorithm}`);
  }
  const chunks = [];
  return {
    update(data, encoding = 'utf8') {
      chunks.push(toUint8Array(data, encoding));
      return this;
    },
    digest(encoding = undefined) {
      const out = sha256Bytes(concatUint8(chunks));
      if (!encoding) return new BufferShim(out);
      const enc = String(encoding).toLowerCase();
      if (enc === 'hex') return bytesToHex(out);
      if (enc === 'base64') return bytesToBase64(out);
      return new BufferShim(out);
    },
  };
}

export function createHmac(algorithm, key) {
  const alg = String(algorithm || '').toLowerCase();
  if (alg !== 'sha256' && alg !== 'sha-256') {
    throw new Error(`Unsupported browser HMAC algorithm: ${algorithm}`);
  }
  const chunks = [];
  const keyBytes = toUint8Array(key);
  return {
    update(data, encoding = 'utf8') {
      chunks.push(toUint8Array(data, encoding));
      return this;
    },
    digest(encoding = undefined) {
      const out = hmacSha256Bytes(keyBytes, concatUint8(chunks));
      if (!encoding) return new BufferShim(out);
      const enc = String(encoding).toLowerCase();
      if (enc === 'hex') return bytesToHex(out);
      if (enc === 'base64') return bytesToBase64(out);
      return new BufferShim(out);
    },
  };
}

export class BufferShim extends Uint8Array {
  static from(value, encoding = 'utf8') {
    return new BufferShim(toUint8Array(value, encoding));
  }

  static alloc(size, fill = 0) {
    const buf = new BufferShim(Math.max(0, size | 0));
    if (fill !== 0) buf.fill(fill & 0xff);
    return buf;
  }

  static isBuffer(obj) {
    return obj instanceof Uint8Array;
  }

  static concat(list) {
    return new BufferShim(concatUint8(list.map((item) => toUint8Array(item))));
  }

  toString(encoding = 'utf8') {
    const enc = String(encoding || 'utf8').toLowerCase();
    if (enc === 'base64') return bytesToBase64(this);
    if (enc === 'hex') return bytesToHex(this);
    return bytesToUtf8(this);
  }
}
