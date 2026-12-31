// Pure Web-Standard cryptographic & encoding primitives for BNBGuard-MCP v1.0.0
// Zero Node built-in imports and zero Node binary-buffer globals (Cloudflare Pages Workers pure).

const U64_MASK = (1n << 64n) - 1n;

export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_HALF_N = SECP256K1_N >> 1n;

export const BNB_CHAIN_IDS = Object.freeze({
  56: "BSC Mainnet",
  97: "BSC Testnet",
  204: "opBNB Mainnet",
  5611: "opBNB Testnet",
  1017: "BNB Greenfield Mainnet",
  5600: "BNB Greenfield Testnet"
});

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];

const KECCAK_ROT = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14
];

function rotl64(x, n) {
  const shift = BigInt(n);
  if (shift === 0n) return x & U64_MASK;
  return ((x << shift) | (x >> (64n - shift))) & U64_MASK;
}

function keccakF1600(state) {
  const C = new Array(5);
  const D = new Array(5);
  const B = new Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i++) {
      state[i] ^= D[i % 5];
    }
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const idx = x + 5 * y;
        const nx = y;
        const ny = (2 * x + 3 * y) % 5;
        B[nx + 5 * ny] = rotl64(state[idx], KECCAK_ROT[idx]);
      }
    }
    for (let y = 0; y < 5; y++) {
      const row = 5 * y;
      for (let x = 0; x < 5; x++) {
        state[row + x] = (B[row + x] ^ ((~B[row + ((x + 1) % 5)] & U64_MASK) & B[row + ((x + 2) % 5)])) & U64_MASK;
      }
    }
    state[0] = (state[0] ^ KECCAK_RC[round]) & U64_MASK;
  }
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(String(str));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex).startsWith("0x") || String(hex).startsWith("0X")
    ? String(hex).slice(2)
    : String(hex);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("INVALID_HEX_INPUT");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function keccak256Bytes(input) {
  const data = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const rate = 136; // 1088 bits for Keccak-256
  const state = new Array(25).fill(0n);

  const rem = data.length % rate;
  const padLen = rate - rem;
  const padded = new Uint8Array(data.length + padLen);
  padded.set(data, 0);
  padded[data.length] ^= 0x01; // Original Keccak domain separator (Ethereum/BSC standard)
  padded[padded.length - 1] ^= 0x80;

  for (let off = 0; off < padded.length; off += rate) {
    for (let lane = 0; lane < rate / 8; lane++) {
      let w = 0n;
      const base = off + lane * 8;
      for (let b = 0; b < 8; b++) {
        w |= BigInt(padded[base + b]) << BigInt(b * 8);
      }
      state[lane] ^= w;
    }
    keccakF1600(state);
  }

  const digest = new Uint8Array(32);
  for (let lane = 0; lane < 4; lane++) {
    let w = state[lane];
    for (let b = 0; b < 8; b++) {
      digest[lane * 8 + b] = Number((w >> BigInt(b * 8)) & 0xffn);
    }
  }
  return digest;
}

export function keccak256Hex(input) {
  return "0x" + bytesToHex(keccak256Bytes(input));
}

// Pure FIPS 180-4 SHA-256 for Greenfield PieceHash & Merkle roots
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input) {
  const data = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const bitLenHi = Math.floor((data.length * 8) / 0x100000000);
  const bitLenLo = (data.length * 8) >>> 0;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data, 0);
  padded[data.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function computeDomainSeparatedMerkleRoot(leafItems) {
  if (!Array.isArray(leafItems) || leafItems.length === 0) {
    return sha256Hex(new Uint8Array([0x00]));
  }
  let level = leafItems.map((item) => {
    const payload = item instanceof Uint8Array ? item : utf8ToBytes(String(item));
    return sha256Bytes(concatBytes(new Uint8Array([0x00]), payload));
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right)));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

// Canonical Ethereum / BSC RLP encoder (Yellow Paper Appendix B)
function encodeBigIntMinimalBytes(val) {
  const n = BigInt(val);
  if (n < 0n) throw new Error("RLP_NEGATIVE_INTEGER");
  if (n === 0n) return new Uint8Array(0);
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  return hexToBytes(hex);
}

function encodeLength(len, offset) {
  if (len < 56) {
    return new Uint8Array([offset + len]);
  }
  const lenBytes = encodeBigIntMinimalBytes(len);
  return concatBytes(new Uint8Array([offset + 55 + lenBytes.length]), lenBytes);
}

export function rlpEncode(item) {
  if (Array.isArray(item)) {
    const encodedItems = item.map((x) => rlpEncode(x));
    const body = concatBytes(...encodedItems);
    return concatBytes(encodeLength(body.length, 0xc0), body);
  }
  let bytes;
  if (item instanceof Uint8Array) {
    bytes = item;
  } else if (typeof item === "bigint" || typeof item === "number") {
    bytes = encodeBigIntMinimalBytes(item);
  } else if (typeof item === "string" && (item.startsWith("0x") || item.startsWith("0X"))) {
    bytes = hexToBytes(item);
  } else {
    bytes = utf8ToBytes(String(item));
  }
  if (bytes.length === 1 && bytes[0] < 0x80) {
    return bytes;
  }
  return concatBytes(encodeLength(bytes.length, 0x80), bytes);
}

// EIP-55 mixed-case checksum address encoder & validator
export function toChecksumAddress(address) {
  if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error("INVALID_EVM_ADDRESS");
  }
  const lower = address.slice(2).toLowerCase();
  const hashHex = bytesToHex(keccak256Bytes(lower));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const nibble = parseInt(hashHex[i], 16);
    out += nibble >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

export function verifyEip55Address(address) {
  if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    return { validFormat: false, checksummed: false, expected: null, isZero: false };
  }
  const expected = toChecksumAddress(address);
  const body = address.slice(2);
  const isAllLower = body === body.toLowerCase();
  const isAllUpper = body === body.toUpperCase();
  const isZero = /^0{40}$/.test(body);
  return {
    validFormat: true,
    checksummed: address === expected,
    mixedCaseInvalid: !isAllLower && !isAllUpper && address !== expected,
    expected,
    isZero
  };
}

export function abiSelector(signature) {
  return "0x" + bytesToHex(keccak256Bytes(String(signature).trim())).slice(0, 8);
}

export function encodeUint256Word(val) {
  const n = BigInt(val);
  if (n < 0n || n >= (1n << 256n)) throw new Error("UINT256_OUT_OF_RANGE");
  return hexToBytes(n.toString(16).padStart(64, "0"));
}

export function encodeAddressWord(address) {
  if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error("INVALID_EVM_ADDRESS");
  }
  return hexToBytes(address.slice(2).toLowerCase().padStart(64, "0"));
}

export function computeEip712DomainSeparator(domain) {
  const typeParts = [];
  const encodedWords = [];
  if (domain.name !== undefined) {
    typeParts.push("string name");
    encodedWords.push(keccak256Bytes(String(domain.name)));
  }
  if (domain.version !== undefined) {
    typeParts.push("string version");
    encodedWords.push(keccak256Bytes(String(domain.version)));
  }
  if (domain.chainId !== undefined) {
    typeParts.push("uint256 chainId");
    encodedWords.push(encodeUint256Word(domain.chainId));
  }
  if (domain.verifyingContract !== undefined) {
    typeParts.push("address verifyingContract");
    encodedWords.push(encodeAddressWord(domain.verifyingContract));
  }
  if (domain.salt !== undefined) {
    typeParts.push("bytes32 salt");
    const sb = hexToBytes(domain.salt);
    if (sb.length !== 32) throw new Error("INVALID_BYTES32_SALT");
    encodedWords.push(sb);
  }
  const domainType = `EIP712Domain(${typeParts.join(",")})`;
  const typeHash = keccak256Bytes(domainType);
  const sep = keccak256Bytes(concatBytes(typeHash, ...encodedWords));
  return {
    domainType,
    typeHash: "0x" + bytesToHex(typeHash),
    domainSeparator: "0x" + bytesToHex(sep)
  };
}

export function computeEip712Digest(domainSeparatorHex, structHashHex) {
  const sep = hexToBytes(domainSeparatorHex);
  const st = hexToBytes(structHashHex);
  if (sep.length !== 32 || st.length !== 32) {
    throw new Error("EIP712_HASH_MUST_BE_32_BYTES");
  }
  const preimage = concatBytes(new Uint8Array([0x19, 0x01]), sep, st);
  return "0x" + bytesToHex(keccak256Bytes(preimage));
}

export function computeEip7702AuthHash(chainId, delegateeAddress, nonce) {
  const addrBytes = hexToBytes(delegateeAddress);
  if (addrBytes.length !== 20) throw new Error("EIP7702_DELEGATEE_MUST_BE_20_BYTES");
  const rlpPayload = rlpEncode([BigInt(chainId), addrBytes, BigInt(nonce)]);
  const preimage = concatBytes(new Uint8Array([0x05]), rlpPayload);
  return {
    magic: "0x05",
    rlpHex: "0x" + bytesToHex(rlpPayload),
    preimageHex: "0x" + bytesToHex(preimage),
    authHash: "0x" + bytesToHex(keccak256Bytes(preimage))
  };
}

export function isLowS(sHex) {
  if (typeof sHex !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(sHex)) {
    return { valid: false, lowS: false, value: null };
  }
  const v = BigInt(sHex);
  const valid = v > 0n && v < SECP256K1_N;
  return { valid, lowS: valid && v <= SECP256K1_HALF_N, value: "0x" + v.toString(16).padStart(64, "0") };
}
