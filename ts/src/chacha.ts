// ChaCha stream cipher (RFC 8439), TS port. Uses native 32-bit arithmetic via
// Uint32Array (which truncates on store).
//
// The round count is selectable: 20 is the standard ChaCha20 (verified against
// the RFC vectors); 12 and 8 are reduced-round speed variants with smaller
// security margins and no official vectors. hchacha20 derives a subkey for the
// XChaCha20 extended-nonce construction.

const CONSTANTS = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

/** ChaCha round count: 8 and 12 are reduced-round variants, 20 is standard. */
export type Rounds = 8 | 12 | 20;

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) | 0;
  s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) | 0;
  s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotl32(s[b] ^ s[c], 7);
}

/** Apply rounds/2 column+diagonal double-rounds to the working state. */
function permute(w: Uint32Array, rounds: Rounds): void {
  for (let i = 0; i < rounds / 2; i++) {
    quarterRound(w, 0, 4, 8, 12);
    quarterRound(w, 1, 5, 9, 13);
    quarterRound(w, 2, 6, 10, 14);
    quarterRound(w, 3, 7, 11, 15);
    quarterRound(w, 0, 5, 10, 15);
    quarterRound(w, 1, 6, 11, 12);
    quarterRound(w, 2, 7, 8, 13);
    quarterRound(w, 3, 4, 9, 14);
  }
}

/** One 64-byte keystream block for the key, 32-bit counter, 96-bit nonce, and rounds. */
export function block(key: Uint8Array, counter: number, nonce: Uint8Array, rounds: Rounds): Uint8Array {
  const state = new Uint32Array(16);
  state.set(CONSTANTS, 0);
  const kv = new DataView(key.buffer, key.byteOffset, key.byteLength);
  for (let i = 0; i < 8; i++) state[4 + i] = kv.getUint32(i * 4, true);
  state[12] = counter >>> 0;
  const nv = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  for (let i = 0; i < 3; i++) state[13 + i] = nv.getUint32(i * 4, true);

  const w = state.slice();
  permute(w, rounds);

  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) ov.setUint32(i * 4, (w[i] + state[i]) >>> 0, true);
  return out;
}

/** XOR ChaCha keystream into data in place, starting at counter. */
export function apply(
  key: Uint8Array,
  counter: number,
  nonce: Uint8Array,
  rounds: Rounds,
  data: Uint8Array,
): void {
  let blk = 0;
  for (let off = 0; off < data.length; off += 64) {
    const ks = block(key, (counter + blk) >>> 0, nonce, rounds);
    const n = Math.min(64, data.length - off);
    for (let j = 0; j < n; j++) data[off + j] ^= ks[j];
    blk++;
  }
}

/**
 * HChaCha20: derive a 256-bit subkey from the key and a 16-byte nonce, for the
 * XChaCha20 extended-nonce construction. Runs the 20-round ChaCha permutation on
 * constants||key||nonce and returns the eight words that do not contain the key
 * (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds.
 */
export function hchacha20(key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const state = new Uint32Array(16);
  state.set(CONSTANTS, 0);
  const kv = new DataView(key.buffer, key.byteOffset, key.byteLength);
  for (let i = 0; i < 8; i++) state[4 + i] = kv.getUint32(i * 4, true);
  const nv = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  for (let i = 0; i < 4; i++) state[12 + i] = nv.getUint32(i * 4, true);

  const w = state.slice();
  permute(w, 20);

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  const idx = [0, 1, 2, 3, 12, 13, 14, 15];
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, w[idx[i]] >>> 0, true);
  return out;
}
