// ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the reduced-round and
// XChaCha20 variants), TS port. The *InPlace functions feed Poly1305
// incrementally, so nothing is assembled in memory.
//
// All variants share one construction; the variant only changes how the
// keystream is produced, so Poly1305 is unaffected. "chacha20" is the standard
// (RFC 8439) and "xchacha20" is the IETF-draft extended-nonce construction, both
// verified against published vectors; "chacha8"/"chacha12" are nonstandard with
// no official vectors.

import * as chacha from "./chacha";
import { Poly1305 } from "./poly1305";
import { equalBytes } from "./bytes";

export const TAG_LEN = 16;

/** Which member of the ChaCha-Poly1305 family to use. */
export type Variant = "chacha8" | "chacha12" | "chacha20" | "xchacha20";

/** The nonce length a variant expects, in bytes (12, or 24 for xchacha20). */
export function nonceLen(variant: Variant): number {
  return variant === "xchacha20" ? 24 : 12;
}

function roundsOf(variant: Variant): chacha.Rounds {
  switch (variant) {
    case "chacha8": return 8;
    case "chacha12": return 12;
    default: return 20; // chacha20 and the inner cipher of xchacha20
  }
}

/** Authentication failed: wrong key, nonce, or AAD, or the data was tampered. */
export class AuthError extends Error {
  constructor() {
    super("chacha20poly1305: authentication failed");
    this.name = "AuthError";
  }
}

/** The nonce length does not match the variant. */
export class NonceLengthError extends Error {
  constructor(expected: number, got: number) {
    super(`chacha20poly1305: nonce must be ${expected} bytes, got ${got}`);
    this.name = "NonceLengthError";
  }
}

interface Resolved {
  key: Uint8Array;
  nonce: Uint8Array;
  rounds: chacha.Rounds;
}

// Map a variant and caller nonce to the inner (key, 12-byte nonce, rounds). For
// xchacha20 this runs the HChaCha20 subkey derivation.
function resolve(variant: Variant, key: Uint8Array, nonce: Uint8Array): Resolved {
  const want = nonceLen(variant);
  if (nonce.length !== want) throw new NonceLengthError(want, nonce.length);
  if (variant === "xchacha20") {
    const subkey = chacha.hchacha20(key, nonce.subarray(0, 16));
    const inner = new Uint8Array(12);
    inner.set(nonce.subarray(16, 24), 4);
    return { key: subkey, nonce: inner, rounds: 20 };
  }
  return { key, nonce, rounds: roundsOf(variant) };
}

function polyKey(key: Uint8Array, nonce: Uint8Array, rounds: chacha.Rounds): Uint8Array {
  return chacha.block(key, 0, nonce, rounds).subarray(0, 32);
}

function computeTag(otk: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const ZEROS = new Uint8Array(16);
  const p = new Poly1305(otk);
  p.update(aad);
  p.update(ZEROS.subarray(0, (16 - (aad.length % 16)) % 16));
  p.update(ciphertext);
  p.update(ZEROS.subarray(0, (16 - (ciphertext.length % 16)) % 16));
  const lens = new Uint8Array(16);
  new DataView(lens.buffer).setBigUint64(0, BigInt(aad.length), true);
  new DataView(lens.buffer).setBigUint64(8, BigInt(ciphertext.length), true);
  p.update(lens);
  return p.finalize();
}

/** Encrypt and authenticate in place; returns the 16-byte tag. */
export function sealInPlace(
  variant: Variant,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  buf: Uint8Array,
): Uint8Array {
  const r = resolve(variant, key, nonce);
  const otk = polyKey(r.key, r.nonce, r.rounds);
  chacha.apply(r.key, 1, r.nonce, r.rounds, buf);
  return computeTag(otk, aad, buf);
}

/** Verify and decrypt in place; throws AuthError on authentication failure. */
export function openInPlace(
  variant: Variant,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  buf: Uint8Array,
  tag: Uint8Array,
): void {
  const r = resolve(variant, key, nonce);
  const otk = polyKey(r.key, r.nonce, r.rounds);
  const expected = computeTag(otk, aad, buf);
  if (!equalBytes(expected, tag)) throw new AuthError();
  chacha.apply(r.key, 1, r.nonce, r.rounds, buf);
}

/** Encrypt and authenticate, returning [ciphertext, tag]. */
export function seal(
  variant: Variant,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): [Uint8Array, Uint8Array] {
  const buf = plaintext.slice();
  const tag = sealInPlace(variant, key, nonce, aad, buf);
  return [buf, tag];
}

/** Verify and decrypt, returning the plaintext (throws on failure). */
export function open(
  variant: Variant,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
): Uint8Array {
  const buf = ciphertext.slice();
  openInPlace(variant, key, nonce, aad, buf, tag);
  return buf;
}
