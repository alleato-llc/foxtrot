// Decrypt ("pull") side of libsodium's crypto_secretstream_xchacha20poly1305.
//
// This is interop, not a foxtrot format: it lets `foxtrot decrypt` read files
// produced by libsodium's secretstream. It adds NO new cryptography. It reuses
// foxtrot's existing primitives (hchacha20, the ChaCha20 keystream via
// chacha.block/chacha.apply, and the incremental Poly1305); only the
// libsodium-specific per-message framing and the rolling nonce/rekey state
// machine live here.
//
// secretstream is a streaming API, not a fixed file container: it defines a
// 24-byte header and a sequence of messages, but not how a file lays them out.
// The common convention (and what the CLI assumes) is fixed-size messages, so
// the caller drives SecretStreamPull.pull one stored message at a time and is
// told the chunk size out of band.
//
// Decrypt only: foxtrot does not produce secretstream files.

import * as chacha from "./chacha";
import { Poly1305 } from "./poly1305";

/** secretstream header length (a 24-byte init nonce). */
export const HEADER_LEN = 24;
/** Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag. */
export const A_LEN = 17;

/** Normal message tag. */
export const TAG_MESSAGE = 0x00;
/** "Push" tag: marks a logical boundary; no special handling on decrypt. */
export const TAG_PUSH = 0x01;
/** Rekey tag: the key is ratcheted after this message. */
export const TAG_REKEY = 0x02;
/** Final tag: the last message of the stream. */
export const TAG_FINAL = 0x03;

/** The stored bytes are not a valid secretstream (bad header or short message). */
export class MalformedStreamError extends Error {
  constructor(message = "secretstream: malformed stream") {
    super(message);
    this.name = "MalformedStreamError";
  }
}

/** Authentication failed: wrong key, wrong chunk size, or tampered data. */
export class AuthError extends Error {
  constructor() {
    super("secretstream: authentication failed");
    this.name = "AuthError";
  }
}

/** Constant-time equality (length-checked). */
function ctEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * The pull (decrypt) half of a secretstream. Holds the rolling subkey and
 * nonce. The subkey lives in memory until the object is discarded; there is no
 * deterministic destructor in JS, so this is best-effort hygiene.
 */
export class SecretStreamPull {
  private subkey: Uint8Array;
  // 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce.
  private nonce: Uint8Array;

  /**
   * Initialize from the 32-byte key and the 24-byte stream header. The subkey
   * is HChaCha20(key, header[0..16]), the counter starts at 1, and the inonce is
   * header[16..24]. Throws MalformedStreamError if the header length is wrong.
   */
  constructor(key: Uint8Array, header: Uint8Array) {
    if (header.length !== HEADER_LEN) {
      throw new MalformedStreamError("secretstream: header must be 24 bytes");
    }
    this.subkey = chacha.hchacha20(key, header.subarray(0, 16));
    this.nonce = new Uint8Array(12);
    this.nonce[0] = 1; // counter = 1, little-endian
    this.nonce.set(header.subarray(16, 24), 4);
  }

  /**
   * Verify and decrypt one stored message (encTag || ciphertext || mac) with
   * the given associated data, returning { plaintext, tag }. The tag is verified
   * before any plaintext is produced. Advances the rolling state, rekeying after
   * a TAG_REKEY message (or a tag carrying the REKEY bit, e.g. FINAL) or a
   * counter wrap, exactly as libsodium does.
   */
  pull(message: Uint8Array, ad: Uint8Array): { plaintext: Uint8Array; tag: number } {
    if (message.length < A_LEN) {
      throw new MalformedStreamError("secretstream: message shorter than overhead");
    }
    const mlen = message.length - A_LEN;
    const encTag = message[0];
    const ciphertext = message.subarray(1, 1 + mlen);
    const mac = message.subarray(1 + mlen);

    // One-time Poly1305 key: first 32 bytes of keystream block 0.
    const otk = chacha.block(this.subkey, 0, this.nonce, 20).subarray(0, 32);
    const poly = new Poly1305(otk);

    const zeros = new Uint8Array(16);

    // aad || pad16: AD is padded UP to a 16-byte boundary (standard).
    poly.update(ad);
    poly.update(zeros.subarray(0, (16 - (ad.length % 16)) % 16));

    // The 64-byte tag block: decrypt the tag byte (keystream block at counter 1),
    // then authenticate the block with the ciphertext tag byte restored, matching
    // the push side.
    const block = new Uint8Array(64);
    block[0] = encTag;
    chacha.apply(this.subkey, 1, this.nonce, 20, block);
    const tag = block[0];
    block[0] = encTag;
    poly.update(block);

    // ciphertext, then libsodium's secretstream padding. Note the asymmetry,
    // verified against libsodium: the AD above is padded UP to a 16-byte
    // boundary, but here the ciphertext pad is `mlen mod 16` (the remainder),
    // NOT `(16 - mlen mod 16)`. The two coincide only when mlen % 16 is 0 or 8.
    poly.update(ciphertext);
    poly.update(zeros.subarray(0, mlen % 16));

    // len(aad) || len(64 + mlen), each 8-byte little-endian. The length field is
    // 64 + mlen (the tag block plus the message).
    const lens = new Uint8Array(16);
    const lv = new DataView(lens.buffer);
    lv.setBigUint64(0, BigInt(ad.length), true);
    lv.setBigUint64(8, BigInt(64 + mlen), true);
    poly.update(lens);

    const expected = poly.finalize();
    if (!ctEq(expected, mac)) throw new AuthError();

    // Verified: decrypt the body (keystream from counter 2).
    const plaintext = ciphertext.slice();
    chacha.apply(this.subkey, 2, this.nonce, 20, plaintext);

    // Roll the state: inonce ^= mac[0..8]; counter += 1 (little-endian).
    for (let i = 0; i < 8; i++) this.nonce[4 + i] ^= expected[i];
    const nv = new DataView(this.nonce.buffer, this.nonce.byteOffset, this.nonce.byteLength);
    const counter = (nv.getUint32(0, true) + 1) >>> 0;
    nv.setUint32(0, counter, true);

    // Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if
    // the counter wrapped to zero.
    if ((tag & TAG_REKEY) !== 0 || counter === 0) this.rekey();

    return { plaintext, tag };
  }

  /**
   * Ratchet the key: derive a new subkey and inonce from a keystream block over
   * subkey || inonce, then reset the counter to 1.
   */
  private rekey(): void {
    const buf = new Uint8Array(40);
    buf.set(this.subkey, 0);
    buf.set(this.nonce.subarray(4, 12), 32);
    chacha.apply(this.subkey, 0, this.nonce, 20, buf);
    this.subkey.set(buf.subarray(0, 32));
    this.nonce.set(buf.subarray(32, 40), 4);
    const nv = new DataView(this.nonce.buffer, this.nonce.byteOffset, this.nonce.byteLength);
    nv.setUint32(0, 1, true);
    buf.fill(0);
  }
}
