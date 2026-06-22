// FXS1 chunked streaming AEAD, TS port.
//
// FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
// built on foxtrot's existing one-shot ChaCha-Poly1305 primitive. It lets
// arbitrarily large inputs be encrypted and decrypted in constant memory, on
// pipes, with each chunk authenticated before its plaintext is released.
//
// A file is `header || segment_0 || segment_1 || ... || segment_last`. The 9-byte
// header is `"FXS1" || variant (1 byte) || chunkSize (u32 BE)`. From the key and
// nonce a per-file subkey is derived with hchacha20, so per-chunk nonces are a
// pure counter with no reuse risk. Each segment is one ordinary seal() message
// over that subkey:
//
// - The per-chunk round count is the variant's, except xchacha20 maps to 20-round
//   chacha20 (its "X" is already spent on the subkey step).
// - The 12-byte per-chunk nonce is `counter (11 bytes BE) || lastFlag (1 byte)`,
//   where lastFlag is 0x01 on the final segment and 0x00 otherwise.
// - Segment 0 authenticates `header || userAad` as its AAD; later segments use
//   empty AAD.
// - On disk a segment is `chunkCiphertext || 16-byte tag`.
//
// The one-shot seal()/open() remain the per-chunk primitive (still pinned to the
// published RFC vectors); this layer only frames them. Truncation, reordering,
// duplication, and splicing all change a nonce or drop the lastFlag, so they fail
// a tag and are detected.
//
// Educational and unaudited.

import * as chacha from "./chacha";
import { seal, open, nonceLen, TAG_LEN, type Variant } from "./chacha20poly1305";

/** The FXS1 header magic: ASCII "FXS1". */
export const MAGIC = new Uint8Array([0x46, 0x58, 0x53, 0x31]);

/** The plaintext bytes per full chunk. The reference and all ports use 64 KiB. */
export const CHUNK_SIZE = 65536;

/** The FXS1 header length in bytes (`magic || variant || chunkSize`). */
export const HEADER_LEN = 9;

/** A stream that is not a valid FXS1 file: bad header, unknown variant,
 * truncated segment, or a header-vs-variant mismatch. */
export class MalformedStreamError extends Error {
  constructor(detail = "input is not a valid FXS1 stream") {
    super(`foxtrot: ${detail}`);
    this.name = "MalformedStreamError";
  }
}

const VARIANT_TO_BYTE: Record<Variant, number> = {
  chacha8: 0,
  chacha12: 1,
  chacha20: 2,
  xchacha20: 3,
};

const BYTE_TO_VARIANT: (Variant | undefined)[] = [
  "chacha8",
  "chacha12",
  "chacha20",
  "xchacha20",
];

/** Encode the FXS1 header for `variant` and CHUNK_SIZE. */
export function encodeHeader(variant: Variant): Uint8Array {
  const h = new Uint8Array(HEADER_LEN);
  h.set(MAGIC, 0);
  h[4] = VARIANT_TO_BYTE[variant];
  new DataView(h.buffer).setUint32(5, CHUNK_SIZE, false);
  return h;
}

/** A parsed FXS1 header. */
export interface Header {
  /** The AEAD variant the file was sealed with. */
  variant: Variant;
  /** The plaintext bytes per full chunk, read from the file (do not hardcode). */
  chunkSize: number;
}

/** Decode and validate a 9-byte FXS1 header: check the magic, read the variant
 * and chunk size. Throws MalformedStreamError on a bad magic, unknown variant,
 * short input, or a zero chunk size. */
export function decodeHeader(bytes: Uint8Array): Header {
  if (bytes.length < HEADER_LEN) throw new MalformedStreamError();
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== MAGIC[i]) throw new MalformedStreamError();
  }
  const variant = BYTE_TO_VARIANT[bytes[4]];
  if (variant === undefined) throw new MalformedStreamError();
  const chunkSize = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(5, false);
  if (chunkSize === 0) throw new MalformedStreamError();
  return { variant, chunkSize };
}

// Derive the per-file subkey: subkey = hchacha20(key, H), where H is nonce[0..16]
// for xchacha20 and nonce[0..12] || 0x00000000 otherwise. nonceLen() in the
// underlying seal() will reject a wrong nonce length, but we validate here too so
// derivation gets a correctly-sized H.
function deriveSubkey(variant: Variant, key: Uint8Array, nonce: Uint8Array): Uint8Array {
  const want = nonceLen(variant);
  if (nonce.length !== want) {
    throw new MalformedStreamError(
      `nonce must be ${want} bytes (${want * 2} hex chars) for this variant`,
    );
  }
  const h = new Uint8Array(16);
  if (variant === "xchacha20") h.set(nonce.subarray(0, 16), 0);
  else h.set(nonce.subarray(0, 12), 0);
  return chacha.hchacha20(key, h);
}

// The per-chunk primitive variant: xchacha20 maps to chacha20 (its extended
// nonce is already folded into the subkey), every other variant is unchanged.
function chunkVariant(variant: Variant): Variant {
  return variant === "xchacha20" ? "chacha20" : variant;
}

// The 12-byte per-chunk nonce: counter (11 bytes BE) || lastFlag (1 byte). The
// counter is a JS number, fitting comfortably in the low bytes of the 11.
function chunkNonce(counter: number, isLast: boolean): Uint8Array {
  const n = new Uint8Array(12);
  // 11-byte big-endian counter, right-aligned (bytes 0..11). A 53-bit-safe number
  // occupies at most the low 7 of those 11 bytes.
  let c = counter;
  for (let i = 10; i >= 0 && c > 0; i--) {
    n[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  n[11] = isLast ? 0x01 : 0x00;
  return n;
}

function aadForCounter(counter: number, header: Uint8Array, userAad: Uint8Array): Uint8Array {
  if (counter !== 0) return new Uint8Array(0);
  const aad = new Uint8Array(header.length + userAad.length);
  aad.set(header, 0);
  aad.set(userAad, header.length);
  return aad;
}

/** FXS1 streaming encryptor. Buffers plaintext, emits each full non-last chunk
 * from update(), and seals the final chunk in finalize(). The header to write
 * first is available as the `header` property. */
export class StreamEncryptor {
  /** The 9-byte FXS1 header; write this before any segment. */
  readonly header: Uint8Array;

  private readonly variant: Variant;
  private readonly subkey: Uint8Array;
  private readonly userAad: Uint8Array;
  private counter = 0;
  private buf: Uint8Array = new Uint8Array(0);
  private finished = false;

  constructor(variant: Variant, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array) {
    this.variant = variant;
    this.subkey = deriveSubkey(variant, key, nonce);
    this.userAad = aad.slice();
    this.header = encodeHeader(variant);
  }

  private sealChunk(plaintext: Uint8Array, isLast: boolean, out: Uint8Array[]): void {
    const aad = aadForCounter(this.counter, this.header, this.userAad);
    const nonce = chunkNonce(this.counter, isLast);
    const [ct, tag] = seal(chunkVariant(this.variant), this.subkey, nonce, aad, plaintext);
    out.push(ct, tag);
    this.counter++;
  }

  /** Buffer `data` and emit any full non-last chunks as `ct || tag`. While MORE
   * than one full chunk is buffered, a CHUNK_SIZE chunk is sealed as non-last; the
   * trailing bytes are held back so finalize() always seals the last segment. */
  update(data: Uint8Array): Uint8Array {
    if (this.finished) throw new Error("foxtrot: update called after finalize");
    if (data.length > 0) {
      const merged = new Uint8Array(this.buf.length + data.length);
      merged.set(this.buf, 0);
      merged.set(data, this.buf.length);
      this.buf = merged;
    }
    const parts: Uint8Array[] = [];
    let off = 0;
    // Strictly greater than CHUNK_SIZE: keep at least one byte (or one full chunk)
    // back so finalize() always has the last segment to seal.
    while (this.buf.length - off > CHUNK_SIZE) {
      this.sealChunk(this.buf.subarray(off, off + CHUNK_SIZE), false, parts);
      off += CHUNK_SIZE;
    }
    this.buf = off === 0 ? this.buf : this.buf.subarray(off);
    return concat(parts);
  }

  /** Seal the buffered remainder (0..CHUNK_SIZE bytes) as the LAST chunk and
   * return its `ct || tag`. Always emits exactly one final segment, even for an
   * empty input. The encryptor must not be used after this. */
  finalize(): Uint8Array {
    if (this.finished) throw new Error("foxtrot: finalize called twice");
    this.finished = true;
    const parts: Uint8Array[] = [];
    this.sealChunk(this.buf, true, parts);
    this.buf = new Uint8Array(0);
    return concat(parts);
  }
}

/** FXS1 streaming decryptor. Built from the file's header; verifies and decrypts
 * one segment at a time. */
export class StreamDecryptor {
  private readonly variant: Variant;
  private readonly subkey: Uint8Array;
  private readonly header: Uint8Array;
  private readonly userAad: Uint8Array;
  private counter = 0;

  /** Parse and validate `header`, derive the subkey from `key` + `nonce`, and
   * start at counter 0. If `variant` is given it must equal the header's variant.
   * Throws MalformedStreamError on a bad header or a variant mismatch. */
  constructor(
    variant: Variant | undefined,
    key: Uint8Array,
    nonce: Uint8Array,
    header: Uint8Array,
    aad: Uint8Array,
  ) {
    const parsed = decodeHeader(header);
    if (variant !== undefined && variant !== parsed.variant) {
      throw new MalformedStreamError();
    }
    this.variant = parsed.variant;
    this.subkey = deriveSubkey(parsed.variant, key, nonce);
    this.header = header.slice(0, HEADER_LEN);
    this.userAad = aad.slice();
  }

  /** The variant read from the header. */
  get headerVariant(): Variant {
    return this.variant;
  }

  /** Verify and decrypt one segment (`ct || tag` on disk). `isLast` marks the
   * final segment, determined by the caller via I/O look-ahead. On success the
   * counter advances and the plaintext is returned; a bad tag throws AuthError; a
   * segment shorter than the 16-byte tag throws MalformedStreamError. */
  decryptChunk(segment: Uint8Array, isLast: boolean): Uint8Array {
    if (segment.length < TAG_LEN) throw new MalformedStreamError("truncated segment");
    const ct = segment.subarray(0, segment.length - TAG_LEN);
    const tag = segment.subarray(segment.length - TAG_LEN);
    const aad = aadForCounter(this.counter, this.header, this.userAad);
    const nonce = chunkNonce(this.counter, isLast);
    const pt = open(chunkVariant(this.variant), this.subkey, nonce, aad, ct, tag);
    this.counter++;
    return pt;
  }
}

function concat(parts: Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0];
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
