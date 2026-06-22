import { describe, it, expect } from "vitest";
import {
  StreamEncryptor,
  StreamDecryptor,
  MalformedStreamError,
  encodeHeader,
  decodeHeader,
  CHUNK_SIZE,
  HEADER_LEN,
} from "./stream";
import { TAG_LEN, AuthError, type Variant } from "./chacha20poly1305";
import { hexToBytes, bytesToHex, utf8, fromUtf8 } from "./bytes";

const KEY = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
const NONCE12 = hexToBytes("000000000000000000000000");
const NONCE24 = hexToBytes("000000000000000000000000000000000000000000000000");
const AAD = hexToBytes("f0f1f2f3");

const ALL: Variant[] = ["chacha8", "chacha12", "chacha20", "xchacha20"];

function nonceFor(variant: Variant): Uint8Array {
  return variant === "xchacha20" ? NONCE24 : NONCE12;
}

// Encrypt plaintext end to end, feeding the encryptor in a single update.
function encryptAll(variant: Variant, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const enc = new StreamEncryptor(variant, KEY, nonceFor(variant), aad);
  const parts = [enc.header, enc.update(plaintext), enc.finalize()];
  return concat(parts);
}

// Decrypt a whole FXS1 file with the same one-segment look-ahead the CLI uses.
function decryptAll(variant: Variant | undefined, aad: Uint8Array, file: Uint8Array): Uint8Array {
  const segLen = CHUNK_SIZE + TAG_LEN;
  const header = file.subarray(0, HEADER_LEN);
  let body = file.subarray(HEADER_LEN);
  const dec = new StreamDecryptor(variant, KEY, nonceFor(variant ?? decodeHeader(header).variant), header, aad);
  const out: Uint8Array[] = [];
  for (;;) {
    const take = Math.min(body.length, segLen);
    const segment = body.subarray(0, take);
    const rest = body.subarray(take);
    const isLast = rest.length === 0;
    out.push(dec.decryptChunk(segment, isLast));
    if (isLast) break;
    body = rest;
  }
  return concat(out);
}

function concat(parts: Uint8Array[]): Uint8Array {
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

function pattern(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = i % 251;
  return out;
}

function roundTrip(variant: Variant, plaintext: Uint8Array): void {
  const file = encryptAll(variant, AAD, plaintext);
  const got = decryptAll(variant, AAD, file);
  expect(bytesToHex(got)).toBe(bytesToHex(plaintext));
}

describe("FXS1 header", () => {
  it("encode/decode round-trips for every variant", () => {
    for (const v of ALL) {
      const h = encodeHeader(v);
      expect(h.length).toBe(HEADER_LEN);
      const parsed = decodeHeader(h);
      expect(parsed.variant).toBe(v);
      expect(parsed.chunkSize).toBe(CHUNK_SIZE);
    }
  });

  it("rejects bad magic, unknown variant, short input, zero chunk size", () => {
    expect(() => decodeHeader(hexToBytes("5858585802000100" + "00"))).toThrow(MalformedStreamError);
    expect(() => decodeHeader(hexToBytes("46585331ff00010000"))).toThrow(MalformedStreamError);
    expect(() => decodeHeader(hexToBytes("4658533102"))).toThrow(MalformedStreamError);
    expect(() => decodeHeader(hexToBytes("465853310200000000"))).toThrow(MalformedStreamError);
  });
});

describe("FXS1 single-chunk known-answer (cross-port fixtures)", () => {
  const FIXTURES: Record<Variant, string> = {
    chacha8: "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af7371c7a52442ca2363433ed3266a62442abe",
    chacha12: "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab02503996c3e65de25b01235bffd5631050",
    chacha20: "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f620be7bd1d260fd70b991543b30845c5f3",
    xchacha20: "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6299cd618d08c1ff5a10f88a24e7947cdb",
  };
  const PT = utf8("foxtrot cross-port vector");

  for (const v of ALL) {
    it(`${v} reproduces the reference bytes and decrypts back`, () => {
      const file = encryptAll(v, AAD, PT);
      expect(bytesToHex(file)).toBe(FIXTURES[v]);
      // header(9) + ct(25) + tag(16)
      expect(file.length).toBe(HEADER_LEN + PT.length + TAG_LEN);
      expect(fromUtf8(decryptAll(v, AAD, file))).toBe("foxtrot cross-port vector");
    });
  }
});

describe("FXS1 round-trips", () => {
  it("across the chunk boundary for every variant", () => {
    const cs = CHUNK_SIZE;
    const sizes = [cs - 1, cs, cs + 1, 2 * cs, 3 * cs + 123];
    for (const v of ALL) {
      for (const n of sizes) {
        roundTrip(v, pattern(n));
      }
    }
  });

  it("empty plaintext round-trips as one empty final segment", () => {
    for (const v of ALL) {
      const file = encryptAll(v, AAD, new Uint8Array(0));
      expect(file.length).toBe(HEADER_LEN + TAG_LEN);
      expect(decryptAll(v, AAD, file).length).toBe(0);
    }
  });

  it("exact multiple of chunkSize has no extra trailing segment", () => {
    const cs = CHUNK_SIZE;
    const v: Variant = "chacha20";
    const pt = pattern(2 * cs);
    const file = encryptAll(v, AAD, pt);
    expect(file.length).toBe(HEADER_LEN + 2 * (cs + TAG_LEN));
    expect(bytesToHex(decryptAll(v, AAD, file))).toBe(bytesToHex(pt));
  });
});

describe("FXS1 tamper and truncation", () => {
  it("truncation is detected", () => {
    const cs = CHUNK_SIZE;
    const v: Variant = "chacha20";
    const pt = pattern(2 * cs + 7);
    const file = encryptAll(v, AAD, pt);
    // Three segments: full, full, partial. Drop the last; the now-final full
    // segment carries lastFlag=0, so its tag fails.
    const truncated = file.subarray(0, HEADER_LEN + 2 * (cs + TAG_LEN));
    expect(() => decryptAll(v, AAD, truncated)).toThrow();
    // Drop one byte of the final tag: malformed/auth failure.
    const chopped = file.subarray(0, file.length - 1);
    expect(() => decryptAll(v, AAD, chopped)).toThrow();
  });

  it("tampering with any byte is detected", () => {
    const cs = CHUNK_SIZE;
    const v: Variant = "chacha20";
    const pt = pattern(cs + 50);
    const file = encryptAll(v, AAD, pt);

    const t1 = file.slice();
    t1[HEADER_LEN + 5] ^= 0x01;
    expect(() => decryptAll(v, AAD, t1)).toThrow(AuthError);

    const t2 = file.slice(); // flip header variant byte -> segment 0 AAD changes
    t2[4] ^= 0x01;
    expect(() => decryptAll(undefined, AAD, t2)).toThrow();

    const t3 = file.slice();
    t3[t3.length - 1] ^= 0x01;
    expect(() => decryptAll(v, AAD, t3)).toThrow(AuthError);
  });

  it("wrong user AAD fails", () => {
    const v: Variant = "chacha20";
    const file = encryptAll(v, AAD, utf8("hello world"));
    expect(() => decryptAll(v, hexToBytes("ffffffff"), file)).toThrow(AuthError);
  });

  it("a segment too short to hold a tag is malformed", () => {
    const dec = new StreamDecryptor(undefined, KEY, NONCE12, encodeHeader("chacha20"), AAD);
    expect(() => dec.decryptChunk(new Uint8Array(4), true)).toThrow(MalformedStreamError);
  });

  it("a variant override that disagrees with the header is rejected", () => {
    const file = encryptAll("chacha20", AAD, utf8("x"));
    expect(
      () => new StreamDecryptor("chacha8", KEY, NONCE12, file.subarray(0, HEADER_LEN), AAD),
    ).toThrow(MalformedStreamError);
  });

  it("a wrong nonce length is a typed error, not a crash", () => {
    expect(() => new StreamEncryptor("chacha20", KEY, NONCE24, AAD)).toThrow(MalformedStreamError);
  });
});

describe("FXS1 update() chunking independence", () => {
  it("arbitrary update sizes produce identical output to one update", () => {
    const cs = CHUNK_SIZE;
    const v: Variant = "chacha20";
    const pt = pattern(3 * cs + 123);
    const reference = encryptAll(v, AAD, pt);

    for (const step of [1, 7, 1000, cs - 1, cs, cs + 1, 100000]) {
      const enc = new StreamEncryptor(v, KEY, nonceFor(v), AAD);
      const parts: Uint8Array[] = [enc.header];
      for (let off = 0; off < pt.length; off += step) {
        parts.push(enc.update(pt.subarray(off, Math.min(off + step, pt.length))));
      }
      parts.push(enc.finalize());
      expect(bytesToHex(concat(parts))).toBe(bytesToHex(reference));
    }
  });
});
