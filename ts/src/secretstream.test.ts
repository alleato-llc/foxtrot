import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  SecretStreamPull,
  A_LEN,
  HEADER_LEN,
  TAG_MESSAGE,
  TAG_REKEY,
  TAG_FINAL,
  AuthError,
  MalformedStreamError,
} from "./secretstream";
import { hexToBytes } from "./bytes";

// Ground-truth fixtures from real libsodium live in tests/secretstream/.
const FIXTURE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "tests", "secretstream");
const KEY = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

function readFixture(name: string, ext: "ss" | "pt"): Uint8Array {
  return new Uint8Array(readFileSync(join(FIXTURE_DIR, `${name}.${ext}`)));
}

// Decrypt a fixed-chunk secretstream file the way the CLI does: read the header,
// then pull `chunk + A_LEN` byte messages until the FINAL tag. Returns the
// recovered plaintext plus the observed tag sequence.
function decryptFixture(
  name: string,
  chunk: number,
): { plaintext: Uint8Array; tags: number[] } {
  const file = readFixture(name, "ss");
  const header = file.subarray(0, HEADER_LEN);
  const pull = new SecretStreamPull(KEY, header);

  const segLen = chunk + A_LEN;
  let body = file.subarray(HEADER_LEN);
  const parts: Uint8Array[] = [];
  const tags: number[] = [];
  const noAd = new Uint8Array(0);

  for (;;) {
    const take = Math.min(body.length, segLen);
    const { plaintext, tag } = pull.pull(body.subarray(0, take), noAd);
    parts.push(plaintext);
    tags.push(tag);
    body = body.subarray(take);
    if (tag === TAG_FINAL) break;
    if (body.length === 0) throw new Error("ran out of input before FINAL");
  }

  return { plaintext: concat(parts), tags };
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

describe("secretstream pull (libsodium interop)", () => {
  const cases: { name: string; chunk: number; tags: number[] }[] = [
    { name: "single", chunk: 4096, tags: [TAG_FINAL] },
    { name: "empty", chunk: 4096, tags: [TAG_FINAL] },
    { name: "multi", chunk: 64, tags: [TAG_MESSAGE, TAG_MESSAGE, TAG_MESSAGE, TAG_FINAL] },
    { name: "rekey", chunk: 64, tags: [TAG_MESSAGE, TAG_REKEY, TAG_MESSAGE, TAG_FINAL] },
  ];

  for (const { name, chunk, tags } of cases) {
    it(`decrypts the ${name} fixture and recovers the plaintext`, () => {
      const { plaintext, tags: observed } = decryptFixture(name, chunk);
      expect([...plaintext]).toEqual([...readFixture(name, "pt")]);
      expect(observed).toEqual(tags);
      expect(observed[observed.length - 1]).toBe(TAG_FINAL);
    });
  }

  it("rejects a flipped ciphertext byte (auth error)", () => {
    const file = readFixture("single", "ss");
    // Flip a byte inside the first message's ciphertext (past the 24-byte header
    // and the 1-byte encrypted tag).
    file[HEADER_LEN + 1] ^= 0x01;
    const pull = new SecretStreamPull(KEY, file.subarray(0, HEADER_LEN));
    expect(() => pull.pull(file.subarray(HEADER_LEN), new Uint8Array(0))).toThrow(AuthError);
  });

  it("rejects a flipped MAC byte (auth error)", () => {
    const file = readFixture("single", "ss");
    file[file.length - 1] ^= 0x80;
    const pull = new SecretStreamPull(KEY, file.subarray(0, HEADER_LEN));
    expect(() => pull.pull(file.subarray(HEADER_LEN), new Uint8Array(0))).toThrow(AuthError);
  });

  it("rejects a wrong chunk size (auth error, not silent misdecode)", () => {
    // multi was encrypted with chunk 64; pulling with chunk 32 misaligns the
    // first message and must fail authentication.
    expect(() => decryptFixture("multi", 32)).toThrow(AuthError);
  });

  it("rejects a short header (malformed stream)", () => {
    expect(() => new SecretStreamPull(KEY, new Uint8Array(HEADER_LEN - 1))).toThrow(
      MalformedStreamError,
    );
  });

  it("rejects a message shorter than the overhead (malformed stream)", () => {
    const file = readFixture("single", "ss");
    const pull = new SecretStreamPull(KEY, file.subarray(0, HEADER_LEN));
    expect(() => pull.pull(new Uint8Array(A_LEN - 1), new Uint8Array(0))).toThrow(
      MalformedStreamError,
    );
  });

  it("rejects wrong associated data (auth error)", () => {
    const file = readFixture("single", "ss");
    const pull = new SecretStreamPull(KEY, file.subarray(0, HEADER_LEN));
    expect(() => pull.pull(file.subarray(HEADER_LEN), hexToBytes("ff"))).toThrow(AuthError);
  });
});
