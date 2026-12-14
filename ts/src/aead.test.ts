import { describe, it, expect } from "vitest";
import * as chacha from "./chacha";
import { mac, Poly1305 } from "./poly1305";
import {
  seal,
  open,
  sealInPlace,
  openInPlace,
  nonceLen,
  checkLen,
  MAX_MESSAGE_LEN,
  MessageTooLongError,
  type Variant,
} from "./chacha20poly1305";
import { hexToBytes, bytesToHex, utf8, equalBytes } from "./bytes";

describe("ChaCha20 (RFC 8439)", () => {
  it("block function 2.3.2", () => {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("000000090000004a00000000");
    const want =
      "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
      "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e";
    expect(bytesToHex(chacha.block(key, 1, nonce, 20))).toBe(want);
  });

  it("encryption 2.4.2 round-trips", () => {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("000000000000004a00000000");
    const pt = utf8(
      "Ladies and Gentlemen of the class of '99: " +
        "If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const want =
      "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b" +
      "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8" +
      "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736" +
      "5af90bbf74a35be6b40b8eedf2785e42874d";
    const buf = pt.slice();
    chacha.apply(key, 1, nonce, 20, buf);
    expect(bytesToHex(buf)).toBe(want);
    chacha.apply(key, 1, nonce, 20, buf);
    expect(equalBytes(buf, pt)).toBe(true);
  });

  it("reduced rounds round-trip and differ from ChaCha20", () => {
    const key = new Uint8Array(32).fill(0x11);
    const nonce = new Uint8Array(12).fill(0x22);
    const original = new Uint8Array(200);
    for (let i = 0; i < original.length; i++) original[i] = i & 0xff;
    for (const rounds of [8, 12, 20] as const) {
      const buf = original.slice();
      chacha.apply(key, 1, nonce, rounds, buf);
      expect(equalBytes(buf, original)).toBe(false);
      chacha.apply(key, 1, nonce, rounds, buf);
      expect(equalBytes(buf, original)).toBe(true);
    }
    const ks8 = chacha.block(key, 0, nonce, 8);
    const ks12 = chacha.block(key, 0, nonce, 12);
    const ks20 = chacha.block(key, 0, nonce, 20);
    expect(equalBytes(ks8, ks12)).toBe(false);
    expect(equalBytes(ks12, ks20)).toBe(false);
  });
});

describe("HChaCha20 (draft-irtf-cfrg-xchacha-03 2.2.1)", () => {
  it("subkey vector", () => {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("000000090000004a0000000031415927");
    expect(bytesToHex(chacha.hchacha20(key, nonce))).toBe(
      "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
    );
  });
});

describe("Poly1305 (RFC 8439)", () => {
  it("tag 2.5.2", () => {
    const key = hexToBytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    const tag = mac(key, utf8("Cryptographic Forum Research Group"));
    expect(bytesToHex(tag)).toBe("a8061dc1305136c6c22b8baf0c0127a9");
  });

  it("incremental matches one-shot", () => {
    const key = new Uint8Array(32).fill(0x24);
    const msg = new Uint8Array(200);
    for (let i = 0; i < msg.length; i++) msg[i] = i & 0xff;
    const want = mac(key, msg);
    for (const step of [1, 3, 7, 16, 31, 64]) {
      const p = new Poly1305(key);
      for (let i = 0; i < msg.length; i += step) p.update(msg.subarray(i, Math.min(i + step, msg.length)));
      expect(equalBytes(p.finalize(), want)).toBe(true);
    }
  });
});

describe("ChaCha20-Poly1305 (RFC 8439 2.8.2)", () => {
  const key = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = hexToBytes("070000004041424344454647");
  const aad = hexToBytes("50515253c0c1c2c3c4c5c6c7");
  const pt = utf8(
    "Ladies and Gentlemen of the class of '99: " +
      "If I could offer you only one tip for the future, sunscreen would be it.",
  );

  it("seal matches the vector and open round-trips", () => {
    const [ct, tag] = seal("chacha20", key, nonce, aad, pt);
    expect(bytesToHex(tag)).toBe("1ae10b594f09e26a7e902ecbd0600691");
    const got = open("chacha20", key, nonce, aad, ct, tag);
    expect(equalBytes(got, pt)).toBe(true);
  });

  it("rejects tampering and wrong aad", () => {
    const [ct, tag] = seal("chacha20", key, nonce, aad, pt);
    const bad = ct.slice();
    bad[0] ^= 1;
    expect(() => open("chacha20", key, nonce, aad, bad, tag)).toThrow();
    expect(() => open("chacha20", key, nonce, hexToBytes("00"), ct, tag)).toThrow();
  });

  it("in-place matches the allocating form", () => {
    const buf = pt.slice();
    const tag = sealInPlace("chacha20", key, nonce, aad, buf);
    const [ct, tag2] = seal("chacha20", key, nonce, aad, pt);
    expect(equalBytes(buf, ct)).toBe(true);
    expect(equalBytes(tag, tag2)).toBe(true);
    openInPlace("chacha20", key, nonce, aad, buf, tag);
    expect(equalBytes(buf, pt)).toBe(true);
  });
});

describe("XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03)", () => {
  it("AEAD vector and round-trip", () => {
    const key = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const nonce = hexToBytes("404142434445464748494a4b4c4d4e4f5051525354555657");
    const aad = hexToBytes("50515253c0c1c2c3c4c5c6c7");
    const pt = utf8(
      "Ladies and Gentlemen of the class of '99: " +
        "If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const wantCT =
      "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
      "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
      "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
      "21f9664c97637da9768812f615c68b13b52e";
    const [ct, tag] = seal("xchacha20", key, nonce, aad, pt);
    expect(bytesToHex(ct)).toBe(wantCT);
    expect(bytesToHex(tag)).toBe("c0875924c1c7987947deafd8780acf49");
    expect(equalBytes(open("xchacha20", key, nonce, aad, ct, tag), pt)).toBe(true);
  });
});

describe("reduced-round known answers (cross-port)", () => {
  // ChaCha8/12 have no official vectors. These bytes are the Rust reference's
  // output (generated by `cargo run --example genkat`); asserting them here pins
  // cross-port agreement with Rust and Go.
  it("ChaCha8/12 keystream blocks (RFC 8439 2.3.2 inputs, counter 1)", () => {
    const key = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const nonce = hexToBytes("000000090000004a00000000");
    expect(bytesToHex(chacha.block(key, 1, nonce, 8))).toBe(
      "eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c" +
        "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b",
    );
    expect(bytesToHex(chacha.block(key, 1, nonce, 12))).toBe(
      "7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b" +
        "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0",
    );
  });

  it("ChaCha8/12-Poly1305 AEAD (RFC 8439 2.8.2 inputs)", () => {
    const key = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const nonce = hexToBytes("070000004041424344454647");
    const aad = hexToBytes("50515253c0c1c2c3c4c5c6c7");
    const pt = utf8(
      "Ladies and Gentlemen of the class of '99: " +
        "If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const cases: [Variant, string, string][] = [
      [
        "chacha8",
        "92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717" +
          "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf" +
          "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239" +
          "bceeb55d3f61d8520c109131d5a7a1510864",
        "cae943b1d1d6ecfd13efbe36c2e356e0",
      ],
      [
        "chacha12",
        "bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9" +
          "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb" +
          "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6" +
          "db7c1d691ab8b0382b60a2378bd7d4d631d8",
        "ba2ded46daca2bd2bbdb67e4a3363e87",
      ],
    ];
    for (const [v, wantCT, wantTag] of cases) {
      const [ct, tag] = seal(v, key, nonce, aad, pt);
      expect(bytesToHex(ct)).toBe(wantCT);
      expect(bytesToHex(tag)).toBe(wantTag);
      expect(equalBytes(open(v, key, nonce, aad, ct, tag), pt)).toBe(true);
    }
  });
});

describe("every variant", () => {
  it("round-trips and rejects tampering", () => {
    const key = new Uint8Array(32).fill(0x33);
    const aad = utf8("associated");
    const pt = utf8("every variant must round-trip and reject tampering");
    for (const v of ["chacha8", "chacha12", "chacha20", "xchacha20"] as Variant[]) {
      const nonce = new Uint8Array(nonceLen(v)).fill(0x44);
      const [ct, tag] = seal(v, key, nonce, aad, pt);
      expect(equalBytes(ct, pt)).toBe(false);
      expect(equalBytes(open(v, key, nonce, aad, ct, tag), pt)).toBe(true);
      const bad = ct.slice();
      bad[0] ^= 1;
      expect(() => open(v, key, nonce, aad, bad, tag)).toThrow();
    }
  });

  it("empty plaintext and aad round-trip for every variant", () => {
    // Edge case: a zero-length message with empty AAD still authenticates (the tag
    // covers only the padded lengths). The ciphertext is empty; the tag is 16 bytes.
    const key = new Uint8Array(32).fill(0x77);
    const empty = new Uint8Array(0);
    for (const v of ["chacha8", "chacha12", "chacha20", "xchacha20"] as Variant[]) {
      const nonce = new Uint8Array(nonceLen(v)).fill(0x88);
      const [ct, tag] = seal(v, key, nonce, empty, empty);
      expect(ct.length).toBe(0);
      expect(tag.length).toBe(16);
      expect(open(v, key, nonce, empty, ct, tag).length).toBe(0);
      const bad = tag.slice();
      bad[0] ^= 1;
      expect(() => open(v, key, nonce, empty, ct, bad)).toThrow();
    }
  });

  it("rejects the wrong nonce length", () => {
    const key = new Uint8Array(32);
    expect(() => seal("chacha20", key, new Uint8Array(24), new Uint8Array(0), utf8("x"))).toThrow();
    expect(() => seal("xchacha20", key, new Uint8Array(12), new Uint8Array(0), utf8("x"))).toThrow();
  });
});

describe("message length limit", () => {
  it("accepts MAX_MESSAGE_LEN and rejects one byte more", () => {
    // 2^32 - 1 blocks of 64 bytes from block 1: one more would wrap the counter.
    // The boundary is checked on the helper, so no 256 GiB buffer is needed.
    expect(MAX_MESSAGE_LEN).toBe((2 ** 32 - 1) * 64);
    expect(() => checkLen(0)).not.toThrow();
    expect(() => checkLen(MAX_MESSAGE_LEN)).not.toThrow();
    expect(() => checkLen(MAX_MESSAGE_LEN + 1)).toThrow(MessageTooLongError);
  });
});
