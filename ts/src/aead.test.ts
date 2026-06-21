import { describe, it, expect } from "vitest";
import * as chacha from "./chacha";
import { mac, Poly1305 } from "./poly1305";
import { seal, open, sealInPlace, openInPlace, nonceLen, type Variant } from "./chacha20poly1305";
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

  it("rejects the wrong nonce length", () => {
    const key = new Uint8Array(32);
    expect(() => seal("chacha20", key, new Uint8Array(24), new Uint8Array(0), utf8("x"))).toThrow();
    expect(() => seal("xchacha20", key, new Uint8Array(12), new Uint8Array(0), utf8("x"))).toThrow();
  });
});
