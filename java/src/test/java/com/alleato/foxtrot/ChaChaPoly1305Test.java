package com.alleato.foxtrot;

import com.alleato.foxtrot.ChaChaPoly1305.Variant;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.alleato.foxtrot.TestUtil.ascii;
import static com.alleato.foxtrot.TestUtil.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ChaChaPoly1305Test {

    private static final byte[] RFC_KEY =
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    private static final byte[] RFC_PT = ascii("Ladies and Gentlemen of the class of '99: "
        + "If I could offer you only one tip for the future, sunscreen would be it.");

    private static byte[] ctOf(byte[] sealed) {
        return Arrays.copyOf(sealed, sealed.length - ChaChaPoly1305.TAG_SIZE);
    }

    private static byte[] tagOf(byte[] sealed) {
        return Arrays.copyOfRange(sealed, sealed.length - ChaChaPoly1305.TAG_SIZE, sealed.length);
    }

    // Case 7: ChaCha20-Poly1305 AEAD, RFC 8439 section 2.8.2.
    @Test
    void rfc8439Aead() throws Exception {
        byte[] nonce = unhex("070000004041424344454647");
        byte[] aad = unhex("50515253c0c1c2c3c4c5c6c7");
        byte[] wantCT = unhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                + "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                + "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                + "3ff4def08e4b7a9de576d26586cec64b6116");
        byte[] wantTag = unhex("1ae10b594f09e26a7e902ecbd0600691");

        byte[] sealed = ChaChaPoly1305.seal(Variant.CHACHA20_POLY1305, RFC_KEY, nonce, aad, RFC_PT);
        assertArrayEquals(wantCT, ctOf(sealed));
        assertArrayEquals(wantTag, tagOf(sealed));
        assertArrayEquals(RFC_PT, ChaChaPoly1305.open(Variant.CHACHA20_POLY1305, RFC_KEY, nonce, aad, sealed));
    }

    // Case 8: XChaCha20-Poly1305 AEAD draft vector + round-trip.
    @Test
    void xChaCha20DraftVector() throws Exception {
        byte[] nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657");
        byte[] aad = unhex("50515253c0c1c2c3c4c5c6c7");
        byte[] wantCT = unhex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
                + "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
                + "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
                + "21f9664c97637da9768812f615c68b13b52e");
        byte[] wantTag = unhex("c0875924c1c7987947deafd8780acf49");

        byte[] sealed = ChaChaPoly1305.seal(Variant.XCHACHA20_POLY1305, RFC_KEY, nonce, aad, RFC_PT);
        assertArrayEquals(wantCT, ctOf(sealed));
        assertArrayEquals(wantTag, tagOf(sealed));
        assertArrayEquals(RFC_PT, ChaChaPoly1305.open(Variant.XCHACHA20_POLY1305, RFC_KEY, nonce, aad, sealed));
    }

    // Case 9: ChaCha8/12-Poly1305 AEAD known-answer (cross-port KAT from the Go/TS test).
    @Test
    void reducedRoundAeadKnownAnswer() throws Exception {
        byte[] nonce = unhex("070000004041424344454647");
        byte[] aad = unhex("50515253c0c1c2c3c4c5c6c7");

        record Case(Variant variant, String wantCT, String wantTag) {
        }
        Case[] cases = {
            new Case(Variant.CHACHA8_POLY1305,
                "92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717"
                    + "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf"
                    + "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239"
                    + "bceeb55d3f61d8520c109131d5a7a1510864",
                "cae943b1d1d6ecfd13efbe36c2e356e0"),
            new Case(Variant.CHACHA12_POLY1305,
                "bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9"
                    + "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb"
                    + "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6"
                    + "db7c1d691ab8b0382b60a2378bd7d4d631d8",
                "ba2ded46daca2bd2bbdb67e4a3363e87"),
        };

        for (Case c : cases) {
            byte[] sealed = ChaChaPoly1305.seal(c.variant(), RFC_KEY, nonce, aad, RFC_PT);
            assertArrayEquals(unhex(c.wantCT()), ctOf(sealed), c.variant() + " ciphertext");
            assertArrayEquals(unhex(c.wantTag()), tagOf(sealed), c.variant() + " tag");
            assertArrayEquals(RFC_PT, ChaChaPoly1305.open(c.variant(), RFC_KEY, nonce, aad, sealed));
        }
    }

    // Case 10: every variant round-trips, rejects a flipped ciphertext byte and wrong AAD.
    @Test
    void everyVariantRoundTripsAndRejectsTampering() throws Exception {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 0x33);
        byte[] aad = ascii("associated");
        byte[] pt = ascii("every variant must round-trip and reject tampering");

        for (Variant v : Variant.values()) {
            byte[] nonce = new byte[v.nonceSize()];
            Arrays.fill(nonce, (byte) 0x44);
            byte[] sealed = ChaChaPoly1305.seal(v, key, nonce, aad, pt);
            assertFalse(Arrays.equals(ctOf(sealed), pt), v + ": ciphertext equals plaintext");
            assertArrayEquals(pt, ChaChaPoly1305.open(v, key, nonce, aad, sealed));

            byte[] bad = sealed.clone();
            bad[0] ^= 1;
            assertThrows(AuthenticationException.class, () -> ChaChaPoly1305.open(v, key, nonce, aad, bad),
                v + ": tampered ciphertext accepted");
            assertThrows(AuthenticationException.class,
                () -> ChaChaPoly1305.open(v, key, nonce, ascii("other"), sealed),
                v + ": wrong AAD accepted");
        }
    }

    // Case 11: wrong nonce length rejected.
    @Test
    void wrongNonceSizeRejected() {
        byte[] key = new byte[32];
        assertThrows(IllegalArgumentException.class,
            () -> ChaChaPoly1305.seal(Variant.CHACHA20_POLY1305, key, new byte[24], new byte[0], ascii("x")));
        assertThrows(IllegalArgumentException.class,
            () -> ChaChaPoly1305.seal(Variant.XCHACHA20_POLY1305, key, new byte[12], new byte[0], ascii("x")));
    }

    // Case 12: empty plaintext with empty AAD round-trips for every variant.
    @Test
    void emptyPlaintextAndAad() throws Exception {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 0x77);
        for (Variant v : Variant.values()) {
            byte[] nonce = new byte[v.nonceSize()];
            Arrays.fill(nonce, (byte) 0x88);
            byte[] sealed = ChaChaPoly1305.seal(v, key, nonce, new byte[0], new byte[0]);
            assertEquals(ChaChaPoly1305.TAG_SIZE, sealed.length, v + ": ciphertext should be empty");
            assertArrayEquals(new byte[0], ChaChaPoly1305.open(v, key, nonce, new byte[0], sealed));

            byte[] bad = sealed.clone();
            bad[0] ^= 1;
            assertThrows(AuthenticationException.class,
                () -> ChaChaPoly1305.open(v, key, nonce, new byte[0], bad),
                v + ": flipped tag on empty message accepted");
        }
    }

    // Case 13: in-place and allocating forms agree.
    @Test
    void inPlaceAgreesWithAllocating() throws Exception {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 0x55);
        byte[] aad = ascii("hdr");
        byte[] pt = ascii("in-place must agree with the allocating form");

        for (Variant v : Variant.values()) {
            byte[] nonce = new byte[v.nonceSize()];
            Arrays.fill(nonce, (byte) 0x66);

            byte[] sealed = ChaChaPoly1305.seal(v, key, nonce, aad, pt);

            byte[] buf = pt.clone();
            byte[] tag = ChaChaPoly1305.sealInPlace(v, key, nonce, aad, buf);
            assertArrayEquals(ctOf(sealed), buf, v + ": in-place ciphertext differs");
            assertArrayEquals(tagOf(sealed), tag, v + ": in-place tag differs");

            ChaChaPoly1305.openInPlace(v, key, nonce, aad, buf, tag);
            assertArrayEquals(pt, buf, v + ": in-place open differs");
        }
    }

    // Cross-port CLI fixtures: the library must reproduce these exactly (call directly).
    @Test
    void crossPortEncryptFixtures() throws Exception {
        byte[] key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce12 = unhex("000000000000000000000000");
        byte[] nonce24 = unhex("000000000000000000000000000000000000000000000000");
        byte[] aad = unhex("f0f1f2f3");
        byte[] pt = unhex("666f7874726f742063726f73732d706f727420766563746f72");

        record Fx(Variant variant, byte[] nonce, String want) {
        }
        Fx[] fixtures = {
            new Fx(Variant.CHACHA8_POLY1305, nonce12,
                "1075167bbaddcc7996db9cdd642705f6c2c403b81cb411f440954f321ee0bb5a7eedb07a1390c02235"),
            new Fx(Variant.CHACHA12_POLY1305, nonce12,
                "0a95e2d4f15406c0b82e7a214efcf32947fa2c9d4b7810277613138eaeadec62ce2f5adf369daf62e1"),
            new Fx(Variant.CHACHA20_POLY1305, nonce12,
                "7ed73a45df89d2f170133312dc6e3e488ac5d38384ce2f339e7701cc452b218529c101ffda6136f1c7"),
            new Fx(Variant.XCHACHA20_POLY1305, nonce24,
                "f369f4b39ee7913975fc104a9f3b4e854ec88de51ff33964b9db8440ad6e248b8d2494d24cae73be46"),
        };

        for (Fx f : fixtures) {
            byte[] sealed = ChaChaPoly1305.seal(f.variant(), key, f.nonce(), aad, pt);
            assertEquals(f.want(), TestUtil.hex(sealed), f.variant() + " fixture");
            assertArrayEquals(pt, ChaChaPoly1305.open(f.variant(), key, f.nonce(), aad, sealed));
        }
    }

    // Cross-port signet fixture: Poly1305 of the plaintext under the fixture key.
    @Test
    void crossPortSignetFixture() {
        byte[] key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] pt = unhex("666f7874726f742063726f73732d706f727420766563746f72");
        assertEquals("83cd6bfd223adbc282d0066c8cc53223", TestUtil.hex(Poly1305.mac(key, pt)));
    }

    // 2^32 - 1 blocks of 64 bytes from block 1: one more would wrap the counter.
    // The boundary is checked on the helper, so no 256 GiB array is needed.
    @Test
    void messageLengthLimit() {
        assertEquals(0xFFFFFFFFL * 64, ChaChaPoly1305.MAX_MESSAGE_LEN);
        ChaChaPoly1305.checkLen(0);
        ChaChaPoly1305.checkLen(ChaChaPoly1305.MAX_MESSAGE_LEN);
        assertThrows(MessageTooLongException.class,
            () -> ChaChaPoly1305.checkLen(ChaChaPoly1305.MAX_MESSAGE_LEN + 1));
    }
}
