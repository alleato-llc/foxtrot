package com.alleato.foxtrot;

import org.junit.jupiter.api.Test;

import static com.alleato.foxtrot.TestUtil.ascii;
import static com.alleato.foxtrot.TestUtil.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ChaChaTest {

    // Case 1: ChaCha20 block, RFC 8439 section 2.3.2.
    @Test
    void rfc8439BlockFunction() {
        byte[] key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce = unhex("000000090000004a00000000");
        byte[] want = unhex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                + "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");

        byte[] ks = ChaCha.block(key, 1, nonce, ChaCha.ROUNDS_20);
        assertArrayEquals(want, ks);
    }

    // Case 2: ChaCha20 encryption, RFC 8439 section 2.4.2, plus decrypt round-trip.
    @Test
    void rfc8439Encryption() {
        byte[] key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce = unhex("000000000000004a00000000");
        byte[] pt = ascii("Ladies and Gentlemen of the class of '99: "
            + "If I could offer you only one tip for the future, sunscreen would be it.");
        byte[] want = unhex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                + "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                + "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                + "5af90bbf74a35be6b40b8eedf2785e42874d");

        byte[] buf = pt.clone();
        ChaCha.apply(key, 1, nonce, ChaCha.ROUNDS_20, buf);
        assertArrayEquals(want, buf);
        ChaCha.apply(key, 1, nonce, ChaCha.ROUNDS_20, buf);
        assertArrayEquals(pt, buf);
    }

    // Case 3: HChaCha20 subkey, draft-irtf-cfrg-xchacha-03 section 2.2.1.
    @Test
    void hChaCha20DraftVector() {
        byte[] key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce = unhex("000000090000004a0000000031415927");
        byte[] want = unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");

        byte[] subkey = ChaCha.hChaCha20(key, nonce);
        assertArrayEquals(want, subkey);
    }

    // Case 4: ChaCha8/12 block known-answer (cross-port KAT from the Go test).
    @Test
    void reducedRoundsKnownAnswer() {
        byte[] key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce = unhex("000000090000004a00000000");
        byte[] want8 = unhex(
            "eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c"
                + "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b");
        byte[] want12 = unhex(
            "7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b"
                + "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0");

        assertArrayEquals(want8, ChaCha.block(key, 1, nonce, ChaCha.ROUNDS_8));
        assertArrayEquals(want12, ChaCha.block(key, 1, nonce, ChaCha.ROUNDS_12));
    }

    // Case 4 cont.: reduced-round round-trip and distinctness of 8/12/20.
    @Test
    void reducedRoundsRoundTripAndDistinct() {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        java.util.Arrays.fill(key, (byte) 0x11);
        java.util.Arrays.fill(nonce, (byte) 0x22);
        byte[] original = new byte[200];
        for (int i = 0; i < original.length; i++) {
            original[i] = (byte) i;
        }

        for (int rounds : new int[] {ChaCha.ROUNDS_8, ChaCha.ROUNDS_12, ChaCha.ROUNDS_20}) {
            byte[] buf = original.clone();
            ChaCha.apply(key, 1, nonce, rounds, buf);
            assertFalse(java.util.Arrays.equals(buf, original), "ciphertext equals plaintext");
            ChaCha.apply(key, 1, nonce, rounds, buf);
            assertArrayEquals(original, buf, "did not round-trip");
        }

        byte[] ks8 = ChaCha.block(key, 0, nonce, ChaCha.ROUNDS_8);
        byte[] ks12 = ChaCha.block(key, 0, nonce, ChaCha.ROUNDS_12);
        byte[] ks20 = ChaCha.block(key, 0, nonce, ChaCha.ROUNDS_20);
        assertTrue(!java.util.Arrays.equals(ks8, ks12)
            && !java.util.Arrays.equals(ks12, ks20)
            && !java.util.Arrays.equals(ks8, ks20), "round counts produced the same keystream");
    }
}
