"""ChaCha stream cipher tests: RFC 8439 block and encryption vectors, the
HChaCha20 draft vector, and reduced-round known-answer / round-trip checks."""

import unittest

from foxtrot import chacha


def unhex(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))


class TestChaCha(unittest.TestCase):
    def test_rfc8439_block(self):
        # Case 1: RFC 8439 section 2.3.2.
        key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        nonce = unhex("000000090000004a00000000")
        want = unhex(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        )
        ks = chacha.block(key, 1, nonce, chacha.ROUNDS20)
        self.assertEqual(ks, want)

    def test_rfc8439_encryption(self):
        # Case 2: RFC 8439 section 2.4.2 (the "sunscreen" plaintext) + round-trip.
        key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        nonce = unhex("000000000000004a00000000")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        want = unhex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
            "5af90bbf74a35be6b40b8eedf2785e42874d"
        )
        ct = chacha.apply(key, 1, nonce, chacha.ROUNDS20, pt)
        self.assertEqual(ct, want)
        rt = chacha.apply(key, 1, nonce, chacha.ROUNDS20, ct)
        self.assertEqual(rt, pt)

    def test_hchacha20_draft_vector(self):
        # Case 3: draft-irtf-cfrg-xchacha-03 section 2.2.1.
        key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        nonce = unhex("000000090000004a0000000031415927")
        want = unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        self.assertEqual(chacha.hchacha20(key, nonce), want)

    def test_reduced_rounds_known_answer(self):
        # Case 4: ChaCha8/12 block KAT (cross-port, from the Rust reference).
        key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        nonce = unhex("000000090000004a00000000")
        want8 = unhex(
            "eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c"
            "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b"
        )
        want12 = unhex(
            "7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b"
            "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0"
        )
        self.assertEqual(chacha.block(key, 1, nonce, chacha.ROUNDS8), want8)
        self.assertEqual(chacha.block(key, 1, nonce, chacha.ROUNDS12), want12)

    def test_reduced_rounds_round_trip_and_distinct(self):
        # Case 4 (cont.): reduced-round round-trip + distinct keystreams.
        key = bytes([0x11] * 32)
        nonce = bytes([0x22] * 12)
        original = bytes(range(200))
        for rounds in (chacha.ROUNDS8, chacha.ROUNDS12, chacha.ROUNDS20):
            ct = chacha.apply(key, 1, nonce, rounds, original)
            self.assertNotEqual(ct, original)
            self.assertEqual(chacha.apply(key, 1, nonce, rounds, ct), original)

        ks8 = chacha.block(key, 0, nonce, chacha.ROUNDS8)
        ks12 = chacha.block(key, 0, nonce, chacha.ROUNDS12)
        ks20 = chacha.block(key, 0, nonce, chacha.ROUNDS20)
        self.assertNotEqual(ks8, ks12)
        self.assertNotEqual(ks12, ks20)
        self.assertNotEqual(ks8, ks20)


if __name__ == "__main__":
    unittest.main()
