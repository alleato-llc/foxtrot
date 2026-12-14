"""AEAD tests: RFC 8439 and XChaCha20 draft vectors, reduced-round known-answers,
round-trips, tampering rejection, nonce-length checks, empty edge case, and in-place
vs allocating agreement."""

import unittest

from foxtrot import (
    MAX_MESSAGE_LEN,
    AuthError,
    MessageTooLongError,
    NonceSizeError,
    Variant,
    open,
    open_in_place,
    seal,
    seal_in_place,
)
from foxtrot.chacha20poly1305 import _check_len


def unhex(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))


ALL_VARIANTS = [
    Variant.CHACHA8_POLY1305,
    Variant.CHACHA12_POLY1305,
    Variant.CHACHA20_POLY1305,
    Variant.XCHACHA20_POLY1305,
]


class TestAEAD(unittest.TestCase):
    def test_rfc8439_aead(self):
        # Case 7: RFC 8439 section 2.8.2 + round-trip.
        key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = unhex("070000004041424344454647")
        aad = unhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        want_ct = unhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"
        )
        want_tag = unhex("1ae10b594f09e26a7e902ecbd0600691")

        ct, tag = seal(Variant.CHACHA20_POLY1305, key, nonce, aad, pt)
        self.assertEqual(ct, want_ct)
        self.assertEqual(tag, want_tag)
        self.assertEqual(open(Variant.CHACHA20_POLY1305, key, nonce, aad, ct, tag), pt)

    def test_xchacha20_draft_vector(self):
        # Case 8: draft-irtf-cfrg-xchacha-03 AEAD example + round-trip.
        key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657")
        aad = unhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        want_ct = unhex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13b52e"
        )
        want_tag = unhex("c0875924c1c7987947deafd8780acf49")

        ct, tag = seal(Variant.XCHACHA20_POLY1305, key, nonce, aad, pt)
        self.assertEqual(ct, want_ct)
        self.assertEqual(tag, want_tag)
        self.assertEqual(open(Variant.XCHACHA20_POLY1305, key, nonce, aad, ct, tag), pt)

    def test_reduced_round_aead_known_answer(self):
        # Case 9: ChaCha8/12-Poly1305 KAT (cross-port, from the Rust reference).
        key = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = unhex("070000004041424344454647")
        aad = unhex("50515253c0c1c2c3c4c5c6c7")
        pt = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        cases = [
            (
                Variant.CHACHA8_POLY1305,
                "92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717"
                "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf"
                "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239"
                "bceeb55d3f61d8520c109131d5a7a1510864",
                "cae943b1d1d6ecfd13efbe36c2e356e0",
            ),
            (
                Variant.CHACHA12_POLY1305,
                "bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9"
                "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb"
                "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6"
                "db7c1d691ab8b0382b60a2378bd7d4d631d8",
                "ba2ded46daca2bd2bbdb67e4a3363e87",
            ),
        ]
        for variant, want_ct, want_tag in cases:
            ct, tag = seal(variant, key, nonce, aad, pt)
            self.assertEqual(ct, unhex(want_ct), f"variant {variant}")
            self.assertEqual(tag, unhex(want_tag), f"variant {variant}")
            self.assertEqual(open(variant, key, nonce, aad, ct, tag), pt)

    def test_every_variant_round_trips_and_rejects_tampering(self):
        # Case 10.
        key = bytes([0x33] * 32)
        aad = b"associated"
        pt = b"every variant must round-trip and reject tampering"
        for v in ALL_VARIANTS:
            nonce = bytes([0x44] * v.nonce_size())
            ct, tag = seal(v, key, nonce, aad, pt)
            self.assertNotEqual(ct, pt, f"variant {v}")
            self.assertEqual(open(v, key, nonce, aad, ct, tag), pt)

            bad = bytearray(ct)
            bad[0] ^= 1
            with self.assertRaises(AuthError, msg=f"variant {v}: tampered ct accepted"):
                open(v, key, nonce, aad, bytes(bad), tag)
            with self.assertRaises(AuthError, msg=f"variant {v}: wrong AAD accepted"):
                open(v, key, nonce, b"other", ct, tag)

    def test_wrong_nonce_size_rejected(self):
        # Case 11.
        key = bytes(32)
        with self.assertRaises(NonceSizeError):
            seal(Variant.CHACHA20_POLY1305, key, bytes(24), b"", b"x")
        with self.assertRaises(NonceSizeError):
            seal(Variant.XCHACHA20_POLY1305, key, bytes(12), b"", b"x")

    def test_empty_plaintext_empty_aad(self):
        # Case 12.
        key = bytes([0x55] * 32)
        for v in ALL_VARIANTS:
            nonce = bytes(v.nonce_size())
            ct, tag = seal(v, key, nonce, b"", b"")
            self.assertEqual(ct, b"", f"variant {v}")
            self.assertEqual(open(v, key, nonce, b"", ct, tag), b"")

    def test_in_place_agrees_with_allocating(self):
        # Case 13.
        key = bytes([0x66] * 32)
        aad = b"hdr"
        pt = b"in-place must agree with allocating forms"
        for v in ALL_VARIANTS:
            nonce = bytes([0x77] * v.nonce_size())
            ct_alloc, tag_alloc = seal(v, key, nonce, aad, pt)

            buf = bytearray(pt)
            tag_ip = seal_in_place(v, key, nonce, aad, buf)
            self.assertEqual(bytes(buf), ct_alloc, f"variant {v}")
            self.assertEqual(tag_ip, tag_alloc, f"variant {v}")

            open_in_place(v, key, nonce, aad, buf, tag_ip)
            self.assertEqual(bytes(buf), pt, f"variant {v}")

    def test_message_length_limit(self):
        # 2^32 - 1 blocks of 64 bytes from block 1: one more would wrap the counter.
        # The boundary is checked on the helper, so no 256 GiB buffer is needed.
        self.assertEqual(MAX_MESSAGE_LEN, (2**32 - 1) * 64)
        _check_len(0)
        _check_len(MAX_MESSAGE_LEN)
        with self.assertRaises(MessageTooLongError):
            _check_len(MAX_MESSAGE_LEN + 1)


if __name__ == "__main__":
    unittest.main()
