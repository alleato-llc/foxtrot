"""FXS1 streaming tests: header encode/decode, single-chunk known-answers against
the cross-port fixtures, round-trips across chunk boundaries, the empty and
exact-multiple edge cases, truncation and tamper detection, and update() chunking
independence. The one-shot seal/open primitive is exercised by test_aead.py and
stays pinned to the RFC vectors."""

import unittest

from foxtrot import AuthError, NonceSizeError, Variant
from foxtrot.stream import (
    CHUNK_SIZE,
    HEADER_LEN,
    MalformedStreamError,
    StreamDecryptor,
    StreamEncryptor,
    decode_header,
    encode_header,
)
from foxtrot.chacha20poly1305 import TAG_SIZE

KEY = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)
NONCE12 = bytes(12)
NONCE24 = bytes(24)
AAD = bytes.fromhex("f0f1f2f3")

ALL_VARIANTS = [
    Variant.CHACHA8_POLY1305,
    Variant.CHACHA12_POLY1305,
    Variant.CHACHA20_POLY1305,
    Variant.XCHACHA20_POLY1305,
]


def nonce_for(variant: Variant) -> bytes:
    if variant is Variant.XCHACHA20_POLY1305:
        return NONCE24
    return NONCE12


def encrypt_all(variant: Variant, aad: bytes, plaintext: bytes) -> bytes:
    """Encrypt end to end in a single update, returning the whole FXS1 file."""
    enc = StreamEncryptor(variant, KEY, nonce_for(variant), aad)
    out = bytearray(enc.header)
    out.extend(enc.update(plaintext))
    out.extend(enc.finalize())
    return bytes(out)


def decrypt_all(variant, aad: bytes, file: bytes) -> bytes:
    """Decrypt a whole FXS1 file with the one-segment look-ahead the CLI uses."""
    seg_len = CHUNK_SIZE + TAG_SIZE
    header, body = file[:HEADER_LEN], file[HEADER_LEN:]
    dec = StreamDecryptor(variant, KEY, nonce_for(variant), header, aad)
    out = bytearray()
    while True:
        take = min(len(body), seg_len)
        segment, rest = body[:take], body[take:]
        is_last = len(rest) == 0
        out.extend(dec.decrypt_chunk(segment, is_last))
        if is_last:
            break
        body = rest
    return bytes(out)


# Cross-port FXS1 fixtures from STREAMING_SPEC.md (header + one final segment).
FXS1_FIXTURES = {
    Variant.CHACHA8_POLY1305: (
        NONCE12,
        "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af73"
        "71c7a52442ca2363433ed3266a62442abe",
    ),
    Variant.CHACHA12_POLY1305: (
        NONCE12,
        "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab0"
        "2503996c3e65de25b01235bffd5631050",
    ),
    Variant.CHACHA20_POLY1305: (
        NONCE12,
        "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6"
        "20be7bd1d260fd70b991543b30845c5f3",
    ),
    Variant.XCHACHA20_POLY1305: (
        NONCE24,
        "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6"
        "299cd618d08c1ff5a10f88a24e7947cdb",
    ),
}

PLAINTEXT = b"foxtrot cross-port vector"


class TestHeader(unittest.TestCase):
    def test_encode_decode_round_trip(self):
        for v in ALL_VARIANTS:
            header = encode_header(v)
            self.assertEqual(len(header), HEADER_LEN)
            variant, chunk_size = decode_header(header)
            self.assertEqual(variant, v)
            self.assertEqual(chunk_size, CHUNK_SIZE)

    def test_decode_rejects_bad_magic_unknown_variant_short(self):
        with self.assertRaises(MalformedStreamError):
            decode_header(b"XXXX\x02\x00\x01\x00\x00")
        with self.assertRaises(MalformedStreamError):
            decode_header(b"FXS1\xff\x00\x01\x00\x00")
        with self.assertRaises(MalformedStreamError):
            decode_header(b"FXS1\x02")
        with self.assertRaises(MalformedStreamError):
            # Zero chunk size.
            decode_header(b"FXS1\x02\x00\x00\x00\x00")


class TestFixtures(unittest.TestCase):
    def test_single_chunk_known_answer(self):
        for variant, (nonce, want_hex) in FXS1_FIXTURES.items():
            enc = StreamEncryptor(variant, KEY, nonce, AAD)
            out = enc.header + enc.update(PLAINTEXT) + enc.finalize()
            self.assertEqual(out.hex(), want_hex, str(variant))
            # header(9) + ct(len pt) + tag(16)
            self.assertEqual(len(out), HEADER_LEN + len(PLAINTEXT) + TAG_SIZE)
            self.assertEqual(decrypt_all(variant, AAD, out), PLAINTEXT, str(variant))


class TestRoundTrips(unittest.TestCase):
    def test_sizes_around_boundary(self):
        cs = CHUNK_SIZE
        sizes = [cs - 1, cs, cs + 1, 2 * cs, 3 * cs + 123]
        for v in ALL_VARIANTS:
            for n in sizes:
                pt = bytes((i % 251) for i in range(n))
                file = encrypt_all(v, AAD, pt)
                got = decrypt_all(v, AAD, file)
                self.assertEqual(got, pt, f"{v} size {n}")

    def test_empty(self):
        for v in ALL_VARIANTS:
            file = encrypt_all(v, AAD, b"")
            # One empty final segment: just the 16-byte tag on disk.
            self.assertEqual(len(file), HEADER_LEN + TAG_SIZE)
            self.assertEqual(decrypt_all(v, AAD, file), b"")

    def test_exact_multiple_no_extra_segment(self):
        cs = CHUNK_SIZE
        v = Variant.CHACHA20_POLY1305
        pt = bytes((i % 251) for i in range(2 * cs))
        file = encrypt_all(v, AAD, pt)
        # Exactly two segments, each cs + TAG_SIZE; no extra empty trailing segment.
        self.assertEqual(len(file), HEADER_LEN + 2 * (cs + TAG_SIZE))
        self.assertEqual(decrypt_all(v, AAD, file), pt)

    def test_large_over_one_mib(self):
        v = Variant.CHACHA20_POLY1305
        pt = bytes((i % 256) for i in range(1024 * 1024 + 777))
        file = encrypt_all(v, AAD, pt)
        self.assertEqual(decrypt_all(v, AAD, file), pt)


class TestDetection(unittest.TestCase):
    def test_truncation_detected(self):
        cs = CHUNK_SIZE
        v = Variant.CHACHA20_POLY1305
        pt = bytes((i % 251) for i in range(2 * cs + 7))
        file = encrypt_all(v, AAD, pt)
        # Drop the final partial segment; the now-final full segment carries
        # lastFlag=0, so its tag fails.
        truncated = file[: HEADER_LEN + 2 * (cs + TAG_SIZE)]
        with self.assertRaises(AuthError):
            decrypt_all(v, AAD, truncated)
        # Chop the trailing byte of the last tag: auth failure.
        with self.assertRaises(AuthError):
            decrypt_all(v, AAD, file[:-1])

    def test_tamper_detected(self):
        cs = CHUNK_SIZE
        v = Variant.CHACHA20_POLY1305
        pt = bytes((i % 251) for i in range(cs + 50))
        file = encrypt_all(v, AAD, pt)

        # Flip a byte in the first segment's ciphertext.
        t1 = bytearray(file)
        t1[HEADER_LEN + 5] ^= 0x01
        with self.assertRaises(AuthError):
            decrypt_all(v, AAD, bytes(t1))

        # Flip the header variant byte: segment 0's AAD changes.
        t2 = bytearray(file)
        t2[4] ^= 0x01
        with self.assertRaises((AuthError, MalformedStreamError)):
            decrypt_all(v, AAD, bytes(t2))

        # Flip a byte in the final segment's tag.
        t3 = bytearray(file)
        t3[-1] ^= 0x01
        with self.assertRaises(AuthError):
            decrypt_all(v, AAD, bytes(t3))

    def test_wrong_aad_detected(self):
        v = Variant.CHACHA20_POLY1305
        file = encrypt_all(v, AAD, b"hello world")
        with self.assertRaises(AuthError):
            decrypt_all(v, bytes.fromhex("ffffffff"), file)

    def test_variant_mismatch_rejected(self):
        file = encrypt_all(Variant.CHACHA20_POLY1305, AAD, b"x")
        with self.assertRaises(MalformedStreamError):
            StreamDecryptor(
                Variant.CHACHA8_POLY1305, KEY, NONCE12, file[:HEADER_LEN], AAD
            )

    def test_short_segment_malformed(self):
        dec = StreamDecryptor(
            None, KEY, NONCE12, encode_header(Variant.CHACHA20_POLY1305), AAD
        )
        with self.assertRaises(MalformedStreamError):
            dec.decrypt_chunk(b"\x00\x00\x00\x00", True)

    def test_bad_nonce_length(self):
        with self.assertRaises(NonceSizeError):
            StreamEncryptor(Variant.CHACHA20_POLY1305, KEY, NONCE24, AAD)


class TestUpdateIndependence(unittest.TestCase):
    def test_arbitrary_update_sizes_equal_single_update(self):
        cs = CHUNK_SIZE
        v = Variant.CHACHA20_POLY1305
        pt = bytes((i % 251) for i in range(3 * cs + 123))
        reference = encrypt_all(v, AAD, pt)

        for step in [1, 7, 1000, cs - 1, cs, cs + 1, 100_000]:
            enc = StreamEncryptor(v, KEY, nonce_for(v), AAD)
            out = bytearray(enc.header)
            off = 0
            while off < len(pt):
                end = min(off + step, len(pt))
                out.extend(enc.update(pt[off:end]))
                off = end
            out.extend(enc.finalize())
            self.assertEqual(bytes(out), reference, f"step {step}")


if __name__ == "__main__":
    unittest.main()
