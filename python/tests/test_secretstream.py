"""libsodium crypto_secretstream_xchacha20poly1305 decrypt interop tests.

Decrypts the cross-port fixtures in tests/secretstream/ (real libsodium output),
asserting the recovered plaintext and the tag sequence, plus the rejection cases:
a tampered message, a wrong chunk size, and a bad header. These exercise the pull
state machine including the libsodium ciphertext pad (mlen % 16, the remainder)
and the rekey ratchet. The standard RFC/FXS1 tests live elsewhere and stay green.
"""

import os
import unittest

from foxtrot.secretstream import (
    A_LEN,
    AuthError,
    MalformedStreamError,
    SecretStreamPull,
    TAG_FINAL,
    TAG_MESSAGE,
    TAG_REKEY,
)

# Shared fixture key (00..1f), matching SECRETSTREAM_SPEC.md.
KEY = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

# Fixtures live at <repo>/tests/secretstream/, computed from this file's location.
_FIXTURE_DIR = os.path.join(
    os.path.dirname(__file__), "..", "..", "tests", "secretstream"
)

# (name, chunk size, expected tag sequence).
_FIXTURES = [
    ("single", 4096, [TAG_FINAL]),
    ("multi", 64, [TAG_MESSAGE, TAG_MESSAGE, TAG_MESSAGE, TAG_FINAL]),
    ("rekey", 64, [TAG_MESSAGE, TAG_REKEY, TAG_MESSAGE, TAG_FINAL]),
    ("empty", 4096, [TAG_FINAL]),
]


def _read_fixture(name):
    with open(os.path.join(_FIXTURE_DIR, name + ".ss"), "rb") as f:
        ss = f.read()
    with open(os.path.join(_FIXTURE_DIR, name + ".pt"), "rb") as f:
        pt = f.read()
    return ss, pt


def _decrypt(ss_bytes, chunk_size):
    """Drive the puller over a fixed-chunk stream, returning (plaintext, tags)."""
    header, body = ss_bytes[:24], ss_bytes[24:]
    pull = SecretStreamPull(KEY, header)
    seg_len = chunk_size + A_LEN
    out = bytearray()
    tags = []
    offset = 0
    while offset < len(body):
        message = body[offset : offset + seg_len]
        offset += len(message)
        plaintext, tag = pull.pull(message)
        out += plaintext
        tags.append(tag)
        if tag == TAG_FINAL:
            break
    return bytes(out), tags


class TestSecretStreamFixtures(unittest.TestCase):
    def test_decrypt_fixtures(self):
        for name, chunk_size, expected_tags in _FIXTURES:
            with self.subTest(fixture=name):
                ss_bytes, pt = _read_fixture(name)
                plaintext, tags = _decrypt(ss_bytes, chunk_size)
                self.assertEqual(plaintext, pt)
                self.assertEqual(tags, expected_tags)
                self.assertEqual(tags[-1], TAG_FINAL)

    def test_empty_plaintext(self):
        ss_bytes, pt = _read_fixture("empty")
        self.assertEqual(pt, b"")
        plaintext, tags = _decrypt(ss_bytes, 4096)
        self.assertEqual(plaintext, b"")
        self.assertEqual(tags, [TAG_FINAL])


class TestSecretStreamRejection(unittest.TestCase):
    def test_tampered_message_rejected(self):
        ss_bytes, _ = _read_fixture("single")
        tampered = bytearray(ss_bytes)
        # Flip a byte inside the first message's ciphertext (past the 24-byte
        # header and the 1-byte encrypted tag).
        tampered[30] ^= 0x01
        with self.assertRaises(AuthError):
            _decrypt(bytes(tampered), 4096)

    def test_wrong_chunk_size_rejected(self):
        # multi was encrypted with chunk size 64; decrypting with 4096 misaligns
        # the first message and fails authentication, not a silent misdecode.
        ss_bytes, _ = _read_fixture("multi")
        with self.assertRaises(AuthError):
            _decrypt(ss_bytes, 4096)

    def test_bad_header_rejected(self):
        with self.assertRaises(MalformedStreamError):
            SecretStreamPull(KEY, b"\x00" * 23)
        with self.assertRaises(MalformedStreamError):
            SecretStreamPull(KEY, b"")

    def test_short_message_rejected(self):
        ss_bytes, _ = _read_fixture("single")
        pull = SecretStreamPull(KEY, ss_bytes[:24])
        with self.assertRaises(MalformedStreamError):
            pull.pull(b"\x00" * (A_LEN - 1))


if __name__ == "__main__":
    unittest.main()
