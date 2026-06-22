"""Poly1305 tests: the RFC 8439 tag vector and incremental-equals-one-shot."""

import unittest

from foxtrot import poly1305


def unhex(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", ""))


class TestPoly1305(unittest.TestCase):
    def test_rfc8439_tag(self):
        # Case 5: RFC 8439 section 2.5.2.
        key = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        msg = b"Cryptographic Forum Research Group"
        want = unhex("a8061dc1305136c6c22b8baf0c0127a9")
        self.assertEqual(poly1305.mac(key, msg), want)

    def test_incremental_matches_one_shot(self):
        # Case 6: incremental == one-shot across several chunk sizes.
        key = bytes([0x24] * 32)
        msg = bytes(range(200))
        want = poly1305.mac(key, msg)
        for step in (1, 3, 7, 16, 31, 64):
            p = poly1305.Poly1305(key)
            for i in range(0, len(msg), step):
                p.update(msg[i : i + step])
            self.assertEqual(p.finalize(), want, f"mismatch at step {step}")


if __name__ == "__main__":
    unittest.main()
