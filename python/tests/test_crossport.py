"""Cross-port fixtures: the four one-shot `seal` outputs (the RFC per-chunk
primitive) asserted through the library, the four FXS1 `foxtrot encrypt` outputs
asserted through the CLI entry points (in-process and via subprocess), and the
`signet` tag. The CLI now emits the FXS1 streaming format, not the bare ct||tag."""

import os
import subprocess
import sys
import unittest

from foxtrot import Variant, open, poly1305, seal
from foxtrot.cli import foxtrot as foxtrot_cli
from foxtrot.cli import signet as signet_cli

KEY_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
NONCE12_HEX = "000000000000000000000000"
NONCE24_HEX = "000000000000000000000000000000000000000000000000"
AAD_HEX = "f0f1f2f3"
PLAINTEXT = b"foxtrot cross-port vector"
PLAINTEXT_HEX = "666f7874726f742063726f73732d706f727420766563746f72"

ENCRYPT_FIXTURES = {
    "chacha8": (
        Variant.CHACHA8_POLY1305,
        NONCE12_HEX,
        "1075167bbaddcc7996db9cdd642705f6c2c403b81cb411f440954f321ee0bb5a7eedb07a1390c02235",
    ),
    "chacha12": (
        Variant.CHACHA12_POLY1305,
        NONCE12_HEX,
        "0a95e2d4f15406c0b82e7a214efcf32947fa2c9d4b7810277613138eaeadec62ce2f5adf369daf62e1",
    ),
    "chacha20": (
        Variant.CHACHA20_POLY1305,
        NONCE12_HEX,
        "7ed73a45df89d2f170133312dc6e3e488ac5d38384ce2f339e7701cc452b218529c101ffda6136f1c7",
    ),
    "xchacha20": (
        Variant.XCHACHA20_POLY1305,
        NONCE24_HEX,
        "f369f4b39ee7913975fc104a9f3b4e854ec88de51ff33964b9db8440ad6e248b8d2494d24cae73be46",
    ),
}

# FXS1 `foxtrot encrypt` outputs (header + one final segment) from STREAMING_SPEC.md.
FXS1_FIXTURES = {
    "chacha8": (
        NONCE12_HEX,
        "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af73"
        "71c7a52442ca2363433ed3266a62442abe",
    ),
    "chacha12": (
        NONCE12_HEX,
        "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab0"
        "2503996c3e65de25b01235bffd5631050",
    ),
    "chacha20": (
        NONCE12_HEX,
        "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6"
        "20be7bd1d260fd70b991543b30845c5f3",
    ),
    "xchacha20": (
        NONCE24_HEX,
        "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6"
        "299cd618d08c1ff5a10f88a24e7947cdb",
    ),
}

SIGNET_TAG_HEX = "83cd6bfd223adbc282d0066c8cc53223"


class TestCrossPortLibrary(unittest.TestCase):
    def test_encrypt_fixtures(self):
        key = bytes.fromhex(KEY_HEX)
        aad = bytes.fromhex(AAD_HEX)
        self.assertEqual(PLAINTEXT.hex(), PLAINTEXT_HEX)
        for name, (variant, nonce_hex, want_hex) in ENCRYPT_FIXTURES.items():
            nonce = bytes.fromhex(nonce_hex)
            ct, tag = seal(variant, key, nonce, aad, PLAINTEXT)
            self.assertEqual((ct + tag).hex(), want_hex, name)
            # decrypt round-trips
            framed = bytes.fromhex(want_hex)
            got = open(variant, key, nonce, aad, framed[:-16], framed[-16:])
            self.assertEqual(got, PLAINTEXT, name)

    def test_signet_tag_fixture(self):
        key = bytes.fromhex(KEY_HEX)
        self.assertEqual(poly1305.mac(key, PLAINTEXT).hex(), SIGNET_TAG_HEX)


class TestCrossPortCLIInProcess(unittest.TestCase):
    """Drive main(argv) directly, capturing stdout/stdin via redirection."""

    def _run_foxtrot(self, argv, stdin_bytes):
        import io

        class _FakeStream:
            def __init__(self, data=b""):
                self.buffer = io.BytesIO(data)

        old_stdin, old_stdout = sys.stdin, sys.stdout
        sys.stdin = _FakeStream(stdin_bytes)
        out = _FakeStream()
        sys.stdout = out
        try:
            rc = foxtrot_cli.main(argv)
        finally:
            sys.stdin, sys.stdout = old_stdin, old_stdout
        return rc, out.buffer.getvalue()

    def test_encrypt_chacha20_fixture(self):
        _, want_hex = FXS1_FIXTURES["chacha20"]
        rc, out = self._run_foxtrot(
            [
                "encrypt",
                "--key",
                KEY_HEX,
                "--nonce",
                NONCE12_HEX,
                "--variant",
                "chacha20",
                "--aad",
                AAD_HEX,
            ],
            PLAINTEXT,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out.hex(), want_hex)

    def test_decrypt_recovers_plaintext(self):
        _, want_hex = FXS1_FIXTURES["chacha20"]
        rc, out = self._run_foxtrot(
            [
                "decrypt",
                "--key",
                KEY_HEX,
                "--nonce",
                NONCE12_HEX,
                "--aad",
                AAD_HEX,
            ],
            bytes.fromhex(want_hex),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, PLAINTEXT)


class TestCrossPortCLISubprocess(unittest.TestCase):
    """Exercise the actual CLI module entry points as subprocesses."""

    def _env(self):
        env = dict(os.environ)
        src = os.path.join(os.path.dirname(os.path.dirname(__file__)), "src")
        env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
        return env

    def test_foxtrot_encrypt_all_fixtures(self):
        env = self._env()
        for name, (nonce_hex, want_hex) in FXS1_FIXTURES.items():
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "foxtrot.cli.foxtrot",
                    "encrypt",
                    "--key",
                    KEY_HEX,
                    "--nonce",
                    nonce_hex,
                    "--variant",
                    name,
                    "--aad",
                    AAD_HEX,
                ],
                input=PLAINTEXT,
                capture_output=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.hex(), want_hex, name)

            # decrypt round-trip
            dec = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "foxtrot.cli.foxtrot",
                    "decrypt",
                    "--key",
                    KEY_HEX,
                    "--nonce",
                    nonce_hex,
                    "--variant",
                    name,
                    "--aad",
                    AAD_HEX,
                ],
                input=bytes.fromhex(want_hex),
                capture_output=True,
                env=env,
            )
            self.assertEqual(dec.returncode, 0, dec.stderr)
            self.assertEqual(dec.stdout, PLAINTEXT, name)

    def test_signet_tag_fixture(self):
        env = self._env()
        proc = subprocess.run(
            [sys.executable, "-m", "foxtrot.cli.signet", "--key", KEY_HEX],
            input=PLAINTEXT,
            capture_output=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.decode().strip(), SIGNET_TAG_HEX)

    def test_signet_verify_match_and_mismatch(self):
        env = self._env()
        ok = subprocess.run(
            [
                sys.executable,
                "-m",
                "foxtrot.cli.signet",
                "--key",
                KEY_HEX,
                "--verify",
                SIGNET_TAG_HEX,
            ],
            input=PLAINTEXT,
            capture_output=True,
            env=env,
        )
        self.assertEqual(ok.returncode, 0)
        self.assertEqual(ok.stdout, b"")

        bad = subprocess.run(
            [
                sys.executable,
                "-m",
                "foxtrot.cli.signet",
                "--key",
                KEY_HEX,
                "--verify",
                "00" * 16,
            ],
            input=PLAINTEXT,
            capture_output=True,
            env=env,
        )
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(bad.stdout, b"")


if __name__ == "__main__":
    unittest.main()
