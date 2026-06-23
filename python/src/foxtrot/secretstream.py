"""Decrypt ("pull") side of libsodium's `crypto_secretstream_xchacha20poly1305`.

This is interop, not a foxtrot format: it lets `foxtrot decrypt` read files
produced by libsodium's secretstream. It adds NO new cryptography. It reuses
foxtrot's existing primitives (`hchacha20`, the ChaCha20 keystream via
chacha.block/chacha.apply at 20 rounds, and the incremental Poly1305); only the
libsodium-specific per-message framing and the rolling nonce/rekey state machine
live here.

secretstream is a streaming API, not a fixed file container: it defines a 24-byte
header and a sequence of messages, but not how a file lays them out. The common
convention (and what the CLI assumes) is fixed-size messages, so the caller drives
SecretStreamPull.pull one stored message at a time and is told the chunk size out
of band.

Decrypt only: foxtrot does not produce secretstream files. This is the Python port
of the foxtrot reference (Rust) secretstream module.
"""

from __future__ import annotations

import hmac

from . import chacha
from .poly1305 import Poly1305

# secretstream header length (a 24-byte init nonce).
HEADER_LEN = 24
# Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag.
A_LEN = 17

# Normal message tag.
TAG_MESSAGE = 0x00
# "Push" tag: marks a logical boundary; no special handling on decrypt.
TAG_PUSH = 0x01
# Rekey tag: the key is ratcheted after this message.
TAG_REKEY = 0x02
# Final tag: the last message of the stream.
TAG_FINAL = 0x03

_MASK32 = 0xFFFFFFFF


class MalformedStreamError(Exception):
    """Raised when the header or a message is too short / structurally invalid."""


class AuthError(Exception):
    """Raised when a message fails authentication. No plaintext is produced."""


def _wipe(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable secret buffer. Python cannot guarantee
    the interpreter holds no other copy, but zeroing the buffer we own keeps the
    secret from lingering at this address after use."""
    for i in range(len(buf)):
        buf[i] = 0


class SecretStreamPull:
    """The pull (decrypt) half of a secretstream. Holds the rolling subkey and
    12-byte nonce (a 4-byte little-endian counter then the 8-byte inonce). The
    subkey is held in a wipeable buffer; call close() (or use as a context manager)
    to wipe it when done."""

    __slots__ = ("_subkey", "_nonce")

    def __init__(self, key: bytes, header: bytes) -> None:
        """Initialize from the 32-byte key and the 24-byte stream header. The subkey
        is HChaCha20(key, header[0:16]), the counter starts at 1, and the inonce is
        header[16:24]. Raises MalformedStreamError if the header length is wrong."""
        if len(header) != HEADER_LEN:
            raise MalformedStreamError(
                f"secretstream header must be {HEADER_LEN} bytes, got {len(header)}"
            )
        self._subkey = bytearray(chacha.hchacha20(key, header[0:16]))
        nonce = bytearray(12)
        nonce[0] = 1  # counter = 1, little-endian
        nonce[4:12] = header[16:24]
        self._nonce = nonce

    def pull(self, message: bytes, ad: bytes = b"") -> tuple[bytes, int]:
        """Verify and decrypt one stored message (encTag || ciphertext || mac) with
        the given associated data, returning (plaintext, tag). The tag is verified
        before any plaintext is produced. Advances the rolling state, rekeying after
        a TAG_REKEY message (or a counter wrap), exactly as libsodium does. Raises
        MalformedStreamError if too short, AuthError on a tag mismatch."""
        if len(message) < A_LEN:
            raise MalformedStreamError(
                f"secretstream message must be at least {A_LEN} bytes, "
                f"got {len(message)}"
            )
        mlen = len(message) - A_LEN
        enc_tag = message[0]
        ciphertext = message[1 : 1 + mlen]
        mac = message[1 + mlen :]

        subkey = bytes(self._subkey)
        nonce = bytes(self._nonce)

        # One-time Poly1305 key: first 32 bytes of keystream block 0.
        otk = bytearray(chacha.block(subkey, 0, nonce, chacha.ROUNDS20)[:32])
        poly = Poly1305(bytes(otk))
        _wipe(otk)

        # aad || pad16 (AD is padded UP to a 16-byte boundary).
        poly.update(ad)
        poly.update(b"\x00" * ((16 - len(ad) % 16) % 16))

        # The 64-byte tag block: decrypt the tag byte (keystream at counter 1), then
        # authenticate the block with the ciphertext tag byte restored, matching the
        # push side.
        block = bytearray(64)
        block[0] = enc_tag
        block = bytearray(chacha.apply(subkey, 1, nonce, chacha.ROUNDS20, bytes(block)))
        tag = block[0]
        block[0] = enc_tag
        poly.update(bytes(block))

        # ciphertext, then libsodium's secretstream padding. Note the asymmetry,
        # verified against libsodium: the AD above is padded UP to a 16-byte
        # boundary, but here the ciphertext pad is mlen mod 16 (the remainder), NOT
        # (16 - mlen mod 16). The length field is 64 + mlen (the tag block plus the
        # message).
        poly.update(ciphertext)
        poly.update(b"\x00" * (mlen % 16))

        # len(aad) || len(64 + mlen), each 8-byte little-endian.
        poly.update(len(ad).to_bytes(8, "little"))
        poly.update((64 + mlen).to_bytes(8, "little"))

        expected = poly.finalize()
        if not hmac.compare_digest(expected, bytes(mac)):
            raise AuthError("secretstream authentication failed")

        # Verified: decrypt the body (keystream from counter 2).
        plaintext = chacha.apply(subkey, 2, nonce, chacha.ROUNDS20, ciphertext)

        # Roll the state: inonce ^= expected[0:8]; counter += 1 (little-endian).
        for j in range(8):
            self._nonce[4 + j] ^= expected[j]
        counter = (
            int.from_bytes(self._nonce[0:4], "little") + 1
        ) & _MASK32
        self._nonce[0:4] = counter.to_bytes(4, "little")

        # Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if
        # the counter wrapped to zero.
        if tag & TAG_REKEY != 0 or counter == 0:
            self._rekey()

        return plaintext, tag

    def _rekey(self) -> None:
        """Ratchet the key: derive a new subkey and inonce from a keystream block
        over subkey || inonce, then reset the counter to 1."""
        subkey = bytes(self._subkey)
        nonce = bytes(self._nonce)
        buf = bytearray(40)
        buf[0:32] = subkey
        buf[32:40] = self._nonce[4:12]
        buf = bytearray(chacha.apply(subkey, 0, nonce, chacha.ROUNDS20, bytes(buf)))
        self._subkey[:] = buf[0:32]
        self._nonce[4:12] = buf[32:40]
        self._nonce[0:4] = (1).to_bytes(4, "little")
        _wipe(buf)

    def close(self) -> None:
        """Best-effort wipe of the rolling subkey."""
        _wipe(self._subkey)

    def __enter__(self) -> "SecretStreamPull":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
