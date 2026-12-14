"""From-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
reduced-round and XChaCha20 variants), built from the chacha and poly1305 modules.

All variants share one construction: the cipher mints a fresh one-time Poly1305 key
per message (keystream block 0), encrypts from block 1, and authenticates the
associated data and ciphertext together. The Variant only changes how the keystream
is produced; Poly1305 itself is unaffected. ChaCha20Poly1305 is the standard (RFC
8439) and XChaCha20Poly1305 is the IETF-draft extended-nonce construction, both
verified against published vectors; the ChaCha8/12 variants are nonstandard with no
official vectors.

The *_in_place functions operate on a bytearray; seal/open allocate and return new
bytes. This is the Python port of the foxtrot reference (Rust).
"""

from __future__ import annotations

import hmac
from enum import IntEnum

from . import chacha, poly1305

KEY_SIZE = 32
TAG_SIZE = 16

# The longest message one seal or open can take, in bytes: 2^38 - 64, the RFC 8439
# limit. The data is encrypted from keystream block 1 and the block counter is 32
# bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer message would wrap
# the counter to 0 and reuse keystream, including the block the one-time Poly1305
# key comes from.
MAX_MESSAGE_LEN = (1 << 38) - 64


class Variant(IntEnum):
    """Selects a member of the ChaCha-Poly1305 family. The integer values are the
    cross-port variant indices and must not change."""

    # 8-round ChaCha (12-byte nonce). Nonstandard.
    CHACHA8_POLY1305 = 0
    # 12-round ChaCha (12-byte nonce). Nonstandard.
    CHACHA12_POLY1305 = 1
    # The standard, RFC 8439 (12-byte nonce).
    CHACHA20_POLY1305 = 2
    # The extended-nonce variant (24-byte nonce).
    XCHACHA20_POLY1305 = 3

    def nonce_size(self) -> int:
        """The nonce length the variant expects (12, or 24 for XChaCha20)."""
        if self is Variant.XCHACHA20_POLY1305:
            return 24
        return 12

    def _rounds(self) -> int:
        if self is Variant.CHACHA8_POLY1305:
            return chacha.ROUNDS8
        if self is Variant.CHACHA12_POLY1305:
            return chacha.ROUNDS12
        return chacha.ROUNDS20


class AuthError(Exception):
    """Raised when authentication fails (wrong key, AAD, or tampering). On open,
    no plaintext is emitted."""


class NonceSizeError(Exception):
    """Raised when the nonce length does not match the variant."""


class MessageTooLongError(Exception):
    """Raised when a message is longer than MAX_MESSAGE_LEN, so the 32-bit block
    counter would wrap and reuse keystream."""


def _check_len(length: int) -> None:
    """Refuse a message the 32-bit block counter cannot cover."""
    if length > MAX_MESSAGE_LEN:
        raise MessageTooLongError(
            f"message too long: {length} bytes, the limit is {MAX_MESSAGE_LEN}"
        )


def _wipe(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable secret buffer. Python cannot guarantee
    the interpreter holds no other copy, but zeroing the buffer we own keeps the
    secret from lingering at this address after use."""
    for i in range(len(buf)):
        buf[i] = 0


def _resolve(
    variant: Variant, key: bytes, nonce: bytes
) -> tuple[bytearray, bytes, int]:
    """Map a variant and caller nonce to the inner (key, 12-byte nonce, rounds)
    actually fed to ChaCha. For XChaCha20 it runs the HChaCha20 derivation. The
    returned inner key is a mutable bytearray so the caller can wipe it after use
    (defense in depth); the nonce is not secret."""
    if len(nonce) != variant.nonce_size():
        raise NonceSizeError(
            f"incorrect nonce length for variant: got {len(nonce)}, "
            f"want {variant.nonce_size()}"
        )
    if variant is Variant.XCHACHA20_POLY1305:
        # hchacha20 returns immutable bytes; copy into a wipeable buffer.
        inner_key = bytearray(chacha.hchacha20(key, nonce[0:16]))
        inner_nonce = b"\x00\x00\x00\x00" + nonce[16:24]
        return inner_key, inner_nonce, chacha.ROUNDS20
    return bytearray(key), bytes(nonce), variant._rounds()


def _poly_key(key: bytes, nonce: bytes, rounds: int) -> bytearray:
    """Derive the one-time Poly1305 key (keystream block 0) into a wipeable
    bytearray."""
    return bytearray(chacha.block(key, 0, nonce, rounds)[:32])


def _compute_tag(otk: bytes | bytearray, aad: bytes, ciphertext: bytes) -> bytes:
    """Authenticate aad and ciphertext the RFC way: aad || pad16 || ciphertext ||
    pad16 || u64le(len aad) || u64le(len ct), fed incrementally so nothing is
    assembled in memory."""
    p = poly1305.Poly1305(otk)
    p.update(aad)
    p.update(b"\x00" * ((16 - len(aad) % 16) % 16))
    p.update(ciphertext)
    p.update(b"\x00" * ((16 - len(ciphertext) % 16) % 16))
    lens = len(aad).to_bytes(8, "little") + len(ciphertext).to_bytes(8, "little")
    p.update(lens)
    return p.finalize()


def _check_key(key: bytes) -> None:
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes, got {len(key)}")


def seal_in_place(
    variant: Variant, key: bytes, nonce: bytes, aad: bytes, buf: bytearray
) -> bytes:
    """Encrypt and authenticate in place: buf holds the plaintext on entry and the
    ciphertext on return; the 16-byte tag is returned. Raises NonceSizeError if the
    nonce length is wrong for the variant, or MessageTooLongError if buf is longer
    than MAX_MESSAGE_LEN; buf is unchanged on error."""
    _check_len(len(buf))
    _check_key(key)
    k, n, rounds = _resolve(variant, key, nonce)
    otk = _poly_key(k, n, rounds)
    try:
        buf[:] = chacha.apply(k, 1, n, rounds, bytes(buf))
        return _compute_tag(otk, aad, bytes(buf))
    finally:
        # Best-effort wipe of the transient one-time key and inner key.
        _wipe(otk)
        _wipe(k)


def open_in_place(
    variant: Variant,
    key: bytes,
    nonce: bytes,
    aad: bytes,
    buf: bytearray,
    tag: bytes,
) -> None:
    """Verify and decrypt in place: buf holds the ciphertext on entry and, on
    success, the plaintext on return. Raises AuthError (leaving buf unchanged) if
    the tag does not match, and MessageTooLongError if buf is longer than
    MAX_MESSAGE_LEN."""
    _check_len(len(buf))
    _check_key(key)
    k, n, rounds = _resolve(variant, key, nonce)
    otk = _poly_key(k, n, rounds)
    try:
        expected = _compute_tag(otk, aad, bytes(buf))
        if not hmac.compare_digest(expected, bytes(tag)):
            raise AuthError("message authentication failed")
        buf[:] = chacha.apply(k, 1, n, rounds, bytes(buf))
    finally:
        # Best-effort wipe of the transient one-time key and inner key.
        _wipe(otk)
        _wipe(k)


def seal(
    variant: Variant, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes
) -> tuple[bytes, bytes]:
    """Encrypt and authenticate, returning (ciphertext, tag)."""
    buf = bytearray(plaintext)
    tag = seal_in_place(variant, key, nonce, aad, buf)
    return bytes(buf), tag


def open(
    variant: Variant,
    key: bytes,
    nonce: bytes,
    aad: bytes,
    ciphertext: bytes,
    tag: bytes,
) -> bytes:
    """Verify and decrypt, returning the plaintext or raising AuthError."""
    buf = bytearray(ciphertext)
    open_in_place(variant, key, nonce, aad, buf, tag)
    return bytes(buf)
