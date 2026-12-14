"""foxtrot: a from-scratch ChaCha-Poly1305 AEAD family.

This is the Python port of the foxtrot reference (Rust). It is byte-for-byte
cross-compatible with the Rust, Go, and TypeScript ports.

Educational and unaudited. Verified against published test vectors (RFC 8439 for
ChaCha20-Poly1305, draft-irtf-cfrg-xchacha-03 for XChaCha20/HChaCha20) plus
cross-port known-answer tests for the reduced-round variants, but not audited. For
production use, prefer an audited library.
"""

from __future__ import annotations

from . import chacha, poly1305
from .chacha20poly1305 import (
    KEY_SIZE,
    MAX_MESSAGE_LEN,
    TAG_SIZE,
    AuthError,
    MessageTooLongError,
    NonceSizeError,
    Variant,
    open,
    open_in_place,
    seal,
    seal_in_place,
)

__all__ = [
    "chacha",
    "poly1305",
    "Variant",
    "AuthError",
    "NonceSizeError",
    "MessageTooLongError",
    "KEY_SIZE",
    "TAG_SIZE",
    "MAX_MESSAGE_LEN",
    "seal",
    "open",
    "seal_in_place",
    "open_in_place",
]

__version__ = "0.1.0"
