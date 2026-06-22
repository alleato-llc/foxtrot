"""FXS1 chunked streaming AEAD.

FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
built on foxtrot's existing one-shot ChaCha-Poly1305 primitive. It lets
arbitrarily large inputs be encrypted and decrypted in constant memory, on pipes,
with each chunk authenticated before its plaintext is released.

A file is ``header || segment_0 || segment_1 || ... || segment_last``. The 9-byte
header is ``"FXS1" || variant (1 byte) || chunkSize (u32 BE)``. From the key and
nonce a per-file subkey is derived with :func:`foxtrot.chacha.hchacha20`, so
per-chunk nonces are a pure counter with no reuse risk. Each segment is one
ordinary :func:`foxtrot.chacha20poly1305.seal` message over that subkey:

- The per-chunk round count is the variant's, except XChaCha20 maps to 20-round
  ChaCha20 (its "X" is already spent on the subkey step).
- The 12-byte per-chunk nonce is ``counter (11 bytes BE) || lastFlag (1 byte)``,
  where ``lastFlag`` is ``0x01`` on the final segment and ``0x00`` otherwise.
- Segment 0 authenticates ``header || userAad`` as its AAD; later segments use
  empty AAD.
- On disk a segment is ``chunkCiphertext || 16-byte tag``.

The one-shot :func:`seal` / :func:`open` remain the per-chunk primitive (and stay
pinned to the published RFC vectors); this layer only frames them. Truncation,
reordering, duplication, and splicing all change a nonce or drop the ``lastFlag``,
so they fail a tag and are detected.

This is the Python port of the foxtrot reference (Rust) stream module.
Educational and unaudited.
"""

from __future__ import annotations

from . import chacha
from .chacha20poly1305 import TAG_SIZE, AuthError, NonceSizeError, Variant
from .chacha20poly1305 import open as _open
from .chacha20poly1305 import seal as _seal

# The FXS1 header magic: ASCII "FXS1".
MAGIC = b"FXS1"

# The plaintext bytes per full chunk. The reference and all ports use 64 KiB.
CHUNK_SIZE = 65536

# The FXS1 header length in bytes (magic || variant || chunkSize).
HEADER_LEN = 9


class MalformedStreamError(Exception):
    """Raised for a malformed FXS1 stream: bad magic, unknown variant byte, a
    zero or short header, a segment too short to hold its tag, or a caller-supplied
    variant that disagrees with the header."""


def _variant_byte(variant: Variant) -> int:
    return int(variant)


def _variant_from_byte(b: int) -> Variant:
    try:
        return Variant(b)
    except ValueError:
        raise MalformedStreamError(f"unknown variant byte {b}")


def encode_header(variant: Variant) -> bytes:
    """Encode the 9-byte FXS1 header for ``variant`` and :data:`CHUNK_SIZE`."""
    return MAGIC + bytes([_variant_byte(variant)]) + CHUNK_SIZE.to_bytes(4, "big")


def decode_header(header: bytes) -> tuple[Variant, int]:
    """Decode and validate a 9-byte FXS1 header. Returns ``(variant, chunk_size)``.
    Raises :class:`MalformedStreamError` on a bad magic, unknown variant, short
    input, or a zero chunk size."""
    if len(header) < HEADER_LEN or header[0:4] != MAGIC:
        raise MalformedStreamError("not an FXS1 stream")
    variant = _variant_from_byte(header[4])
    chunk_size = int.from_bytes(header[5:9], "big")
    if chunk_size == 0:
        raise MalformedStreamError("chunk size is zero")
    return variant, chunk_size


def _derive_subkey(variant: Variant, key: bytes, nonce: bytes) -> bytearray:
    """Derive the per-file subkey: ``subkey = hchacha20(key, H)``, where ``H`` is
    ``nonce[0:16]`` for XChaCha20 and ``nonce[0:12] || 0x00000000`` otherwise.
    Raises :class:`NonceSizeError` if the nonce length is wrong for the variant.
    Returned as a wipeable bytearray."""
    if len(nonce) != variant.nonce_size():
        raise NonceSizeError(
            f"incorrect nonce length for variant: got {len(nonce)}, "
            f"want {variant.nonce_size()}"
        )
    if variant is Variant.XCHACHA20_POLY1305:
        h = nonce[0:16]
    else:
        h = nonce[0:12] + b"\x00\x00\x00\x00"
    return bytearray(chacha.hchacha20(key, h))


def _chunk_variant(variant: Variant) -> Variant:
    """The per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its extended
    nonce is already folded into the subkey); every other variant is unchanged."""
    if variant is Variant.XCHACHA20_POLY1305:
        return Variant.CHACHA20_POLY1305
    return variant


def _chunk_nonce(counter: int, is_last: bool) -> bytes:
    """The 12-byte per-chunk nonce: ``counter (11 bytes BE) || lastFlag (1 byte)``."""
    return counter.to_bytes(11, "big") + (b"\x01" if is_last else b"\x00")


def _wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


class StreamEncryptor:
    """FXS1 streaming encryptor. Buffers plaintext, emits each full non-last chunk
    from :meth:`update`, and seals the final chunk in :meth:`finalize`. Holds the
    per-file subkey; :meth:`finalize` wipes it."""

    def __init__(
        self, variant: Variant, key: bytes, nonce: bytes, aad: bytes = b""
    ) -> None:
        """Create an encryptor. Derives the subkey from ``key`` + ``nonce``; raises
        :class:`NonceSizeError` if the nonce length is wrong for ``variant``."""
        self._variant = variant
        self._chunk_variant = _chunk_variant(variant)
        self._subkey = _derive_subkey(variant, key, nonce)
        self._header = encode_header(variant)
        self._user_aad = bytes(aad)
        self._counter = 0
        self._buf = bytearray()
        self._finished = False

    @property
    def header(self) -> bytes:
        """The 9-byte FXS1 header to write before any segments."""
        return self._header

    def _aad_for_counter(self) -> bytes:
        if self._counter == 0:
            return self._header + self._user_aad
        return b""

    def _seal_chunk(self, plaintext: bytes, is_last: bool) -> bytes:
        aad = self._aad_for_counter()
        nonce = _chunk_nonce(self._counter, is_last)
        ct, tag = _seal(self._chunk_variant, bytes(self._subkey), nonce, aad, plaintext)
        self._counter += 1
        return ct + tag

    def update(self, data: bytes) -> bytes:
        """Buffer ``data`` and emit any full non-last chunks as ``ct || tag``. While
        STRICTLY more than one full chunk is buffered, a :data:`CHUNK_SIZE`-byte
        chunk is sealed as non-last. The trailing bytes are held back so the final
        chunk is always sealed by :meth:`finalize`."""
        if self._finished:
            raise ValueError("update called after finalize")
        self._buf.extend(data)
        out = bytearray()
        while len(self._buf) > CHUNK_SIZE:
            full = bytes(self._buf[:CHUNK_SIZE])
            del self._buf[:CHUNK_SIZE]
            out.extend(self._seal_chunk(full, False))
        return bytes(out)

    def finalize(self) -> bytes:
        """Seal the buffered remainder (``0..CHUNK_SIZE`` bytes) as the LAST chunk
        and return its ``ct || tag``. Always emits exactly one final segment, even
        for empty input. The encryptor must not be used after this."""
        if self._finished:
            raise ValueError("finalize called twice")
        self._finished = True
        out = self._seal_chunk(bytes(self._buf), True)
        _wipe(self._buf)
        _wipe(self._subkey)
        return out


class StreamDecryptor:
    """FXS1 streaming decryptor. Built from the file's header; verifies and decrypts
    one segment at a time. Holds the per-file subkey."""

    def __init__(
        self,
        variant: Variant | None,
        key: bytes,
        nonce: bytes,
        header: bytes,
        aad: bytes = b"",
    ) -> None:
        """Parse and validate ``header``, derive the subkey from ``key`` + ``nonce``,
        and start at counter 0. If ``variant`` is given it must equal the header's
        variant. Raises :class:`MalformedStreamError` (bad header or variant
        mismatch) or :class:`NonceSizeError`."""
        parsed_variant, _chunk_size = decode_header(header)
        if variant is not None and variant is not parsed_variant:
            raise MalformedStreamError(
                "supplied variant does not match the FXS1 header"
            )
        self._variant = parsed_variant
        self._chunk_variant = _chunk_variant(parsed_variant)
        self._subkey = _derive_subkey(parsed_variant, key, nonce)
        self._header = bytes(header[:HEADER_LEN])
        self._user_aad = bytes(aad)
        self._counter = 0

    @property
    def variant(self) -> Variant:
        """The variant read from the header."""
        return self._variant

    def _aad_for_counter(self) -> bytes:
        if self._counter == 0:
            return self._header + self._user_aad
        return b""

    def decrypt_chunk(self, segment: bytes, is_last: bool) -> bytes:
        """Verify and decrypt one segment (``ct || tag`` on disk). ``is_last`` marks
        the final segment, determined by the caller via I/O look-ahead. On success
        the counter advances and the plaintext is returned. A bad tag raises
        :class:`AuthError`; a segment shorter than the 16-byte tag raises
        :class:`MalformedStreamError`."""
        if len(segment) < TAG_SIZE:
            raise MalformedStreamError("segment too short to contain a tag")
        ct = segment[: len(segment) - TAG_SIZE]
        tag = segment[len(segment) - TAG_SIZE :]
        aad = self._aad_for_counter()
        nonce = _chunk_nonce(self._counter, is_last)
        pt = _open(self._chunk_variant, bytes(self._subkey), nonce, aad, ct, tag)
        self._counter += 1
        return pt

    def wipe(self) -> None:
        """Best-effort wipe of the per-file subkey."""
        _wipe(self._subkey)


__all__ = [
    "MAGIC",
    "CHUNK_SIZE",
    "HEADER_LEN",
    "MalformedStreamError",
    "encode_header",
    "decode_header",
    "StreamEncryptor",
    "StreamDecryptor",
]
