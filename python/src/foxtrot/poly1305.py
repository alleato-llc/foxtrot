"""From-scratch Poly1305 one-time MAC (RFC 8439), verified against the RFC test
vectors. Arithmetic is modulo 2^130-5 in five 26-bit limbs (the standard reference
representation).

Poly1305 is a ONE-TIME MAC: each key must authenticate exactly one message. The
Poly1305 class is incremental; mac() is the one-shot wrapper. This is the Python
port of the foxtrot reference (Rust) poly1305 module.
"""

from __future__ import annotations

_MASK26 = 0x3FFFFFF
_MASK32 = 0xFFFFFFFF


def _u32(x: int) -> int:
    return x & _MASK32


class Poly1305:
    """Incremental Poly1305 state. Feed bytes with update(), read the tag with
    finalize()."""

    __slots__ = ("_r", "_s", "_h", "_pad", "_buffer", "_buffer_len")

    def __init__(self, key: bytes) -> None:
        """Start a MAC under the 32-byte one-time key (r in the low 16 bytes, s in
        the high 16)."""
        if len(key) != 32:
            raise ValueError(f"poly1305 key must be 32 bytes, got {len(key)}")
        t0 = int.from_bytes(key[0:4], "little")
        t1 = int.from_bytes(key[4:8], "little")
        t2 = int.from_bytes(key[8:12], "little")
        t3 = int.from_bytes(key[12:16], "little")
        r0 = t0 & 0x3FFFFFF
        r1 = ((t0 >> 26) | (t1 << 6)) & 0x3FFFF03
        r2 = ((t1 >> 20) | (t2 << 12)) & 0x3FFC0FF
        r3 = ((t2 >> 14) | (t3 << 18)) & 0x3F03FFF
        r4 = (t3 >> 8) & 0x00FFFFF
        self._r = [r0, r1, r2, r3, r4]
        self._s = [r1 * 5, r2 * 5, r3 * 5, r4 * 5]
        self._h = [0, 0, 0, 0, 0]
        self._pad = key[16:32]
        self._buffer = bytearray()
        self._buffer_len = 0

    def _block(self, chunk: bytes) -> None:
        """Absorb one block of 1..16 bytes. A full 16-byte block adds 2^128; a
        shorter (final) block puts the 1 bit just past its last byte."""
        r0, r1, r2, r3, r4 = self._r
        s1, s2, s3, s4 = self._s
        h0, h1, h2, h3, h4 = self._h

        blk = bytearray(17)
        blk[: len(chunk)] = chunk
        blk[len(chunk)] = 1
        t0 = int.from_bytes(blk[0:4], "little")
        t1 = int.from_bytes(blk[4:8], "little")
        t2 = int.from_bytes(blk[8:12], "little")
        t3 = int.from_bytes(blk[12:16], "little")
        hibit = blk[16]

        h0 += t0 & _MASK26
        h1 += ((t0 >> 26) | (t1 << 6)) & _MASK26
        h2 += ((t1 >> 20) | (t2 << 12)) & _MASK26
        h3 += ((t2 >> 14) | (t3 << 18)) & _MASK26
        h4 += (t3 >> 8) | (hibit << 24)

        d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        c = d0 >> 26
        h0 = d0 & _MASK26
        d1 += c
        c = d1 >> 26
        h1 = d1 & _MASK26
        d2 += c
        c = d2 >> 26
        h2 = d2 & _MASK26
        d3 += c
        c = d3 >> 26
        h3 = d3 & _MASK26
        d4 += c
        c = d4 >> 26
        h4 = d4 & _MASK26
        h0 += c * 5
        c = h0 >> 26
        h0 &= _MASK26
        h1 += c

        self._h = [h0, h1, h2, h3, h4]

    def update(self, data: bytes) -> None:
        """Feed message bytes. Full 16-byte blocks are absorbed immediately; a
        remainder is buffered until the next call or finalize()."""
        mv = memoryview(data)
        if self._buffer_len > 0:
            take = min(16 - self._buffer_len, len(mv))
            self._buffer += mv[:take]
            self._buffer_len += take
            mv = mv[take:]
            if self._buffer_len < 16:
                return
            self._block(bytes(self._buffer))
            self._buffer = bytearray()
            self._buffer_len = 0
        while len(mv) >= 16:
            self._block(mv[:16])
            mv = mv[16:]
        if len(mv) > 0:
            self._buffer = bytearray(mv)
            self._buffer_len = len(mv)

    def finalize(self) -> bytes:
        """Absorb any buffered final block and return the 16-byte tag."""
        if self._buffer_len > 0:
            self._block(bytes(self._buffer[: self._buffer_len]))
        h0, h1, h2, h3, h4 = self._h

        c = h1 >> 26
        h1 &= _MASK26
        h2 += c
        c = h2 >> 26
        h2 &= _MASK26
        h3 += c
        c = h3 >> 26
        h3 &= _MASK26
        h4 += c
        c = h4 >> 26
        h4 &= _MASK26
        h0 += c * 5
        c = h0 >> 26
        h0 &= _MASK26
        h1 += c

        # g = h - p (subtract 2^130-5); keep g if h >= p.
        g0 = h0 + 5
        c = g0 >> 26
        g0 &= _MASK26
        g1 = h1 + c
        c = g1 >> 26
        g1 &= _MASK26
        g2 = h2 + c
        c = g2 >> 26
        g2 &= _MASK26
        g3 = h3 + c
        c = g3 >> 26
        g3 &= _MASK26
        g4 = _u32(h4 + c - (1 << 26))  # u32 subtraction wraps

        mask = _u32((g4 >> 31) - 1)  # all-ones if h >= p (use g), else 0 (keep h)
        g0 &= mask
        g1 &= mask
        g2 &= mask
        g3 &= mask
        g4 &= mask
        nmask = (~mask) & _MASK32
        h0 = (h0 & nmask) | g0
        h1 = (h1 & nmask) | g1
        h2 = (h2 & nmask) | g2
        h3 = (h3 & nmask) | g3
        h4 = (h4 & nmask) | g4

        # Pack the 26-bit limbs into 32-bit words.
        h0 = _u32(h0 | (h1 << 26))
        h1 = _u32((h1 >> 6) | (h2 << 20))
        h2 = _u32((h2 >> 12) | (h3 << 14))
        h3 = _u32((h3 >> 18) | (h4 << 8))

        # tag = (h + s) mod 2^128.
        f = h0 + int.from_bytes(self._pad[0:4], "little")
        h0 = _u32(f)
        f = h1 + int.from_bytes(self._pad[4:8], "little") + (f >> 32)
        h1 = _u32(f)
        f = h2 + int.from_bytes(self._pad[8:12], "little") + (f >> 32)
        h2 = _u32(f)
        f = h3 + int.from_bytes(self._pad[12:16], "little") + (f >> 32)
        h3 = _u32(f)

        return (
            h0.to_bytes(4, "little")
            + h1.to_bytes(4, "little")
            + h2.to_bytes(4, "little")
            + h3.to_bytes(4, "little")
        )


def mac(key: bytes, msg: bytes) -> bytes:
    """Compute the 16-byte Poly1305 tag of msg under the 32-byte one-time key."""
    p = Poly1305(key)
    p.update(msg)
    return p.finalize()
