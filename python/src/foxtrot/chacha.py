"""From-scratch ChaCha stream cipher (RFC 8439). A pure ARX design (add / rotate /
xor) with no lookup tables. The round count is selectable: ROUNDS20 is the standard
ChaCha20 (verified against the RFC test vectors); ROUNDS12 and ROUNDS8 are
reduced-round speed variants with smaller security margins and no official test
vectors. HChaCha20 derives a subkey for the XChaCha20 extended-nonce construction.

This is the Python port of the foxtrot reference (Rust) chacha module.
"""

from __future__ import annotations

# The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian.
_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)

_MASK32 = 0xFFFFFFFF

# Supported round counts. The value is the round count; internally it is run as
# half that many column+diagonal double-rounds.
ROUNDS8 = 8
ROUNDS12 = 12
ROUNDS20 = 20


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _MASK32


def _quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _permute(s: list[int], rounds: int) -> None:
    """Apply rounds/2 column+diagonal double-rounds to the working state."""
    for _ in range(rounds // 2):
        # Column rounds.
        _quarter_round(s, 0, 4, 8, 12)
        _quarter_round(s, 1, 5, 9, 13)
        _quarter_round(s, 2, 6, 10, 14)
        _quarter_round(s, 3, 7, 11, 15)
        # Diagonal rounds.
        _quarter_round(s, 0, 5, 10, 15)
        _quarter_round(s, 1, 6, 11, 12)
        _quarter_round(s, 2, 7, 8, 13)
        _quarter_round(s, 3, 4, 9, 14)


def _init_state(key: bytes, counter: int, nonce: bytes) -> list[int]:
    state = list(_CONSTANTS)
    for i in range(8):
        state.append(int.from_bytes(key[i * 4 : i * 4 + 4], "little"))
    state.append(counter & _MASK32)
    for i in range(3):
        state.append(int.from_bytes(nonce[i * 4 : i * 4 + 4], "little"))
    return state


def block(key: bytes, counter: int, nonce: bytes, rounds: int) -> bytes:
    """Produce one 64-byte keystream block for the 32-byte key, 32-bit block
    counter, 96-bit (12-byte) nonce, and round count."""
    state = _init_state(key, counter, nonce)
    working = list(state)
    _permute(working, rounds)
    out = bytearray(64)
    for i in range(16):
        word = (working[i] + state[i]) & _MASK32
        out[i * 4 : i * 4 + 4] = word.to_bytes(4, "little")
    return bytes(out)


def apply(key: bytes, counter: int, nonce: bytes, rounds: int, data: bytes) -> bytes:
    """XOR ChaCha keystream into data, starting at counter. Encryption and
    decryption are the same operation. Returns a new bytes object."""
    out = bytearray(data)
    blk = 0
    offset = 0
    n = len(out)
    while offset < n:
        ks = block(key, (counter + blk) & _MASK32, nonce, rounds)
        end = min(offset + 64, n)
        for j in range(end - offset):
            out[offset + j] ^= ks[j]
        offset = end
        blk += 1
    return bytes(out)


def hchacha20(key: bytes, nonce: bytes) -> bytes:
    """Derive a 256-bit subkey from the 32-byte key and a 16-byte nonce, for the
    XChaCha20 extended-nonce construction. Runs the 20-round ChaCha permutation on
    constants||key||nonce and returns the eight words that do not contain the key
    (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds."""
    state = list(_CONSTANTS)
    for i in range(8):
        state.append(int.from_bytes(key[i * 4 : i * 4 + 4], "little"))
    for i in range(4):
        state.append(int.from_bytes(nonce[i * 4 : i * 4 + 4], "little"))
    working = list(state)
    _permute(working, ROUNDS20)
    words = (
        working[0],
        working[1],
        working[2],
        working[3],
        working[12],
        working[13],
        working[14],
        working[15],
    )
    out = bytearray(32)
    for i in range(8):
        out[i * 4 : i * 4 + 4] = words[i].to_bytes(4, "little")
    return bytes(out)
