# foxtrot (Python)

A from-scratch ChaCha-Poly1305 AEAD family in pure Python, standard library only.
This is the Python port of the foxtrot reference (Rust); it is byte-for-byte
cross-compatible with the Rust, Go, and TypeScript ports.

> Educational and unaudited. Verified against published test vectors (RFC 8439 for
> ChaCha20-Poly1305, draft-irtf-cfrg-xchacha-03 for XChaCha20/HChaCha20) plus
> cross-port known-answer tests for the reduced-round variants, but not audited. For
> real use, prefer an audited library.

## What it is

The AEAD is the integrated RFC style: the cipher mints a fresh one-time Poly1305 key
per message from keystream block 0, encrypts the data from block 1 on, and
authenticates the associated data and ciphertext together
(`aad || pad16 || ciphertext || pad16 || len(aad) || len(ciphertext)`). The tag
comparison is constant-time (`hmac.compare_digest`).

The from-scratch primitives:

- `foxtrot.chacha` — ChaCha block / apply (8, 12, 20 rounds) and HChaCha20.
- `foxtrot.poly1305` — Poly1305 one-time MAC (five 26-bit limbs).
- `foxtrot.chacha20poly1305` — the AEAD over four variants.
- `foxtrot.stream` — the FXS1 chunked streaming format layered on the AEAD.

## Variants

The AEAD is selected by a `Variant`. The integer values are the cross-port variant
indices and must not change:

- `Variant.CHACHA8_POLY1305` (0) — 8-round ChaCha, 12-byte nonce. Nonstandard, no
  official vectors.
- `Variant.CHACHA12_POLY1305` (1) — 12-round ChaCha, 12-byte nonce. Nonstandard, no
  official vectors.
- `Variant.CHACHA20_POLY1305` (2) — the standard (RFC 8439), 12-byte nonce.
- `Variant.XCHACHA20_POLY1305` (3) — extended-nonce, 24-byte nonce; standard,
  draft-verified.

The variant only changes how the ChaCha keystream is produced; Poly1305, the tag
computation, and the framing are identical for all four. The reduced-round ChaCha8/12
variants have smaller security margins and no official test vectors. Do not use them
as a default.

A wrong nonce length for the variant raises `NonceSizeError`, never a crash.

## Library usage

```python
import foxtrot

key = bytes(32)               # use a real random key
nonce = bytes(12)             # 24 bytes for XChaCha20; never reuse with a key
aad = b"header"

ct, tag = foxtrot.seal(foxtrot.Variant.CHACHA20_POLY1305, key, nonce, aad, b"hello")
pt = foxtrot.open(foxtrot.Variant.CHACHA20_POLY1305, key, nonce, aad, ct, tag)
```

`seal` / `open` allocate and return new bytes. `seal_in_place` / `open_in_place`
operate on a `bytearray` in place. `open` and `open_in_place` raise `AuthError` on a
failed tag check and emit no plaintext.

Poly1305 is a ONE-TIME MAC: each key authenticates exactly one message, and reuse is
a complete break. The AEAD handles this by deriving a fresh key per message; if you
use `foxtrot.poly1305` directly, that invariant is yours to keep.

## FXS1 streaming format

`foxtrot.stream` implements FXS1, the chunked streaming AEAD the CLI uses on disk. It
is the STREAM construction (as in age and libsodium's secretstream) layered on the
one-shot `seal`/`open` primitive, so arbitrarily large inputs encrypt and decrypt in
constant memory, on pipes, with each chunk authenticated before its plaintext is
released.

A file is a 9-byte header (`"FXS1" || variant byte || chunkSize u32 BE`, chunk size
65536) followed by authenticated segments. A per-file subkey is derived from the key
and nonce with HChaCha20, so per-chunk nonces are a pure counter
(`counter (11 bytes BE) || lastFlag`) with no reuse risk. Each segment is one ordinary
ChaCha-Poly1305 message (XChaCha20 maps to ChaCha20 for the per-chunk round count,
since its extended nonce is already spent on the subkey); segment 0 authenticates the
header and the user's AAD. Truncation, reordering, and tampering all change a nonce or
drop the last-segment flag, so they fail a tag.

`StreamEncryptor(variant, key, nonce, aad)` exposes a `header` and an
`update(data) -> bytes` / `finalize() -> bytes` pair; `StreamDecryptor(variant, key,
nonce, header, aad)` exposes `decrypt_chunk(segment, is_last) -> bytes`, raising
`AuthError` on a bad tag and `MalformedStreamError` on a bad header or short segment.
The one-shot `seal`/`open` are unchanged and stay pinned to the RFC vectors.

## The CLIs

`foxtrot` is the AEAD tool:

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

`--variant` is `chacha8|chacha12|chacha20|xchacha20` (default `chacha20`). `--key` is
32 bytes (64 hex chars), `--nonce` is 12 bytes (24 hex chars), or 24 bytes for
xchacha20. `encrypt` writes an FXS1 stream (the header followed by authenticated
chunks) and `decrypt` reads one back, both in constant memory and on pipes. On a
failed tag, `decrypt` writes nothing further, deletes any `--out` file, and exits 1
with `foxtrot: authentication failed`. This FXS1 format is a cross-port contract: any
port's output decrypts with any other port's CLI. (It replaces the earlier bare
`ciphertext || tag` layout; the per-chunk crypto still matches the RFC vectors.)

### libsodium secretstream interop (decrypt only)

`foxtrot decrypt --format secretstream` reads files produced by libsodium's
`crypto_secretstream_xchacha20poly1305`. This is interop, not a foxtrot format: it
adds no new cryptography (it reuses HChaCha20, the ChaCha20 keystream, and the
incremental Poly1305) and foxtrot does NOT produce secretstream files, so
`encrypt --format secretstream` is an error.

```
foxtrot decrypt --format secretstream --key <hex> --chunk-size <N> [--in <path>] [--out <path>]
```

`--format` is `fxs1` (default) or `secretstream`. For secretstream only `--key` is
used; `--nonce`, `--variant`, and `--aad` do not apply. secretstream is a streaming
API, not a fixed file container: it defines a 24-byte header and a sequence of
messages but not how a file lays them out. The CLI assumes fixed-size messages, so
`--chunk-size <N>` (default 4096) is the plaintext size each message was encrypted
with, supplied out of band. A wrong `--chunk-size` misaligns the first message and
fails authentication (loud, not silent), so it is not guessed. On auth failure or a
stream that ends before its FINAL message, `decrypt` writes nothing further, deletes
any `--out` file, and exits 1.

The library entry point is `foxtrot.secretstream.SecretStreamPull(key, header)` with
`pull(message, ad=b"") -> (plaintext, tag)`; it raises `MalformedStreamError` on a
bad header or short message and `AuthError` on a tag mismatch.

`signet` is the Poly1305 one-time MAC tool:

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

It prints the 16-byte tag as hex, or with `--verify <hex>` compares in constant time
(exit 0 on match, 1 on mismatch). Poly1305 is a one-time MAC, not a hash function.

Both binaries accept `--help` and `--version`.

## Secret memory

Best-effort only. The CLIs (`foxtrot` and `signet`) decode `--key` into a `bytearray`
and overwrite every byte to zero after the operation (in a `finally`); the library
likewise zeros the transient one-time Poly1305 key and the XChaCha20 inner key after
use. This is defense in depth, not a guarantee: CPython may keep other copies of the
key (the immutable `--key` hex string and any `bytes` the public API copies it into
cannot be wiped), and there is no memory locking (`mlock`), so the key may be paged to
swap. For caller-owned keys passed into the library, wiping is the caller's
responsibility.

## Install and run

Requires Python 3.11 or newer; no third-party dependencies.

```
pip install -e .         # installs the foxtrot and signet console scripts
```

To run from a checkout without installing, set `PYTHONPATH=src`.

## Tests

The suite uses the standard library `unittest`, so it runs with zero third-party
dependencies:

```
python3 -m unittest discover -s tests -v
```

pytest also discovers the same tests (`pip install -e ".[dev]"` then `pytest`).
