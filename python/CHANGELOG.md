# Changelog - Python port

Changes to the **Python port only** (`python/`). Cross-cutting changes (project docs,
the CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file
records the Python-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- `MAX_MESSAGE_LEN` (2^38 - 64 bytes, the RFC 8439 per-message limit) and
  `MessageTooLongError`: `seal`, `open`, `seal_in_place`, and `open_in_place` now
  refuse a longer message before deriving any key, since the 32-bit block counter
  would wrap and reuse keystream. Both CLIs' `--help` now opens with a note that
  the implementation is educational and unaudited.
- `foxtrot.secretstream`: decrypt-only interop with libsodium's
  `crypto_secretstream_xchacha20poly1305`. A `SecretStreamPull(key, header)` class
  with `pull(message, ad=b"") -> (plaintext, tag)` reuses the existing HChaCha20,
  ChaCha20 keystream, and incremental Poly1305; only the libsodium per-message
  framing and the rolling nonce / rekey state machine are new. Exports `HEADER_LEN`
  (24), `A_LEN` (17), the `TAG_*` constants, `MalformedStreamError`, and `AuthError`.
  This adds no new cryptography and foxtrot does not produce secretstream files. The
  per-message MAC pads associated data up to a 16-byte boundary but pads the
  ciphertext by `mlen % 16` (the remainder), with length field `64 + mlen`, matching
  libsodium.
- The `foxtrot` CLI gains `--format <fxs1|secretstream>` (default `fxs1`) and
  `--chunk-size <N>` (default 4096). `decrypt --format secretstream` reads a 24-byte
  header then fixed `chunk + 17`-byte messages, verifies and decrypts each, and stops
  at the FINAL tag; an input that ends before FINAL is a truncated-stream error and a
  wrong `--chunk-size` fails authentication (loud, not silent). On auth failure it
  deletes any `--out` file and exits 1. `encrypt --format secretstream` is an error
  (decrypt-only). The fxs1 path, other flags, `--help`, `--version`, key wiping, and
  `signet` are unchanged.
- secretstream tests (`tests/test_secretstream.py`): decrypt the cross-port libsodium
  fixtures (`single`/`multi`/`rekey`/`empty`) asserting plaintext and the tag
  sequence, plus tamper, wrong-chunk-size, bad-header, and short-message rejection.
- `foxtrot.stream`: the FXS1 chunked streaming format (the STREAM construction over
  the existing one-shot AEAD). It exports `encode_header`/`decode_header`,
  `StreamEncryptor` (with a `header` property and `update`/`finalize`),
  `StreamDecryptor` (with `decrypt_chunk(segment, is_last)`), `MalformedStreamError`,
  and the `MAGIC`/`CHUNK_SIZE` (65536)/`HEADER_LEN` constants. A per-file subkey is
  derived from the key and nonce with HChaCha20; per-chunk nonces are
  `counter (11 bytes BE) || lastFlag`; segment 0 authenticates the header and the
  user AAD; XChaCha20 maps to ChaCha20 for the per-chunk round count.
- Streaming tests (`tests/test_stream.py`): header encode/decode, the FXS1
  single-chunk known-answers, round-trips at sizes around the chunk boundary plus a
  >1 MiB case, the empty and exact-multiple edge cases, truncation and tamper
  detection, variant-mismatch and short-segment rejection, and update() chunking
  independence.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 chunked streaming format instead of
  the bare `ciphertext || tag` layout. Both directions stream in constant memory and
  work on pipes: `encrypt` writes the 9-byte header then each sealed chunk; `decrypt`
  reads the header then `chunkSize + 16`-byte segments with one-segment look-ahead,
  verifies each chunk before writing it, and on a failed tag deletes any `--out` file
  and exits 1 with `foxtrot: authentication failed`. The one-shot `seal`/`open`
  library API is unchanged and still pinned to the RFC vectors. `signet` is unchanged.
  Flags, `--help`, and `--version` are unchanged. This is a coordinated cross-port
  change to the CLI on-disk format (see the Core changelog).
- Cross-port fixtures (`tests/test_crossport.py`): the CLI-output fixtures now assert
  the FXS1 `foxtrot encrypt` bytes; the library `seal` fixtures (the RFC per-chunk
  primitive) are retained.

- Best-effort secret-memory hygiene: the `foxtrot` and `signet` CLIs now hold the
  decoded `--key` in a `bytearray` and overwrite it to zero after the operation, and
  the library zeros the transient one-time Poly1305 key and the XChaCha20 inner key
  after use. No output bytes or public API changed. Limitations: CPython may retain
  other copies (the immutable `--key` string and any `bytes` the API copies into
  cannot be wiped) and there is no `mlock`, so keys may still reach swap.

### Added

- The `foxtrot.chacha`, `foxtrot.poly1305`, and `foxtrot.chacha20poly1305` modules:
  from-scratch ChaCha (8/12/20 rounds plus HChaCha20), Poly1305 (five 26-bit limbs),
  and the ChaCha-Poly1305 AEAD family. Pure Python, standard library only, no
  third-party dependencies. ChaCha uses `int.from_bytes`/`to_bytes` with `& 0xffffffff`
  masking for 32-bit ARX.
- `foxtrot.Variant` (`CHACHA8_POLY1305`, `CHACHA12_POLY1305`, `CHACHA20_POLY1305`,
  `XCHACHA20_POLY1305`) selecting the AEAD member, with `nonce_size()` (12, or 24 for
  XChaCha20). The reduced-round ChaCha8/12 variants are nonstandard with no official
  vectors and are never a default.
- `seal` / `open` (allocating) and `seal_in_place` / `open_in_place` (operating on a
  `bytearray`). The tag check on open is constant-time via `hmac.compare_digest`;
  failure raises `AuthError` and emits no plaintext. A wrong nonce length for the
  variant raises `NonceSizeError`.
- The `foxtrot` CLI (`foxtrot.cli.foxtrot`): `encrypt`/`decrypt` over files or stdio
  with `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus `--help`/`--version`.
  Output framing is ciphertext followed by the 16-byte tag, matching the other ports.
- The `signet` CLI (`foxtrot.cli.signet`): Poly1305 one-time MAC over a file or stdin,
  printing the tag as hex or verifying an expected tag in constant time (`--verify`).
- Console script entry points `foxtrot` and `signet` (via `pyproject.toml`).
- A `unittest` test suite (also discoverable by pytest) covering the RFC 8439 and
  XChaCha20 draft vectors, the cross-port reduced-round known-answers, round-trips,
  tampering and wrong-AAD rejection, nonce-length checks, the empty edge case,
  in-place vs allocating agreement, and the cross-port CLI encrypt and signet
  fixtures (asserted through the library and via subprocess).
