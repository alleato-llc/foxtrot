# Changelog - Haskell port

Changes to the **Haskell port only** (`haskell/`). Cross-cutting changes (project
docs, the AEAD output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this
file records the Haskell-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `maxMessageLen` (2^38 - 64 bytes, the RFC 8439 per-message limit), the
  `messageTooLong` error string, and the `checkLen` helper in
  `Foxtrot.ChaChaPoly1305`: `seal` and `open` return `Left messageTooLong` for a
  longer message before deriving any key, since the 32-bit block counter would
  wrap and reuse keystream. The `foxtrot` CLI reports it as "a chunk is too long
  for one message". Both CLIs' `--help` now opens with a note that the
  implementation is educational and unaudited.
- Decrypt-only interop with libsodium's `crypto_secretstream_xchacha20poly1305`
  (`Foxtrot.SecretStream`): a pure pull state (`initPull`, `pull`) that reuses the
  existing ChaCha20 keystream, HChaCha20, and Poly1305. It adds no new
  cryptography, only libsodium's per-message MAC framing (note the asymmetric
  padding: the associated data is padded up to a 16-byte boundary, but the
  ciphertext is padded by `mlen mod 16`, with a `64 + mlen` length field) and the
  rolling nonce/rekey state machine. The `foxtrot` CLI gains
  `--format <fxs1|secretstream>` (default `fxs1`) and `--chunk-size <n>` (default
  4096); `decrypt --format secretstream` reads a 24-byte header and fixed
  `chunk + 17`-byte messages, stops at the FINAL tag, and on an auth or
  malformed/truncated-stream failure deletes the `--out` file and exits 1.
  `encrypt --format secretstream` is an error (foxtrot does not produce
  secretstream files). secretstream is a streaming API, not a fixed container: the
  chunk size is not stored in the stream and must be supplied; a wrong size fails
  the first message's authentication. The fxs1 path, flags, `--version`, `--help`,
  and `signet` are unchanged.
- secretstream decrypt tests in the suite: decrypt the four libsodium fixtures in
  `../tests/secretstream/` (asserting plaintext and tag sequence, including the
  mlen=37 `single` case that exercises the remainder padding), plus tamper,
  wrong-chunk-size, short-header, and truncated-stream rejection.
- The FXS1 chunked streaming format (`Foxtrot.Stream`): a STREAM construction over
  the existing one-shot `seal`/`open`, so arbitrarily large inputs encrypt and
  decrypt in constant memory, on pipes, with each chunk authenticated before its
  plaintext is released. A file is a 9-byte header (`"FXS1" || variant ||
  chunkSize`) followed by authenticated segments; a per-file subkey is derived with
  HChaCha20 so per-chunk nonces are a pure 11-byte counter plus a last-flag byte.
  The module exposes pure chunk helpers (`encodeHeader`, `decodeHeader`,
  `deriveSubkey`, `chunkVariant`, `chunkNonce`, `sealChunk`, `openChunk`) and an IO
  driver (`streamEncrypt`, `streamDecrypt`) over `Handle`s. Added the `directory`
  dependency (a GHC boot library) so the CLI can delete a partial `--out` file.
- Streaming tests in the suite: FXS1 header encode/decode and validation; round-trips
  at sizes around the chunk boundary (chunkSize-1, chunkSize, chunkSize+1,
  2*chunkSize, 3*chunkSize+123, empty) for every variant; empty and exact-multiple
  framing; truncation and tamper detection; and the four cross-port FXS1 fixtures
  reproduced via the pure chunk helpers.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 streaming format instead of the
  bare RFC `ciphertext || tag` layout. Both directions stream in constant memory and
  work on stdin/stdout pipes (binary mode). `decrypt` verifies each chunk before
  emitting it and, on an authentication or malformed-stream failure, deletes the
  `--out` file (if any) and exits 1 with `foxtrot: authentication failed`. The
  library's one-shot `seal`/`open` are unchanged (still pinned to the RFC vectors)
  and serve as the per-chunk primitive. `signet` is unchanged.

### Added (earlier, initial port)

- Initial Haskell port (Cabal package `foxtrot`, built with GHC): a library plus
  the `foxtrot` and `signet` CLIs, byte-for-byte cross-compatible with the other
  ports. Standard library only (`base` + `bytestring`); no third-party crypto.
- From-scratch primitives, each verified against the same vectors as the Rust
  reference: the ChaCha stream cipher (8/12/20 rounds) and HChaCha20
  (`Foxtrot.ChaCha`), and the Poly1305 one-time MAC in five 26-bit limbs
  (`Foxtrot.Poly1305`). Native `Word32`/`Word64` wrapping arithmetic; the hot path
  is strict (BangPatterns, strict folds).
- The ChaCha-Poly1305 AEAD family in four variants (`Foxtrot.ChaChaPoly1305`):
  ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305, sharing one construction (fresh
  one-time Poly1305 key from keystream block 0, encrypt from block 1, authenticate
  `aad || pad16 || ciphertext || pad16 || u64le(len aad) || u64le(len ct)`). `seal`
  returns `(ciphertext, tag)`; `open` verifies in constant time and returns
  `Either String` on auth failure or wrong nonce length rather than throwing.
- A test suite (`cabal test`): a small assert-based runner covering the RFC 8439
  and XChaCha20/HChaCha20 draft vectors, the ChaCha8/12 and ChaCha8/12-Poly1305
  known-answer bytes pinned to the Rust reference, incremental-vs-one-shot
  Poly1305, per-variant round-trips with tamper/wrong-AAD rejection,
  wrong-nonce-length rejection, the empty-message edge case, plus the four
  cross-port CLI encrypt fixtures and the signet tag fixture.

### Notes

- Secret handling is caller-managed (GC-managed `ByteString`s, no wipe, no memory
  locking), like the Python and Java ports; weaker than the Rust/C/Zig/Go ports.
- The reduced-round ChaCha8/12 variants are nonstandard with no official vectors
  and are never a default.
