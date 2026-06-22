# Changelog - Haskell port

Changes to the **Haskell port only** (`haskell/`). Cross-cutting changes (project
docs, the AEAD output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this
file records the Haskell-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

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
