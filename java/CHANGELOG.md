# Changelog - Java port

Changes to the **Java port only** (`java/`). Cross-cutting changes (project docs, the
CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records
the Java-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- `ChaChaPoly1305.MAX_MESSAGE_LEN` (2^38 - 64 bytes, the RFC 8439 per-message
  limit) and an unchecked `MessageTooLongException`: `seal`, `open`,
  `sealInPlace`, and `openInPlace` refuse a longer message before deriving any key,
  since the 32-bit block counter would wrap and reuse keystream. A Java array
  cannot reach that length, so the check is for parity with the other ports. Both
  CLIs' `--help` now opens with a note that the implementation is educational and
  unaudited.
- libsodium `crypto_secretstream_xchacha20poly1305` decrypt interop. The new
  `SecretStream` class (`SecretStream.Pull` with `pull(message, ad)` returning a
  `Message(plaintext, tag)`) verifies and decrypts one stored message at a time,
  reusing the existing `ChaCha` (20-round `block`/`apply`, `hChaCha20`) and
  `Poly1305` primitives plus `MessageDigest.isEqual` for the constant-time compare.
  It implements only libsodium's per-message MAC framing and the rolling
  nonce/rekey state machine; no new cryptography. The per-message MAC pads the
  associated data up to a 16-byte boundary but pads the ciphertext by `mlen % 16`
  (the remainder, verified against libsodium), with a `64 + mlen` length field.
  Decrypt-only: foxtrot does not produce secretstream files.
- The `foxtrot` CLI gains `--format <fxs1|secretstream>` (default `fxs1`) and
  `--chunk-size <N>` (default 4096). With `--format secretstream` it decrypts a
  libsodium secretstream: read the 24-byte header, then read fixed `chunk + A_LEN`
  byte messages, verify-and-decrypt each, and stop at the FINAL tag. secretstream is
  a streaming API, not a fixed file container, so the chunk size is supplied out of
  band; a wrong `--chunk-size` fails the first message's authentication, EOF before
  FINAL is a truncation error, and on failure it deletes any `--out` file and exits
  1. `encrypt --format secretstream` is rejected. The FXS1 path, flags, `--version`,
  `--help`, key wiping, and `signet` are unchanged.
- `SecretStreamTest`: decrypts the libsodium ground-truth fixtures in
  `tests/secretstream/` (single/empty/multi/rekey), asserts the recovered plaintext
  and tag sequence, and checks that a tampered message, a wrong chunk size, and a
  bad/short header are all rejected.

- The `Stream` class: the FXS1 chunked streaming format (the STREAM construction over
  the existing one-shot AEAD). A 9-byte header (`"FXS1" || variant || chunkSize u32
  BE`, chunkSize 65536) then authenticated chunks; a per-file subkey via HChaCha20 so
  per-chunk nonces are a pure 11-byte counter plus a last-segment flag, and XChaCha20
  maps to 20-round ChaCha20 per chunk. `StreamEncryptor` (`header()`, `update`,
  `finalizeStream`) and `StreamDecryptor` (`decryptChunk(segment, isLast)`), plus
  `encodeHeader`/`decodeHeader`. Reuses `seal`/`open` as the per-chunk primitive.
- `MalformedStreamException` for a bad FXS1 header, a header-vs-`--variant` mismatch,
  or a segment too short to hold its tag (distinct from `AuthenticationException`).
- Streaming tests: the FXS1 single-chunk known-answer fixtures (all four variants),
  round-trips at sizes around the chunk boundary and at multiples, empty plaintext,
  the exact-multiple no-extra-segment rule, truncation and tamper detection, and
  update()-chunking independence.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 chunked streaming format instead of
  the bare `ciphertext || tag` layout. Both directions stream in constant memory over
  buffered streams (64 KiB blocks) and work on pipes; `decrypt` uses one-segment
  look-ahead to mark the last chunk, verifies before writing each chunk, and on an
  auth failure deletes any `--out` file and exits 1 with `foxtrot: authentication
  failed`. The library `seal`/`open` (the RFC-vector-pinned primitive) and `signet`
  are unchanged.

- Best-effort secret-memory hygiene: the AEAD zeroes its transient derived key
  material (one-time Poly1305 key, XChaCha20 subkey/inner key) with `Arrays.fill`
  after use, and both CLIs wipe their decoded 32-byte key `byte[]` in a `finally`
  block. Not a guarantee (the JVM may have copied the bytes, the `--key` String cannot
  be wiped, and there is no memory locking).

### Added

- The `com.alleato.foxtrot` package: from-scratch `ChaCha` (8/12/20 rounds plus
  HChaCha20), `Poly1305` (five 26-bit limbs), and the `ChaChaPoly1305` AEAD with all
  four variants (`Variant` enum in cross-port order). Standard library only, no
  third-party runtime dependency. The AEAD has `sealInPlace`/`openInPlace` forms and
  the allocating `seal`/`open`. Verified against RFC 8439 and the
  draft-irtf-cfrg-xchacha-03 vectors, plus the cross-port known-answer tests for the
  reduced-round variants. Tag comparison on open is constant-time via
  `MessageDigest.isEqual`.
- The `foxtrot` CLI (`com.alleato.foxtrot.cli.Foxtrot`): `encrypt`/`decrypt` over
  files or stdio with `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus
  `-h`/`--help` and `--version`. Output framing is ciphertext followed by the 16-byte
  tag, matching the other ports.
- The `signet` CLI (`com.alleato.foxtrot.cli.Signet`): Poly1305 one-time MAC over a
  file or stdin, printing the tag as lowercase hex or verifying an expected tag in
  constant time (exit 0 on match, 1 on mismatch).
- Gradle build producing two runnable jars, `build/libs/foxtrot.jar` and
  `build/libs/signet.jar`, each with a `Main-Class` manifest.
- A JUnit5 test suite covering the RFC 8439 and XChaCha20 draft vectors, the
  reduced-round known-answer tests, incremental-vs-one-shot Poly1305, every-variant
  round-trips and tampering rejection, wrong nonce length, the empty-message edge
  case, in-place vs allocating agreement, and the cross-port encrypt and signet
  fixtures.
