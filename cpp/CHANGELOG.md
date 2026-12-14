# Changelog - C++ port

Changes to the **C++ port only** (`cpp/`). Cross-cutting changes (project docs, the
CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records
the C++-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- The RFC 8439 per-message limit: `foxtrot::aead::max_message_len` (2^38 - 64
  bytes, that is (2^32 - 1) * 64) and a new `Error::MessageTooLong`. Every one-shot
  seal and open (allocating and in-place) checks the message length (excluding the
  tag) first, through the new `check_message_len`, before deriving a key or touching
  (or copying) the buffer, because a longer message would wrap the 32-bit block
  counter and reuse keystream, including the block the one-time Poly1305 key comes
  from. The comparison is 64-bit, so it is correct on 32-bit targets. Tested at the
  boundary; the CLI reports it as "a chunk is too long for one message". The
  `foxtrot` and `signet` help text now opens with a note that the implementation is
  educational and unaudited.

- libsodium `crypto_secretstream_xchacha20poly1305` decrypt interop
  (`foxtrot::secretstream`): `SecretStreamPull::make(key, header)` and
  `pull(message, ad)` reproduce libsodium's per-message framing and rolling
  nonce/rekey state machine on top of the existing ChaCha20 keystream and
  incremental Poly1305 (no new cryptography). Decrypt-only: foxtrot does not produce
  secretstream files. secretstream is a streaming API, not a fixed file container, so
  the caller supplies the chunk size out of band; a wrong chunk size fails
  authentication (loud, not silent). The subkey is wiped on destruction.
- `foxtrot decrypt --format secretstream` with `--chunk-size <N>` (default 4096):
  reads the 24-byte header, pulls fixed `chunk + 17` byte messages until FINAL,
  removes any `--out` file and exits 1 on authentication failure or truncation.
  `encrypt --format secretstream` is rejected (decrypt-only). The new `--format`
  flag defaults to `fxs1`; the fxs1 path, other flags, `--version`, `--help`, and key
  wipe/mlock are unchanged, and `signet` is untouched.
- secretstream tests: decrypt the `single`/`multi`/`rekey`/`empty` fixtures from
  `../tests/secretstream/` (asserting plaintext and tag sequences), plus tamper
  rejection, wrong-chunk-size rejection, and short-header rejection.
- FXS1 chunked streaming format (`foxtrot::stream`): `encode_header`/`decode_header`,
  `StreamEncryptor` (`header`/`update`/`finalize`), and `StreamDecryptor`
  (`decrypt_chunk`). A file is a 9-byte header (`"FXS1" || variant || chunkSize u32
  BE`, chunkSize 65536) followed by per-chunk AEAD segments (`ct || 16-byte tag`)
  over a per-file `hchacha20`-derived subkey, with a `counter (11 bytes BE) ||
  lastFlag` nonce and the header + user AAD bound into chunk 0. The one-shot
  `seal`/`open` stay the unchanged per-chunk primitive (still pinned to the RFC
  vectors). New `Error::MalformedStream` for a bad header, variant mismatch, or
  truncated segment. Byte-for-byte compatible with the Rust/Go/TypeScript ports.
- Streaming tests: round-trips at sizes around the chunk boundary
  (chunkSize-1/chunkSize/chunkSize+1/2x/3x+123), empty input, exact-multiple (no
  extra trailing segment), truncation and tamper detection, update-chunking
  independence, header validation, and the four FXS1 cross-port encrypt fixtures.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 chunked streaming format instead of
  the bare `ciphertext || tag` layout. Both directions stream in constant memory and
  work on pipes: `encrypt` writes the header then each sealed chunk as it is produced;
  `decrypt` verifies each chunk before releasing its plaintext, using one-segment
  look-ahead to mark the last, and on authentication failure removes the `--out` file
  and exits 1 with `foxtrot: authentication failed`. `signet` is unchanged.
- Secret-memory hygiene: the library now zeroes its transient derived secrets (the
  one-time Poly1305 key and, for XChaCha20, the HChaCha20 inner key) after use in
  `seal`/`open` via a compiler-resistant volatile wipe, and the `foxtrot`/`signet`
  CLIs `mlock` the decoded 32-byte key buffer (best-effort; failure is ignored) and
  `munlock` + wipe it on every exit path. The caller-owned key argument is never
  wiped, and copies the OS or compiler may hold elsewhere cannot be reached.

### Added

- The `chacha`, `poly1305`, and `chacha20poly1305` modules (C++23): from-scratch
  ChaCha (8/12/20 rounds plus HChaCha20), Poly1305, and the ChaCha-Poly1305 AEAD
  family, byte-for-byte compatible with the Rust/Go/TypeScript/C/Python/Zig ports.
  Standard library only: no third-party crypto, no external dependencies. Verified
  against the RFC 8439 vectors (ChaCha20 block/encryption, Poly1305 tag, the AEAD) and
  the `draft-irtf-cfrg-xchacha-03` vectors (HChaCha20 subkey, XChaCha20-Poly1305
  AEAD).
- `foxtrot::aead::Variant` (`ChaCha8Poly1305`, `ChaCha12Poly1305`,
  `ChaCha20Poly1305`, `XChaCha20Poly1305`) with `nonce_size`, allocation-free
  `seal_in_place`/`open_in_place`, and allocating `seal`/`open`. All four return
  `std::expected`, so a wrong nonce length (`Error::NonceSize`) or a failed
  authentication (`Error::Open`) is a typed error, never silent wrong output. Tag
  comparison on open is constant-time.
- The `foxtrot` and `signet` CLIs, matching the cross-port contract: `foxtrot`
  encrypts/decrypts with the shared ciphertext-followed-by-tag framing, `signet`
  computes or constant-time-verifies a Poly1305 one-time MAC. Both support
  `-h`/`--help` and `--version` (`0.1.0`); errors go to stderr prefixed `foxtrot: ` /
  `signet: ` with exit code 1.
- A CMake build (C++23, `-Wall -Wextra`, Release default) producing `libfoxtrot.a`,
  the two CLI executables, and a `foxtrot_test` runner wired into `ctest`. The test
  runner covers all required cases (the RFC and draft vectors, the reduced-round
  known-answers, every-variant round-trips and tamper rejection, wrong nonce length,
  the empty-message edge case, in-place vs allocating agreement) plus the four
  cross-port encrypt fixtures and the signet tag fixture.
