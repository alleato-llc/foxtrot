# Changelog - C++ port

Changes to the **C++ port only** (`cpp/`). Cross-cutting changes (project docs, the
CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records
the C++-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Changed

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
