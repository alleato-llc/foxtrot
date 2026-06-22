# Changelog - C port

Changes to the **C port only** (`c/`). Cross-cutting changes (project docs, the CLI
output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records the
C-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Changed

- Secret-memory hygiene: the AEAD now wipes its transient derived key material (the
  one-time Poly1305 key and the inner/XChaCha20 key) after seal/open with a
  compiler-resistant volatile wipe (`src/secmem.h`, freestanding-safe), leaving the
  caller's key argument untouched; the `foxtrot` and `signet` CLIs wipe their decoded
  32-byte key buffer before exit and `mlock` it best-effort (POSIX `<sys/mman.h>`,
  failure ignored). No output bytes or public API changed.

### Added

- The `chacha`, `poly1305`, and `chacha20poly1305` modules (C17): from-scratch
  ChaCha (8/12/20 rounds plus HChaCha20), Poly1305, and the ChaCha-Poly1305 AEAD
  family, byte-for-byte compatible with the Rust/Go/TypeScript ports. Standard
  library only: no OpenSSL, no third-party crypto, no `pkg-config`. Verified against
  the RFC 8439 vectors (ChaCha20 block/encryption, Poly1305 tag, the AEAD) and the
  `draft-irtf-cfrg-xchacha-03` vectors (HChaCha20 subkey, XChaCha20-Poly1305 AEAD).
- `foxtrot_variant` (`FOXTROT_CHACHA8_POLY1305`, `FOXTROT_CHACHA12_POLY1305`,
  `FOXTROT_CHACHA20_POLY1305`, `FOXTROT_XCHACHA20_POLY1305`) with
  `foxtrot_nonce_size`, allocation-free `foxtrot_seal_in_place`/`foxtrot_open_in_place`,
  and allocating `foxtrot_seal`/`foxtrot_open`. A wrong nonce length returns
  `FOXTROT_ERR_NONCE_SIZE`; a failed authentication returns `FOXTROT_ERR_AUTH` with a
  constant-time tag compare. XChaCha20-Poly1305 is draft-verified; ChaCha8/12-Poly1305
  are nonstandard (no official vectors) and never a default.
- The `foxtrot` CLI (`src/cli_foxtrot.c`): `encrypt`/`decrypt` over files or stdio with
  `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus `-h`/`--help`/`--version`.
  The output framing (ciphertext followed by the 16-byte tag) matches the other ports.
- The `signet` CLI (`src/cli_signet.c`): Poly1305 one-time MAC over a file or stdin,
  printing the tag as hex or verifying an expected tag in constant time (`--verify`).
- Known-answer tests for ChaCha8/12 (cipher block and AEAD) asserting the Rust
  reference's canonical bytes, plus the cross-port CLI fixtures, so cross-port
  agreement is checked by `make test` rather than by hand.
- The `Makefile`: builds `libfoxtrot.a`, the two CLIs, `make test` (a custom
  assert-based runner asserting all the spec test cases), and a `make freestanding`
  target proving the primitives compile with `-ffreestanding` (the CLIs and file I/O
  are excluded).
