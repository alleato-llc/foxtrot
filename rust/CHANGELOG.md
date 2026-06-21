# Changelog - Rust port

Changes to the **Rust port only** (`rust/`, the reference implementation).
Cross-cutting changes (project docs, the CLI output framing) live in the
[Core CHANGELOG](../CHANGELOG.md); this file records the Rust-specific details.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- The `foxtrot` crate: from-scratch ChaCha20 (`chacha`), Poly1305 (`poly1305`), and
  the ChaCha20-Poly1305 AEAD (`chacha20poly1305`), verified against the RFC 8439 test
  vectors. `no_std` via `#![cfg_attr(not(test), no_std)]`; the `*_in_place` AEAD
  functions are allocation-free, and the `Vec`-returning `seal`/`open` are behind the
  default-on `alloc` feature. `#![forbid(unsafe_code)]`.
- The `foxtrot` CLI binary (`src/bin/foxtrot.rs`): `encrypt`/`decrypt` over files or
  stdio with `--key`/`--nonce`/`--aad`/`--in`/`--out`, plus `--help`/`--version`.
  Dependency-free (hand-rolled argument parsing and hex). Gated on a default-on `cli`
  feature, so `cargo build --no-default-features` still builds the bare `no_std`
  library with no binary.
- A criterion `throughput` bench (`benches/throughput.rs`) for ChaCha20, Poly1305,
  and the AEAD seal.
- The `signet` CLI binary (`src/bin/signet.rs`): Poly1305 one-time MAC over a file or
  stdin, printing the tag as hex or verifying an expected tag in constant time
  (`--verify`). Dependency-free; gated on the same default-on `cli` feature as
  `foxtrot`, so `--no-default-features` still builds the bare `no_std` library.
