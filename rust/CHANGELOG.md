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
- `chacha::Rounds` (8/12/20) parameterizing `chacha::block`/`apply`, and
  `chacha::hchacha20` for the XChaCha20 subkey derivation (verified against the
  `draft-irtf-cfrg-xchacha-03` §2.2.1 vector).
- `chacha20poly1305::Variant` (`ChaCha8Poly1305`, `ChaCha12Poly1305`,
  `ChaCha20Poly1305`, `XChaCha20Poly1305`) with `Variant::nonce_len`, plus
  `chacha20poly1305::Error` (`Auth`, `BadNonceLength`). XChaCha20-Poly1305 is verified
  against the draft AEAD vector; ChaCha8/12-Poly1305 are nonstandard (no official
  vectors). The bench gains `chacha8`/`chacha12` keystream and an `xchacha20` seal.
- Known-answer tests for ChaCha8/12 (cipher block and AEAD) pinned to the reference's
  canonical bytes, plus an `examples/genkat.rs` generator that produces them. The Go
  and TypeScript ports assert the same bytes, so this is the committed cross-port
  agreement check for the variants that have no official vectors.

### Changed

- The AEAD functions now take a `Variant` first argument and a byte-slice nonce, and
  return `Result<_, Error>` (the in-place forms too, since a wrong nonce length is an
  error): `seal(variant, key, nonce, aad, pt)` etc. `seal_in_place`'s tag is now
  returned via `Result`. The previous fixed-nonce ChaCha20-only signatures are
  replaced; pass `Variant::ChaCha20Poly1305` for the old behavior.
