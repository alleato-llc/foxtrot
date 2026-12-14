# Changelog - Rust port

Changes to the **Rust port only** (`rust/`, the reference implementation).
Cross-cutting changes (project docs, the CLI output framing) live in the
[Core CHANGELOG](../CHANGELOG.md); this file records the Rust-specific details.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Security

- `seal_in_place` / `open_in_place` (and `seal` / `open`) return the new
  `Error::MessageTooLong` for a message over `MAX_MESSAGE_LEN` (2^38 - 64 bytes, RFC
  8439), before deriving any key, instead of wrapping the block counter and reusing
  keystream. The `foxtrot` and `signet` help text says the implementation is
  educational and unaudited.

### Added

- FXS1 chunked streaming format and a `foxtrot::stream` module: a STREAM
  construction (as in age / libsodium secretstream) layered on the existing one-shot
  AEAD. A 9-byte header (`"FXS1" || variant || chunkSize u32 BE`, chunkSize = 65536)
  is followed by per-chunk segments. A per-file subkey is derived with
  `hchacha20(key, H)` (`H` = the 24-byte XChaCha20 nonce's first 16 bytes, or a
  12-byte nonce padded with four zero bytes), so per-chunk nonces are a pure counter:
  `counter (11 bytes BE) || lastFlag (1 byte)`. Each segment is one ordinary
  `seal`/`open` over the subkey (XChaCha20 maps to ChaCha20 for the chunk primitive);
  segment 0 authenticates `header || userAad`. `StreamEncryptor` (`new` returning the
  header, `update`, `finalize`) and `StreamDecryptor` (`new`, `decrypt_chunk` with
  verify-before-emit) expose the layer; both wipe the subkey on drop. The `Vec`
  streaming API is `alloc`-gated like `seal`/`open`. An `examples/genfixtures.rs`
  prints the canonical FXS1 fixture hex per variant.
- `chacha20poly1305::Error::MalformedStream` for FXS1 header / segment errors (bad
  magic, unknown variant, truncated header, a segment too short to hold a tag).
- The `foxtrot` crate: from-scratch ChaCha20 (`chacha`), Poly1305 (`poly1305`), and
  the ChaCha20-Poly1305 AEAD (`chacha20poly1305`), verified against the RFC 8439 test
  vectors. `no_std` via `#![cfg_attr(not(test), no_std)]`; the `*_in_place` AEAD
  functions are allocation-free, and the `Vec`-returning `seal`/`open` are behind the
  default-on `alloc` feature. `#![deny(unsafe_code)]` (one audited
  `write_volatile`-based zeroing helper carries a localized allow).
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
- Secret-memory hygiene: a dependency-free, compiler-resistant zeroing helper
  (`write_volatile` per byte + a `SeqCst` `compiler_fence`) now wipes transient
  derived key material. The AEAD zeroes the one-time Poly1305 key (and, for
  XChaCha20, the HChaCha20 subkey) on both the seal and open paths; the `foxtrot`
  and `signet` CLIs zero their decoded 32-byte key buffer (and the decoded-hex
  intermediate) after use. The caller-owned key passed into `seal`/`open` is not
  touched. No `mlock` (that would need a dependency); keys may still reach swap.
  Educational and unaudited. The crate's `#![forbid(unsafe_code)]` is relaxed to
  `#![deny(unsafe_code)]` so the one audited helper can carry a localized
  `#[allow(unsafe_code)]` for `write_volatile` (`forbid` cannot be locally
  relaxed); all other code stays unsafe-free.
- Known-answer tests for ChaCha8/12 (cipher block and AEAD) pinned to the reference's
  canonical bytes, plus an `examples/genkat.rs` generator that produces them. The Go
  and TypeScript ports assert the same bytes, so this is the committed cross-port
  agreement check for the variants that have no official vectors.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 streaming format instead of the
  bare `ciphertext || tag` layout. `encrypt` writes the header then each chunk's
  `ct || tag` as it is sealed; `decrypt` reads the header, then segments with
  one-segment look-ahead, verifying each chunk before releasing its plaintext, and on
  auth failure deletes any `--out` file and exits 1 with `foxtrot: authentication
  failed`. Both directions run in constant memory and work on pipes. Flags, error
  prefixes, `--version`, and `--help` are unchanged; `signet` is unchanged. The
  per-chunk crypto is still the unchanged RFC-vector-pinned `seal`/`open` primitive.
- The AEAD functions now take a `Variant` first argument and a byte-slice nonce, and
  return `Result<_, Error>` (the in-place forms too, since a wrong nonce length is an
  error): `seal(variant, key, nonce, aad, pt)` etc. `seal_in_place`'s tag is now
  returned via `Result`. The previous fixed-nonce ChaCha20-only signatures are
  replaced; pass `Variant::ChaCha20Poly1305` for the old behavior.
