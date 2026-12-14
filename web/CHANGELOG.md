# Changelog - web

Changes to the **landing page only** (`web/`, the Astro site with the in-browser
demo). Cross-cutting changes live in the [Core CHANGELOG](../CHANGELOG.md);
[VERSIONS.md](../VERSIONS.md) is the master table. Site conventions are in
[web/CLAUDE.md](CLAUDE.md). Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- The vendored WASM is rebuilt for the core's new per-message length limit, and
  `npm run build:wasm` remaps local paths so the WASM carries none.

### Added

- A note in the implementations section that every port can decrypt libsodium
  `crypto_secretstream` files (`--format secretstream`, decrypt-only interop). The
  note explains it streams chunk-by-chunk in constant memory like libsodium, and
  that the message chunk size is shared out of band like the key (libsodium
  hardcodes it; foxtrot defaults `--chunk-size` to 4096), so a mismatch fails
  authentication rather than misreading.

### Changed

- The in-browser encrypt/decrypt demo now produces and reads the **FXS1** chunked
  streaming format (via new WASM `fxs1_seal`/`fxs1_open`), matching the CLIs after
  the cross-port format change, so demo output again decrypts with `foxtrot decrypt`.
  Copy updated to describe FXS1 and constant-memory streaming; the implementations
  note now says every port streams encrypt and decrypt (the no-KDF axis stays in
  prose; "in memory rather than streaming" was removed). Streaming is now surfaced
  in the hero lead and the `foxtrot` tool card, not just the "how it works" section.

- Updated the copy for the full set of nine ports (Rust, Go, C, C++, Zig, Java,
  Python, Haskell, TypeScript): the hero lead, meta description, tool cards, the
  "One AEAD, nine ports" implementations table, and the verification and build
  sections. The table dropped the redundant "AEAD surface" column to stay readable
  at ten rows.
- Added a "Secret memory" column to the implementations table reflecting the real
  per-port gradient (wipe + mlock / wipe / best-effort / caller-managed), with an
  honest note that it is defense in depth and that the no-KDF and no-streaming axes
  are uniform across ports (so they stay in prose, not columns). Corrected the Rust
  row, which no longer claims `#![forbid(unsafe_code)]` (the wipe helper needs one
  audited `unsafe`).

## [0.1.0]

### Added

- Initial landing page: an Astro site advertising foxtrot, with in-browser
  encrypt/decrypt (all four variants) and Poly1305 MAC demos built on the
  reference Rust core compiled to WebAssembly (vendored in `src/wasm/`, built from
  the new `rust/wasm` crate).
