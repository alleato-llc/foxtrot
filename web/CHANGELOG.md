# Changelog - web

Changes to the **landing page only** (`web/`, the Astro site with the in-browser
demo). Cross-cutting changes live in the [Core CHANGELOG](../CHANGELOG.md);
[VERSIONS.md](../VERSIONS.md) is the master table. Site conventions are in
[web/CLAUDE.md](CLAUDE.md). Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- Updated the copy for the full set of nine ports (Rust, Go, C, C++, Zig, Java,
  Python, Haskell, TypeScript): the hero lead, meta description, tool cards, the
  "One AEAD, nine ports" implementations table, and the verification and build
  sections. The table dropped the redundant "AEAD surface" column to stay readable
  at ten rows.

## [0.1.0]

### Added

- Initial landing page: an Astro site advertising foxtrot, with in-browser
  encrypt/decrypt (all four variants) and Poly1305 MAC demos built on the
  reference Rust core compiled to WebAssembly (vendored in `src/wasm/`, built from
  the new `rust/wasm` crate).
