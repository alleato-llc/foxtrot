# Changelog - Core

The **core** changelog for foxtrot: the cross-cutting pieces only - the project-wide
docs (`README.md`, `CLAUDE.md`, `VERSIONS.md`) and cross-port decisions recorded once
here and pointed to from each port. Per-port changes live in each
`<port>/CHANGELOG.md`; [`VERSIONS.md`](VERSIONS.md) is the master table of every
component and its current version.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); when a
release is cut, the `Unreleased` entries get a dated version heading below.

**Rule:** route each change by what it touches. A change to a single port goes in that
port's changelog; a project-wide doc or a cross-port decision goes here. A change to
the AEAD output framing is a coordinated change across all six ports, recorded here
and in every port's changelog. Add the bullet under Added / Changed / Fixed / Removed
**in the same commit or PR**.

## [Unreleased]

### Changed

- **CLI file format is now `FXS1`, a chunked streaming AEAD** (a coordinated cross-port
  change to the wire format; see each port's changelog). The `foxtrot` CLI no longer
  writes the bare single-message `ciphertext || tag` layout; it writes a 9-byte header
  (`"FXS1"`, variant, 64 KiB chunk size) then 64 KiB segments, each its own
  ChaCha-Poly1305 message under a per-file subkey (`HChaCha20(key, nonce)`) with a
  counter + last-segment-flag nonce. `encrypt` and `decrypt` both stream in constant
  memory, so arbitrarily large files work on pipes, and each chunk is verified before
  its plaintext is released (truncation, reordering, and tampering are caught
  mid-stream). The reference is `rust/src/stream.rs`, mirrored in all nine ports and
  the browser demo (via WASM `fxs1_seal`/`fxs1_open`); cross-port byte-identical FXS1
  output is verified by `scripts/crosstest.sh`. The one-shot `seal`/`open` AEAD
  primitive is unchanged and still pinned to the RFC vectors (it is the per-chunk
  primitive). `signet` (the one-shot Poly1305 MAC) is unchanged.
- **Secret-memory hygiene across all ports** (a coordinated cross-port hardening; see
  each port's changelog). The CLIs and the AEAD now zero key material after use
  (the decoded CLI key, and the transient derived one-time Poly1305 key and XChaCha20
  subkey), using compiler-resistant wipes. The native ports (C, C++, Zig, Go) also
  best-effort `mlock` the key buffer out of swap; Rust wipes (no `mlock`, to stay
  dependency-free); Java, Python, and the TypeScript CLI do a best-effort overwrite;
  Haskell's GC-managed buffers are left caller-managed (documented). This is defense
  in depth, not a guarantee, and changes no output bytes (the cross-port harness still
  passes). The landing page gained a "Secret memory" column reflecting the gradient.

### Added

- **Three more ports: Java, C++, and Haskell** (see [`VERSIONS.md`](VERSIONS.md)),
  taking the project from six languages to nine. Each is a from-scratch,
  standard-library-only implementation (no runtime dependencies) of the same ChaCha
  and Poly1305 primitives, the four-variant AEAD, and the `foxtrot`/`signet` CLIs,
  byte-for-byte cross-compatible with the existing ports. `scripts/crosstest.sh` now
  covers all nine. Per-port details are in `java/CHANGELOG.md`, `cpp/CHANGELOG.md`,
  and `haskell/CHANGELOG.md`.
- **Three more ports: C, Python, and Zig** (see [`VERSIONS.md`](VERSIONS.md)), taking
  the project from three languages to six. Each is a from-scratch, standard-library-only
  implementation of the same ChaCha and Poly1305 primitives, the four-variant AEAD, and
  the `foxtrot`/`signet` CLIs, byte-for-byte cross-compatible with the existing ports.
  Per-port details are in `c/CHANGELOG.md`, `python/CHANGELOG.md`, and
  `zig/CHANGELOG.md`.
- **Cross-port CLI integration harness** (`scripts/crosstest.sh`): builds every port's
  CLIs and verifies that any port's `foxtrot` output decrypts with every other port's
  (all four variants), that a tampered byte is rejected, and that every port's `signet`
  agrees on the tag. This makes the "byte-identical, cross-decrypts" guarantee an
  executable check rather than a manual one.
- Initial project. From-scratch ChaCha20-Poly1305 (RFC 8439) - the ChaCha20 stream
  cipher, the Poly1305 one-time MAC, and the integrated AEAD - in Rust, Go, and
  TypeScript, each verified against the RFC 8439 test vectors. Extracted from the
  dorado project, where these modules originated. Per-port details are in each port's
  changelog.
- **CLI output framing (cross-port contract).** Each port ships a `foxtrot` CLI whose
  `encrypt` writes the ciphertext followed by the 16-byte Poly1305 tag, and whose
  `decrypt` expects that same layout. The three CLIs produce byte-identical output and
  decrypt each other's files; this is verified. Changing the framing is a coordinated
  change across all three ports.
- Project docs: `README.md`, `CLAUDE.md`, per-component versioning
  ([`VERSIONS.md`](VERSIONS.md)) and a changelog per port, and the MIT `LICENSE`.
- `signet`, a Poly1305 one-time MAC binary, in all three ports: prints the 16-byte
  tag of a message under a one-time key, or verifies an expected tag in constant time
  (`--verify`). The tag output matches the RFC 8439 vector across all three ports.
  Poly1305 is a one-time MAC, not a hash function, so this is deliberately not framed
  as a hashing tool. Per-port details are in each port's changelog.
- **ChaCha-Poly1305 variant family**, in all three ports: ChaCha8/12/20-Poly1305 and
  XChaCha20-Poly1305 (24-byte nonce, via HChaCha20). The AEAD is now selected by a
  variant; the variant only changes how the ChaCha keystream is produced, so Poly1305
  and the framing are unchanged, and all four variants stay byte-identical across the
  three ports (verified by cross-decrypt). `chacha20` is pinned to the RFC 8439 vector
  and `xchacha20`/HChaCha20 to the `draft-irtf-cfrg-xchacha-03` vectors; `chacha8`/
  `chacha12` are nonstandard with no official vectors, so the Rust reference defines
  their canonical bytes (`cargo run --example genkat`) and every port asserts those same
  bytes as known-answer unit tests, making cross-port agreement a committed test rather
  than a manual check. The `foxtrot` CLI gains `--variant`. Per-port API details are in
  each port's changelog.
- **Web landing page** (`web/`), a new component (see [`VERSIONS.md`](VERSIONS.md)): a
  static Astro site advertising foxtrot with in-browser encrypt/decrypt (all four
  variants) and Poly1305 MAC demos. The demos run the Rust reference compiled to
  WebAssembly via a new `rust/wasm` crate, so the demo output is byte-identical to the
  CLIs and decrypts with `foxtrot decrypt`. Details are in
  [`web/CHANGELOG.md`](web/CHANGELOG.md).
