# Changelog - Zig port

Changes to the **Zig port only** (`zig/`). Cross-cutting changes (project docs, the
CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records
the Zig-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- The FXS1 chunked streaming format (`src/stream.zig`): `StreamEncryptor`
  (`init` returns the header, `update`, `finalize`), `StreamDecryptor`
  (`init`, `decryptChunk`), and header `encodeHeader`/`decodeHeader`, layered on the
  unchanged `seal`/`open` per chunk. A per-file subkey is derived with
  `chacha.hchacha20`, per-chunk nonces are `counter (11 bytes BE) || lastFlag`, the
  XChaCha20 variant maps to 20-round ChaCha20 per chunk, and chunk 0 authenticates
  `header || userAad`. Adds `stream.Error` with `MalformedStream` alongside
  `AuthFailed`/`BadNonceLength`. The module uses an allocator and is not part of the
  `freestanding` primitives set. Streaming round-trip, boundary-size, empty,
  exact-multiple, truncation, tamper, update-chunking-independence, and the four FXS1
  single-chunk known-answer tests were added; the existing RFC vector tests stay green.
- The `foxtrot` module (`src/root.zig`): from-scratch ChaCha (8/12/20 rounds plus
  HChaCha20), Poly1305, and the ChaCha-Poly1305 AEAD family, verified against the
  RFC 8439 and `draft-irtf-cfrg-xchacha-03` test vectors. Zig standard library only,
  no `std.crypto` cipher use. The AEAD has allocation-free `sealInPlace`/`openInPlace`
  forms and allocating `seal`/`open` wrappers.
- `chacha.Rounds` (`r8`/`r12`/`r20`) parameterizing `chacha.block`/`chacha.apply`,
  and `chacha.hchacha20` for the XChaCha20 subkey (verified against the draft 2.2.1
  vector). HChaCha20 is always 20 rounds.
- `chacha20poly1305.Variant` (`chacha8`, `chacha12`, `chacha20`, `xchacha20`, in that
  cross-port index order) with `Variant.nonceLen`, and the typed errors
  `error.AuthFailed` and `error.BadNonceLength`. XChaCha20-Poly1305 is verified
  against the draft AEAD vector; ChaCha8/12-Poly1305 are nonstandard with no official
  vectors and are never a default.
- The `foxtrot` CLI (`src/cli_foxtrot.zig`): `encrypt`/`decrypt` over files or stdio
  with `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus `--help`/`--version`.
  Output is ciphertext followed by the 16-byte tag, byte-identical to the other ports.
- The `signet` CLI (`src/cli_signet.zig`): Poly1305 one-time MAC over a file or stdin,
  printing the tag as lowercase hex or verifying an expected tag in constant time
  (`--verify`, exit 0 on match, 1 on mismatch). The help text warns Poly1305 is a
  one-time MAC.
- A comprehensive `std.testing` suite (`tests/test.zig`) covering all spec cases:
  ChaCha20 block/encryption, HChaCha20, ChaCha8/12 known-answer and distinctness,
  Poly1305 tag and incremental-equals-one-shot, the ChaCha20/XChaCha20/ChaCha8/12
  AEAD vectors, tamper and nonce-length rejection, empty-message edge cases, the
  in-place/allocating agreement check, and the four cross-port CLI encrypt fixtures
  plus the signet tag fixture.
- A `zig build freestanding` target proving the primitives (ChaCha + Poly1305) build
  for a bare-metal target with no OS and no allocator.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 chunked streaming format instead of
  the bare `ciphertext || 16-byte tag` single-message layout. Both directions stream
  in constant memory and work on pipes: `encrypt` writes the 9-byte header then each
  chunk's `ct || tag` as it is sealed; `decrypt` reads the header then
  `chunkSize + 16`-byte segments with one-segment look-ahead to mark the last,
  verifies each chunk before writing it, and on an authentication failure deletes the
  `--out` file and exits 1 with `foxtrot: authentication failed`. The flags,
  `--help`, and `--version` are unchanged, and `signet` is unchanged. The per-chunk
  primitive is still `seal`/`open`, so the RFC vectors still cover the crypto, and the
  output is byte-identical to the Rust, Go, and TypeScript foxtrot CLIs.
- Secret-memory hygiene: the AEAD now `std.crypto.secureZero`s its transient derived
  key material (the one-time Poly1305 key, and for XChaCha20 the HChaCha20 subkey and
  inner nonce) after use; the caller-owned key is untouched. The `foxtrot` and `signet`
  CLIs now link libc to best-effort `mlock` their decoded key buffer out of swap and
  `secureZero` the key (and decoded-hex bytes) on exit. The library module and the
  `freestanding` primitives build remain libc-free. Output bytes and the public API are
  unchanged.
