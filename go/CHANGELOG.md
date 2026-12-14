# Changelog - Go port

Changes to the **Go port only** (`go/`). Cross-cutting changes (project docs, the CLI
output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records the
Go-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- The RFC 8439 per-message limit: `MaxMessageLen` (2^38 - 64 bytes, that is
  (2^32 - 1) * 64) and a new `ErrMessageTooLong`. `Seal`/`Open`/`SealInPlace`/
  `OpenInPlace` check the message length (excluding the tag) first, before deriving a
  key or touching (or copying) the buffer, because a longer message would wrap the
  32-bit block counter and reuse keystream, including the block the one-time Poly1305
  key comes from. The comparison is in `uint64`, so it is correct on 32-bit targets.
  The `cipher.AEAD` `Open` returns `ErrMessageTooLong`; its `Seal`, which cannot
  return an error, panics with "chacha20poly1305: plaintext too large", as
  `golang.org/x/crypto/chacha20poly1305` does. Tested at the boundary; the CLI
  reports it as "a chunk is too long for one message". The `foxtrot` and `signet`
  help text now opens with a note that the implementation is educational and
  unaudited.

- Decrypt-only interop with libsodium's `crypto_secretstream_xchacha20poly1305`:
  a new `secretstream` package with `NewPull(key, header)` and `(*Pull).Pull(message,
  ad) (plaintext, tag, err)`, the `HeaderLen`/`ALen` constants and the
  `TagMessage`/`TagPush`/`TagRekey`/`TagFinal` tags, plus `ErrMalformedStream`/
  `ErrAuth`. It adds no new cryptography: it reuses the existing `chacha` (block/apply,
  20 rounds, plus HChaCha20) and `poly1305` packages and the rolling nonce/rekey state
  machine, and wipes the subkey via `Wipe`. The per-message MAC mirrors libsodium
  exactly, including the asymmetric padding (the associated data pads up to a 16-byte
  boundary, but the ciphertext pads by `mlen % 16`, the remainder) and the `64 + mlen`
  length field. Pinned to the committed libsodium fixtures in `tests/secretstream/`
  (single/multi/rekey/empty). The `foxtrot` CLI gains `--format <fxs1|secretstream>`
  (default `fxs1`) and `--chunk-size <N>` (default 4096): `decrypt --format
  secretstream` reads the 24-byte header and fixed `chunk + ALen` byte messages,
  stopping at the FINAL tag, and deletes the `--out` file on auth failure or
  truncation. This is decrypt-only (`encrypt --format secretstream` is an error;
  foxtrot does not produce secretstream files). secretstream is a streaming API, not a
  fixed container, so the chunk size is out of band: a wrong `--chunk-size` fails
  authentication rather than misdecoding silently.
- FXS1 chunked streaming format in `chacha20poly1305`: `NewStreamEncryptor`
  (Update/Finalize) and `NewStreamDecryptor` (DecryptChunk), with `EncodeHeader`/
  `DecodeHeader`, the `Magic`/`ChunkSize`/`HeaderSize` constants, and a new
  `ErrMalformedStream`. A file is a 9-byte header (`"FXS1" || variant || chunkSize`)
  followed by per-chunk AEAD segments over an HChaCha20-derived per-file subkey; each
  chunk is one ordinary `Seal`/`Open` message with a counter||lastFlag nonce.
  Arbitrarily large inputs encrypt and decrypt in constant memory, on pipes, with
  each chunk authenticated before its plaintext is released. The streaming bytes are
  pinned to the cross-port FXS1 fixtures (`stream_test.go`).
- Secret-memory hygiene (best-effort, defense in depth): the AEAD now zeroes its
  transient derived key material (the one-time Poly1305 key and the inner/XChaCha20
  subkey) after seal/open, and the `foxtrot`/`signet` CLIs `syscall.Mlock` the decoded
  32-byte key and zero it before exit. The caller-owned key passed to `Seal`/`Open` is
  not touched. This does not reach copies the runtime may have already made (stack
  spills, GC-unreachable buffers), and mlock is silently skipped if it fails.
- The `chacha`, `poly1305`, and `chacha20poly1305` packages: from-scratch ChaCha20,
  Poly1305, and the ChaCha20-Poly1305 AEAD, verified against the RFC 8439 test
  vectors. Standard library only. The AEAD has allocation-free `*InPlace` forms and
  also implements the stdlib `crypto/cipher.AEAD` interface.
- The `foxtrot` CLI (`cmd/foxtrot/`): `encrypt`/`decrypt` over files or stdio with
  `--key`/`--nonce`/`--aad`/`--in`/`--out`, plus `--help`/`--version`. Standard
  library only.
- The `signet` CLI (`cmd/signet/`): Poly1305 one-time MAC over a file or stdin,
  printing the tag as hex or verifying an expected tag with
  `subtle.ConstantTimeCompare` (`--verify`). Standard library only.
- `chacha.Rounds` (`Rounds8`/`Rounds12`/`Rounds20`) parameterizing `chacha.Block`/
  `Apply`, and `chacha.HChaCha20` for the XChaCha20 subkey (verified against the
  `draft-irtf-cfrg-xchacha-03` §2.2.1 vector).
- `chacha20poly1305.Variant` (`ChaCha8Poly1305`, `ChaCha12Poly1305`,
  `ChaCha20Poly1305`, `XChaCha20Poly1305`) with `Variant.NonceSize`, `ErrNonceSize`,
  and `NewVariant` for a `cipher.AEAD` over any variant. XChaCha20-Poly1305 is verified
  against the draft AEAD vector; ChaCha8/12-Poly1305 are nonstandard (no official
  vectors). `--variant` added to the `foxtrot` CLI.
- Known-answer tests for ChaCha8/12 (cipher block and AEAD) asserting the Rust
  reference's canonical bytes, so cross-port agreement for the variants without official
  vectors is checked by `go test` rather than by hand.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 streaming format instead of the
  bare `ciphertext || tag` layout: `encrypt` writes the header then chunked segments
  from 64 KiB reads, and `decrypt` reads the header then segments with one-segment
  look-ahead, verifying each chunk before writing and (on auth failure) deleting the
  `--out` file and exiting 1 with `foxtrot: authentication failed`. Both directions
  run in constant memory over stdio or files. The one-shot `Seal`/`Open`, `*InPlace`,
  and the `crypto/cipher.AEAD` adapter are unchanged and stay the RFC-vector-pinned
  per-chunk primitive. `signet` is unchanged.
- The package-level AEAD functions now take a `Variant` first argument and a byte-slice
  nonce: `Seal(variant, key, nonce, aad, pt) ([]byte, [16]byte, error)`,
  `Open(variant, ...)`, `SealInPlace`/`OpenInPlace`. A wrong nonce length returns
  `ErrNonceSize`. `New(key)` still returns the standard ChaCha20-Poly1305
  `cipher.AEAD`. The removed package const `NonceSize` is replaced by
  `Variant.NonceSize()`.
