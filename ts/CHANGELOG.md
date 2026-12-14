# Changelog - TypeScript port

Changes to the **TypeScript port only** (`ts/`). Cross-cutting changes (project docs,
the CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file
records the TypeScript-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). [VERSIONS.md](../VERSIONS.md)
is the master table.

## [Unreleased]

### Changed

- The `foxtrot` CLI (`src/cli/foxtrot.ts`) now reads and writes the FXS1 chunked
  streaming format instead of the bare `ciphertext || tag` layout. Both directions
  stream in 64 KiB chunks over file descriptors (constant memory, works on pipes):
  `encrypt` writes the 9-byte header then each chunk's `ct || tag`; `decrypt` uses
  one-segment look-ahead, verifies each chunk before releasing its plaintext, and
  on authentication failure deletes any `--out` file and exits 1 with
  `foxtrot: authentication failed`. The one-shot `seal`/`open` and the in-place
  forms are unchanged and stay pinned to the RFC vectors. `signet` is unchanged.
- The `foxtrot` and `signet` CLIs now overwrite their decoded key buffer
  (`Uint8Array.fill(0)`) after use. This is best-effort defense in depth, not a
  guarantee: V8 may have copied the bytes, the `--key` string cannot be wiped, and
  there is no memory locking. The browser demo is unaffected.

### Added

- `MAX_MESSAGE_LEN` (2^38 - 64 bytes, the RFC 8439 per-message limit),
  `MessageTooLongError`, and the `checkLen` helper: `seal`, `open`, `sealInPlace`,
  and `openInPlace` refuse a longer message before deriving any key, since the
  32-bit block counter would wrap and reuse keystream. A JS typed array cannot
  reach that length, so the check is for parity with the other ports. Both CLIs'
  `--help` now opens with a note that the implementation is educational and
  unaudited.
- Decrypt-only interop with libsodium's `crypto_secretstream_xchacha20poly1305`
  (`src/secretstream.ts`): a `SecretStreamPull` class (`new (key, header)`,
  `pull(message, ad)` returning `{ plaintext, tag }`) plus the `HEADER_LEN`/`A_LEN`/
  `TAG_MESSAGE`/`TAG_PUSH`/`TAG_REKEY`/`TAG_FINAL` constants, an `AuthError`, and a
  `MalformedStreamError`. It adds no new cryptography: it reuses the existing
  `hchacha20`, ChaCha20 keystream (20-round `block`/`apply`), and incremental
  `Poly1305`, with a constant-time tag compare; only libsodium's per-message MAC
  framing and the rolling-nonce/rekey state machine are new. The per-message MAC
  pads the associated data up to 16 bytes but pads the ciphertext by `mlen % 16`
  (the remainder, verified against libsodium), with the length field `64 + mlen`.
  The `foxtrot` CLI gains `--format <fxs1|secretstream>` (default `fxs1`) and
  `--chunk-size <N>` (default 4096): `decrypt --format secretstream` reads the
  24-byte header then fixed `chunk + A_LEN` byte messages, stops at `TAG_FINAL`,
  treats EOF before `FINAL` as a truncated stream, and on authentication failure
  deletes any `--out` file and exits 1. `encrypt --format secretstream` is an error
  (decrypt-only; foxtrot does not produce secretstream files). secretstream is a
  streaming API, not a fixed file container, so the chunk size is supplied out of
  band; a wrong `--chunk-size` misaligns the first message and fails loudly.
  Verified against real-libsodium fixtures in `src/secretstream.test.ts`. The FXS1
  path, the other CLI flags, `--version`/`--help`, the key wipe, and `signet` are
  unchanged.
- The FXS1 chunked streaming format (`src/stream.ts`): `StreamEncryptor` (header
  via the `header` property, `update`/`finalize`) and `StreamDecryptor`
  (`decryptChunk`), built on the existing one-shot `seal`/`open` per chunk, plus
  `encodeHeader`/`decodeHeader`, the `MAGIC`/`CHUNK_SIZE`/`HEADER_LEN` constants,
  and a `MalformedStreamError`. A per-file subkey is derived with `hchacha20`, so
  per-chunk nonces are a pure counter; xchacha20's per-chunk primitive is 20-round
  chacha20 (its extended nonce is spent on the subkey step). Verified by
  `src/stream.test.ts`, including the cross-port FXS1 fixtures.
- The `@foxtrot/ts` package: from-scratch ChaCha20 (`src/chacha.ts`), Poly1305
  (`src/poly1305.ts`), and the ChaCha20-Poly1305 AEAD (`src/chacha20poly1305.ts`),
  verified against the RFC 8439 test vectors (`src/aead.test.ts`, vitest). Runs in
  Node and the browser; the 64-bit length encoding and Poly1305 arithmetic use
  `BigInt`. Byte helpers in `src/bytes.ts`.
- The `foxtrot` CLI (`src/cli/foxtrot.ts`, run with `tsx`): `encrypt`/`decrypt` over
  files or stdio with `--key`/`--nonce`/`--aad`/`--in`/`--out`, plus
  `--help`/`--version`. Exposed as the `foxtrot` package bin and the `npm run foxtrot`
  script.
- The `signet` CLI (`src/cli/signet.ts`, run with `tsx`): Poly1305 one-time MAC over a
  file or stdin, printing the tag as hex or verifying an expected tag in constant time
  (`--verify`). Exposed as the `signet` package bin and the `npm run signet` script.
- A `chacha.Rounds` type (`8 | 12 | 20`) parameterizing `chacha.block`/`apply`, and
  `chacha.hchacha20` for the XChaCha20 subkey (verified against the
  `draft-irtf-cfrg-xchacha-03` §2.2.1 vector).
- A `Variant` string union (`"chacha8" | "chacha12" | "chacha20" | "xchacha20"`) with
  `nonceLen`, and `AuthError` / `NonceLengthError` classes. XChaCha20-Poly1305 is
  verified against the draft AEAD vector; ChaCha8/12-Poly1305 are nonstandard (no
  official vectors). `--variant` added to the `foxtrot` CLI.
- Known-answer tests for ChaCha8/12 (cipher block and AEAD) asserting the Rust
  reference's canonical bytes, so cross-port agreement for the variants without official
  vectors is checked by `npm test` rather than by hand.

### Changed

- The AEAD functions now take a `Variant` first argument:
  `seal(variant, key, nonce, aad, pt)`, `open(...)`, `sealInPlace`/`openInPlace`. A
  wrong nonce length throws `NonceLengthError`; authentication failure throws
  `AuthError` (previously a bare `Error`).
