# Changelog - TypeScript port

Changes to the **TypeScript port only** (`ts/`). Cross-cutting changes (project docs,
the CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file
records the TypeScript-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). [VERSIONS.md](../VERSIONS.md)
is the master table.

## [Unreleased]

### Changed

- The `foxtrot` and `signet` CLIs now overwrite their decoded key buffer
  (`Uint8Array.fill(0)`) after use. This is best-effort defense in depth, not a
  guarantee: V8 may have copied the bytes, the `--key` string cannot be wiped, and
  there is no memory locking. The browser demo is unaffected.

### Added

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
