# Changelog - TypeScript port

Changes to the **TypeScript port only** (`ts/`). Cross-cutting changes (project docs,
the CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file
records the TypeScript-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). [VERSIONS.md](../VERSIONS.md)
is the master table.

## [Unreleased]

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
