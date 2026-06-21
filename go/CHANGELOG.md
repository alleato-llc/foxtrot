# Changelog - Go port

Changes to the **Go port only** (`go/`). Cross-cutting changes (project docs, the CLI
output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records the
Go-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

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
