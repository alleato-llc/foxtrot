# Changelog - Python port

Changes to the **Python port only** (`python/`). Cross-cutting changes (project docs,
the CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file
records the Python-specific details. Format:
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Changed

- Best-effort secret-memory hygiene: the `foxtrot` and `signet` CLIs now hold the
  decoded `--key` in a `bytearray` and overwrite it to zero after the operation, and
  the library zeros the transient one-time Poly1305 key and the XChaCha20 inner key
  after use. No output bytes or public API changed. Limitations: CPython may retain
  other copies (the immutable `--key` string and any `bytes` the API copies into
  cannot be wiped) and there is no `mlock`, so keys may still reach swap.

### Added

- The `foxtrot.chacha`, `foxtrot.poly1305`, and `foxtrot.chacha20poly1305` modules:
  from-scratch ChaCha (8/12/20 rounds plus HChaCha20), Poly1305 (five 26-bit limbs),
  and the ChaCha-Poly1305 AEAD family. Pure Python, standard library only, no
  third-party dependencies. ChaCha uses `int.from_bytes`/`to_bytes` with `& 0xffffffff`
  masking for 32-bit ARX.
- `foxtrot.Variant` (`CHACHA8_POLY1305`, `CHACHA12_POLY1305`, `CHACHA20_POLY1305`,
  `XCHACHA20_POLY1305`) selecting the AEAD member, with `nonce_size()` (12, or 24 for
  XChaCha20). The reduced-round ChaCha8/12 variants are nonstandard with no official
  vectors and are never a default.
- `seal` / `open` (allocating) and `seal_in_place` / `open_in_place` (operating on a
  `bytearray`). The tag check on open is constant-time via `hmac.compare_digest`;
  failure raises `AuthError` and emits no plaintext. A wrong nonce length for the
  variant raises `NonceSizeError`.
- The `foxtrot` CLI (`foxtrot.cli.foxtrot`): `encrypt`/`decrypt` over files or stdio
  with `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus `--help`/`--version`.
  Output framing is ciphertext followed by the 16-byte tag, matching the other ports.
- The `signet` CLI (`foxtrot.cli.signet`): Poly1305 one-time MAC over a file or stdin,
  printing the tag as hex or verifying an expected tag in constant time (`--verify`).
- Console script entry points `foxtrot` and `signet` (via `pyproject.toml`).
- A `unittest` test suite (also discoverable by pytest) covering the RFC 8439 and
  XChaCha20 draft vectors, the cross-port reduced-round known-answers, round-trips,
  tampering and wrong-AAD rejection, nonce-length checks, the empty edge case,
  in-place vs allocating agreement, and the cross-port CLI encrypt and signet
  fixtures (asserted through the library and via subprocess).
