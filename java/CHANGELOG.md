# Changelog - Java port

Changes to the **Java port only** (`java/`). Cross-cutting changes (project docs, the
CLI output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records
the Java-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Changed

- Best-effort secret-memory hygiene: the AEAD zeroes its transient derived key
  material (one-time Poly1305 key, XChaCha20 subkey/inner key) with `Arrays.fill`
  after use, and both CLIs wipe their decoded 32-byte key `byte[]` in a `finally`
  block. Not a guarantee (the JVM may have copied the bytes, the `--key` String cannot
  be wiped, and there is no memory locking).

### Added

- The `com.alleato.foxtrot` package: from-scratch `ChaCha` (8/12/20 rounds plus
  HChaCha20), `Poly1305` (five 26-bit limbs), and the `ChaChaPoly1305` AEAD with all
  four variants (`Variant` enum in cross-port order). Standard library only, no
  third-party runtime dependency. The AEAD has `sealInPlace`/`openInPlace` forms and
  the allocating `seal`/`open`. Verified against RFC 8439 and the
  draft-irtf-cfrg-xchacha-03 vectors, plus the cross-port known-answer tests for the
  reduced-round variants. Tag comparison on open is constant-time via
  `MessageDigest.isEqual`.
- The `foxtrot` CLI (`com.alleato.foxtrot.cli.Foxtrot`): `encrypt`/`decrypt` over
  files or stdio with `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus
  `-h`/`--help` and `--version`. Output framing is ciphertext followed by the 16-byte
  tag, matching the other ports.
- The `signet` CLI (`com.alleato.foxtrot.cli.Signet`): Poly1305 one-time MAC over a
  file or stdin, printing the tag as lowercase hex or verifying an expected tag in
  constant time (exit 0 on match, 1 on mismatch).
- Gradle build producing two runnable jars, `build/libs/foxtrot.jar` and
  `build/libs/signet.jar`, each with a `Main-Class` manifest.
- A JUnit5 test suite covering the RFC 8439 and XChaCha20 draft vectors, the
  reduced-round known-answer tests, incremental-vs-one-shot Poly1305, every-variant
  round-trips and tampering rejection, wrong nonce length, the empty-message edge
  case, in-place vs allocating agreement, and the cross-port encrypt and signet
  fixtures.
