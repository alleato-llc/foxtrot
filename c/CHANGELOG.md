# Changelog - C port

Changes to the **C port only** (`c/`). Cross-cutting changes (project docs, the CLI
output framing) live in the [Core CHANGELOG](../CHANGELOG.md); this file records the
C-specific details. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
[VERSIONS.md](../VERSIONS.md) is the master table.

## [Unreleased]

### Added

- The RFC 8439 per-message limit: `FOXTROT_MAX_MESSAGE_LEN` (2^38 - 64 bytes, that
  is (2^32 - 1) * 64) and a new `FOXTROT_ERR_MESSAGE_TOO_LONG` result code. Every
  one-shot seal and open (`foxtrot_seal`/`foxtrot_open` and the `_in_place` forms)
  checks the message length (excluding the tag) first, through the new
  `foxtrot_check_message_len`, before deriving a key or touching the buffer, because
  a longer message would wrap the 32-bit block counter and reuse keystream, including
  the block the one-time Poly1305 key comes from. The comparison is 64-bit, so it is
  correct on 32-bit targets. Tested at the boundary. The `foxtrot` and `signet` help
  text now opens with a note that the implementation is educational and unaudited.

- libsodium secretstream decrypt interop (`foxtrot/secretstream.h`,
  `src/secretstream.c`): a decrypt-only ("pull") implementation of
  `crypto_secretstream_xchacha20poly1305`. It adds no new cryptography, reusing the
  existing ChaCha20 keystream, HChaCha20, and Poly1305; only libsodium's per-message
  MAC framing and the rolling nonce/rekey state machine are new. The per-message MAC
  pads the associated data UP to 16 bytes but pads the ciphertext by `mlen % 16` (the
  remainder, not the usual pad-up) and uses a `64 + mlen` length field, matching
  libsodium. New API: `foxtrot_secretstream_pull_init`, `foxtrot_secretstream_pull`,
  `foxtrot_secretstream_pull_wipe` (the state struct is `foxtrot_secretstream_state`,
  since C cannot share the name with the function), plus `HEADER_LEN`/`A_LEN`/tag
  constants. The subkey is wiped. Hosted construction side (like `stream.c`), excluded
  from the freestanding target; the primitives stay freestanding-safe.
- `--format <fxs1|secretstream>` (default `fxs1`) and `--chunk-size <n>` (default 4096)
  flags on the `foxtrot` CLI. `decrypt --format secretstream` reads a libsodium
  secretstream file using `--key` and the matching `--chunk-size` (it reads the 24-byte
  header, then fixed `chunk + A_LEN` byte messages, stopping at the FINAL tag);
  `--nonce`/`--variant`/`--aad` do not apply. secretstream is a streaming API, not a
  fixed file container, so the chunk size is told out of band; a wrong `--chunk-size`
  misaligns the first message and fails authentication (exit 1, `--out` removed)
  rather than silently misdecoding, and a stream ending before its FINAL message is a
  truncation error. `encrypt --format secretstream` is an error (decrypt-only).
- secretstream tests in `tests/test_foxtrot.c`: decrypt the `single`/`multi`/`rekey`/
  `empty` fixtures (key `00..1f`) checking plaintext and the tag sequence, plus
  tamper, wrong-chunk-size, and bad/short-header rejection. The existing tests stay
  green.
- FXS1 chunked streaming format (`foxtrot/stream.h`, `src/stream.c`): the STREAM
  construction over the existing one-shot ChaCha-Poly1305 primitive. A file is a
  9-byte header (`"FXS1" || variant || chunkSize=65536 u32 BE`) followed by 64 KiB
  plaintext chunks, each sealed over a per-file subkey (`HChaCha20(key, H)`) with a
  per-chunk nonce of `counter (11 bytes BE) || lastFlag`; segment 0 authenticates
  `header || userAad`. New API: `foxtrot_fxs1_encode_header`/`_decode_header`, an
  encryptor (`foxtrot_fxs1_encryptor_init`/`_update`/`_finalize`/`_wipe`) and a
  decryptor (`foxtrot_fxs1_decryptor_init`/`foxtrot_fxs1_decrypt_chunk`/`_wipe`). The
  layer is hosted but allocation-free (fixed-size subkey, counter, and chunk buffer)
  and is excluded from the freestanding target; the primitives stay freestanding-safe.
- `FOXTROT_ERR_MALFORMED` result code for malformed FXS1 streams (bad header, unknown
  variant, header-vs-`--variant` mismatch, or a segment too short to hold a tag).
- FXS1 tests in `tests/test_foxtrot.c`: the four single-chunk cross-port fixtures,
  round-trips at chunkSize-1/cs/cs+1/2cs/3cs+123 and empty for every variant, the
  exact-multiple no-extra-segment rule, `update()` chunking independence, and
  truncation/tamper/wrong-AAD detection. The existing RFC vector tests stay green.

### Changed

- The `foxtrot` CLI now reads and writes the FXS1 streaming format instead of the bare
  `ciphertext || tag` layout. Both directions stream in constant memory and work on
  pipes: `encrypt` writes the header then each chunk's `ct || tag` from 64 KiB read
  loops; `decrypt` reads the 9-byte header then `(chunkSize + 16)`-byte segments with
  one-segment look-ahead to mark the last, verifying each chunk before writing it, and
  on authentication failure removes the `--out` file and exits 1 with
  `foxtrot: authentication failed`. Flags, `--version`, and `--help` are unchanged;
  `signet` is unchanged. The key wipe and best-effort `mlock` are preserved.
- Secret-memory hygiene: the AEAD now wipes its transient derived key material (the
  one-time Poly1305 key and the inner/XChaCha20 key) after seal/open with a
  compiler-resistant volatile wipe (`src/secmem.h`, freestanding-safe), leaving the
  caller's key argument untouched; the `foxtrot` and `signet` CLIs wipe their decoded
  32-byte key buffer before exit and `mlock` it best-effort (POSIX `<sys/mman.h>`,
  failure ignored). No output bytes or public API changed.

### Added

- The `chacha`, `poly1305`, and `chacha20poly1305` modules (C17): from-scratch
  ChaCha (8/12/20 rounds plus HChaCha20), Poly1305, and the ChaCha-Poly1305 AEAD
  family, byte-for-byte compatible with the Rust/Go/TypeScript ports. Standard
  library only: no OpenSSL, no third-party crypto, no `pkg-config`. Verified against
  the RFC 8439 vectors (ChaCha20 block/encryption, Poly1305 tag, the AEAD) and the
  `draft-irtf-cfrg-xchacha-03` vectors (HChaCha20 subkey, XChaCha20-Poly1305 AEAD).
- `foxtrot_variant` (`FOXTROT_CHACHA8_POLY1305`, `FOXTROT_CHACHA12_POLY1305`,
  `FOXTROT_CHACHA20_POLY1305`, `FOXTROT_XCHACHA20_POLY1305`) with
  `foxtrot_nonce_size`, allocation-free `foxtrot_seal_in_place`/`foxtrot_open_in_place`,
  and allocating `foxtrot_seal`/`foxtrot_open`. A wrong nonce length returns
  `FOXTROT_ERR_NONCE_SIZE`; a failed authentication returns `FOXTROT_ERR_AUTH` with a
  constant-time tag compare. XChaCha20-Poly1305 is draft-verified; ChaCha8/12-Poly1305
  are nonstandard (no official vectors) and never a default.
- The `foxtrot` CLI (`src/cli_foxtrot.c`): `encrypt`/`decrypt` over files or stdio with
  `--key`/`--nonce`/`--variant`/`--aad`/`--in`/`--out`, plus `-h`/`--help`/`--version`.
  The output framing (ciphertext followed by the 16-byte tag) matches the other ports.
- The `signet` CLI (`src/cli_signet.c`): Poly1305 one-time MAC over a file or stdin,
  printing the tag as hex or verifying an expected tag in constant time (`--verify`).
- Known-answer tests for ChaCha8/12 (cipher block and AEAD) asserting the Rust
  reference's canonical bytes, plus the cross-port CLI fixtures, so cross-port
  agreement is checked by `make test` rather than by hand.
- The `Makefile`: builds `libfoxtrot.a`, the two CLIs, `make test` (a custom
  assert-based runner asserting all the spec test cases), and a `make freestanding`
  target proving the primitives compile with `-ffreestanding` (the CLIs and file I/O
  are excluded).
