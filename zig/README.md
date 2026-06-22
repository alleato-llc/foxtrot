# foxtrot (Zig port)

A from-scratch ChaCha-Poly1305 AEAD family in Zig: the ChaCha stream cipher
(8/12/20 rounds, plus HChaCha20 for XChaCha20) and the Poly1305 one-time MAC, built
from the Zig standard library only. No `std.crypto` cipher is used; the primitives
are implemented here.

> Educational and unaudited. Verified against published test vectors, but not
> audited. For real data, prefer an audited library.

This is one of several ports (Rust is the reference; Go and TypeScript are the
others). The four AEAD variants and the output framing are byte-for-byte
cross-compatible: any port's CLI output decrypts with any other port's CLI.

## Layout

- `src/chacha.zig` - the ChaCha stream cipher (`block`, `apply`, `hchacha20`) with a
  selectable round count (`Rounds.r8` / `r12` / `r20`).
- `src/poly1305.zig` - the Poly1305 one-time MAC (five 26-bit limbs), incremental
  (`Poly1305.init`/`update`/`finalize`) and one-shot (`mac`).
- `src/chacha20poly1305.zig` - the AEAD family: `seal`/`open` (allocating) and
  `sealInPlace`/`openInPlace` (allocation-free), selected by a `Variant`.
- `src/stream.zig` - the FXS1 chunked streaming format (`StreamEncryptor`,
  `StreamDecryptor`, header encode/decode), layered on `seal`/`open`. Uses an
  allocator, so it is not part of the freestanding primitives set.
- `src/root.zig` - the public `foxtrot` module re-exporting the above.
- `src/primitives.zig` - ChaCha + Poly1305 only, for the bare-metal build.
- `src/cli_foxtrot.zig`, `src/cli_signet.zig` - the two CLIs.
- `tests/test.zig` - the test suite.

## Variants

The AEAD is selected by a `Variant`:

- `chacha20` - the standard ChaCha20-Poly1305 (RFC 8439), 12-byte nonce.
- `xchacha20` - the extended-nonce construction (24-byte nonce), verified against the
  `draft-irtf-cfrg-xchacha-03` vectors.
- `chacha12`, `chacha8` - reduced-round speed variants. These are nonstandard, have
  no official test vectors, and are never a default. Their canonical bytes come from
  the Rust reference and are pinned as cross-port known-answer tests.

Nonce length is 12 bytes, or 24 for `xchacha20`; a wrong length is a typed error
(`error.BadNonceLength`), not a panic. The Poly1305 tag is compared in constant time
on `open`; a mismatch is `error.AuthFailed` and no plaintext is emitted.

## Build and test

Requires Zig 0.16.0.

```
zig build test          # run the test suite
zig build               # build the foxtrot and signet binaries into zig-out/bin
zig build freestanding  # build the primitives for a bare-metal target
```

## CLIs

`foxtrot` is the ChaCha-Poly1305 AEAD tool:

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

`--variant` is `chacha8|chacha12|chacha20|xchacha20` (default `chacha20`). `--key` is
32 bytes (64 hex chars), `--nonce` is 12 bytes (24 hex chars), or 24 bytes (48 hex
chars) for `xchacha20`. Input and output default to stdin and stdout.

The on-disk layout is the FXS1 chunked streaming format: a 9-byte header
(`"FXS1" || variant || chunkSize`) followed by 64 KiB plaintext chunks, each one an
ordinary ChaCha-Poly1305 AEAD message over a per-file subkey with a counter nonce
(see `src/stream.zig` and the project `STREAMING_SPEC.md`). Both directions run in
constant memory and work on pipes: `encrypt` writes the header then each chunk's
`ciphertext || tag` as it is sealed, and `decrypt` verifies each chunk before
releasing its plaintext, deleting the `--out` file and exiting 1 on an authentication
failure. The Rust, Go, and TypeScript foxtrot CLIs use the identical FXS1 format, so
their outputs decrypt across all ports. This replaces the older bare `ct || tag`
single-message CLI layout; the `seal`/`open` primitive (still pinned to the RFC
vectors) is now the per-chunk primitive.

`signet` is the Poly1305 one-time MAC tool:

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

It prints the 16-byte tag as lowercase hex, or with `--verify <hex>` compares in
constant time (exit 0 on match, 1 on mismatch). Poly1305 is a ONE-TIME MAC: each key
authenticates exactly one message, and reuse is a complete break. For general use
prefer the foxtrot AEAD, which derives a fresh one-time key per message.

Both binaries accept `-h`/`--help` and `--version`. Errors go to stderr prefixed
`foxtrot: ` or `signet: ` and exit 1.

## Secret-memory hygiene

The library wipes its transient derived key material with `std.crypto.secureZero`:
the one-time Poly1305 key, and for XChaCha20 the HChaCha20 subkey and inner nonce, are
zeroed after use in `sealInPlace`/`openInPlace`. The caller-owned key is not touched
(the library does not own it). The CLIs (`foxtrot`, `signet`) link libc only to
`mlock` their decoded 32-byte key buffer out of swap (best-effort; a lock failure is
ignored, never fails the operation) and `secureZero` both the key and the decoded-hex
bytes on exit. The library module and the `freestanding` build stay libc-free. This is
best-effort defense in depth, not a guarantee: copies may still exist in registers,
buffered I/O, or pages the OS already swapped before `mlock`.
