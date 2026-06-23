# foxtrot (C++)

A C++ port (C++23) of foxtrot, a from-scratch ChaCha-Poly1305 AEAD family, matching
the Rust reference (`../rust`) and the Go, TypeScript, C, Python, and Zig ports. Same
from-scratch primitives against the same published vectors, the same AEAD output
framing (byte-for-byte cross-compatible), and the same two CLIs. Standard library
only: no third-party crypto, no external dependencies. A static library
(`libfoxtrot.a`) plus the `foxtrot` and `signet` command-line tools.

Educational and unaudited. Verified against published test vectors, but not audited.
For production use, prefer an audited library.

## Layout

- `include/foxtrot/` — the public headers: `chacha.hpp`, `poly1305.hpp`,
  `chacha20poly1305.hpp`, `stream.hpp`, `secretstream.hpp`.
- `src/chacha.cpp` — the ChaCha stream cipher (8/12/20 rounds) and HChaCha20.
- `src/poly1305.cpp` — the Poly1305 one-time MAC (five 26-bit limbs).
- `src/chacha20poly1305.cpp` — the AEAD: the four variants, the RFC framing, and the
  constant-time tag compare.
- `src/stream.cpp` — the FXS1 chunked streaming format on top of the AEAD.
- `src/secretstream.cpp` — decrypt-only interop with libsodium's
  `crypto_secretstream_xchacha20poly1305`.
- `src/cli_foxtrot.cpp`, `src/cli_signet.cpp` — the two CLIs.
- `tests/test.cpp` — the test runner (a custom assert-based harness).

## Build

No dependencies beyond a C++23 compiler (Homebrew clang 18 was used) and the standard
library. The build is out-of-source in `build/`:

```
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

This produces `build/libfoxtrot.a`, the `build/foxtrot` and `build/signet`
executables, and the `build/foxtrot_test` runner wired into `ctest`.

## The variants

The AEAD is selected by a `foxtrot::aead::Variant`:

- `Variant::ChaCha20Poly1305` — the standard, RFC 8439 (12-byte nonce).
- `Variant::XChaCha20Poly1305` — the extended-nonce variant,
  `draft-irtf-cfrg-xchacha-03` (24-byte nonce; safe to pick at random).
- `Variant::ChaCha8Poly1305`, `Variant::ChaCha12Poly1305` — reduced-round speed
  variants. These are nonstandard with no official test vectors: the Rust reference
  defines their canonical bytes and each port asserts those same bytes as
  known-answer tests, so cross-port agreement is checked, but no external authority
  validates them. They are never a default.

The integer values of the variants (0=ChaCha8, 1=ChaCha12, 2=ChaCha20, 3=XChaCha20)
are part of the cross-port contract. The variant only changes how the ChaCha
keystream is produced; Poly1305, the tag, and the framing are identical for all four.
Nonce length is 12 bytes, or 24 for XChaCha20; a wrong length returns
`Error::NonceSize` rather than throwing or crashing.

The `*_in_place` functions are allocation-free (the buffer holds plaintext on entry,
ciphertext on return). The `seal`/`open` forms allocate and return a `std::vector`.
Both return `std::expected`, so a caller never sees silent wrong output: a wrong nonce
length is `Error::NonceSize` and a failed authentication on open is `Error::Open`.

## The CLIs

`foxtrot` is the AEAD tool:

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--format <name>] [--chunk-size <n>] [--in <path>] [--out <path>]
```

`--variant` is `chacha8|chacha12|chacha20|xchacha20` (default `chacha20`). The CLI
reads and writes the FXS1 chunked streaming format (see below), not the bare
`ciphertext || tag` layout. Both directions run in constant memory and work on pipes:
`encrypt` writes the header then each authenticated chunk as it is sealed, and
`decrypt` verifies each chunk before releasing its plaintext. On authentication
failure `decrypt` removes any `--out` file and exits 1 with `foxtrot: authentication
failed`. The FXS1 format is identical across every port, so any port's output decrypts
with any other port's CLI.

`--format secretstream` switches `decrypt` to read a libsodium
`crypto_secretstream_xchacha20poly1305` file instead (see below); `--format` defaults
to `fxs1`.

`signet` is the Poly1305 one-time MAC tool:

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

It prints the 16-byte tag as lowercase hex, or with `--verify <hex>` compares in
constant time (exit 0 on match, 1 on mismatch). Poly1305 is a one-time MAC: each key
authenticates exactly one message, and reuse is a complete break. Prefer the foxtrot
AEAD, which derives a fresh one-time key per message.

Both binaries accept `-h`/`--help` and `--version` (`0.1.0`). Errors go to stderr
prefixed `foxtrot: ` / `signet: ` with exit code 1.

## The FXS1 streaming format

`foxtrot::stream` frames the one-shot AEAD into FXS1, the STREAM construction (as used
by age and libsodium's secretstream), so arbitrarily large inputs encrypt and decrypt
in constant memory, on pipes, with each chunk authenticated before its plaintext is
released. A file is `header || segment_0 || ... || segment_last`:

- The 9-byte header is `"FXS1" || variant (1 byte) || chunkSize (u32 BE)`, with
  chunkSize 65536. Decoders read the chunk size from the header (`decode_header`).
- A per-file subkey is derived as `hchacha20(key, H)`, where `H` is `nonce[0..16]` for
  XChaCha20 and `nonce || 0x00000000` otherwise, so per-chunk nonces are a pure
  counter with no reuse risk.
- Each segment is one ordinary `seal`/`open` message over the subkey (the unchanged
  per-chunk primitive, still pinned to the RFC vectors), with XChaCha20 mapping to
  ChaCha20 for the chunk. The 12-byte nonce is `counter (11 bytes BE) || lastFlag`,
  and segment 0 binds `header || userAad` as its AAD. On disk a segment is
  `ciphertext || 16-byte tag`. Truncation, reordering, and tampering change a nonce or
  drop the last-flag and so fail a tag.

The library API is `encode_header`/`decode_header`, `StreamEncryptor`
(`header`/`update`/`finalize`), and `StreamDecryptor` (`decrypt_chunk`). A bad header,
variant mismatch, or truncated segment is `Error::MalformedStream`.

## libsodium secretstream interop (decrypt only)

`foxtrot::secretstream` decrypts files produced by libsodium's
`crypto_secretstream_xchacha20poly1305`. This is interop, not a foxtrot format, and it
adds no new cryptography: it reuses the existing ChaCha20 keystream, HChaCha20, and
incremental Poly1305, reproducing only libsodium's per-message framing and rolling
nonce/rekey state machine. foxtrot does not produce secretstream files.

The API is `SecretStreamPull::make(key, header)` (the 24-byte header) and
`pull(message, ad)`, which verifies one stored message (`encTag || ciphertext || mac`)
before producing any plaintext and returns the plaintext and tag. An authentication
failure is `Error::Open`; a bad or short header is `Error::MalformedStream`. The subkey
is wiped when the puller is destroyed.

On the CLI:

```
foxtrot decrypt --format secretstream --key <hex> [--chunk-size <n>] [--in <path>] [--out <path>]
```

secretstream is a streaming API, not a fixed file container: it defines a header and a
sequence of messages but not how a file lays them out. The common convention (and what
this CLI assumes) is fixed-size messages, so you must pass the same `--chunk-size` the
encrypter used (default 4096); the size is not stored in the file. A wrong chunk size
misaligns the first message and fails authentication (loud, not silent). `--key` is
required; `--nonce`, `--variant`, and `--aad` do not apply. The decrypt is one-way:
`encrypt --format secretstream` is an error.

## Secret-memory hygiene

The library zeroes its transient derived secrets (the one-time Poly1305 key and, for
XChaCha20, the HChaCha20 inner key) after use with a compiler-resistant volatile
wipe, and the CLIs `mlock` the decoded 32-byte key buffer out of swap (best-effort:
failure is ignored) and `munlock` + wipe it on every exit. This is defense in depth,
not a guarantee: the caller-owned key passed into `seal`/`open` is never wiped by the
library, and copies the compiler or OS may have made elsewhere (registers, spilled
stack, swap before the lock) cannot be reached.
