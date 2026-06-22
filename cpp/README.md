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
  `chacha20poly1305.hpp`.
- `src/chacha.cpp` — the ChaCha stream cipher (8/12/20 rounds) and HChaCha20.
- `src/poly1305.cpp` — the Poly1305 one-time MAC (five 26-bit limbs).
- `src/chacha20poly1305.cpp` — the AEAD: the four variants, the RFC framing, and the
  constant-time tag compare.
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
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

`--variant` is `chacha8|chacha12|chacha20|xchacha20` (default `chacha20`). `encrypt`
writes the ciphertext followed by the 16-byte tag; `decrypt` expects the same. This
framing is identical across every port, so any port's output decrypts with any other
port's CLI.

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

## Secret-memory hygiene

The library zeroes its transient derived secrets (the one-time Poly1305 key and, for
XChaCha20, the HChaCha20 inner key) after use with a compiler-resistant volatile
wipe, and the CLIs `mlock` the decoded 32-byte key buffer out of swap (best-effort:
failure is ignored) and `munlock` + wipe it on every exit. This is defense in depth,
not a guarantee: the caller-owned key passed into `seal`/`open` is never wiped by the
library, and copies the compiler or OS may have made elsewhere (registers, spilled
stack, swap before the lock) cannot be reached.
