# foxtrot (C)

A C port (C17) of foxtrot, a from-scratch ChaCha-Poly1305 AEAD family, matching the
Rust reference (`../rust`) and the Go and TypeScript ports. Same from-scratch
primitives against the same published vectors, the same AEAD output framing
(byte-for-byte cross-compatible), and the same two CLIs. Standard library only: no
OpenSSL, no third-party crypto, no `pkg-config`. An SDK (`libfoxtrot.a`) plus the
`foxtrot` and `signet` command-line tools.

Educational and unaudited. Verified against published test vectors, but not audited.
For production use, prefer an audited library.

## Layout

- `include/foxtrot/` — the public headers: `chacha.h`, `poly1305.h`,
  `chacha20poly1305.h`, `stream.h`.
- `src/chacha.c` — the ChaCha stream cipher (8/12/20 rounds) and HChaCha20.
- `src/poly1305.c` — the Poly1305 one-time MAC (five 26-bit limbs).
- `src/chacha20poly1305.c` — the AEAD: the four variants, the RFC framing, and the
  constant-time tag compare.
- `src/stream.c` — the FXS1 chunked streaming layer (the STREAM construction over the
  one-shot AEAD). Hosted but allocation-free; excluded from the freestanding target.
- `src/cli_foxtrot.c`, `src/cli_signet.c` — the two CLIs.
- `tests/test_foxtrot.c` — the test runner (a custom assert-based harness).

## Build

No dependencies beyond a C17 compiler and the standard library:

```
make            # builds libfoxtrot.a, foxtrot, signet
make test       # builds and runs the test runner
make freestanding   # proves the primitives compile with -ffreestanding
make clean
```

The `freestanding` target compiles `chacha.c`, `poly1305.c`, and
`chacha20poly1305.c` with `-ffreestanding` (no OS, no allocator), depending only on
`<stddef.h>`/`<stdint.h>`. The CLIs and file I/O, which need `malloc`/`FILE`, are
intentionally excluded: the primitives and the AEAD construction are portable, the
CLI is not. The FXS1 streaming layer (`stream.c`) is hosted (it is the CLI's framing)
and is excluded from the freestanding target, though it does not itself pull in
`malloc`/`stdio`.

## The variants

The AEAD is selected by a `foxtrot_variant`:

- `FOXTROT_CHACHA20_POLY1305` — the standard, RFC 8439 (12-byte nonce).
- `FOXTROT_XCHACHA20_POLY1305` — the extended-nonce variant, `draft-irtf-cfrg-xchacha-03`
  (24-byte nonce; safe to pick at random).
- `FOXTROT_CHACHA8_POLY1305`, `FOXTROT_CHACHA12_POLY1305` — reduced-round speed
  variants. These are **nonstandard** with no official test vectors: the Rust
  reference defines their canonical bytes and each port asserts those same bytes as
  known-answer tests, so cross-port agreement is checked, but no external authority
  validates them. They are never a default.

The variant only changes how the ChaCha keystream is produced; Poly1305, the tag, and
the framing are identical for all four. Nonce length is 12 bytes, or 24 for XChaCha20;
a wrong length returns `FOXTROT_ERR_NONCE_SIZE` rather than crashing.

The `*_in_place` functions are allocation-free (the buffer holds plaintext on entry,
ciphertext on return). The `foxtrot_seal`/`foxtrot_open` forms take separate output
buffers (which may alias the input).

## The CLIs

`foxtrot` is the AEAD tool. Its on-disk layout is **FXS1**, a chunked streaming
format: a 9-byte header (`"FXS1" || variant || chunkSize`) followed by 64 KiB
plaintext chunks, each sealed as an ordinary ChaCha-Poly1305 message over a per-file
subkey and authenticated before its plaintext is released. Both `encrypt` and
`decrypt` run in constant memory and work on pipes, so arbitrarily large files
round-trip without buffering the whole thing. The FXS1 format is a cross-port
contract: any port's output decrypts with any other port's CLI. (This replaces the
old bare `ciphertext || tag` CLI layout; the library's one-shot
`foxtrot_seal`/`foxtrot_open` are unchanged and are the per-chunk primitive, still
matching the published RFC vectors.)

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

On a decrypt authentication failure the CLI writes nothing further, removes any
`--out` file, and exits 1 with `foxtrot: authentication failed`. The streaming API
lives in `foxtrot/stream.h` (`foxtrot_fxs1_encryptor_*` and `foxtrot_fxs1_decryptor_*`,
plus header encode/decode), built on the existing one-shot AEAD.

`signet` is the Poly1305 one-time MAC tool. It prints the 16-byte tag as hex, or with
`--verify <hex>` compares in constant time (exit 0 on match, 1 on mismatch).

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

Poly1305 is a ONE-TIME MAC: each key authenticates exactly one message, and reuse is a
complete break. `signet` exposes the raw primitive; for general use prefer the
`foxtrot` AEAD, which derives a fresh one-time key per message.

Both binaries accept `-h`/`--help` and `--version`.

## Secret-memory hygiene

The library zeroizes its transient derived key material (the one-time Poly1305 key
and the XChaCha20/inner key) after sealing or opening, using a compiler-resistant
volatile-pointer wipe; it never touches the caller-owned key argument. Both CLIs
wipe their decoded 32-byte key buffer before exit and `mlock` it (best-effort, POSIX
`<sys/mman.h>`) to keep it out of swap, continuing silently if the lock is refused.
This is defense in depth, not a guarantee: stack temporaries and OS copies may still
linger, and `mlock` failure is ignored.
