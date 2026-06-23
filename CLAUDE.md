# CLAUDE.md

This is the foxtrot repo: a from-scratch ChaCha-Poly1305 AEAD family, with its
ChaCha stream cipher (8/12/20 rounds, plus HChaCha20 for XChaCha20) and Poly1305
one-time MAC, implemented in nine languages that are byte-for-byte
cross-compatible. It began as the ChaCha20-Poly1305 modules of the
[dorado](https://github.com/alleato-llc/dorado) project and was extracted into its
own repository; dorado stays Threefish-based and no longer ships these primitives.

- `rust/` — the reference implementation: a single crate (`foxtrot`) that is
  `no_std` with an optional `alloc` feature, plus the `foxtrot` and `signet` CLI
  binaries (gated on a default-on `cli` feature). The `*_in_place` AEAD functions are
  allocation-free; the `Vec`-returning `seal`/`open` need `alloc`. ChaCha uses native
  32-bit ARX; Poly1305 uses five 26-bit limbs. Run cargo from inside `rust/`.
- `go/` — a Go module (`github.com/alleato-llc/foxtrot/go`), standard library only:
  same from-scratch primitives, same AEAD output framing. The AEAD also implements
  the stdlib `crypto/cipher.AEAD` interface. The `foxtrot` and `signet` CLIs are in
  `cmd/foxtrot/` and `cmd/signet/`. Run go from inside `go/`.
- `ts/` — a TypeScript package (`@foxtrot/ts`) for Node and the browser: same
  from-scratch primitives, same framing. The 64-bit length encoding and Poly1305
  arithmetic use `BigInt`. The `foxtrot` and `signet` CLIs are `src/cli/*.ts`, run
  with `tsx`. Run npm from inside `ts/`.
- `c/` — a C17 port, standard library only (no OpenSSL, no third-party crypto:
  the primitives are all from scratch). Builds `libfoxtrot.a` and the `foxtrot` and
  `signet` CLIs via `make`; `make test` runs an assert-based KAT runner and
  `make freestanding` proves the primitives build with `-ffreestanding`. Public
  headers in `include/foxtrot/`. Run make from inside `c/`.
- `python/` — a pure-Python port (3.11+), standard library only. The package is
  `foxtrot` under `src/`; the `foxtrot` and `signet` CLIs are `foxtrot.cli.*` console
  scripts. Tests run under stdlib `unittest` with zero dependencies. Run from inside
  `python/`.
- `zig/` — a Zig 0.16 port, standard library only (the cipher is from scratch, not
  `std.crypto`). `build.zig` exposes a `foxtrot` module, builds the `foxtrot` and
  `signet` CLIs, wires `zig build test`, and a `zig build freestanding` target for
  the bare-metal primitives. Run zig from inside `zig/`.
- `java/` — a Java port (Gradle, `release 21`, package `com.alleato.foxtrot`),
  standard library only, no runtime dependencies. `gradle build` produces runnable
  `build/libs/foxtrot.jar` and `build/libs/signet.jar`; `gradle test` runs JUnit5.
  32-bit ARX uses `int` two's-complement wrapping. Run gradle from inside `java/`.
- `cpp/` — a C++23 port (CMake), standard library only. `cmake -S cpp -B cpp/build`
  then `cmake --build cpp/build` builds `libfoxtrot`, the `foxtrot`/`signet` binaries,
  and a `ctest` target. Uses `std::span`/`std::expected`/`std::rotl`; needs a
  C++23 libc++ (build with Homebrew `clang++`). Run cmake from inside the repo.
- `haskell/` — a Haskell port (cabal, GHC2021), `base` + `bytestring` only. `cabal
  build all` builds the library and the `foxtrot`/`signet` executables; `cabal test`
  runs the suite. `Word32`/`Word64` give wrapping ARX directly. Run cabal from
  inside `haskell/`.
- `web/` — the landing page: a static [Astro](https://astro.build/) site (Preact
  theme toggle) advertising foxtrot, with in-browser encrypt/decrypt and Poly1305
  MAC demos. The demos run the Rust reference compiled to WebAssembly (the
  `rust/wasm` crate; vendored into `web/src/wasm/`, regenerated with
  `npm run build:wasm`), so the demo output is byte-identical to the CLIs. Run npm
  from inside `web/`. See [web/CLAUDE.md](web/CLAUDE.md).

The Rust implementation is the reference and the baseline for vectors. Each port is
verified against published test vectors (RFC 8439 for ChaCha20-Poly1305, the
`draft-irtf-cfrg-xchacha-03` vectors for XChaCha20/HChaCha20) plus cross-port
known-answer tests for the reduced-round variants, and the CLIs produce
byte-identical output that decrypts across all nine. `scripts/crosstest.sh` is the
executable proof: it builds every port's CLIs and checks that any port's output
decrypts with every other port's, across all four variants, and that every port's
`signet` agrees on the tag. Run it after touching any port or the framing.

## What it is

The AEAD is the integrated RFC style: the cipher mints a fresh one-time Poly1305
key per message from keystream block 0, encrypts the data from block 1 on, and
authenticates the associated data and ciphertext together
(`aad || pad16 || ciphertext || pad16 || len(aad) || len(ciphertext)`). Tag
comparison is constant-time.

Each port wipes key material after use (the CLI's decoded key and the transient
derived one-time key / subkey) with a compiler-resistant zero; the native ports
(C, C++, Zig, Go) also best-effort `mlock` the CLI key out of swap. This is defense
in depth, not a guarantee (a GC runtime may keep copies; nothing reaches secrets in
swap before the lock). Preserve the wiping when editing seal/open or the CLIs, and
do not wipe the caller-owned key argument inside the library. The wiping must never
change output: `scripts/crosstest.sh` is the regression net.

> Educational and unaudited. Verified against published test vectors, but not
> audited. For production use, prefer an audited library.

Poly1305 is a one-time MAC: each key must authenticate exactly one message. The AEAD
handles this by deriving a fresh key per message; if you use the `poly1305` module
directly, that invariant is yours to keep.

### Variants

The AEAD is selected by a `Variant` (a `Variant` enum in Rust/Go, a string union in
TS): `ChaCha8Poly1305`, `ChaCha12Poly1305`, `ChaCha20Poly1305`, `XChaCha20Poly1305`.
The variant is the first argument to `seal`/`open`/`seal_in_place`/`open_in_place`,
and it ONLY changes how the ChaCha keystream is produced - Poly1305, `compute_tag`,
and the framing are identical for all four. The two cipher touch-points are the
one-time-key derivation (keystream block 0) and the encryption (from block 1); the
variant just picks the round count there, and for XChaCha20 first folds the key +
first 16 nonce bytes into a subkey via `hchacha20` and uses a 12-byte inner nonce of
`0x00000000 || nonce[16..24]`. Nonce length is 12 bytes, or 24 for XChaCha20
(`Variant::nonce_len`); a wrong length is a typed error, not a panic.

Validation status, which matters when touching this code:

- **chacha20** is pinned to the RFC 8439 §2.8.2 vector.
- **xchacha20** is pinned to the `draft-irtf-cfrg-xchacha-03` AEAD vector, and
  `hchacha20` to that draft's §2.2.1 subkey vector.
- **chacha8 / chacha12** have NO official vectors. The Rust reference defines their
  canonical bytes (generated by `cargo run --example genkat` in `rust/`); each port
  asserts those same bytes as known-answer unit tests, so cross-port agreement is a
  committed test, not a manual check. This is still a weaker bar than the standard
  variants (no external authority validates the bytes). Do not present them as
  standard, and do not make a reduced-round variant the default. If you change the
  cipher, regenerate the KATs and update all nine ports together.

HChaCha20 is always 20 rounds (the "20" in the name); do not parameterize its round
count. The four variants and the output framing must stay byte-identical across the
nine ports - this is verified by cross-decrypting each port's output
(`scripts/crosstest.sh`).

## The CLIs

Every port ships two binaries with the same surface across languages.

`foxtrot` is the ChaCha-Poly1305 AEAD tool:

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

`--variant` is `chacha8|chacha12|chacha20|xchacha20` (default `chacha20`); the
nonce is 12 bytes, or 24 for `xchacha20`.

`--key` is 32 bytes (64 hex chars), `--nonce` is 12 bytes (24 hex chars), `--aad` is
optional, and `--in`/`--out` default to stdin/stdout. The **CLI file format is
`FXS1`, a chunked streaming AEAD, and a cross-port contract**: a 9-byte header
(`"FXS1"`, variant byte, 64 KiB chunk size) then 64 KiB segments, each its own
ChaCha-Poly1305 message under a per-file subkey (`HChaCha20(key, nonce)`) with a
counter+last-flag nonce. encrypt and decrypt both stream in constant memory (large
files work, on pipes), and each chunk is verified before its plaintext is released,
so truncation/tamper is caught mid-stream. The format is implemented in
`rust/src/stream.rs` (the reference) and mirrored in every port; the one-shot
`seal`/`open` are the per-chunk primitive and stay pinned to the RFC vectors. Do not
change the FXS1 format in one port without changing all nine (verified by
`scripts/crosstest.sh`).

`foxtrot decrypt --format secretstream --key <hex> [--chunk-size N]` is a
**decrypt-only interop** path that reads libsodium `crypto_secretstream_xchacha20poly1305`
files. It reuses the existing ChaCha/Poly1305/HChaCha20 primitives (no new crypto, no
deps); only the libsodium per-message framing + rolling-nonce/rekey state machine is
new, in each port's `secretstream` module (`rust/src/secretstream.rs` is the reference).
secretstream is a streaming API, not a fixed file container, so `--chunk-size` (the
encrypter's message size; default 4096) must match; a wrong size fails authentication.
foxtrot does NOT produce secretstream files. One subtlety pinned against real libsodium
(see the spec/tests): the per-message MAC pads the AAD up to 16 bytes but pads the
ciphertext by `mlen % 16` (the remainder), not the usual pad-up. Fixtures are in
`tests/secretstream/` (generated by the real libsodium via `gen_fixtures.c`).

`signet` is the Poly1305 one-time MAC tool:

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

It prints the 16-byte tag as hex, or with `--verify <hex>` compares in constant time
(exit 0 on match, 1 on mismatch). Poly1305 is a ONE-TIME MAC, not a hash function:
each key authenticates exactly one message, and reuse is a complete break. The help
text warns about this; do not reframe `signet` as a general-purpose hashing tool.

Both binaries accept `--help` and `--version`. In Rust they are gated on the
default-on `cli` feature; in Go they are `cmd/foxtrot` and `cmd/signet`; in TS they
are `src/cli/*.ts`, run with `tsx` and exposed as package bins; in C they are the
`foxtrot`/`signet` binaries from `make`; in Python they are the `foxtrot.cli.*`
console scripts; in Zig they are built by `zig build` into `zig-out/bin/`.

## How to verify

- Rust: `cargo test` and `cargo clippy --all-targets -- -D warnings` from `rust/`;
  `cargo build --no-default-features` must still build the bare `no_std` lib (no
  binary).
- Go: `go test ./...` and `go vet ./...` from `go/`.
- TypeScript: `npm test` and `npm run typecheck` from `ts/` (run `npm install` first).
- C: `make test` from `c/` (and `make freestanding` to prove the primitives build
  with no hosted runtime).
- Python: `python3 -m unittest discover -s tests` from `python/` (zero dependencies;
  set `PYTHONPATH=src` or install with `pip install -e .`).
- Zig: `zig build test` from `zig/` (and `zig build freestanding`).
- All ports together: `scripts/crosstest.sh` from the repo root builds every port's
  CLIs and checks cross-decryption and `signet` tag agreement across all nine.

When changing an algorithm or the AEAD framing, keep all nine ports in sync or
cross-compatibility breaks. That property is the point of having nine ports; run
`scripts/crosstest.sh` to confirm it still holds.

## Conventions

- No em dashes anywhere.
- No fabricated metrics, benchmarks, or statistics. If a number cannot be measured or
  verified, leave it out.
- Direct prose, minimal formatting, no marketing tone. The project is educational and
  unaudited; do not call it secure or production-ready.
- Keep changes scoped to what is asked.
- Do not add dependencies without asking first.
- Be honest about limitations rather than papering over them.
- Update the changelog as you go, routed by what you touched. Versioning is
  per-component (see [VERSIONS.md](VERSIONS.md)): a change to a single port goes in
  that port's `<port>/CHANGELOG.md`; a project-wide doc or a cross-port decision goes
  in the top-level `CHANGELOG.md` (Core). A change to the AEAD output framing is a
  coordinated change across all nine ports, recorded in Core and each port's log.
  Add the bullet under Added / Changed / Fixed / Removed in the same commit or PR.
