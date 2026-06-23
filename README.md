# foxtrot

A from-scratch implementation of the ChaCha-Poly1305 AEAD family, with its two
halves: the ChaCha stream cipher and the Poly1305 one-time MAC. The standard
ChaCha20-Poly1305 (RFC 8439) and the extended-nonce XChaCha20-Poly1305 are
verified against published test vectors; ChaCha8/12-Poly1305 are also available
as reduced-round speed variants. Everything is built from scratch, with no
cryptographic dependencies.

The name follows the lineage: Bernstein named the Salsa20 / ChaCha family after
dances, and foxtrot keeps that thread. The code began as the ChaCha20-Poly1305
modules of the [dorado](https://github.com/alleato-llc/dorado) project and was
extracted into its own repository.

> This is an educational implementation. It is verified against published test
> vectors but has not been audited. For production use, prefer an audited
> library.

## Ports

The same implementation exists in nine languages, each from-scratch and checked
against published test vectors. Each port ships both the `foxtrot` and `signet`
command-line tools (see below):

- `rust/` — the reference. A `no_std` crate (`foxtrot`) with an optional `alloc`
  feature for the owned-buffer `seal` / `open` wrappers; the `*_in_place`
  functions are allocation-free. ChaCha uses native 32-bit ARX; Poly1305 uses
  five 26-bit limbs. Run `cargo test` (and `cargo bench`) from inside `rust/`.
- `go/` — a Go module (`github.com/alleato-llc/foxtrot/go`), stdlib only. The
  AEAD also exposes the standard `crypto/cipher.AEAD` interface (`New` for
  ChaCha20-Poly1305, `NewVariant` for any variant). Run `go test ./...` from
  inside `go/`.
- `ts/` — a TypeScript package (`@foxtrot/ts`) for Node and the browser. The
  64-bit length encoding and Poly1305 arithmetic use `BigInt`. Run `npm install`
  then `npm test` from inside `ts/`.
- `c/` — a C17 port, standard library only (no OpenSSL: the primitives are from
  scratch). `make` builds `libfoxtrot.a` and the two CLIs; `make test` runs the
  KAT suite. Run from inside `c/`.
- `python/` — a pure-Python port (3.11+), standard library only. The `foxtrot` and
  `signet` CLIs are console scripts. Run `python3 -m unittest discover -s tests`
  from inside `python/`.
- `zig/` — a Zig 0.16 port, standard library only. `zig build` produces the two
  CLIs; run `zig build test` from inside `zig/`.
- `java/` — a Java port (Gradle, package `com.alleato.foxtrot`), no runtime
  dependencies. `gradle build` produces runnable `foxtrot.jar` / `signet.jar`; run
  `gradle test` (JUnit5) from inside `java/`.
- `cpp/` — a C++23 port (CMake), standard library only. `cmake -S cpp -B cpp/build
  && cmake --build cpp/build` builds the two CLIs; run `ctest --test-dir cpp/build`.
- `haskell/` — a Haskell port (cabal, GHC2021), `base` + `bytestring` only. `cabal
  build all` builds the two executables; run `cabal test` from inside `haskell/`.
- `web/` — a static [Astro](https://astro.build/) landing page with in-browser
  encrypt/decrypt and Poly1305 MAC demos, running the Rust reference compiled to
  WebAssembly. Run `npm install` then `npm run build` from inside `web/`.

All ports are byte-for-byte cross-compatible. `scripts/crosstest.sh` builds every
port's CLIs and checks that any port's output decrypts with every other port's
(across all four variants), and that every port's `signet` agrees on the tag.

## CLI

Every port ships a `foxtrot` command-line tool with the same surface, encrypting
or decrypting over files or stdio:

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

`--key` is 32 bytes (64 hex chars). `--nonce` is 12 bytes (24 hex chars), or 24
bytes (48 hex chars) for `xchacha20`. `--variant` is one of `chacha8`, `chacha12`,
`chacha20` (default), or `xchacha20`. `--aad` is optional, and `--in`/`--out`
default to stdin/stdout. The CLI file format is **FXS1**, a chunked streaming AEAD
(a 9-byte header then 64 KiB segments, each its own authenticated ChaCha-Poly1305
message under a per-file subkey): `encrypt` and `decrypt` both stream in constant
memory, so arbitrarily large files work on pipes, and each chunk is verified before
its plaintext is released. The format and all four variants are identical across all
nine ports, so any port's output decrypts with any other port's CLI.

As one piece of interop, `foxtrot decrypt --format secretstream --key <hex>
[--chunk-size N]` reads files produced by libsodium's
`crypto_secretstream_xchacha20poly1305` (decrypt only; built on the same
XChaCha20-Poly1305 primitive, no dependencies). secretstream defines no fixed file
container, so `--chunk-size` must match the encrypter (default 4096); a wrong size
fails authentication. foxtrot does not produce secretstream files.

```
# Rust
cargo run -q --manifest-path rust/Cargo.toml -- encrypt --key <hex> --nonce <hex> --in msg --out msg.fox

# Go
go run ./cmd/foxtrot decrypt --key <hex> --nonce <hex> --in msg.fox --out msg   # from go/

# TypeScript
npm run foxtrot -- encrypt --key <hex> --nonce <hex> --in msg --out msg.fox     # from ts/

# C  (make first)
./foxtrot encrypt --key <hex> --nonce <hex> --in msg --out msg.fox              # from c/

# Python
python3 -m foxtrot.cli.foxtrot decrypt --key <hex> --nonce <hex> --in msg.fox   # from python/ (PYTHONPATH=src)

# Zig  (zig build first)
./zig-out/bin/foxtrot encrypt --key <hex> --nonce <hex> --in msg --out msg.fox  # from zig/

# Java  (gradle build first)
java -jar build/libs/foxtrot.jar decrypt --key <hex> --nonce <hex> --in msg.fox # from java/

# C++  (cmake --build cpp/build first)
cpp/build/foxtrot encrypt --key <hex> --nonce <hex> --in msg --out msg.fox

# Haskell
cabal run -v0 foxtrot -- decrypt --key <hex> --nonce <hex> --in msg.fox         # from haskell/
```

A key and nonce must never be reused together for two different messages.

### signet (Poly1305 one-time MAC)

Each port also ships `signet`, which computes the raw Poly1305 tag of a message
under a 32-byte one-time key:

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

With no `--verify` it prints the 16-byte tag as hex; with `--verify <hex>` it
recomputes and compares in constant time, exiting 0 on match and 1 on mismatch.

This is the raw primitive, exposed for completeness. **Poly1305 is a one-time
MAC: a key must authenticate exactly one message, and reusing a key is a complete
break.** Unless you specifically need the bare MAC, use the `foxtrot` AEAD above,
which derives a fresh one-time key per message for you. (Note: Poly1305 is not a
general-purpose hash function; it is a keyed, one-time authenticator.)

## Design

The AEAD here is the integrated RFC style: the cipher mints a fresh
one-time Poly1305 key per message from keystream block 0, encrypts the data from
block 1 on, and authenticates the associated data and ciphertext together
(`aad || pad16 || ciphertext || pad16 || len(aad) || len(ciphertext)`). Tag
comparison is constant-time.

Poly1305 is a one-time MAC: each key must authenticate exactly one message.
Reusing a key is a catastrophic break. The AEAD handles this for you by deriving
a fresh key per message; if you use the `poly1305` module directly, that
invariant is yours to keep.

### Variants

The AEAD is selected by a variant; the variant only changes how the ChaCha
keystream is produced, so Poly1305 and the tag computation are identical across
all four:

- **chacha20** — the standard ChaCha20-Poly1305 (RFC 8439). 12-byte nonce.
  Verified against the RFC vector.
- **xchacha20** — XChaCha20-Poly1305, a 24-byte nonce. An HChaCha20 step folds the
  key and the first 16 nonce bytes into a subkey, then it is identical
  ChaCha20-Poly1305 on that subkey and a 12-byte nonce. The long nonce is safe to
  pick at random, which removes the "never reuse a nonce" footgun. Verified against
  the IETF draft vector (`draft-irtf-cfrg-xchacha`).
- **chacha12 / chacha8** — the same construction over reduced-round ChaCha (12 or
  8 rounds). Faster, but with a smaller security margin. These are nonstandard and
  have no official test vectors: the Rust reference defines their canonical bytes,
  and all nine ports assert those same bytes as known-answer unit tests, so
  cross-port agreement is checked on every test run. That is still a weaker bar than
  the standard variants (nothing external validates the bytes), so prefer chacha20 or
  xchacha20 unless you specifically need the speed.

## Versioning and changelogs

foxtrot is versioned per component: the Rust, Go, TypeScript, C, Python, Zig, Java,
C++, and Haskell ports and the web landing page each carry their own
[semantic version](https://semver.org/) and changelog, with cross-cutting work
tracked in a Core changelog. See [VERSIONS.md](VERSIONS.md) for the master
table and the routing rule, and [CLAUDE.md](CLAUDE.md) for repo conventions.

## License

MIT. See [LICENSE](LICENSE).
