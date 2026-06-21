# foxtrot

A from-scratch implementation of the ChaCha20-Poly1305 AEAD (RFC 8439), with its
two halves: the ChaCha20 stream cipher and the Poly1305 one-time MAC. Everything
is built up from the RFC, with no cryptographic dependencies, and verified
against the RFC's test vectors.

The name follows the lineage: Bernstein named the Salsa20 / ChaCha family after
dances, and foxtrot keeps that thread. The code began as the ChaCha20-Poly1305
modules of the [dorado](https://github.com/alleato-llc/dorado) project and was
extracted into its own repository.

> This is an educational implementation. It is verified against the RFC test
> vectors but has not been audited. For production use, prefer an audited
> library.

## Ports

The same implementation exists in three languages, each from-scratch and checked
against the RFC 8439 vectors:

- `rust/` — the reference. A `no_std` crate (`foxtrot`) with an optional `alloc`
  feature for the owned-buffer `seal` / `open` wrappers; the `*_in_place`
  functions are allocation-free. ChaCha20 uses native 32-bit ARX; Poly1305 uses
  five 26-bit limbs. Run `cargo test` (and `cargo bench`) from inside `rust/`.
- `go/` — a Go module (`github.com/alleato-llc/foxtrot/go`), stdlib only. The
  AEAD also exposes the standard `crypto/cipher.AEAD` interface. Run `go test
  ./...` from inside `go/`.
- `ts/` — a TypeScript package (`@foxtrot/ts`) for Node and the browser. The
  64-bit length encoding and Poly1305 arithmetic use `BigInt`. Run `npm install`
  then `npm test` from inside `ts/`.

## Design

ChaCha20-Poly1305 here is the integrated RFC style: the cipher mints a fresh
one-time Poly1305 key per message from keystream block 0, encrypts the data from
block 1 on, and authenticates the associated data and ciphertext together
(`aad || pad16 || ciphertext || pad16 || len(aad) || len(ciphertext)`). Tag
comparison is constant-time.

Poly1305 is a one-time MAC: each key must authenticate exactly one message.
Reusing a key is a catastrophic break. The AEAD handles this for you by deriving
a fresh key per message; if you use the `poly1305` module directly, that
invariant is yours to keep.

## License

MIT. See [LICENSE](LICENSE).
