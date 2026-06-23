# foxtrot (Haskell)

A Haskell port of foxtrot, matching the Rust reference (`../rust`) and the other
ports (Go, TypeScript, C, Python, Zig). Same from-scratch primitives against the
same published vectors, the same FXS1 streaming file format (byte-for-byte
cross-compatible), and the same two CLIs.

It is built from `base` and `bytestring` only: no third-party crypto. foxtrot has
no KDFs, so unlike the dorado Haskell port it needs no crypto dependency at all.
ChaCha uses native `Word32` wrapping arithmetic with `Data.Bits` rotates; Poly1305
uses five 26-bit limbs in `Word32`/`Word64`. The hot path is strict (BangPatterns,
strict folds) so it is not pathologically slow, but correctness and matching the
vectors is the point, not speed.

> Educational and unaudited. Verified against published test vectors, but not
> audited. For real data, prefer an audited library.

## Layout

- `src/Foxtrot/ChaCha.hs` — the ChaCha stream cipher (8/12/20 rounds) plus
  HChaCha20 for XChaCha20. `block`, `apply`, `hchacha20`.
- `src/Foxtrot/Poly1305.hs` — the Poly1305 one-time MAC (incremental `new` /
  `update` / `finalize`, plus the one-shot `mac`).
- `src/Foxtrot/ChaChaPoly1305.hs` — the AEAD family in four variants. `seal`
  returns `(ciphertext, tag)`; `open` verifies in constant time and returns
  `Either String ByteString` rather than throwing.
- `src/Foxtrot/Stream.hs` — the FXS1 chunked streaming layer over `seal`/`open`:
  pure chunk helpers (`encodeHeader`, `decodeHeader`, `sealChunk`, `openChunk`)
  and an IO driver (`streamEncrypt`, `streamDecrypt`) that streams `Handle` to
  `Handle` in constant memory.
- `src/Foxtrot/SecretStream.hs` — decrypt-only interop with libsodium's
  `crypto_secretstream_xchacha20poly1305`: a pure pull state (`initPull`, `pull`)
  that reuses the existing ChaCha20 keystream, HChaCha20, and Poly1305. It adds
  no new cryptography, only libsodium's per-message framing and rolling
  nonce/rekey state machine.
- `app/foxtrot/Main.hs`, `app/signet/Main.hs` — the two CLIs.

## Variants

The AEAD is selected by a `Variant`, in cross-port order:

- `ChaCha20Poly1305` — the standard, RFC 8439 (12-byte nonce).
- `XChaCha20Poly1305` — the extended-nonce construction (24-byte nonce),
  verified against the `draft-irtf-cfrg-xchacha-03` vectors.
- `ChaCha8Poly1305`, `ChaCha12Poly1305` — reduced-round speed variants
  (12-byte nonce). These are NONSTANDARD with no official vectors; their bytes
  are pinned to the Rust reference's known-answer output and are never a default.

A wrong nonce length for the variant is an `Either` error, not a crash.

## Build

Needs GHC and Cabal (tested with GHC 9.14, Cabal 3.16):

```
cabal build all
```

## Use

```haskell
import qualified Foxtrot.ChaChaPoly1305 as A

-- encrypt:
case A.seal A.ChaCha20Poly1305 key nonce aad plaintext of
  Right (ciphertext, tag) -> ...
  Left err                -> ...

-- decrypt (constant-time tag compare; Left on auth failure):
case A.open A.ChaCha20Poly1305 key nonce aad ciphertext tag of
  Right plaintext -> ...
  Left err        -> ...
```

CLI:

```
cabal run -v0 foxtrot -- encrypt --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
cabal run -v0 foxtrot -- decrypt --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
cabal run -v0 signet  -- --key <hex> [--in <path>] [--verify <hex>]
```

`encrypt` writes an FXS1 stream: a 9-byte header (`"FXS1" || variant || chunkSize`)
followed by authenticated chunks, so arbitrarily large files encrypt AND decrypt in
constant memory, on pipes, with each chunk verified before its plaintext is released.
`decrypt` reads the same and, on an authentication or malformed-stream failure,
deletes the `--out` file (if any) and exits 1 with `foxtrot: authentication failed`.
FXS1 is a cross-port contract, so any port's output decrypts with any other port's
CLI. The library's one-shot `seal`/`open` are unchanged (still pinned to the RFC
vectors) and are the per-chunk primitive. `signet` prints the 16-byte Poly1305 tag as
lowercase hex, or with `--verify <hex>` compares in constant time (exit 0 on match,
1 on mismatch); it is a one-shot MAC and is not affected by FXS1.

## libsodium secretstream (decrypt-only interop)

`foxtrot decrypt --format secretstream` reads files produced by libsodium's
`crypto_secretstream_xchacha20poly1305`:

```
cabal run -v0 foxtrot -- decrypt --format secretstream --key <hex> --chunk-size <n> [--in <path>] [--out <path>]
```

This is interop, not a foxtrot format: it adds no new cryptography, reusing the
existing ChaCha20 keystream, HChaCha20, and Poly1305, and only implements
libsodium's per-message framing and rolling nonce/rekey state machine. It is
**decrypt-only** (`encrypt --format secretstream` is an error; foxtrot does not
produce secretstream files), and `--nonce`/`--variant`/`--aad` do not apply.

secretstream is a streaming API, not a fixed file container: the chunk size (the
encrypter's plaintext bytes per message) is NOT stored in the stream, so you must
pass the `--chunk-size` that was used to encrypt (default 4096). A wrong chunk size
misaligns the first message and fails authentication loudly rather than producing
garbage. On an authentication or malformed/truncated-stream failure, `decrypt`
deletes the `--out` file (if any) and exits 1.

## Testing

```
cabal test
```

The suite is a small assert-based runner (no test-framework dependency). It covers
the RFC 8439 ChaCha20 block, encryption, Poly1305 tag, and AEAD vectors; the
XChaCha20/HChaCha20 draft vectors; the ChaCha8/12 and ChaCha8/12-Poly1305
known-answer bytes pinned to the Rust reference; incremental-vs-one-shot Poly1305;
per-variant round-trips with tamper and wrong-AAD rejection; wrong-nonce-length
rejection; and the empty-message edge case. It also covers the FXS1 streaming layer
(header encode/decode and validation; round-trips at sizes around the chunk boundary
for every variant; empty and exact-multiple framing; truncation and tamper
detection) and reproduces the four cross-port FXS1 fixtures, the four AEAD encrypt
fixtures, and the signet tag fixture. It also decrypts the four libsodium
secretstream fixtures in `../tests/secretstream/` (asserting plaintext and tag
sequence) and checks tamper, wrong-chunk-size, short-header, and truncated-stream
rejection.

## Poly1305 is a one-time MAC

`signet` exposes the raw Poly1305 primitive. Poly1305 is a ONE-TIME MAC: each key
must authenticate exactly one message, and reuse is a complete break. For general
use prefer the AEAD, which derives a fresh one-time key per message.

## Secret handling

Caller-managed: secrets live in GC-managed `ByteString`s that are not wiped, and
the CLIs do not lock memory. Unlike the Java, Python, and TypeScript ports (which
overwrite their mutable key buffer on a best-effort basis), the immutable
`ByteString` key here has no in-place buffer to clear, so it is left as is. This is
weaker than the Rust/C/C++/Zig/Go ports (which wipe, and the last four also
`mlock`); it is a known limitation of this educational port, not a guarantee.
