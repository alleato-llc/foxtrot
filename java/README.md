# foxtrot (Java)

A from-scratch ChaCha-Poly1305 AEAD family in Java, byte-for-byte compatible with
the other foxtrot ports (Rust, Go, TypeScript, C, Python, Zig). The Rust port is
the reference; this port is verified against the same published test vectors plus
the cross-port known-answer tests.

> Educational and unaudited. Verified against published test vectors, but not
> audited. For real use, prefer an audited library.

## What it is

- `ChaCha` - the ChaCha stream cipher (8, 12, or 20 rounds) plus HChaCha20 for the
  XChaCha20 subkey derivation. A pure ARX design with no lookup tables.
- `Poly1305` - the Poly1305 one-time MAC, five 26-bit limbs, modulo 2^130-5.
- `ChaChaPoly1305` - the integrated RFC-style AEAD: the cipher mints a fresh
  one-time Poly1305 key per message from keystream block 0, encrypts from block 1,
  and authenticates `aad || pad16 || ciphertext || pad16 || len(aad) || len(ct)`.
  Tag comparison on open is constant-time (`MessageDigest.isEqual`).

Standard library only: there is no third-party runtime dependency. The words of
ChaCha are held in `int` and rely on two's-complement wrapping for `+`, `^`, and
`Integer.rotateLeft`; masking to `long` happens only on little-endian load/store and
the Poly1305 limb multiplies.

### Variants

Select a variant with `ChaChaPoly1305.Variant`, in cross-port order:

| Variant              | Rounds | Nonce | Status                                  |
| -------------------- | ------ | ----- | --------------------------------------- |
| `CHACHA8_POLY1305`   | 8      | 12    | nonstandard, no official vectors        |
| `CHACHA12_POLY1305`  | 12     | 12    | nonstandard, no official vectors        |
| `CHACHA20_POLY1305`  | 20     | 12    | standard, RFC 8439                       |
| `XCHACHA20_POLY1305` | 20     | 24    | extended-nonce, draft-irtf-cfrg-xchacha |

The variant only changes how the ChaCha keystream is produced; Poly1305, the tag,
and the framing are identical for all four. The reduced-round ChaCha8/12 variants
have smaller security margins and no official test vectors; they are never the
default. A wrong nonce length for the variant throws `IllegalArgumentException`,
never a crash.

## Library use

```java
import com.alleato.foxtrot.ChaChaPoly1305;
import com.alleato.foxtrot.ChaChaPoly1305.Variant;

byte[] sealed = ChaChaPoly1305.seal(Variant.CHACHA20_POLY1305, key, nonce, aad, plaintext);
// sealed is ciphertext followed by the 16-byte tag
byte[] plaintext = ChaChaPoly1305.open(Variant.CHACHA20_POLY1305, key, nonce, aad, sealed);
// throws AuthenticationException on a bad tag
```

`sealInPlace` / `openInPlace` operate on a caller-owned buffer and return / take the
tag separately. These one-shot calls are the RFC primitive and stay pinned to the
published vectors.

### Streaming (FXS1)

`Stream` is the FXS1 chunked streaming layer, the STREAM construction (as used by age
and libsodium's secretstream) built on the one-shot AEAD. It lets arbitrarily large
inputs be encrypted and decrypted in constant memory, with each chunk authenticated
before its plaintext is released. An FXS1 file is a 9-byte header
(`"FXS1" || variant || chunkSize(u32 BE)`) followed by authenticated chunks; a
per-file subkey is derived with HChaCha20 so per-chunk nonces are a pure counter.

```java
import com.alleato.foxtrot.Stream.StreamEncryptor;
import com.alleato.foxtrot.Stream.StreamDecryptor;

StreamEncryptor enc = new StreamEncryptor(Variant.CHACHA20_POLY1305, key, nonce, aad);
out.write(enc.header());          // 9-byte FXS1 header first
out.write(enc.update(data));      // emits full non-last chunks as ct||tag
out.write(enc.finalizeStream());  // seals the final chunk (always one segment)

StreamDecryptor dec = new StreamDecryptor(variant, key, nonce, header, aad);
byte[] plaintext = dec.decryptChunk(segment, isLast);
// throws AuthenticationException on a bad tag, MalformedStreamException on a bad
// header / variant mismatch / a segment too short to hold a tag
```

The per-chunk primitive is the same `seal`/`open`; XChaCha20 maps to 20-round
ChaCha20 there because its extended nonce is already spent on the subkey step.

### Secret memory

Best-effort only. The library zeroes its transient derived key material (the one-time
Poly1305 key and the XChaCha20 subkey / inner key) with `Arrays.fill` after use; it
does not touch the caller's key argument. The CLIs wipe their decoded 32-byte key
`byte[]` with `Arrays.fill` in a `finally` block. This is not a guarantee: the JVM may
have copied the key bytes (GC moves objects, the immutable `--key` String cannot be
wiped), and there is no memory locking (no `mlock`, which would need FFI or a
dependency).

## CLIs

Two command-line tools share the surface of the other ports.

`foxtrot` is the AEAD tool:

```
foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]
```

`encrypt` writes an FXS1 stream (a 9-byte header then 64 KiB authenticated chunks);
`decrypt` reads it back. Both directions run in constant memory and work on pipes:
each chunk is verified before its plaintext is released, and on an auth failure
`decrypt` deletes any `--out` file and exits 1 with `foxtrot: authentication failed`.
The FXS1 format is a cross-port contract: any port's output decrypts with any other
port's CLI. (This replaces the older bare `ciphertext || tag` CLI layout; the library
`seal`/`open` still produce that RFC framing and stay pinned to the published
vectors.)

### libsodium secretstream interop (decrypt only)

`foxtrot decrypt --format secretstream` reads files produced by libsodium's
`crypto_secretstream_xchacha20poly1305`. This is interop, not a foxtrot format: it
adds no new cryptography (it reuses HChaCha20, the ChaCha20 keystream, and the
incremental Poly1305) and only implements libsodium's per-message framing plus its
rolling nonce/rekey state machine. It is decrypt-only: `encrypt --format
secretstream` is an error, since foxtrot does not produce secretstream files.

```
foxtrot decrypt --format secretstream --key <hex> --chunk-size <N> [--in <path>] [--out <path>]
```

secretstream is a streaming API, not a fixed file container: it defines a 24-byte
header and a sequence of messages but not how a file lays them out. foxtrot assumes
fixed-size messages, so the chunk size (the encrypter's plaintext bytes per message)
is not stored in the stream and must be supplied with `--chunk-size` (default 4096).
A wrong `--chunk-size` misaligns the first message and fails authentication loudly
rather than producing garbage. `--nonce`, `--variant`, and `--aad` do not apply.

`signet` is the Poly1305 one-time MAC tool:

```
signet --key <hex> [--in <path>] [--verify <hex>]
```

It prints the 16-byte tag as hex, or with `--verify <hex>` compares in constant time
(exit 0 on match, 1 on mismatch). Poly1305 is a ONE-TIME MAC: each key authenticates
exactly one message, and reuse is a complete break. Prefer the AEAD, which derives a
fresh one-time key per message.

## Build and test

Java 21+ and Gradle.

```
gradle test            # run the test suite
gradle build           # also produces build/libs/foxtrot.jar and build/libs/signet.jar
```

Run the CLIs:

```
java -jar build/libs/foxtrot.jar encrypt --key <hex> --nonce <hex> [...]
java -jar build/libs/signet.jar --key <hex> [--in <path>] [--verify <hex>]
```
