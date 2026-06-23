# libsodium secretstream reference fixtures

Ground-truth fixtures for foxtrot's `crypto_secretstream_xchacha20poly1305` decrypt
support, produced by the real libsodium (`gen_fixtures.c`, linked against the system
libsodium). foxtrot decrypts these; it does not produce them. The generator is
dev-only and is never built into any port.

Regenerate (macOS / Homebrew):

```
cc gen_fixtures.c -I"$(brew --prefix libsodium)/include" \
   -L"$(brew --prefix libsodium)/lib" -lsodium -o gen_fixtures
./gen_fixtures
```

Shared input for every fixture:

- key = `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

Each fixture is two files: `<name>.pt` (the original plaintext) and `<name>.ss` (the
secretstream bytes: a 24-byte header then fixed-size messages, each
`ciphertext || 16-byte tag`, the first byte of each message being the encrypted
1-byte secretstream tag). Decrypt with the matching chunk size:

| Fixture  | plaintext | chunk size | messages | tag sequence                  |
| -------- | --------- | ---------- | -------- | ----------------------------- |
| `single` | 37 bytes  | 4096       | 1        | FINAL                         |
| `multi`  | 200 bytes | 64         | 4        | MESSAGE, MESSAGE, MESSAGE, FINAL |
| `rekey`  | 200 bytes | 64         | 4        | MESSAGE, REKEY, MESSAGE, FINAL   |
| `empty`  | 0 bytes   | 4096       | 1        | FINAL                         |

The chunk size is the encrypter's plaintext-bytes-per-message and is NOT stored in
the stream; a foxtrot decrypt must be told it (`--chunk-size`). A wrong size fails
the first message's authentication, so it errors loudly rather than producing garbage.
