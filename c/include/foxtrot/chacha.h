/* From-scratch ChaCha stream cipher (RFC 8439). A pure ARX design (add / rotate /
 * xor) with no lookup tables. The round count is selectable: FOXTROT_CHACHA_ROUNDS20
 * is the standard ChaCha20 (verified against the RFC test vectors); ROUNDS12 and
 * ROUNDS8 are reduced-round speed variants with smaller security margins and no
 * official test vectors. HChaCha20 derives a subkey for the XChaCha20 extended-nonce
 * construction. C port of the foxtrot reference (Rust) chacha module. Keys, counters,
 * and nonces are little-endian. Educational and unaudited. */
#ifndef FOXTROT_CHACHA_H
#define FOXTROT_CHACHA_H

#include <stddef.h>
#include <stdint.h>

/* ChaCha round counts. The value is the round count; internally it runs as half
 * that many column+diagonal double-rounds. The reduced-round counts (8, 12) are
 * nonstandard with no official vectors. */
enum {
    FOXTROT_CHACHA_ROUNDS8 = 8,
    FOXTROT_CHACHA_ROUNDS12 = 12,
    FOXTROT_CHACHA_ROUNDS20 = 20,
};

/* Produce one 64-byte keystream block for the 32-byte key, 32-bit block counter,
 * 12-byte (96-bit) nonce, and round count. out must be 64 bytes. */
void foxtrot_chacha_block(const uint8_t key[32], uint32_t counter,
                          const uint8_t nonce[12], int rounds, uint8_t out[64]);

/* XOR ChaCha keystream into data in place over len bytes, starting at counter.
 * Encryption and decryption are the same operation. */
void foxtrot_chacha_apply(const uint8_t key[32], uint32_t counter,
                          const uint8_t nonce[12], int rounds,
                          uint8_t *data, size_t len);

/* Derive a 256-bit subkey from the 32-byte key and a 16-byte nonce, for the
 * XChaCha20 extended-nonce construction. Runs the 20-round ChaCha permutation on
 * constants||key||nonce and returns the eight words that do not contain the key
 * (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds.
 * out must be 32 bytes. */
void foxtrot_hchacha20(const uint8_t key[32], const uint8_t nonce[16],
                       uint8_t out[32]);

#endif /* FOXTROT_CHACHA_H */
