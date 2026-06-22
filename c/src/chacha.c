/* From-scratch ChaCha stream cipher (RFC 8439). C port of the foxtrot reference
 * (Rust) chacha module. Pure ARX, no lookup tables, no allocation. Standard library
 * only (freestanding-friendly: only <stddef.h>/<stdint.h>). */
#include "foxtrot/chacha.h"

/* The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian. */
static const uint32_t CONSTANTS[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

static uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t rotl32(uint32_t v, unsigned c) {
    return (v << c) | (v >> (32 - c));
}

#define QR(s, a, b, c, d)                       \
    do {                                        \
        s[a] += s[b];                           \
        s[d] = rotl32(s[d] ^ s[a], 16);         \
        s[c] += s[d];                           \
        s[b] = rotl32(s[b] ^ s[c], 12);         \
        s[a] += s[b];                           \
        s[d] = rotl32(s[d] ^ s[a], 8);          \
        s[c] += s[d];                           \
        s[b] = rotl32(s[b] ^ s[c], 7);          \
    } while (0)

/* Apply rounds/2 column+diagonal double-rounds to the working state. */
static void permute(uint32_t s[16], int rounds) {
    for (int i = 0; i < rounds / 2; i++) {
        /* Column rounds. */
        QR(s, 0, 4, 8, 12);
        QR(s, 1, 5, 9, 13);
        QR(s, 2, 6, 10, 14);
        QR(s, 3, 7, 11, 15);
        /* Diagonal rounds. */
        QR(s, 0, 5, 10, 15);
        QR(s, 1, 6, 11, 12);
        QR(s, 2, 7, 8, 13);
        QR(s, 3, 4, 9, 14);
    }
}

void foxtrot_chacha_block(const uint8_t key[32], uint32_t counter,
                          const uint8_t nonce[12], int rounds, uint8_t out[64]) {
    uint32_t state[16];
    for (int i = 0; i < 4; i++) state[i] = CONSTANTS[i];
    for (int i = 0; i < 8; i++) state[4 + i] = load32_le(key + i * 4);
    state[12] = counter;
    for (int i = 0; i < 3; i++) state[13 + i] = load32_le(nonce + i * 4);

    uint32_t working[16];
    for (int i = 0; i < 16; i++) working[i] = state[i];
    permute(working, rounds);

    for (int i = 0; i < 16; i++) store32_le(out + i * 4, working[i] + state[i]);
}

void foxtrot_chacha_apply(const uint8_t key[32], uint32_t counter,
                          const uint8_t nonce[12], int rounds,
                          uint8_t *data, size_t len) {
    uint32_t blk = 0;
    while (len > 0) {
        uint8_t ks[64];
        foxtrot_chacha_block(key, counter + blk, nonce, rounds, ks);
        size_t n = len < 64 ? len : 64;
        for (size_t j = 0; j < n; j++) data[j] ^= ks[j];
        data += n;
        len -= n;
        blk++;
    }
}

void foxtrot_hchacha20(const uint8_t key[32], const uint8_t nonce[16],
                       uint8_t out[32]) {
    uint32_t state[16];
    for (int i = 0; i < 4; i++) state[i] = CONSTANTS[i];
    for (int i = 0; i < 8; i++) state[4 + i] = load32_le(key + i * 4);
    for (int i = 0; i < 4; i++) state[12 + i] = load32_le(nonce + i * 4);

    permute(state, FOXTROT_CHACHA_ROUNDS20);

    /* Output words 0..4 and 12..16, with NO feed-forward add. */
    for (int i = 0; i < 4; i++) store32_le(out + i * 4, state[i]);
    for (int i = 0; i < 4; i++) store32_le(out + 16 + i * 4, state[12 + i]);
}
