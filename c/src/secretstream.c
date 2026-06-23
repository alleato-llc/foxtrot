/* Decrypt ("pull") side of libsodium's crypto_secretstream_xchacha20poly1305.
 *
 * Interop only. No new cryptography: this reuses foxtrot_hchacha20, the ChaCha20
 * keystream (foxtrot_chacha_block / foxtrot_chacha_apply at 20 rounds), and the
 * incremental foxtrot_poly1305. Only libsodium's per-message MAC framing and the
 * rolling nonce/rekey state machine are here. This is the hosted construction side
 * (like stream.c); it does not pull in malloc or stdio. C port of the foxtrot
 * reference (Rust) secretstream module. */
#include "foxtrot/secretstream.h"

#include "foxtrot/chacha.h"
#include "foxtrot/poly1305.h"

#include "secmem.h"

/* Constant-time equality over 16 bytes. */
static int ct_eq16(const uint8_t *a, const uint8_t *b) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static void store64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

foxtrot_result foxtrot_secretstream_pull_init(foxtrot_secretstream_state *state,
                                              const uint8_t key[32],
                                              const uint8_t *header, size_t header_len) {
    if (header_len != FOXTROT_SECRETSTREAM_HEADER_LEN) {
        return FOXTROT_ERR_MALFORMED;
    }
    uint8_t n16[16];
    for (int i = 0; i < 16; i++) n16[i] = header[i];
    foxtrot_hchacha20(key, n16, state->subkey);
    /* counter = 1 (little-endian) || inonce = header[16..24]. */
    state->nonce[0] = 1;
    state->nonce[1] = 0;
    state->nonce[2] = 0;
    state->nonce[3] = 0;
    for (int i = 0; i < 8; i++) state->nonce[4 + i] = header[16 + i];
    foxtrot_wipe(n16, sizeof n16);
    return FOXTROT_OK;
}

/* Ratchet the key: derive a new subkey and inonce from a keystream block over
 * subkey || inonce, then reset the counter to 1. */
static void rekey(foxtrot_secretstream_state *state) {
    uint8_t buf[40];
    for (int i = 0; i < 32; i++) buf[i] = state->subkey[i];
    for (int i = 0; i < 8; i++) buf[32 + i] = state->nonce[4 + i];
    foxtrot_chacha_apply(state->subkey, 0, state->nonce, FOXTROT_CHACHA_ROUNDS20, buf, sizeof buf);
    for (int i = 0; i < 32; i++) state->subkey[i] = buf[i];
    for (int i = 0; i < 8; i++) state->nonce[4 + i] = buf[32 + i];
    state->nonce[0] = 1;
    state->nonce[1] = 0;
    state->nonce[2] = 0;
    state->nonce[3] = 0;
    foxtrot_wipe(buf, sizeof buf);
}

foxtrot_result foxtrot_secretstream_pull(foxtrot_secretstream_state *state,
                                         const uint8_t *message, size_t message_len,
                                         const uint8_t *ad, size_t ad_len,
                                         uint8_t *out_plaintext, uint8_t *out_tag) {
    if (message_len < FOXTROT_SECRETSTREAM_A_LEN) {
        return FOXTROT_ERR_MALFORMED;
    }
    size_t mlen = message_len - FOXTROT_SECRETSTREAM_A_LEN;
    uint8_t enc_tag = message[0];
    const uint8_t *ciphertext = message + 1;
    const uint8_t *mac = message + 1 + mlen;

    /* One-time Poly1305 key: first 32 bytes of keystream block 0. */
    uint8_t block0[64];
    foxtrot_chacha_block(state->subkey, 0, state->nonce, FOXTROT_CHACHA_ROUNDS20, block0);
    foxtrot_poly1305 poly;
    foxtrot_poly1305_init(&poly, block0);
    foxtrot_wipe(block0, sizeof block0);

    static const uint8_t zeros[16] = {0};

    /* aad || pad16 (the AD is padded UP to a 16-byte boundary). */
    foxtrot_poly1305_update(&poly, ad, ad_len);
    foxtrot_poly1305_update(&poly, zeros, (16 - ad_len % 16) % 16);

    /* The 64-byte tag block: decrypt the tag byte (keystream block at counter 1), then
     * authenticate the block with the ciphertext tag byte restored, matching the push
     * side. */
    uint8_t block[64] = {0};
    block[0] = enc_tag;
    foxtrot_chacha_apply(state->subkey, 1, state->nonce, FOXTROT_CHACHA_ROUNDS20, block, sizeof block);
    uint8_t tag = block[0];
    block[0] = enc_tag;
    foxtrot_poly1305_update(&poly, block, sizeof block);

    /* ciphertext, then libsodium's secretstream padding. Note the asymmetry, verified
     * against libsodium: the AD above is padded UP to a 16-byte boundary, but here the
     * ciphertext pad is mlen mod 16 (the remainder), NOT (16 - mlen mod 16). The two
     * coincide only when mlen mod 16 is 0 or 8, so a naive pad-up fails some sizes
     * (e.g. mlen = 37 needs a pad of 5, not 11). The length field is 64 + mlen (the
     * tag block plus the message). */
    foxtrot_poly1305_update(&poly, ciphertext, mlen);
    foxtrot_poly1305_update(&poly, zeros, mlen % 16);

    /* len(aad) || len(64 + mlen), each 8-byte little-endian. */
    uint8_t lenbuf[8];
    store64_le(lenbuf, (uint64_t)ad_len);
    foxtrot_poly1305_update(&poly, lenbuf, sizeof lenbuf);
    store64_le(lenbuf, (uint64_t)(64 + mlen));
    foxtrot_poly1305_update(&poly, lenbuf, sizeof lenbuf);

    uint8_t expected[16];
    foxtrot_poly1305_finalize(&poly, expected);
    if (!ct_eq16(expected, mac)) {
        foxtrot_wipe(expected, sizeof expected);
        return FOXTROT_ERR_AUTH;
    }

    /* Verified: decrypt the body (keystream from counter 2). Copy ciphertext into the
     * caller's output buffer, then decrypt in place there. */
    for (size_t i = 0; i < mlen; i++) out_plaintext[i] = ciphertext[i];
    foxtrot_chacha_apply(state->subkey, 2, state->nonce, FOXTROT_CHACHA_ROUNDS20, out_plaintext, mlen);

    /* Roll the state: inonce ^= expected[0..8]; counter += 1 (little-endian). */
    for (int i = 0; i < 8; i++) state->nonce[4 + i] ^= expected[i];
    uint32_t counter = (uint32_t)state->nonce[0] | ((uint32_t)state->nonce[1] << 8) |
                       ((uint32_t)state->nonce[2] << 16) | ((uint32_t)state->nonce[3] << 24);
    counter += 1;
    state->nonce[0] = (uint8_t)counter;
    state->nonce[1] = (uint8_t)(counter >> 8);
    state->nonce[2] = (uint8_t)(counter >> 16);
    state->nonce[3] = (uint8_t)(counter >> 24);

    /* Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if the
     * counter wrapped to zero. */
    if ((tag & FOXTROT_SECRETSTREAM_TAG_REKEY) != 0 || counter == 0) {
        rekey(state);
    }

    foxtrot_wipe(expected, sizeof expected);
    *out_tag = tag;
    return FOXTROT_OK;
}

void foxtrot_secretstream_pull_wipe(foxtrot_secretstream_state *state) {
    foxtrot_wipe(state->subkey, sizeof state->subkey);
}
