/* From-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
 * reduced-round and XChaCha20 variants). C port of the foxtrot reference (Rust),
 * ported from the Go reference. Built from the chacha and poly1305 modules. No
 * allocation. Standard library only (freestanding-friendly: only the foxtrot headers
 * plus <stddef.h>/<stdint.h>). */
#include "foxtrot/chacha20poly1305.h"

#include "foxtrot/chacha.h"
#include "foxtrot/poly1305.h"

#include "secmem.h"

size_t foxtrot_nonce_size(foxtrot_variant v) {
    return v == FOXTROT_XCHACHA20_POLY1305 ? 24 : 12;
}

foxtrot_result foxtrot_check_message_len(size_t len) {
    /* Compare in 64 bits: on a 32-bit target size_t can never exceed the limit. */
    return (uint64_t)len > FOXTROT_MAX_MESSAGE_LEN ? FOXTROT_ERR_MESSAGE_TOO_LONG : FOXTROT_OK;
}

static int variant_rounds(foxtrot_variant v) {
    switch (v) {
        case FOXTROT_CHACHA8_POLY1305:
            return FOXTROT_CHACHA_ROUNDS8;
        case FOXTROT_CHACHA12_POLY1305:
            return FOXTROT_CHACHA_ROUNDS12;
        default:
            return FOXTROT_CHACHA_ROUNDS20;
    }
}

/* Map a variant and caller nonce to the inner (key, 12-byte nonce, rounds) actually
 * fed to ChaCha. For XChaCha20 it runs the HChaCha20 derivation. Returns 0 on a wrong
 * nonce length. */
static int resolve(foxtrot_variant v, const uint8_t key[32], const uint8_t *nonce,
                   size_t nonce_len, uint8_t inner_key[32], uint8_t inner_nonce[12],
                   int *rounds) {
    if (nonce_len != foxtrot_nonce_size(v)) return 0;

    for (int i = 0; i < 12; i++) inner_nonce[i] = 0;

    if (v == FOXTROT_XCHACHA20_POLY1305) {
        foxtrot_hchacha20(key, nonce, inner_key);
        for (int i = 0; i < 8; i++) inner_nonce[4 + i] = nonce[16 + i];
        *rounds = FOXTROT_CHACHA_ROUNDS20;
        return 1;
    }
    for (int i = 0; i < 32; i++) inner_key[i] = key[i];
    for (size_t i = 0; i < 12; i++) inner_nonce[i] = nonce[i];
    *rounds = variant_rounds(v);
    return 1;
}

/* Derive the one-time Poly1305 key (first 32 bytes of keystream block 0). */
static void poly_key(const uint8_t key[32], const uint8_t nonce[12], int rounds,
                     uint8_t otk[32]) {
    uint8_t blk[64];
    foxtrot_chacha_block(key, 0, nonce, rounds, blk);
    for (int i = 0; i < 32; i++) otk[i] = blk[i];
}

/* Authenticate aad and ciphertext the RFC way: aad || pad16 || ciphertext || pad16 ||
 * u64le(len aad) || u64le(len ct), fed incrementally so nothing is assembled in
 * memory. */
static void compute_tag(const uint8_t otk[32], const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len, uint8_t tag[16]) {
    static const uint8_t zeros[16] = {0};
    foxtrot_poly1305 p;
    foxtrot_poly1305_init(&p, otk);
    foxtrot_poly1305_update(&p, aad, aad_len);
    foxtrot_poly1305_update(&p, zeros, (16 - aad_len % 16) % 16);
    foxtrot_poly1305_update(&p, ct, ct_len);
    foxtrot_poly1305_update(&p, zeros, (16 - ct_len % 16) % 16);

    uint8_t lens[16];
    uint64_t a = (uint64_t)aad_len;
    uint64_t c = (uint64_t)ct_len;
    for (int i = 0; i < 8; i++) lens[i] = (uint8_t)(a >> (8 * i));
    for (int i = 0; i < 8; i++) lens[8 + i] = (uint8_t)(c >> (8 * i));
    foxtrot_poly1305_update(&p, lens, 16);
    foxtrot_poly1305_finalize(&p, tag);
}

/* Constant-time 16-byte comparison: returns 1 if equal, 0 otherwise. */
static int ct_eq16(const uint8_t *a, const uint8_t *b) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= a[i] ^ b[i];
    return (1 & ((diff - 1) >> 8));
}

foxtrot_result foxtrot_seal_in_place(foxtrot_variant v, const uint8_t key[32],
                                     const uint8_t *nonce, size_t nonce_len,
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *buf, size_t buf_len, uint8_t tag[16]) {
    if (foxtrot_check_message_len(buf_len) != FOXTROT_OK) return FOXTROT_ERR_MESSAGE_TOO_LONG;
    uint8_t k[32], n[12], otk[32];
    int rounds;
    if (!resolve(v, key, nonce, nonce_len, k, n, &rounds)) return FOXTROT_ERR_NONCE_SIZE;

    poly_key(k, n, rounds, otk);
    foxtrot_chacha_apply(k, 1, n, rounds, buf, buf_len);
    compute_tag(otk, aad, aad_len, buf, buf_len, tag);

    /* Defense in depth: zero the transient derived key material (the one-time
     * Poly1305 key and the library-local inner key, which is the XChaCha20 subkey or
     * a copy of the caller's key). The caller's own key argument is left untouched. */
    foxtrot_wipe(otk, sizeof(otk));
    foxtrot_wipe(k, sizeof(k));
    return FOXTROT_OK;
}

foxtrot_result foxtrot_open_in_place(foxtrot_variant v, const uint8_t key[32],
                                     const uint8_t *nonce, size_t nonce_len,
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *buf, size_t buf_len,
                                     const uint8_t tag[16]) {
    if (foxtrot_check_message_len(buf_len) != FOXTROT_OK) return FOXTROT_ERR_MESSAGE_TOO_LONG;
    uint8_t k[32], n[12], otk[32], expected[16];
    int rounds;
    if (!resolve(v, key, nonce, nonce_len, k, n, &rounds)) return FOXTROT_ERR_NONCE_SIZE;

    poly_key(k, n, rounds, otk);
    compute_tag(otk, aad, aad_len, buf, buf_len, expected);
    if (!ct_eq16(expected, tag)) {
        foxtrot_wipe(otk, sizeof(otk));
        foxtrot_wipe(k, sizeof(k));
        return FOXTROT_ERR_AUTH;
    }
    foxtrot_chacha_apply(k, 1, n, rounds, buf, buf_len);

    /* Defense in depth: zero the transient derived key material. The caller's key
     * argument is left untouched. */
    foxtrot_wipe(otk, sizeof(otk));
    foxtrot_wipe(k, sizeof(k));
    return FOXTROT_OK;
}

foxtrot_result foxtrot_seal(foxtrot_variant v, const uint8_t key[32],
                            const uint8_t *nonce, size_t nonce_len,
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *plaintext, size_t plaintext_len,
                            uint8_t *out, uint8_t tag[16]) {
    /* Check before copying, so out is untouched on error. */
    if (foxtrot_check_message_len(plaintext_len) != FOXTROT_OK)
        return FOXTROT_ERR_MESSAGE_TOO_LONG;
    if (out != plaintext) {
        for (size_t i = 0; i < plaintext_len; i++) out[i] = plaintext[i];
    }
    return foxtrot_seal_in_place(v, key, nonce, nonce_len, aad, aad_len, out,
                                 plaintext_len, tag);
}

foxtrot_result foxtrot_open(foxtrot_variant v, const uint8_t key[32],
                            const uint8_t *nonce, size_t nonce_len,
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ciphertext, size_t ciphertext_len,
                            const uint8_t tag[16], uint8_t *out) {
    if (foxtrot_check_message_len(ciphertext_len) != FOXTROT_OK)
        return FOXTROT_ERR_MESSAGE_TOO_LONG;
    /* Verify against the ciphertext before writing any plaintext to out. */
    uint8_t k[32], n[12], otk[32], expected[16];
    int rounds;
    if (!resolve(v, key, nonce, nonce_len, k, n, &rounds)) return FOXTROT_ERR_NONCE_SIZE;

    poly_key(k, n, rounds, otk);
    compute_tag(otk, aad, aad_len, ciphertext, ciphertext_len, expected);
    if (!ct_eq16(expected, tag)) {
        foxtrot_wipe(otk, sizeof(otk));
        foxtrot_wipe(k, sizeof(k));
        return FOXTROT_ERR_AUTH;
    }

    if (out != ciphertext) {
        for (size_t i = 0; i < ciphertext_len; i++) out[i] = ciphertext[i];
    }
    foxtrot_chacha_apply(k, 1, n, rounds, out, ciphertext_len);

    /* Defense in depth: zero the transient derived key material. The caller's key
     * argument is left untouched. */
    foxtrot_wipe(otk, sizeof(otk));
    foxtrot_wipe(k, sizeof(k));
    return FOXTROT_OK;
}
