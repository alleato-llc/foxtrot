/* FXS1 chunked streaming AEAD. The STREAM construction over foxtrot's one-shot
 * ChaCha-Poly1305 primitive: a per-file subkey (via HChaCha20) plus a per-chunk
 * counter nonce, so arbitrarily large inputs encrypt and decrypt in constant memory
 * with each chunk authenticated before its plaintext is released.
 *
 * This is the hosted streaming layer (it is excluded from the freestanding build).
 * It depends only on the foxtrot AEAD and ChaCha primitives plus the secret-memory
 * helper; it does not itself allocate. C port of the foxtrot reference (Rust)
 * stream module. Educational and unaudited. */
#include "foxtrot/stream.h"

#include "foxtrot/chacha.h"

#include "secmem.h"

/* Upper bound on the user --aad bytes folded into segment 0's AAD. The AAD comes from
 * a short hex flag; this is far more than any realistic use. */
#define FOXTROT_FXS1_AAD0_MAX 4096

void foxtrot_fxs1_encode_header(foxtrot_variant variant, uint8_t out[9]) {
    out[0] = 'F';
    out[1] = 'X';
    out[2] = 'S';
    out[3] = '1';
    out[4] = (uint8_t)variant; /* 0..3, the cross-port variant index */
    uint32_t cs = FOXTROT_FXS1_CHUNK_SIZE;
    out[5] = (uint8_t)(cs >> 24);
    out[6] = (uint8_t)(cs >> 16);
    out[7] = (uint8_t)(cs >> 8);
    out[8] = (uint8_t)cs;
}

foxtrot_result foxtrot_fxs1_decode_header(const uint8_t *bytes, size_t len,
                                          foxtrot_fxs1_header *hdr) {
    if (len < FOXTROT_FXS1_HEADER_LEN) return FOXTROT_ERR_MALFORMED;
    if (bytes[0] != 'F' || bytes[1] != 'X' || bytes[2] != 'S' || bytes[3] != '1')
        return FOXTROT_ERR_MALFORMED;
    if (bytes[4] > FOXTROT_XCHACHA20_POLY1305) return FOXTROT_ERR_MALFORMED;
    uint32_t cs = ((uint32_t)bytes[5] << 24) | ((uint32_t)bytes[6] << 16) |
                  ((uint32_t)bytes[7] << 8) | (uint32_t)bytes[8];
    if (cs == 0) return FOXTROT_ERR_MALFORMED;
    hdr->variant = (foxtrot_variant)bytes[4];
    hdr->chunk_size = cs;
    return FOXTROT_OK;
}

/* Derive the per-file subkey: subkey = hchacha20(key, H), where H is nonce[0..16]
 * for XChaCha20 and nonce[0..12] || 0x00000000 otherwise. Returns 0 on a wrong
 * nonce length. */
static int derive_subkey(foxtrot_variant variant, const uint8_t key[32],
                         const uint8_t *nonce, size_t nonce_len, uint8_t subkey[32]) {
    if (nonce_len != foxtrot_nonce_size(variant)) return 0;
    uint8_t h[16];
    for (int i = 0; i < 16; i++) h[i] = 0;
    if (variant == FOXTROT_XCHACHA20_POLY1305) {
        for (int i = 0; i < 16; i++) h[i] = nonce[i];
    } else {
        for (int i = 0; i < 12; i++) h[i] = nonce[i];
    }
    foxtrot_hchacha20(key, h, subkey);
    foxtrot_wipe(h, sizeof(h));
    return 1;
}

/* The per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its extended nonce is
 * already folded into the subkey), every other variant is unchanged. */
static foxtrot_variant chunk_variant(foxtrot_variant variant) {
    return variant == FOXTROT_XCHACHA20_POLY1305 ? FOXTROT_CHACHA20_POLY1305 : variant;
}

/* The 12-byte per-chunk nonce: counter (11 bytes BE) || lastFlag (1 byte). The
 * counter fits in 11 bytes (a u64 fills only the low 8). */
static void chunk_nonce(uint64_t counter, int is_last, uint8_t nonce[12]) {
    for (int i = 0; i < 12; i++) nonce[i] = 0;
    /* 11-byte big-endian counter at nonce[0..11]; the high 3 stay zero, the low 8
     * hold the u64. */
    for (int i = 0; i < 8; i++) nonce[10 - i] = (uint8_t)(counter >> (8 * i));
    nonce[11] = is_last ? 0x01 : 0x00;
}

/* Seal one chunk at the encryptor's current counter and append ct || tag to out,
 * advancing *out_len and the counter. */
static foxtrot_result seal_chunk(foxtrot_fxs1_encryptor *enc, const uint8_t *pt,
                                 size_t pt_len, int is_last, uint8_t *out,
                                 size_t *out_len) {
    uint8_t nonce[12];
    chunk_nonce(enc->counter, is_last, nonce);

    /* Segment 0 authenticates header || userAad; later segments use empty AAD. The
     * header and userAad are not contiguous in memory, so seal segment 0 over a small
     * stack copy of header || userAad. FOXTROT_FXS1_AAD0_MAX bounds the user AAD (the
     * CLI's --aad is short hex; far more than enough). */
    const uint8_t *aad;
    size_t aad_len;
    uint8_t aad0[FOXTROT_FXS1_HEADER_LEN + FOXTROT_FXS1_AAD0_MAX];
    if (enc->counter == 0) {
        if (enc->user_aad_len > FOXTROT_FXS1_AAD0_MAX) return FOXTROT_ERR_MALFORMED;
        for (int i = 0; i < FOXTROT_FXS1_HEADER_LEN; i++) aad0[i] = enc->header[i];
        for (size_t i = 0; i < enc->user_aad_len; i++)
            aad0[FOXTROT_FXS1_HEADER_LEN + i] = enc->user_aad[i];
        aad = aad0;
        aad_len = FOXTROT_FXS1_HEADER_LEN + enc->user_aad_len;
    } else {
        aad = (const uint8_t *)0;
        aad_len = 0;
    }

    uint8_t *ct = out + *out_len;
    uint8_t tag[FOXTROT_TAG_SIZE];
    foxtrot_result r = foxtrot_seal(chunk_variant(enc->variant), enc->subkey, nonce,
                                    12, aad, aad_len, pt, pt_len, ct, tag);
    if (r != FOXTROT_OK) return r;
    for (int i = 0; i < FOXTROT_TAG_SIZE; i++) ct[pt_len + i] = tag[i];
    *out_len += pt_len + FOXTROT_TAG_SIZE;
    enc->counter++;
    return FOXTROT_OK;
}

foxtrot_result foxtrot_fxs1_encryptor_init(foxtrot_fxs1_encryptor *enc,
                                           foxtrot_variant variant,
                                           const uint8_t key[32],
                                           const uint8_t *nonce, size_t nonce_len,
                                           const uint8_t *aad, size_t aad_len,
                                           uint8_t header_out[9]) {
    if (!derive_subkey(variant, key, nonce, nonce_len, enc->subkey))
        return FOXTROT_ERR_NONCE_SIZE;
    enc->variant = variant;
    enc->counter = 0;
    foxtrot_fxs1_encode_header(variant, enc->header);
    for (int i = 0; i < FOXTROT_FXS1_HEADER_LEN; i++) header_out[i] = enc->header[i];
    enc->user_aad = aad;
    enc->user_aad_len = aad_len;
    enc->buf_len = 0;
    enc->finished = 0;
    return FOXTROT_OK;
}

foxtrot_result foxtrot_fxs1_encryptor_update(foxtrot_fxs1_encryptor *enc,
                                             const uint8_t *data, size_t data_len,
                                             uint8_t *out, size_t *out_len) {
    *out_len = 0;
    const size_t chunk = FOXTROT_FXS1_CHUNK_SIZE;
    size_t off = 0;
    while (data_len - off > 0) {
        /* Fill the buffer toward a full chunk. */
        size_t want = chunk - enc->buf_len;
        size_t take = data_len - off < want ? data_len - off : want;
        for (size_t i = 0; i < take; i++) enc->buf[enc->buf_len + i] = data[off + i];
        enc->buf_len += take;
        off += take;

        /* Only seal a full chunk once we KNOW more bytes follow it (so finalize
         * always has the last segment). That is true when the buffer is full AND
         * there is still input left, OR the buffer is full and more update() data
         * may come. We seal a full buffer only if input remains after it; the
         * trailing full chunk is held until the next update or finalize. */
        if (enc->buf_len == chunk && off < data_len) {
            foxtrot_result r = seal_chunk(enc, enc->buf, chunk, 0, out, out_len);
            if (r != FOXTROT_OK) return r;
            enc->buf_len = 0;
        }
    }
    return FOXTROT_OK;
}

foxtrot_result foxtrot_fxs1_encryptor_finalize(foxtrot_fxs1_encryptor *enc,
                                               uint8_t *out, size_t *out_len) {
    *out_len = 0;
    enc->finished = 1;
    foxtrot_result r = seal_chunk(enc, enc->buf, enc->buf_len, 1, out, out_len);
    enc->buf_len = 0;
    return r;
}

void foxtrot_fxs1_encryptor_wipe(foxtrot_fxs1_encryptor *enc) {
    foxtrot_wipe(enc->subkey, sizeof(enc->subkey));
}

foxtrot_result foxtrot_fxs1_decryptor_init(foxtrot_fxs1_decryptor *dec,
                                           int expect_variant,
                                           const uint8_t key[32],
                                           const uint8_t *nonce, size_t nonce_len,
                                           const uint8_t *header, size_t header_len,
                                           const uint8_t *aad, size_t aad_len) {
    foxtrot_fxs1_header parsed;
    foxtrot_result r = foxtrot_fxs1_decode_header(header, header_len, &parsed);
    if (r != FOXTROT_OK) return r;
    if (expect_variant >= 0 && (foxtrot_variant)expect_variant != parsed.variant)
        return FOXTROT_ERR_MALFORMED;
    if (!derive_subkey(parsed.variant, key, nonce, nonce_len, dec->subkey))
        return FOXTROT_ERR_NONCE_SIZE;
    dec->variant = parsed.variant;
    dec->counter = 0;
    for (int i = 0; i < FOXTROT_FXS1_HEADER_LEN; i++) dec->header[i] = header[i];
    dec->user_aad = aad;
    dec->user_aad_len = aad_len;
    return FOXTROT_OK;
}

foxtrot_variant foxtrot_fxs1_decryptor_variant(const foxtrot_fxs1_decryptor *dec) {
    return dec->variant;
}

foxtrot_result foxtrot_fxs1_decrypt_chunk(foxtrot_fxs1_decryptor *dec,
                                          const uint8_t *segment, size_t segment_len,
                                          int is_last, uint8_t *out, size_t *out_len) {
    if (segment_len < FOXTROT_TAG_SIZE) return FOXTROT_ERR_MALFORMED;
    size_t ct_len = segment_len - FOXTROT_TAG_SIZE;
    const uint8_t *tag = segment + ct_len;

    uint8_t nonce[12];
    chunk_nonce(dec->counter, is_last, nonce);

    const uint8_t *aad;
    size_t aad_len;
    uint8_t aad0[FOXTROT_FXS1_HEADER_LEN + FOXTROT_FXS1_AAD0_MAX];
    if (dec->counter == 0) {
        if (dec->user_aad_len > FOXTROT_FXS1_AAD0_MAX) return FOXTROT_ERR_MALFORMED;
        for (int i = 0; i < FOXTROT_FXS1_HEADER_LEN; i++) aad0[i] = dec->header[i];
        for (size_t i = 0; i < dec->user_aad_len; i++)
            aad0[FOXTROT_FXS1_HEADER_LEN + i] = dec->user_aad[i];
        aad = aad0;
        aad_len = FOXTROT_FXS1_HEADER_LEN + dec->user_aad_len;
    } else {
        aad = (const uint8_t *)0;
        aad_len = 0;
    }

    foxtrot_result r = foxtrot_open(chunk_variant(dec->variant), dec->subkey, nonce,
                                    12, aad, aad_len, segment, ct_len, tag, out);
    if (r != FOXTROT_OK) return r;
    *out_len = ct_len;
    dec->counter++;
    return FOXTROT_OK;
}

void foxtrot_fxs1_decryptor_wipe(foxtrot_fxs1_decryptor *dec) {
    foxtrot_wipe(dec->subkey, sizeof(dec->subkey));
}
