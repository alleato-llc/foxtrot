/* From-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
 * reduced-round and XChaCha20 variants), built from the chacha and poly1305 modules.
 *
 * All variants share one construction: the cipher mints a fresh one-time Poly1305 key
 * per message (keystream block 0), encrypts from block 1, and authenticates the
 * associated data and ciphertext together. The variant only changes how the keystream
 * is produced; Poly1305 and the framing are unaffected. ChaCha20-Poly1305 is the
 * standard (RFC 8439) and XChaCha20-Poly1305 is the IETF-draft extended-nonce
 * construction, both verified against published vectors; the ChaCha8/12 variants are
 * nonstandard with no official vectors and must never be a default.
 *
 * C port of the foxtrot reference (Rust). Educational and unaudited. */
#ifndef FOXTROT_CHACHA20POLY1305_H
#define FOXTROT_CHACHA20POLY1305_H

#include <stddef.h>
#include <stdint.h>

#define FOXTROT_KEY_SIZE 32
#define FOXTROT_TAG_SIZE 16

/* The longest message one seal or open can take, in bytes: 2^38 - 64, the RFC 8439
 * limit. The data is encrypted from keystream block 1 and the block counter is 32
 * bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer message would wrap
 * the counter to 0 and reuse keystream, including the block the one-time Poly1305 key
 * comes from. Unreachable on a 32-bit target. */
#define FOXTROT_MAX_MESSAGE_LEN ((uint64_t)274877906880u) /* (2^32 - 1) * 64 */

/* Variant selects a member of the ChaCha-Poly1305 family. The index order is part of
 * the cross-port contract. */
typedef enum {
    FOXTROT_CHACHA8_POLY1305 = 0,  /* 8-round ChaCha, 12-byte nonce. Nonstandard. */
    FOXTROT_CHACHA12_POLY1305 = 1, /* 12-round ChaCha, 12-byte nonce. Nonstandard. */
    FOXTROT_CHACHA20_POLY1305 = 2, /* standard, RFC 8439, 12-byte nonce. */
    FOXTROT_XCHACHA20_POLY1305 = 3 /* extended-nonce variant, 24-byte nonce. */
} foxtrot_variant;

/* Result codes. */
typedef enum {
    FOXTROT_OK = 0,
    FOXTROT_ERR_NONCE_SIZE = -1,   /* nonce length does not match the variant */
    FOXTROT_ERR_AUTH = -2,         /* authentication failed (wrong key, AAD, or tampering) */
    FOXTROT_ERR_MALFORMED = -3,    /* malformed FXS1 stream (bad header, variant, or segment) */
    FOXTROT_ERR_MESSAGE_TOO_LONG = -4 /* message longer than FOXTROT_MAX_MESSAGE_LEN */
} foxtrot_result;

/* The nonce length the variant expects: 12, or 24 for XChaCha20. */
size_t foxtrot_nonce_size(foxtrot_variant v);

/* Refuse a message the 32-bit block counter cannot cover: FOXTROT_OK if len is at
 * most FOXTROT_MAX_MESSAGE_LEN, otherwise FOXTROT_ERR_MESSAGE_TOO_LONG. Every seal and
 * open runs this first, before touching any key or buffer. */
foxtrot_result foxtrot_check_message_len(size_t len);

/* Encrypt and authenticate in place: buf holds the plaintext on entry and the
 * ciphertext on return; the 16-byte tag is written to tag. Allocation-free. Returns
 * FOXTROT_OK, FOXTROT_ERR_NONCE_SIZE if the nonce length is wrong for the variant, or
 * FOXTROT_ERR_MESSAGE_TOO_LONG if buf_len exceeds FOXTROT_MAX_MESSAGE_LEN (buf is
 * unchanged on error). */
foxtrot_result foxtrot_seal_in_place(foxtrot_variant v, const uint8_t key[32],
                                     const uint8_t *nonce, size_t nonce_len,
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *buf, size_t buf_len,
                                     uint8_t tag[16]);

/* Verify and decrypt in place: buf holds the ciphertext on entry and, on success, the
 * plaintext on return. Returns FOXTROT_ERR_AUTH (leaving buf unchanged) if the tag does
 * not match, FOXTROT_ERR_NONCE_SIZE for a wrong nonce length, or
 * FOXTROT_ERR_MESSAGE_TOO_LONG if buf_len exceeds FOXTROT_MAX_MESSAGE_LEN. Tag comparison is
 * constant-time. Allocation-free. */
foxtrot_result foxtrot_open_in_place(foxtrot_variant v, const uint8_t key[32],
                                     const uint8_t *nonce, size_t nonce_len,
                                     const uint8_t *aad, size_t aad_len,
                                     uint8_t *buf, size_t buf_len,
                                     const uint8_t tag[16]);

/* Encrypt and authenticate, writing the ciphertext to out (which must be plaintext_len
 * bytes) and the 16-byte tag to tag. out and plaintext may alias. */
foxtrot_result foxtrot_seal(foxtrot_variant v, const uint8_t key[32],
                            const uint8_t *nonce, size_t nonce_len,
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *plaintext, size_t plaintext_len,
                            uint8_t *out, uint8_t tag[16]);

/* Verify and decrypt, writing the plaintext to out (which must be ciphertext_len
 * bytes). out and ciphertext may alias. On a FOXTROT_ERR_AUTH return out is not
 * written. */
foxtrot_result foxtrot_open(foxtrot_variant v, const uint8_t key[32],
                            const uint8_t *nonce, size_t nonce_len,
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ciphertext, size_t ciphertext_len,
                            const uint8_t tag[16], uint8_t *out);

#endif /* FOXTROT_CHACHA20POLY1305_H */
