/* From-scratch Poly1305 one-time MAC (RFC 8439), verified against the RFC test
 * vectors. Arithmetic is modulo 2^130-5 in five 26-bit limbs (the standard reference
 * representation). C port of the foxtrot reference (Rust) poly1305 module.
 *
 * Poly1305 is a ONE-TIME MAC: each key must authenticate exactly one message. Reusing
 * a key for a second message leaks the key and is a complete break. The foxtrot_poly1305
 * struct is incremental; foxtrot_poly1305_mac is the one-shot wrapper. Educational and
 * unaudited. */
#ifndef FOXTROT_POLY1305_H
#define FOXTROT_POLY1305_H

#include <stddef.h>
#include <stdint.h>

#define FOXTROT_POLY1305_TAG_SIZE 16

/* Incremental Poly1305 state. Stack-allocatable. Feed bytes with update, read the
 * 16-byte tag with finalize. */
typedef struct {
    uint32_t r[5];   /* clamped key r, as 26-bit limbs */
    uint32_t s[4];   /* r1..r4 each times 5 */
    uint32_t h[5];   /* accumulator */
    uint8_t pad[16]; /* key's high half s */
    uint8_t buffer[16];
    size_t buffer_len;
} foxtrot_poly1305;

/* Start a MAC under the 32-byte one-time key (r in the low 16 bytes, s in the high
 * 16). */
void foxtrot_poly1305_init(foxtrot_poly1305 *p, const uint8_t key[32]);

/* Feed message bytes. May be called repeatedly; incremental updates match a one-shot
 * over the concatenation. */
void foxtrot_poly1305_update(foxtrot_poly1305 *p, const uint8_t *data, size_t len);

/* Absorb any buffered final block and write the 16-byte tag to out. */
void foxtrot_poly1305_finalize(foxtrot_poly1305 *p, uint8_t out[16]);

/* Compute the 16-byte Poly1305 tag of msg under the 32-byte one-time key. */
void foxtrot_poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len,
                          uint8_t out[16]);

#endif /* FOXTROT_POLY1305_H */
