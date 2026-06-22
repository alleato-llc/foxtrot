/* From-scratch Poly1305 one-time MAC (RFC 8439). C port of the foxtrot reference
 * (Rust) poly1305 module, ported limb-for-limb from the Go reference. Five 26-bit
 * limbs, arithmetic mod 2^130-5. No allocation. Standard library only
 * (freestanding-friendly: only <stddef.h>/<stdint.h>). */
#include "foxtrot/poly1305.h"

#define MASK26 0x3ffffffu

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

void foxtrot_poly1305_init(foxtrot_poly1305 *p, const uint8_t key[32]) {
    uint32_t t0 = load32_le(key + 0);
    uint32_t t1 = load32_le(key + 4);
    uint32_t t2 = load32_le(key + 8);
    uint32_t t3 = load32_le(key + 12);

    p->r[0] = t0 & 0x3ffffff;
    p->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    p->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    p->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    p->r[4] = (t3 >> 8) & 0x00fffff;

    p->s[0] = p->r[1] * 5;
    p->s[1] = p->r[2] * 5;
    p->s[2] = p->r[3] * 5;
    p->s[3] = p->r[4] * 5;

    for (int i = 0; i < 5; i++) p->h[i] = 0;
    for (int i = 0; i < 16; i++) p->pad[i] = key[16 + i];
    p->buffer_len = 0;
}

/* Absorb one block of 1..16 bytes. A full 16-byte block adds 2^128; a shorter (final)
 * block puts the 1 bit just past its last byte. */
static void block(foxtrot_poly1305 *p, const uint8_t *chunk, size_t chunk_len) {
    uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    uint32_t s1 = p->s[0], s2 = p->s[1], s3 = p->s[2], s4 = p->s[3];
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];

    uint8_t blk[17];
    for (size_t i = 0; i < 17; i++) blk[i] = 0;
    for (size_t i = 0; i < chunk_len; i++) blk[i] = chunk[i];
    blk[chunk_len] = 1;

    uint32_t t0 = load32_le(blk + 0);
    uint32_t t1 = load32_le(blk + 4);
    uint32_t t2 = load32_le(blk + 8);
    uint32_t t3 = load32_le(blk + 12);
    uint32_t hibit = blk[16];

    h0 += t0 & MASK26;
    h1 += ((t0 >> 26) | (t1 << 6)) & MASK26;
    h2 += ((t1 >> 20) | (t2 << 12)) & MASK26;
    h3 += ((t2 >> 14) | (t3 << 18)) & MASK26;
    h4 += (t3 >> 8) | (hibit << 24);

#define M(a, b) ((uint64_t)(a) * (uint64_t)(b))
    uint64_t d0 = M(h0, r0) + M(h1, s4) + M(h2, s3) + M(h3, s2) + M(h4, s1);
    uint64_t d1 = M(h0, r1) + M(h1, r0) + M(h2, s4) + M(h3, s3) + M(h4, s2);
    uint64_t d2 = M(h0, r2) + M(h1, r1) + M(h2, r0) + M(h3, s4) + M(h4, s3);
    uint64_t d3 = M(h0, r3) + M(h1, r2) + M(h2, r1) + M(h3, r0) + M(h4, s4);
    uint64_t d4 = M(h0, r4) + M(h1, r3) + M(h2, r2) + M(h3, r1) + M(h4, r0);
#undef M

    uint32_t c = (uint32_t)(d0 >> 26);
    h0 = (uint32_t)d0 & MASK26;
    d1 += c;
    c = (uint32_t)(d1 >> 26);
    h1 = (uint32_t)d1 & MASK26;
    d2 += c;
    c = (uint32_t)(d2 >> 26);
    h2 = (uint32_t)d2 & MASK26;
    d3 += c;
    c = (uint32_t)(d3 >> 26);
    h3 = (uint32_t)d3 & MASK26;
    d4 += c;
    c = (uint32_t)(d4 >> 26);
    h4 = (uint32_t)d4 & MASK26;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= MASK26;
    h1 += c;

    p->h[0] = h0;
    p->h[1] = h1;
    p->h[2] = h2;
    p->h[3] = h3;
    p->h[4] = h4;
}

void foxtrot_poly1305_update(foxtrot_poly1305 *p, const uint8_t *data, size_t len) {
    if (p->buffer_len > 0) {
        size_t want = 16 - p->buffer_len;
        size_t take = len < want ? len : want;
        for (size_t i = 0; i < take; i++) p->buffer[p->buffer_len + i] = data[i];
        p->buffer_len += take;
        data += take;
        len -= take;
        if (p->buffer_len < 16) return;
        block(p, p->buffer, 16);
        p->buffer_len = 0;
    }
    while (len >= 16) {
        block(p, data, 16);
        data += 16;
        len -= 16;
    }
    if (len > 0) {
        for (size_t i = 0; i < len; i++) p->buffer[i] = data[i];
        p->buffer_len = len;
    }
}

void foxtrot_poly1305_finalize(foxtrot_poly1305 *p, uint8_t out[16]) {
    if (p->buffer_len > 0) {
        block(p, p->buffer, p->buffer_len);
        p->buffer_len = 0;
    }
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];

    uint32_t c = h1 >> 26;
    h1 &= MASK26;
    h2 += c;
    c = h2 >> 26;
    h2 &= MASK26;
    h3 += c;
    c = h3 >> 26;
    h3 &= MASK26;
    h4 += c;
    c = h4 >> 26;
    h4 &= MASK26;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= MASK26;
    h1 += c;

    /* g = h - p (subtract 2^130-5); keep g if h >= p. */
    uint32_t g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= MASK26;
    uint32_t g1 = h1 + c;
    c = g1 >> 26;
    g1 &= MASK26;
    uint32_t g2 = h2 + c;
    c = g2 >> 26;
    g2 &= MASK26;
    uint32_t g3 = h3 + c;
    c = g3 >> 26;
    g3 &= MASK26;
    uint32_t g4 = h4 + c - (1u << 26); /* uint32 subtraction wraps */

    uint32_t mask = (g4 >> 31) - 1; /* all-ones if h >= p (use g), else 0 (keep h) */
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    uint32_t nmask = ~mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    /* Pack the 26-bit limbs into 32-bit words. */
    h0 |= h1 << 26;
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    /* tag = (h + s) mod 2^128. */
    uint64_t f = (uint64_t)h0 + (uint64_t)load32_le(p->pad + 0);
    h0 = (uint32_t)f;
    f = (uint64_t)h1 + (uint64_t)load32_le(p->pad + 4) + (f >> 32);
    h1 = (uint32_t)f;
    f = (uint64_t)h2 + (uint64_t)load32_le(p->pad + 8) + (f >> 32);
    h2 = (uint32_t)f;
    f = (uint64_t)h3 + (uint64_t)load32_le(p->pad + 12) + (f >> 32);
    h3 = (uint32_t)f;

    store32_le(out + 0, h0);
    store32_le(out + 4, h1);
    store32_le(out + 8, h2);
    store32_le(out + 12, h3);
}

void foxtrot_poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len,
                          uint8_t out[16]) {
    foxtrot_poly1305 p;
    foxtrot_poly1305_init(&p, key);
    foxtrot_poly1305_update(&p, msg, len);
    foxtrot_poly1305_finalize(&p, out);
}
