/* Test harness for the C port of foxtrot: primitive known-answer tests (official RFC
 * 8439 / draft-irtf-cfrg-xchacha-03 vectors plus the Rust-baked reduced-round bytes),
 * the AEAD's round-trips and security properties, and the cross-port CLI fixtures. A
 * custom assert-based runner: prints pass/fail counts and returns non-zero if any
 * check fails. The reduced-round ChaCha8/12 vectors are the Rust reference's canonical
 * bytes (no external authority validates them); asserting them here pins cross-port
 * agreement. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "foxtrot/chacha.h"
#include "foxtrot/chacha20poly1305.h"
#include "foxtrot/poly1305.h"
#include "foxtrot/secretstream.h"
#include "foxtrot/stream.h"

static int g_pass = 0, g_fail = 0;

static void check(int ok, const char *name) {
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL: %s\n", name);
    }
}

static int hv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex (spaces allowed) into out; returns the byte count. */
static size_t unhex(const char *s, uint8_t *out) {
    size_t n = 0;
    int hi = -1;
    for (const char *p = s; *p; p++) {
        if (*p == ' ') continue;
        int d = hv((unsigned char)*p);
        if (hi < 0) {
            hi = d;
        } else {
            out[n++] = (uint8_t)((hi << 4) | d);
            hi = -1;
        }
    }
    return n;
}

static int eq_hex(const uint8_t *got, size_t n, const char *expect_hex) {
    uint8_t want[512];
    size_t wn = unhex(expect_hex, want);
    if (wn != n) return 0;
    return memcmp(got, want, n) == 0;
}

static const char *KEY_RFC = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/* 1. ChaCha20 block, RFC 8439 section 2.3.2. */
static void test_chacha20_block(void) {
    uint8_t key[32], nonce[12], ks[64];
    unhex(KEY_RFC, key);
    unhex("000000090000004a00000000", nonce);
    foxtrot_chacha_block(key, 1, nonce, FOXTROT_CHACHA_ROUNDS20, ks);
    check(eq_hex(ks, 64,
                 "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                 "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"),
          "1. ChaCha20 block (RFC 8439 2.3.2)");
}

/* 2. ChaCha20 encryption, RFC 8439 section 2.4.2, and decrypt round-trip. */
static void test_chacha20_encrypt(void) {
    uint8_t key[32], nonce[12];
    unhex(KEY_RFC, key);
    unhex("000000000000004a00000000", nonce);
    const char *pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one "
        "tip for the future, sunscreen would be it.";
    size_t len = strlen(pt);
    uint8_t buf[256];
    memcpy(buf, pt, len);
    foxtrot_chacha_apply(key, 1, nonce, FOXTROT_CHACHA_ROUNDS20, buf, len);
    check(eq_hex(buf, len,
                 "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                 "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                 "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                 "5af90bbf74a35be6b40b8eedf2785e42874d"),
          "2. ChaCha20 encrypt (RFC 8439 2.4.2)");
    foxtrot_chacha_apply(key, 1, nonce, FOXTROT_CHACHA_ROUNDS20, buf, len);
    check(memcmp(buf, pt, len) == 0, "2. ChaCha20 decrypt round-trip");
}

/* 3. HChaCha20 subkey, draft-irtf-cfrg-xchacha-03 section 2.2.1. */
static void test_hchacha20(void) {
    uint8_t key[32], nonce[16], out[32];
    unhex(KEY_RFC, key);
    unhex("000000090000004a0000000031415927", nonce);
    foxtrot_hchacha20(key, nonce, out);
    check(eq_hex(out, 32, "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"),
          "3. HChaCha20 subkey (draft-xchacha-03 2.2.1)");
}

/* 4. ChaCha8/12 block known-answer (Rust-baked), reduced-round round-trip, and a
 * check that rounds 8/12/20 produce distinct keystream. */
static void test_reduced_rounds(void) {
    uint8_t key[32], nonce[12], ks8[64], ks12[64];
    unhex(KEY_RFC, key);
    unhex("000000090000004a00000000", nonce);
    foxtrot_chacha_block(key, 1, nonce, FOXTROT_CHACHA_ROUNDS8, ks8);
    check(eq_hex(ks8, 64,
                 "eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c"
                 "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b"),
          "4. ChaCha8 block known-answer");
    foxtrot_chacha_block(key, 1, nonce, FOXTROT_CHACHA_ROUNDS12, ks12);
    check(eq_hex(ks12, 64,
                 "7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b"
                 "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0"),
          "4. ChaCha12 block known-answer");

    uint8_t k2[32], n2[12], orig[200], buf[200];
    memset(k2, 0x11, 32);
    memset(n2, 0x22, 12);
    for (int i = 0; i < 200; i++) orig[i] = (uint8_t)i;
    int rounds[3] = {FOXTROT_CHACHA_ROUNDS8, FOXTROT_CHACHA_ROUNDS12, FOXTROT_CHACHA_ROUNDS20};
    int rt_ok = 1;
    for (int r = 0; r < 3; r++) {
        memcpy(buf, orig, 200);
        foxtrot_chacha_apply(k2, 1, n2, rounds[r], buf, 200);
        if (memcmp(buf, orig, 200) == 0) rt_ok = 0;
        foxtrot_chacha_apply(k2, 1, n2, rounds[r], buf, 200);
        if (memcmp(buf, orig, 200) != 0) rt_ok = 0;
    }
    check(rt_ok, "4. reduced-round round-trip");

    uint8_t b8[64], b12[64], b20[64];
    foxtrot_chacha_block(k2, 0, n2, FOXTROT_CHACHA_ROUNDS8, b8);
    foxtrot_chacha_block(k2, 0, n2, FOXTROT_CHACHA_ROUNDS12, b12);
    foxtrot_chacha_block(k2, 0, n2, FOXTROT_CHACHA_ROUNDS20, b20);
    check(memcmp(b8, b12, 64) != 0 && memcmp(b12, b20, 64) != 0 && memcmp(b8, b20, 64) != 0,
          "4. rounds 8/12/20 distinct keystream");
}

/* 5. Poly1305 tag, RFC 8439 section 2.5.2. */
static void test_poly1305_tag(void) {
    uint8_t key[32], tag[16];
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key);
    const char *msg = "Cryptographic Forum Research Group";
    foxtrot_poly1305_mac(key, (const uint8_t *)msg, strlen(msg), tag);
    check(eq_hex(tag, 16, "a8061dc1305136c6c22b8baf0c0127a9"), "5. Poly1305 tag (RFC 8439 2.5.2)");
}

/* 6. Poly1305 incremental == one-shot across chunk sizes 1,3,7,16,31,64. */
static void test_poly1305_incremental(void) {
    uint8_t key[32], msg[200], want[16];
    memset(key, 0x24, 32);
    for (int i = 0; i < 200; i++) msg[i] = (uint8_t)i;
    foxtrot_poly1305_mac(key, msg, 200, want);

    int steps[6] = {1, 3, 7, 16, 31, 64};
    int ok = 1;
    for (int s = 0; s < 6; s++) {
        foxtrot_poly1305 p;
        foxtrot_poly1305_init(&p, key);
        for (size_t i = 0; i < 200; i += (size_t)steps[s]) {
            size_t n = 200 - i < (size_t)steps[s] ? 200 - i : (size_t)steps[s];
            foxtrot_poly1305_update(&p, msg + i, n);
        }
        uint8_t got[16];
        foxtrot_poly1305_finalize(&p, got);
        if (memcmp(got, want, 16) != 0) ok = 0;
    }
    check(ok, "6. Poly1305 incremental == one-shot");
}

static const char *KEY_AEAD = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
static const char *PT_AEAD =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    "for the future, sunscreen would be it.";

/* 7. ChaCha20-Poly1305 AEAD, RFC 8439 section 2.8.2: ciphertext + tag, open round-trip. */
static void test_aead_rfc(void) {
    uint8_t key[32], nonce[12], aad[12];
    unhex(KEY_AEAD, key);
    unhex("070000004041424344454647", nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    size_t len = strlen(PT_AEAD);
    uint8_t ct[256], tag[16];
    foxtrot_seal(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, aad, 12,
                 (const uint8_t *)PT_AEAD, len, ct, tag);
    check(eq_hex(ct, len,
                 "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                 "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                 "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                 "3ff4def08e4b7a9de576d26586cec64b6116"),
          "7. ChaCha20-Poly1305 ciphertext (RFC 8439 2.8.2)");
    check(eq_hex(tag, 16, "1ae10b594f09e26a7e902ecbd0600691"), "7. ChaCha20-Poly1305 tag");

    uint8_t out[256];
    foxtrot_result r = foxtrot_open(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, aad, 12,
                                    ct, len, tag, out);
    check(r == FOXTROT_OK && memcmp(out, PT_AEAD, len) == 0, "7. ChaCha20-Poly1305 open round-trip");
}

/* 8. XChaCha20-Poly1305 AEAD draft vector + round-trip. */
static void test_aead_xchacha(void) {
    uint8_t key[32], nonce[24], aad[12];
    unhex(KEY_AEAD, key);
    unhex("404142434445464748494a4b4c4d4e4f5051525354555657", nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    size_t len = strlen(PT_AEAD);
    uint8_t ct[256], tag[16];
    foxtrot_seal(FOXTROT_XCHACHA20_POLY1305, key, nonce, 24, aad, 12,
                 (const uint8_t *)PT_AEAD, len, ct, tag);
    check(eq_hex(ct, len,
                 "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
                 "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
                 "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
                 "21f9664c97637da9768812f615c68b13b52e"),
          "8. XChaCha20-Poly1305 ciphertext (draft-xchacha-03)");
    check(eq_hex(tag, 16, "c0875924c1c7987947deafd8780acf49"), "8. XChaCha20-Poly1305 tag");

    uint8_t out[256];
    foxtrot_result r = foxtrot_open(FOXTROT_XCHACHA20_POLY1305, key, nonce, 24, aad, 12,
                                    ct, len, tag, out);
    check(r == FOXTROT_OK && memcmp(out, PT_AEAD, len) == 0, "8. XChaCha20-Poly1305 open round-trip");
}

/* 9. ChaCha8/12-Poly1305 AEAD known-answer (Rust-baked) + round-trip. */
static void test_aead_reduced(void) {
    uint8_t key[32], nonce[12], aad[12];
    unhex(KEY_AEAD, key);
    unhex("070000004041424344454647", nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    size_t len = strlen(PT_AEAD);

    struct {
        foxtrot_variant v;
        const char *ct;
        const char *tag;
        const char *name;
    } cases[2] = {
        {FOXTROT_CHACHA8_POLY1305,
         "92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717"
         "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf"
         "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239"
         "bceeb55d3f61d8520c109131d5a7a1510864",
         "cae943b1d1d6ecfd13efbe36c2e356e0", "9. ChaCha8-Poly1305 known-answer"},
        {FOXTROT_CHACHA12_POLY1305,
         "bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9"
         "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb"
         "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6"
         "db7c1d691ab8b0382b60a2378bd7d4d631d8",
         "ba2ded46daca2bd2bbdb67e4a3363e87", "9. ChaCha12-Poly1305 known-answer"},
    };

    for (int i = 0; i < 2; i++) {
        uint8_t ct[256], tag[16], out[256];
        foxtrot_seal(cases[i].v, key, nonce, 12, aad, 12,
                     (const uint8_t *)PT_AEAD, len, ct, tag);
        check(eq_hex(ct, len, cases[i].ct) && eq_hex(tag, 16, cases[i].tag), cases[i].name);
        foxtrot_result r = foxtrot_open(cases[i].v, key, nonce, 12, aad, 12, ct, len, tag, out);
        check(r == FOXTROT_OK && memcmp(out, PT_AEAD, len) == 0,
              i == 0 ? "9. ChaCha8-Poly1305 round-trip" : "9. ChaCha12-Poly1305 round-trip");
    }
}

/* 10. Every variant: round-trips, rejects a flipped ciphertext byte, rejects wrong AAD. */
static void test_every_variant(void) {
    uint8_t key[32];
    memset(key, 0x33, 32);
    const char *aad = "associated";
    const char *pt = "every variant must round-trip and reject tampering";
    size_t aad_len = strlen(aad), pt_len = strlen(pt);
    foxtrot_variant variants[4] = {FOXTROT_CHACHA8_POLY1305, FOXTROT_CHACHA12_POLY1305,
                                   FOXTROT_CHACHA20_POLY1305, FOXTROT_XCHACHA20_POLY1305};
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        foxtrot_variant v = variants[i];
        size_t nl = foxtrot_nonce_size(v);
        uint8_t nonce[24];
        memset(nonce, 0x44, nl);
        uint8_t ct[128], tag[16], out[128];
        foxtrot_seal(v, key, nonce, nl, (const uint8_t *)aad, aad_len,
                     (const uint8_t *)pt, pt_len, ct, tag);
        if (memcmp(ct, pt, pt_len) == 0) ok = 0;
        if (foxtrot_open(v, key, nonce, nl, (const uint8_t *)aad, aad_len, ct, pt_len, tag, out) != FOXTROT_OK)
            ok = 0;
        if (memcmp(out, pt, pt_len) != 0) ok = 0;

        uint8_t bad[128];
        memcpy(bad, ct, pt_len);
        bad[0] ^= 1;
        if (foxtrot_open(v, key, nonce, nl, (const uint8_t *)aad, aad_len, bad, pt_len, tag, out) != FOXTROT_ERR_AUTH)
            ok = 0;
        if (foxtrot_open(v, key, nonce, nl, (const uint8_t *)"other", 5, ct, pt_len, tag, out) != FOXTROT_ERR_AUTH)
            ok = 0;
    }
    check(ok, "10. every variant round-trips and rejects tampering/wrong AAD");
}

/* 11. Wrong nonce length rejected (chacha20 with 24 bytes; xchacha20 with 12 bytes). */
static void test_wrong_nonce(void) {
    uint8_t key[32] = {0}, nonce[24] = {0}, buf[1] = {0}, tag[16];
    foxtrot_result r1 = foxtrot_seal_in_place(FOXTROT_CHACHA20_POLY1305, key, nonce, 24,
                                              NULL, 0, buf, 0, tag);
    foxtrot_result r2 = foxtrot_seal_in_place(FOXTROT_XCHACHA20_POLY1305, key, nonce, 12,
                                              NULL, 0, buf, 0, tag);
    check(r1 == FOXTROT_ERR_NONCE_SIZE && r2 == FOXTROT_ERR_NONCE_SIZE,
          "11. wrong nonce length rejected");
}

/* 12. Empty plaintext with empty AAD round-trips for every variant. */
static void test_empty(void) {
    uint8_t key[32];
    memset(key, 0x55, 32);
    foxtrot_variant variants[4] = {FOXTROT_CHACHA8_POLY1305, FOXTROT_CHACHA12_POLY1305,
                                   FOXTROT_CHACHA20_POLY1305, FOXTROT_XCHACHA20_POLY1305};
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        foxtrot_variant v = variants[i];
        size_t nl = foxtrot_nonce_size(v);
        uint8_t nonce[24] = {0}, tag[16];
        if (foxtrot_seal(v, key, nonce, nl, NULL, 0, NULL, 0, NULL, tag) != FOXTROT_OK) ok = 0;
        if (foxtrot_open(v, key, nonce, nl, NULL, 0, NULL, 0, tag, NULL) != FOXTROT_OK) ok = 0;
    }
    check(ok, "12. empty plaintext + empty AAD round-trips for every variant");
}

/* 13. The in-place and allocating AEAD forms agree (seal then open, both ways). */
static void test_inplace_vs_alloc(void) {
    uint8_t key[32];
    memset(key, 0x66, 32);
    uint8_t nonce[12];
    memset(nonce, 0x77, 12);
    const char *aad = "hdr";
    const char *pt = "in-place must equal allocating";
    size_t pt_len = strlen(pt);

    /* allocating form */
    uint8_t out_a[64], tag_a[16];
    foxtrot_seal(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, (const uint8_t *)aad, 3,
                 (const uint8_t *)pt, pt_len, out_a, tag_a);

    /* in-place form */
    uint8_t buf_b[64], tag_b[16];
    memcpy(buf_b, pt, pt_len);
    foxtrot_seal_in_place(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, (const uint8_t *)aad, 3,
                          buf_b, pt_len, tag_b);

    int ok = memcmp(out_a, buf_b, pt_len) == 0 && memcmp(tag_a, tag_b, 16) == 0;

    /* open in place recovers plaintext */
    if (foxtrot_open_in_place(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, (const uint8_t *)aad, 3,
                              buf_b, pt_len, tag_b) != FOXTROT_OK)
        ok = 0;
    if (memcmp(buf_b, pt, pt_len) != 0) ok = 0;
    check(ok, "13. in-place and allocating forms agree");
}

/* Cross-port CLI fixtures: seal the spec's plaintext/key/nonce/aad and confirm the
 * committed ciphertext||tag for all four variants, plus the signet tag fixture. */
static void test_cross_port_fixtures(void) {
    uint8_t key[32], n12[12], n24[24], aad[4];
    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key);
    unhex("000000000000000000000000", n12);
    unhex("000000000000000000000000000000000000000000000000", n24);
    unhex("f0f1f2f3", aad);
    const char *pt = "foxtrot cross-port vector";
    size_t len = strlen(pt);

    struct {
        foxtrot_variant v;
        const uint8_t *nonce;
        size_t nl;
        const char *expect; /* ciphertext || tag */
        const char *name;
    } cases[4] = {
        {FOXTROT_CHACHA8_POLY1305, n12, 12,
         "1075167bbaddcc7996db9cdd642705f6c2c403b81cb411f440954f321ee0bb5a7eedb07a1390c02235",
         "fixture chacha8"},
        {FOXTROT_CHACHA12_POLY1305, n12, 12,
         "0a95e2d4f15406c0b82e7a214efcf32947fa2c9d4b7810277613138eaeadec62ce2f5adf369daf62e1",
         "fixture chacha12"},
        {FOXTROT_CHACHA20_POLY1305, n12, 12,
         "7ed73a45df89d2f170133312dc6e3e488ac5d38384ce2f339e7701cc452b218529c101ffda6136f1c7",
         "fixture chacha20"},
        {FOXTROT_XCHACHA20_POLY1305, n24, 24,
         "f369f4b39ee7913975fc104a9f3b4e854ec88de51ff33964b9db8440ad6e248b8d2494d24cae73be46",
         "fixture xchacha20"},
    };

    for (int i = 0; i < 4; i++) {
        uint8_t ct[64], tag[16], framed[80], out[64];
        foxtrot_seal(cases[i].v, key, cases[i].nonce, cases[i].nl, aad, 4,
                     (const uint8_t *)pt, len, ct, tag);
        memcpy(framed, ct, len);
        memcpy(framed + len, tag, 16);
        check(eq_hex(framed, len + 16, cases[i].expect), cases[i].name);
        foxtrot_result r = foxtrot_open(cases[i].v, key, cases[i].nonce, cases[i].nl, aad, 4,
                                        ct, len, tag, out);
        check(r == FOXTROT_OK && memcmp(out, pt, len) == 0, "fixture decrypt round-trip");
    }

    uint8_t tag[16];
    foxtrot_poly1305_mac(key, (const uint8_t *)pt, len, tag);
    check(eq_hex(tag, 16, "83cd6bfd223adbc282d0066c8cc53223"), "fixture signet tag");
}

/* ---- FXS1 chunked streaming format ---- */

static const uint8_t FXS_KEY[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t FXS_AAD[4] = {0xf0, 0xf1, 0xf2, 0xf3};

static size_t fxs_nonce_len(foxtrot_variant v) { return foxtrot_nonce_size(v); }

/* Encrypt a whole buffer into file (caller-owned, large enough) feeding the
 * encryptor in `step`-byte updates. Returns the file length, or (size_t)-1 on error. */
static size_t fxs_encrypt(foxtrot_variant v, const uint8_t *aad, size_t aad_len,
                          const uint8_t *pt, size_t pt_len, size_t step, uint8_t *file) {
    uint8_t nonce[24] = {0};
    foxtrot_fxs1_encryptor enc;
    uint8_t header[FOXTROT_FXS1_HEADER_LEN];
    if (foxtrot_fxs1_encryptor_init(&enc, v, FXS_KEY, nonce, fxs_nonce_len(v), aad, aad_len,
                                    header) != FOXTROT_OK)
        return (size_t)-1;
    size_t flen = 0;
    memcpy(file, header, FOXTROT_FXS1_HEADER_LEN);
    flen += FOXTROT_FXS1_HEADER_LEN;
    uint8_t *outbuf = malloc(FOXTROT_FXS1_CHUNK_SIZE + FOXTROT_TAG_SIZE);
    if (step == 0) step = pt_len ? pt_len : 1;
    for (size_t off = 0; off < pt_len;) {
        size_t take = pt_len - off < step ? pt_len - off : step;
        size_t produced = 0;
        foxtrot_fxs1_encryptor_update(&enc, pt + off, take, outbuf, &produced);
        memcpy(file + flen, outbuf, produced);
        flen += produced;
        off += take;
    }
    size_t produced = 0;
    foxtrot_fxs1_encryptor_finalize(&enc, outbuf, &produced);
    memcpy(file + flen, outbuf, produced);
    flen += produced;
    foxtrot_fxs1_encryptor_wipe(&enc);
    free(outbuf);
    return flen;
}

/* Decrypt a whole FXS1 file with one-segment look-ahead (like the CLI). Returns the
 * plaintext length on success, or (size_t)-1 on any error (malformed/auth). */
static size_t fxs_decrypt(foxtrot_variant v, const uint8_t *aad, size_t aad_len,
                          const uint8_t *file, size_t flen, uint8_t *out) {
    if (flen < FOXTROT_FXS1_HEADER_LEN) return (size_t)-1;
    uint8_t nonce[24] = {0};
    foxtrot_fxs1_decryptor dec;
    if (foxtrot_fxs1_decryptor_init(&dec, (int)v, FXS_KEY, nonce, fxs_nonce_len(v), file,
                                    FOXTROT_FXS1_HEADER_LEN, aad, aad_len) != FOXTROT_OK)
        return (size_t)-1;
    const size_t seg = FOXTROT_FXS1_SEGMENT_LEN;
    const uint8_t *body = file + FOXTROT_FXS1_HEADER_LEN;
    size_t blen = flen - FOXTROT_FXS1_HEADER_LEN;
    size_t outlen = 0;
    size_t off = 0;
    /* At least one segment must be present (even empty plaintext has one). */
    if (blen == 0) {
        foxtrot_fxs1_decryptor_wipe(&dec);
        return (size_t)-1;
    }
    for (;;) {
        size_t take = blen - off < seg ? blen - off : seg;
        int is_last = (off + take) >= blen;
        size_t pt_len = 0;
        foxtrot_result r =
            foxtrot_fxs1_decrypt_chunk(&dec, body + off, take, is_last, out + outlen, &pt_len);
        if (r != FOXTROT_OK) {
            foxtrot_fxs1_decryptor_wipe(&dec);
            return (size_t)-1;
        }
        outlen += pt_len;
        off += take;
        if (is_last) break;
    }
    foxtrot_fxs1_decryptor_wipe(&dec);
    return outlen;
}

static const foxtrot_variant FXS_ALL[4] = {FOXTROT_CHACHA8_POLY1305, FOXTROT_CHACHA12_POLY1305,
                                           FOXTROT_CHACHA20_POLY1305, FOXTROT_XCHACHA20_POLY1305};

/* 14. FXS1 single-chunk known-answer: the spec's fixtures for all four variants. */
static void test_fxs1_fixtures(void) {
    const char *pt = "foxtrot cross-port vector";
    size_t len = strlen(pt);
    struct {
        foxtrot_variant v;
        const char *name;
        const char *expect;
    } cases[4] = {
        {FOXTROT_CHACHA8_POLY1305, "14. FXS1 fixture chacha8",
         "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af7371c7a52442ca2363433ed3266a62442abe"},
        {FOXTROT_CHACHA12_POLY1305, "14. FXS1 fixture chacha12",
         "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab02503996c3e65de25b01235bffd5631050"},
        {FOXTROT_CHACHA20_POLY1305, "14. FXS1 fixture chacha20",
         "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f620be7bd1d260fd70b991543b30845c5f3"},
        {FOXTROT_XCHACHA20_POLY1305, "14. FXS1 fixture xchacha20",
         "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6299cd618d08c1ff5a10f88a24e7947cdb"},
    };
    for (int i = 0; i < 4; i++) {
        uint8_t file[128];
        size_t flen =
            fxs_encrypt(cases[i].v, FXS_AAD, 4, (const uint8_t *)pt, len, len, file);
        check(flen != (size_t)-1 && eq_hex(file, flen, cases[i].expect), cases[i].name);
        /* And it decrypts back. */
        uint8_t out[64];
        size_t ol = fxs_decrypt(cases[i].v, FXS_AAD, 4, file, flen, out);
        check(ol == len && memcmp(out, pt, len) == 0, "14. FXS1 fixture decrypt round-trip");
    }
}

/* 15. FXS1 round-trips across chunk boundaries for every variant, plus empty. */
static void test_fxs1_round_trips(void) {
    size_t cs = FOXTROT_FXS1_CHUNK_SIZE;
    size_t sizes[6] = {0, cs - 1, cs, cs + 1, 2 * cs, 3 * cs + 123};
    size_t maxpt = 3 * cs + 123;
    uint8_t *pt = malloc(maxpt ? maxpt : 1);
    /* file capacity: each chunk adds a 16-byte tag, plus the 9-byte header. */
    size_t maxsegs = maxpt / cs + 1;
    uint8_t *file = malloc(FOXTROT_FXS1_HEADER_LEN + maxpt + maxsegs * FOXTROT_TAG_SIZE);
    uint8_t *out = malloc(maxpt ? maxpt : 1);
    for (size_t i = 0; i < maxpt; i++) pt[i] = (uint8_t)(i % 251);

    int ok = 1;
    for (int vi = 0; vi < 4; vi++) {
        foxtrot_variant v = FXS_ALL[vi];
        for (int si = 0; si < 6; si++) {
            size_t n = sizes[si];
            size_t flen = fxs_encrypt(v, FXS_AAD, 4, pt, n, cs, file);
            if (flen == (size_t)-1) { ok = 0; continue; }
            size_t ol = fxs_decrypt(v, FXS_AAD, 4, file, flen, out);
            if (ol != n || memcmp(out, pt, n) != 0) ok = 0;
        }
    }
    check(ok, "15. FXS1 round-trips at chunkSize-1/cs/cs+1/2cs/3cs+123 and empty (all variants)");

    /* Empty plaintext = exactly one empty final segment (header + 16-byte tag). */
    size_t ef = fxs_encrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, pt, 0, cs, file);
    check(ef == FOXTROT_FXS1_HEADER_LEN + FOXTROT_TAG_SIZE, "15. FXS1 empty = header + one tag");

    free(pt);
    free(file);
    free(out);
}

/* 16. Exact multiple of chunkSize: exactly N segments, no extra empty trailing one. */
static void test_fxs1_exact_multiple(void) {
    size_t cs = FOXTROT_FXS1_CHUNK_SIZE;
    size_t n = 2 * cs;
    uint8_t *pt = malloc(n);
    uint8_t *file = malloc(FOXTROT_FXS1_HEADER_LEN + n + 2 * FOXTROT_TAG_SIZE);
    uint8_t *out = malloc(n);
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i % 251);
    size_t flen = fxs_encrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, pt, n, cs, file);
    /* Exactly two segments: each cs + TAG_LEN, plus the header. No empty trailer. */
    check(flen == FOXTROT_FXS1_HEADER_LEN + 2 * (cs + FOXTROT_TAG_SIZE),
          "16. FXS1 exact multiple: no extra empty trailing segment");
    size_t ol = fxs_decrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, file, flen, out);
    check(ol == n && memcmp(out, pt, n) == 0, "16. FXS1 exact multiple round-trip");
    free(pt);
    free(file);
    free(out);
}

/* 17. update()-chunking independence: any update step size yields identical bytes. */
static void test_fxs1_update_independence(void) {
    size_t cs = FOXTROT_FXS1_CHUNK_SIZE;
    size_t n = 3 * cs + 123;
    uint8_t *pt = malloc(n);
    size_t cap = FOXTROT_FXS1_HEADER_LEN + n + 4 * FOXTROT_TAG_SIZE;
    uint8_t *ref = malloc(cap);
    uint8_t *file = malloc(cap);
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i % 251);
    size_t reflen = fxs_encrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, pt, n, n, ref);
    size_t steps[7] = {1, 7, 1000, cs - 1, cs, cs + 1, 100000};
    int ok = 1;
    for (int s = 0; s < 7; s++) {
        size_t flen = fxs_encrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, pt, n, steps[s], file);
        if (flen != reflen || memcmp(file, ref, flen) != 0) ok = 0;
    }
    check(ok, "17. FXS1 update() chunking independence");
    free(pt);
    free(ref);
    free(file);
}

/* 18. Truncation and tamper are detected. */
static void test_fxs1_truncation_tamper(void) {
    size_t cs = FOXTROT_FXS1_CHUNK_SIZE;
    size_t n = 2 * cs + 7;
    uint8_t *pt = malloc(n);
    size_t cap = FOXTROT_FXS1_HEADER_LEN + n + 3 * FOXTROT_TAG_SIZE;
    uint8_t *file = malloc(cap);
    uint8_t *out = malloc(n);
    for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(i % 251);
    size_t flen = fxs_encrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, pt, n, cs, file);

    /* Drop the final (partial) segment: the now-final full segment has lastFlag=0,
     * so its tag fails. */
    size_t two_segs = FOXTROT_FXS1_HEADER_LEN + 2 * (cs + FOXTROT_TAG_SIZE);
    check(fxs_decrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, file, two_segs, out) == (size_t)-1,
          "18. FXS1 truncation (dropped last segment) detected");
    /* Chop one byte off the end: malformed/auth failure. */
    check(fxs_decrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, file, flen - 1, out) == (size_t)-1,
          "18. FXS1 chopped tail detected");

    /* Tamper: flip a ciphertext byte in segment 0. */
    file[FOXTROT_FXS1_HEADER_LEN + 5] ^= 0x01;
    check(fxs_decrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, file, flen, out) == (size_t)-1,
          "18. FXS1 tampered ciphertext detected");
    file[FOXTROT_FXS1_HEADER_LEN + 5] ^= 0x01; /* restore */

    /* Tamper: flip the header variant byte -> segment 0 AAD changes. */
    file[4] ^= 0x01;
    check(fxs_decrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, file, flen, out) == (size_t)-1,
          "18. FXS1 tampered header detected");
    file[4] ^= 0x01;

    /* Wrong user AAD fails. */
    uint8_t other[4] = {0xff, 0xff, 0xff, 0xff};
    check(fxs_decrypt(FOXTROT_CHACHA20_POLY1305, other, 4, file, flen, out) == (size_t)-1,
          "18. FXS1 wrong AAD detected");

    free(pt);
    free(file);
    free(out);
}

/* 19. Header decode/validation and variant-mismatch rejection. */
static void test_fxs1_header(void) {
    foxtrot_fxs1_header h;
    int ok = 1;
    if (foxtrot_fxs1_decode_header((const uint8_t *)"XXXX\x02\x00\x01\x00\x00", 9, &h) != FOXTROT_ERR_MALFORMED) ok = 0;
    if (foxtrot_fxs1_decode_header((const uint8_t *)"FXS1\xff\x00\x01\x00\x00", 9, &h) != FOXTROT_ERR_MALFORMED) ok = 0;
    if (foxtrot_fxs1_decode_header((const uint8_t *)"FXS1\x02", 5, &h) != FOXTROT_ERR_MALFORMED) ok = 0;
    if (foxtrot_fxs1_decode_header((const uint8_t *)"FXS1\x02\x00\x00\x00\x00", 9, &h) != FOXTROT_ERR_MALFORMED) ok = 0; /* zero chunk */
    uint8_t hdr[9];
    foxtrot_fxs1_encode_header(FOXTROT_XCHACHA20_POLY1305, hdr);
    if (foxtrot_fxs1_decode_header(hdr, 9, &h) != FOXTROT_OK || h.variant != FOXTROT_XCHACHA20_POLY1305 ||
        h.chunk_size != FOXTROT_FXS1_CHUNK_SIZE)
        ok = 0;
    check(ok, "19. FXS1 header encode/decode + validation");

    /* A --variant override that disagrees with the header is rejected. */
    uint8_t file[64];
    size_t flen = fxs_encrypt(FOXTROT_CHACHA20_POLY1305, FXS_AAD, 4, (const uint8_t *)"x", 1, 1, file);
    (void)flen;
    foxtrot_fxs1_decryptor dec;
    uint8_t nonce[12] = {0};
    foxtrot_result r = foxtrot_fxs1_decryptor_init(&dec, (int)FOXTROT_CHACHA8_POLY1305, FXS_KEY,
                                                   nonce, 12, file, 9, FXS_AAD, 4);
    check(r == FOXTROT_ERR_MALFORMED, "19. FXS1 variant mismatch rejected");

    /* A segment too short to hold a tag is malformed. */
    foxtrot_fxs1_decryptor d2;
    uint8_t hdr2[9];
    foxtrot_fxs1_encode_header(FOXTROT_CHACHA20_POLY1305, hdr2);
    foxtrot_fxs1_decryptor_init(&d2, -1, FXS_KEY, nonce, 12, hdr2, 9, FXS_AAD, 4);
    uint8_t tiny[4] = {0}, dout[1];
    size_t dol = 0;
    check(foxtrot_fxs1_decrypt_chunk(&d2, tiny, 4, 1, dout, &dol) == FOXTROT_ERR_MALFORMED,
          "19. FXS1 short segment malformed");
    foxtrot_fxs1_decryptor_wipe(&d2);

    /* Wrong nonce length is a typed error, not a crash. */
    foxtrot_fxs1_encryptor enc;
    uint8_t n24[24] = {0}, header24[9];
    check(foxtrot_fxs1_encryptor_init(&enc, FOXTROT_CHACHA20_POLY1305, FXS_KEY, n24, 24, FXS_AAD, 4,
                                      header24) == FOXTROT_ERR_NONCE_SIZE,
          "19. FXS1 wrong nonce length rejected");
}

/* ---- libsodium secretstream decrypt interop ---- */

/* Read a file under tests/secretstream/ into buf (caller-owned, large enough).
 * Returns the byte count, or (size_t)-1 if the file cannot be opened. The test
 * working dir is c/, so the fixtures are at ../tests/secretstream/. */
static size_t read_fixture(const char *name, uint8_t *buf, size_t cap) {
    char path[256];
    snprintf(path, sizeof path, "../tests/secretstream/%s", name);
    FILE *f = fopen(path, "rb");
    if (!f) return (size_t)-1;
    size_t n = fread(buf, 1, cap, f);
    int err = ferror(f);
    fclose(f);
    return err ? (size_t)-1 : n;
}

/* Drive the puller over a whole stream buffer of fixed chunk-size messages, like the
 * CLI. Writes plaintext to out, records the tag sequence (up to tags_cap) in tags,
 * and returns the plaintext length, or (size_t)-1 on any error (auth/malformed/no
 * FINAL). The last tag recorded is the stream's final tag. */
static size_t ss_decrypt(const uint8_t *key, size_t chunk, const uint8_t *stream,
                         size_t slen, uint8_t *out, uint8_t *tags, size_t tags_cap,
                         size_t *tag_count) {
    if (slen < FOXTROT_SECRETSTREAM_HEADER_LEN) return (size_t)-1;
    foxtrot_secretstream_state st;
    if (foxtrot_secretstream_pull_init(&st, key, stream, FOXTROT_SECRETSTREAM_HEADER_LEN) !=
        FOXTROT_OK)
        return (size_t)-1;
    size_t off = FOXTROT_SECRETSTREAM_HEADER_LEN, outlen = 0, ntags = 0;
    size_t seg = chunk + FOXTROT_SECRETSTREAM_A_LEN;
    int done = 0;
    while (off < slen) {
        size_t take = slen - off < seg ? slen - off : seg;
        uint8_t tag = 0;
        if (foxtrot_secretstream_pull(&st, stream + off, take, NULL, 0, out + outlen, &tag) !=
            FOXTROT_OK) {
            foxtrot_secretstream_pull_wipe(&st);
            return (size_t)-1;
        }
        outlen += take - FOXTROT_SECRETSTREAM_A_LEN;
        off += take;
        if (ntags < tags_cap) tags[ntags++] = tag;
        if (tag == FOXTROT_SECRETSTREAM_TAG_FINAL) {
            done = 1;
            break;
        }
    }
    foxtrot_secretstream_pull_wipe(&st);
    if (tag_count) *tag_count = ntags;
    if (!done) return (size_t)-1; /* ran out before a FINAL message */
    return outlen;
}

/* The shared fixture key: 00..1f. */
static const uint8_t SS_KEY[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

/* 20. Decrypt each libsodium fixture, checking the plaintext and the tag sequence. */
static void test_secretstream_fixtures(void) {
    struct {
        const char *name;
        size_t chunk;
        size_t ntags;
        uint8_t tags[4];
    } cases[] = {
        {"single", 4096, 1, {0x03, 0, 0, 0}},
        {"empty", 4096, 1, {0x03, 0, 0, 0}},
        {"multi", 64, 4, {0x00, 0x00, 0x00, 0x03}},
        {"rekey", 64, 4, {0x00, 0x02, 0x00, 0x03}},
    };
    uint8_t ss[1024], pt[512], out[512], tags[8];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char ssname[64], ptname[64];
        snprintf(ssname, sizeof ssname, "%s.ss", cases[i].name);
        snprintf(ptname, sizeof ptname, "%s.pt", cases[i].name);
        size_t slen = read_fixture(ssname, ss, sizeof ss);
        size_t plen = read_fixture(ptname, pt, sizeof pt);
        if (slen == (size_t)-1 || plen == (size_t)-1) {
            check(0, cases[i].name);
            continue;
        }
        size_t ntags = 0;
        size_t got = ss_decrypt(SS_KEY, cases[i].chunk, ss, slen, out, tags, sizeof tags, &ntags);
        int ok = got == plen && memcmp(out, pt, plen) == 0 && ntags == cases[i].ntags &&
                 memcmp(tags, cases[i].tags, ntags) == 0 &&
                 tags[ntags - 1] == FOXTROT_SECRETSTREAM_TAG_FINAL;
        check(ok, cases[i].name);
    }
}

/* 21. A flipped byte in any message fails authentication. */
static void test_secretstream_tamper(void) {
    uint8_t ss[1024], out[512], tags[8];
    size_t slen = read_fixture("multi.ss", ss, sizeof ss);
    if (slen == (size_t)-1) {
        check(0, "21. secretstream tamper");
        return;
    }
    /* Flip a byte in the first message body (just past the 24-byte header). */
    ss[FOXTROT_SECRETSTREAM_HEADER_LEN + 5] ^= 0x01;
    size_t got = ss_decrypt(SS_KEY, 64, ss, slen, out, tags, sizeof tags, NULL);
    check(got == (size_t)-1, "21. secretstream tampered message rejected");
}

/* 22. A wrong chunk size misaligns the first message and fails (not a silent
 * misdecode). */
static void test_secretstream_wrong_chunk(void) {
    uint8_t ss[1024], out[512], tags[8];
    size_t slen = read_fixture("multi.ss", ss, sizeof ss);
    if (slen == (size_t)-1) {
        check(0, "22. secretstream wrong chunk");
        return;
    }
    size_t got = ss_decrypt(SS_KEY, 4096, ss, slen, out, tags, sizeof tags, NULL);
    check(got == (size_t)-1, "22. secretstream wrong chunk size rejected");
}

/* 23. A bad/short header is a malformed-stream error. */
static void test_secretstream_bad_header(void) {
    foxtrot_secretstream_state st;
    uint8_t header[FOXTROT_SECRETSTREAM_HEADER_LEN] = {0};
    /* A header of the wrong length is rejected by init. */
    int ok = foxtrot_secretstream_pull_init(&st, SS_KEY, header, 23) == FOXTROT_ERR_MALFORMED &&
             foxtrot_secretstream_pull_init(&st, SS_KEY, header, 0) == FOXTROT_ERR_MALFORMED;
    /* A short message (below A_LEN) is also malformed. */
    if (foxtrot_secretstream_pull_init(&st, SS_KEY, header, FOXTROT_SECRETSTREAM_HEADER_LEN) ==
        FOXTROT_OK) {
        uint8_t tiny[4] = {0}, out[1], tag = 0;
        ok = ok && foxtrot_secretstream_pull(&st, tiny, sizeof tiny, NULL, 0, out, &tag) ==
                       FOXTROT_ERR_MALFORMED;
        foxtrot_secretstream_pull_wipe(&st);
    } else {
        ok = 0;
    }
    check(ok, "23. secretstream bad/short header rejected");
}

/* 24. The RFC 8439 message length limit: 2^32 - 1 blocks of 64 bytes from block 1
 * (one more would wrap the counter). Checked at the boundary through the helper every
 * seal/open runs first, so no 256 GiB buffer is needed. */
static void test_message_length_limit(void) {
    int ok = FOXTROT_MAX_MESSAGE_LEN == (uint64_t)UINT32_MAX * 64;
    ok &= foxtrot_check_message_len(0) == FOXTROT_OK;
#if SIZE_MAX > UINT32_MAX
    ok &= foxtrot_check_message_len((size_t)FOXTROT_MAX_MESSAGE_LEN) == FOXTROT_OK;
    ok &= foxtrot_check_message_len((size_t)FOXTROT_MAX_MESSAGE_LEN + 1) ==
          FOXTROT_ERR_MESSAGE_TOO_LONG;
    /* The one-shot AEAD refuses before touching the buffer, so a NULL one is safe. */
    uint8_t key[32] = {0}, nonce[12] = {0}, tag[16] = {0};
    ok &= foxtrot_seal_in_place(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, NULL, 0, NULL,
                                (size_t)FOXTROT_MAX_MESSAGE_LEN + 1, tag) ==
          FOXTROT_ERR_MESSAGE_TOO_LONG;
    ok &= foxtrot_open(FOXTROT_CHACHA20_POLY1305, key, nonce, 12, NULL, 0, NULL,
                       (size_t)FOXTROT_MAX_MESSAGE_LEN + 1, tag, NULL) ==
          FOXTROT_ERR_MESSAGE_TOO_LONG;
#endif
    check(ok, "24. message length limit is (2^32 - 1) * 64, enforced at the boundary");
}

int main(void) {
    test_chacha20_block();
    test_chacha20_encrypt();
    test_hchacha20();
    test_reduced_rounds();
    test_poly1305_tag();
    test_poly1305_incremental();
    test_aead_rfc();
    test_aead_xchacha();
    test_aead_reduced();
    test_every_variant();
    test_wrong_nonce();
    test_empty();
    test_inplace_vs_alloc();
    test_cross_port_fixtures();
    test_fxs1_fixtures();
    test_fxs1_round_trips();
    test_fxs1_exact_multiple();
    test_fxs1_update_independence();
    test_fxs1_truncation_tamper();
    test_fxs1_header();
    test_secretstream_fixtures();
    test_secretstream_tamper();
    test_secretstream_wrong_chunk();
    test_secretstream_bad_header();
    test_message_length_limit();

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
