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

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
