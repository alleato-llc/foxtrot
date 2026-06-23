/* Generate libsodium crypto_secretstream_xchacha20poly1305 reference fixtures for
 * foxtrot's secretstream decrypt tests. This is a DEV-ONLY tool, linked against the
 * real libsodium so the fixtures are ground truth; it is never built into any port.
 *
 * Build (macOS / Homebrew):
 *   cc gen_fixtures.c -I"$(brew --prefix libsodium)/include" \
 *      -L"$(brew --prefix libsodium)/lib" -lsodium -o gen_fixtures
 * Run from this directory: ./gen_fixtures
 *
 * Each fixture writes <name>.pt (the plaintext) and <name>.ss (the secretstream
 * bytes: a 24-byte header then fixed-size messages, each ciphertext||tag). The key
 * and chunk sizes are fixed and documented in README.md; the decrypt side must use
 * the matching --chunk-size.
 */
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Fixed test key: 00 01 02 ... 1f. Not secret; a known-answer input. */
static unsigned char KEY[crypto_secretstream_xchacha20poly1305_KEYBYTES];

static void write_file(const char *name, const unsigned char *buf, size_t n) {
    FILE *f = fopen(name, "wb");
    if (!f) { perror(name); exit(1); }
    fwrite(buf, 1, n, f);
    fclose(f);
}

/* Generate one fixture: a deterministic plaintext of ptlen bytes, split into
 * chunk-size messages; the message at rekey_at (if >= 0) carries TAG_REKEY, the
 * last carries TAG_FINAL, the rest TAG_MESSAGE. */
static void gen(const char *base, size_t ptlen, size_t chunk, int rekey_at) {
    unsigned char *pt = malloc(ptlen ? ptlen : 1);
    for (size_t i = 0; i < ptlen; i++) pt[i] = (unsigned char)((i * 7 + 13) & 0xff);

    crypto_secretstream_xchacha20poly1305_state st;
    unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    crypto_secretstream_xchacha20poly1305_init_push(&st, header, KEY);

    size_t msgs = ptlen / (chunk ? chunk : 1) + 1;
    size_t cap = sizeof header + msgs * (chunk + crypto_secretstream_xchacha20poly1305_ABYTES) + 64;
    unsigned char *out = malloc(cap);
    size_t off = 0;
    memcpy(out + off, header, sizeof header);
    off += sizeof header;

    size_t pos = 0;
    int msg = 0;
    for (;;) {
        size_t left = ptlen - pos;
        size_t this_len = left < chunk ? left : chunk;
        int last = (pos + this_len >= ptlen);
        unsigned char tag = last
            ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
            : (msg == rekey_at ? crypto_secretstream_xchacha20poly1305_TAG_REKEY
                               : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE);
        unsigned long long clen = 0;
        crypto_secretstream_xchacha20poly1305_push(
            &st, out + off, &clen, pt + pos, this_len, NULL, 0, tag);
        off += (size_t)clen;
        pos += this_len;
        msg++;
        if (last) break;
    }

    char nm[256];
    snprintf(nm, sizeof nm, "%s.pt", base);
    write_file(nm, pt, ptlen);
    snprintf(nm, sizeof nm, "%s.ss", base);
    write_file(nm, out, off);
    printf("%-7s ptlen=%-4zu chunk=%-5zu messages=%-2d ss=%zu rekey_at=%d\n",
           base, ptlen, chunk, msg, off, rekey_at);

    free(pt);
    free(out);
}

int main(void) {
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 1; }
    for (int i = 0; i < (int)sizeof KEY; i++) KEY[i] = (unsigned char)i;

    gen("single", 37, 4096, -1);  /* one FINAL message */
    gen("multi", 200, 64, -1);    /* 4 messages: MESSAGE x3, FINAL */
    gen("rekey", 200, 64, 1);     /* MESSAGE, REKEY, MESSAGE, FINAL */
    gen("empty", 0, 4096, -1);    /* one empty FINAL message */

    printf("key=");
    for (int i = 0; i < (int)sizeof KEY; i++) printf("%02x", KEY[i]);
    printf("\n");
    return 0;
}
