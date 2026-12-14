/* Command signet: a Poly1305 one-time MAC (RFC 8439) CLI over a file or stdin. It
 * uses only the standard library plus the foxtrot poly1305 module.
 *
 * Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message. Reusing a
 * key for a second message leaks the key and is a complete break. This tool exposes
 * the raw primitive; for general use prefer the foxtrot AEAD, which derives a fresh
 * one-time key per message. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "foxtrot/poly1305.h"

#include "secmem.h"

#define VERSION "0.1.0"

static const char *USAGE =
    "signet - Poly1305 one-time MAC (RFC 8439)\n"
    "\n"
    "An educational implementation that has not been audited: do not use it to\n"
    "protect real data.\n"
    "\n"
    "USAGE:\n"
    "    signet --key <hex> [--in <path>] [--verify <hex>]\n"
    "\n"
    "Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key.\n"
    "\n"
    "WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one\n"
    "message; reusing a key for a second message leaks the key and is a complete\n"
    "break. If that is not exactly what you want, use the foxtrot AEAD instead, which\n"
    "derives a fresh one-time key per message for you.\n"
    "\n"
    "OPTIONS:\n"
    "    --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) [required]\n"
    "    --in <path>      message file                                    [default: stdin]\n"
    "    --verify <hex>   expected tag (32 hex chars); compares in constant time and\n"
    "                     exits 0 on match, 1 on mismatch (prints nothing on stdout)\n"
    "    -h, --help       print this help and exit\n"
    "    --version        print the version and exit\n"
    "\n"
    "With no --verify, prints the tag as lowercase hex.";

static int err(const char *msg) {
    fprintf(stderr, "signet: %s\n", msg);
    return 1;
}

static int hv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int unhex(const char *s, uint8_t **out, size_t *out_len) {
    size_t cap = strlen(s) / 2 + 1;
    uint8_t *buf = malloc(cap ? cap : 1);
    if (!buf) {
        fprintf(stderr, "signet: out of memory\n");
        exit(1);
    }
    size_t n = 0;
    int hi = -1;
    for (const char *p = s; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') continue;
        int d = hv((unsigned char)*p);
        if (d < 0) {
            free(buf);
            return -1;
        }
        if (hi < 0) {
            hi = d;
        } else {
            buf[n++] = (uint8_t)((hi << 4) | d);
            hi = -1;
        }
    }
    if (hi >= 0) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = n;
    return 0;
}

static int read_all(const char *path, uint8_t **out, size_t *out_len) {
    FILE *f = path ? fopen(path, "rb") : stdin;
    if (!f) return -1;
    size_t cap = 65536, len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        if (path) fclose(f);
        return -2;
    }
    for (;;) {
        if (len == cap) {
            cap *= 2;
            uint8_t *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                if (path) fclose(f);
                return -2;
            }
            buf = nb;
        }
        size_t got = fread(buf + len, 1, cap - len, f);
        len += got;
        if (got == 0) break;
    }
    int ferr = ferror(f);
    if (path) fclose(f);
    if (ferr) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

/* Constant-time 16-byte comparison: returns 1 if equal, 0 otherwise. */
static int ct_eq16(const uint8_t *a, const uint8_t *b) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= a[i] ^ b[i];
    return (1 & ((diff - 1) >> 8));
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("%s\n", USAGE);
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0) {
            printf("signet %s\n", VERSION);
            return 0;
        }
    }

    const char *key_hex = NULL, *in_path = NULL, *verify_hex = NULL;
    for (int i = 1; i < argc; i++) {
        const char *flag = argv[i];
        const char **dst = NULL;
        if (strcmp(flag, "--key") == 0) dst = &key_hex;
        else if (strcmp(flag, "--in") == 0) dst = &in_path;
        else if (strcmp(flag, "--verify") == 0) dst = &verify_hex;
        else return err("unknown option");
        if (i + 1 >= argc) return err("option needs a value");
        *dst = argv[++i];
    }

    if (!key_hex) return err("--key is required");

    uint8_t *key = NULL, *expected = NULL, *message = NULL;
    size_t key_len = 0, expected_len = 0, message_len = 0;
    int rc = 1;

    if (unhex(key_hex, &key, &key_len) != 0) {
        err("key: invalid hex");
        goto done;
    }
    if (key_len != 32) {
        err("key must be 32 bytes");
        goto done;
    }
    /* Best-effort: lock the key bytes out of swap for the duration. If mlock fails
     * (permissions, RLIMIT_MEMLOCK), continue silently; never fail on this. */
    (void)mlock(key, key_len);
    if (verify_hex) {
        if (unhex(verify_hex, &expected, &expected_len) != 0) {
            err("verify: invalid hex");
            goto done;
        }
        if (expected_len != FOXTROT_POLY1305_TAG_SIZE) {
            err("expected tag must be 16 bytes");
            goto done;
        }
    }

    if (read_all(in_path, &message, &message_len) != 0) {
        err("reading input failed");
        goto done;
    }

    uint8_t tag[FOXTROT_POLY1305_TAG_SIZE];
    foxtrot_poly1305_mac(key, message, message_len, tag);

    if (verify_hex) {
        rc = ct_eq16(tag, expected) ? 0 : 1;
        goto done;
    }

    for (int i = 0; i < FOXTROT_POLY1305_TAG_SIZE; i++) printf("%02x", tag[i]);
    printf("\n");
    rc = 0;

done:
    if (key) {
        /* Wipe the decoded one-time key (compiler-resistant) and release the swap
         * lock before freeing. munlock pairs with the best-effort mlock above. */
        foxtrot_wipe(key, key_len);
        munlock(key, key_len);
    }
    free(key);
    free(expected);
    free(message);
    return rc;
}
