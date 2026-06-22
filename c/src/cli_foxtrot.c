/* Command foxtrot: a ChaCha-Poly1305 authenticated-encryption CLI over files or
 * stdio. It supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via
 * --variant, using only the standard library plus the foxtrot AEAD.
 *
 * The on-disk layout is the standard combined-AEAD framing: encrypt writes the
 * ciphertext followed by the 16-byte tag, and decrypt expects the same. The Rust, Go,
 * and TypeScript foxtrot CLIs use the identical layout and variants, so their outputs
 * decrypt across all ports. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "foxtrot/chacha20poly1305.h"

#include "secmem.h"

#define VERSION "0.1.0"

static const char *USAGE =
    "foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)\n"
    "\n"
    "USAGE:\n"
    "    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]\n"
    "\n"
    "ARGS:\n"
    "    encrypt    input is plaintext; output is ciphertext followed by the 16-byte tag\n"
    "    decrypt    input is ciphertext followed by the 16-byte tag; output is plaintext\n"
    "\n"
    "OPTIONS:\n"
    "    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]\n"
    "    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or\n"
    "                      24 bytes (48 hex chars) for xchacha20           [required]\n"
    "    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]\n"
    "    --aad <hex>       associated data, hex-encoded                    [default: empty]\n"
    "    --in <path>       input file                                      [default: stdin]\n"
    "    --out <path>      output file                                     [default: stdout]\n"
    "    -h, --help        print this help and exit\n"
    "    --version         print the version and exit\n"
    "\n"
    "VARIANTS:\n"
    "    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)\n"
    "    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified\n"
    "    chacha12    reduced-round speed variant; nonstandard, no official vectors\n"
    "    chacha8     reduced-round speed variant; nonstandard, no official vectors\n"
    "\n"
    "A key and nonce must never be reused together for two different messages.";

static int err(const char *msg) {
    fprintf(stderr, "foxtrot: %s\n", msg);
    return 1;
}

static int hv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex (whitespace allowed) into a freshly malloc'd buffer. Returns 0 on
 * success and sets the output args; returns -1 on malformed hex. */
static int unhex(const char *s, uint8_t **out, size_t *out_len) {
    size_t cap = strlen(s) / 2 + 1;
    uint8_t *buf = malloc(cap ? cap : 1);
    if (!buf) {
        fprintf(stderr, "foxtrot: out of memory\n");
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

/* Read all of a file (or stdin if path is NULL) into a malloc'd buffer. Returns 0 on
 * success. */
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

static int write_all(const char *path, const uint8_t *data, size_t len) {
    FILE *f = path ? fopen(path, "wb") : stdout;
    if (!f) return -1;
    size_t wrote = len ? fwrite(data, 1, len, f) : 0;
    int ok = wrote == len && !ferror(f);
    if (path) fclose(f);
    return ok ? 0 : -1;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("%s\n", USAGE);
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0) {
            printf("foxtrot %s\n", VERSION);
            return 0;
        }
    }

    if (argc < 2) return err("missing command (encrypt|decrypt)");
    int encrypting;
    if (strcmp(argv[1], "encrypt") == 0) {
        encrypting = 1;
    } else if (strcmp(argv[1], "decrypt") == 0) {
        encrypting = 0;
    } else {
        return err("unknown command (expected encrypt|decrypt)");
    }

    const char *key_hex = NULL, *nonce_hex = NULL, *aad_hex = NULL;
    const char *variant_name = NULL, *in_path = NULL, *out_path = NULL;
    for (int i = 2; i < argc; i++) {
        const char *flag = argv[i];
        const char **dst = NULL;
        if (strcmp(flag, "--key") == 0) dst = &key_hex;
        else if (strcmp(flag, "--nonce") == 0) dst = &nonce_hex;
        else if (strcmp(flag, "--aad") == 0) dst = &aad_hex;
        else if (strcmp(flag, "--variant") == 0) dst = &variant_name;
        else if (strcmp(flag, "--in") == 0) dst = &in_path;
        else if (strcmp(flag, "--out") == 0) dst = &out_path;
        else return err("unknown option");
        if (i + 1 >= argc) return err("option needs a value");
        *dst = argv[++i];
    }

    foxtrot_variant variant;
    if (variant_name == NULL || strcmp(variant_name, "chacha20") == 0) {
        variant = FOXTROT_CHACHA20_POLY1305;
    } else if (strcmp(variant_name, "chacha8") == 0) {
        variant = FOXTROT_CHACHA8_POLY1305;
    } else if (strcmp(variant_name, "chacha12") == 0) {
        variant = FOXTROT_CHACHA12_POLY1305;
    } else if (strcmp(variant_name, "xchacha20") == 0) {
        variant = FOXTROT_XCHACHA20_POLY1305;
    } else {
        return err("unknown variant (chacha8|chacha12|chacha20|xchacha20)");
    }

    if (!key_hex) return err("--key is required");
    if (!nonce_hex) return err("--nonce is required");

    uint8_t *key = NULL, *nonce = NULL, *aad = NULL, *input = NULL;
    size_t key_len = 0, nonce_len = 0, aad_len = 0, input_len = 0;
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
    if (unhex(nonce_hex, &nonce, &nonce_len) != 0) {
        err("nonce: invalid hex");
        goto done;
    }
    if (aad_hex) {
        if (unhex(aad_hex, &aad, &aad_len) != 0) {
            err("aad: invalid hex");
            goto done;
        }
    }

    if (read_all(in_path, &input, &input_len) != 0) {
        err("reading input failed");
        goto done;
    }

    if (encrypting) {
        uint8_t *out = malloc(input_len + FOXTROT_TAG_SIZE);
        if (!out) {
            err("out of memory");
            goto done;
        }
        uint8_t tag[FOXTROT_TAG_SIZE];
        foxtrot_result r = foxtrot_seal(variant, key, nonce, nonce_len, aad, aad_len,
                                        input, input_len, out, tag);
        if (r == FOXTROT_ERR_NONCE_SIZE) {
            size_t want = foxtrot_nonce_size(variant);
            fprintf(stderr, "foxtrot: --nonce must be %zu bytes (%zu hex chars) for this variant\n",
                    want, want * 2);
            free(out);
            goto done;
        }
        memcpy(out + input_len, tag, FOXTROT_TAG_SIZE);
        if (write_all(out_path, out, input_len + FOXTROT_TAG_SIZE) != 0) {
            err("writing output failed");
            free(out);
            goto done;
        }
        free(out);
        rc = 0;
    } else {
        if (input_len < FOXTROT_TAG_SIZE) {
            err("input is too short to contain a tag");
            goto done;
        }
        size_t ct_len = input_len - FOXTROT_TAG_SIZE;
        const uint8_t *tag = input + ct_len;
        uint8_t *out = malloc(ct_len ? ct_len : 1);
        if (!out) {
            err("out of memory");
            goto done;
        }
        foxtrot_result r = foxtrot_open(variant, key, nonce, nonce_len, aad, aad_len,
                                        input, ct_len, tag, out);
        if (r == FOXTROT_ERR_NONCE_SIZE) {
            size_t want = foxtrot_nonce_size(variant);
            fprintf(stderr, "foxtrot: --nonce must be %zu bytes (%zu hex chars) for this variant\n",
                    want, want * 2);
            free(out);
            goto done;
        }
        if (r == FOXTROT_ERR_AUTH) {
            err("authentication failed");
            free(out);
            goto done;
        }
        if (write_all(out_path, out, ct_len) != 0) {
            err("writing output failed");
            free(out);
            goto done;
        }
        free(out);
        rc = 0;
    }

done:
    if (key) {
        /* Wipe the decoded key (compiler-resistant) and release the swap lock before
         * freeing. munlock pairs with the best-effort mlock above; both are no-ops if
         * the lock was never taken. */
        foxtrot_wipe(key, key_len);
        munlock(key, key_len);
    }
    free(key);
    free(nonce);
    free(aad);
    free(input);
    return rc;
}
