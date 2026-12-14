/* Command foxtrot: a ChaCha-Poly1305 authenticated-encryption CLI over files or
 * stdio, using the FXS1 chunked streaming format. It supports the ChaCha8/12/20-
 * Poly1305 and XChaCha20-Poly1305 variants via --variant, using only the standard
 * library plus the foxtrot AEAD and streaming layer.
 *
 * The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see
 * foxtrot/stream.h. Both directions run in constant memory and work on pipes:
 * encrypt writes the header then each chunk's ct || tag as it is sealed, and decrypt
 * verifies each chunk before releasing its plaintext. The Rust, Go, and TypeScript
 * foxtrot CLIs use the identical format and variants, so their outputs decrypt across
 * all ports.
 *
 * --format secretstream adds DECRYPT-ONLY interop with libsodium's
 * crypto_secretstream_xchacha20poly1305 (see foxtrot/secretstream.h). It needs --key
 * and the --chunk-size used to encrypt; foxtrot does not produce secretstream files. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "foxtrot/chacha20poly1305.h"
#include "foxtrot/secretstream.h"
#include "foxtrot/stream.h"

#include "secmem.h"

#define VERSION "0.1.0"

static const char *USAGE =
    "foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)\n"
    "\n"
    "An educational implementation that has not been audited: do not use it to\n"
    "protect real data.\n"
    "\n"
    "USAGE:\n"
    "    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]\n"
    "\n"
    "ARGS:\n"
    "    encrypt    input is plaintext; output is an FXS1 stream (header + authenticated chunks)\n"
    "    decrypt    input is an FXS1 stream; output is the recovered plaintext\n"
    "\n"
    "OPTIONS:\n"
    "    --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]\n"
    "    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or\n"
    "                      24 bytes (48 hex chars) for xchacha20           [required]\n"
    "    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]\n"
    "    --aad <hex>       associated data, hex-encoded                    [default: empty]\n"
    "    --format <name>   fxs1 (default) | secretstream                   [default: fxs1]\n"
    "    --chunk-size <n>  secretstream message size, bytes (decrypt only) [default: 4096]\n"
    "    --in <path>       input file                                      [default: stdin]\n"
    "    --out <path>      output file                                     [default: stdout]\n"
    "    -h, --help        print this help and exit\n"
    "    --version         print the version and exit\n"
    "\n"
    "INTEROP:\n"
    "    --format secretstream  decrypt a libsodium crypto_secretstream file (decrypt\n"
    "                           only; needs --key and the --chunk-size used to encrypt;\n"
    "                           --nonce/--variant/--aad do not apply).\n"
    "\n"
    "VARIANTS:\n"
    "    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)\n"
    "    xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified\n"
    "    chacha12    reduced-round speed variant; nonstandard, no official vectors\n"
    "    chacha8     reduced-round speed variant; nonstandard, no official vectors\n"
    "\n"
    "The output is the FXS1 chunked streaming format: a 9-byte header followed by\n"
    "64 KiB plaintext chunks, each authenticated. Large files encrypt and decrypt in\n"
    "constant memory, on pipes, with each chunk verified before its plaintext is\n"
    "released. A key and nonce must never be reused together for two different messages.";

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

/* Read exactly buf_len bytes, or fewer at EOF. Returns the number filled, or
 * (size_t)-1 on a read error. */
static size_t read_fill(FILE *f, uint8_t *buf, size_t buf_len) {
    size_t filled = 0;
    while (filled < buf_len) {
        size_t got = fread(buf + filled, 1, buf_len - filled, f);
        filled += got;
        if (got == 0) {
            if (ferror(f)) return (size_t)-1;
            break;
        }
    }
    return filled;
}

static int write_all(FILE *f, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    return fwrite(data, 1, len, f) == len ? 0 : -1;
}

/* Encrypt: write the header, read CHUNK_SIZE plaintext at a time, seal each chunk,
 * and write ct || tag as it comes. Constant memory. */
static int do_encrypt(foxtrot_variant variant, const uint8_t *key, const uint8_t *nonce,
                      size_t nonce_len, const uint8_t *aad, size_t aad_len, FILE *in,
                      FILE *out) {
    foxtrot_fxs1_encryptor enc;
    uint8_t header[FOXTROT_FXS1_HEADER_LEN];
    foxtrot_result r =
        foxtrot_fxs1_encryptor_init(&enc, variant, key, nonce, nonce_len, aad, aad_len, header);
    if (r == FOXTROT_ERR_NONCE_SIZE) {
        size_t want = foxtrot_nonce_size(variant);
        fprintf(stderr, "foxtrot: --nonce must be %zu bytes (%zu hex chars) for this variant\n",
                want, want * 2);
        return 1;
    }
    if (r != FOXTROT_OK) {
        foxtrot_fxs1_encryptor_wipe(&enc);
        return err("encryption failed");
    }

    int rc = 1;
    /* One full chunk in, plus the worst-case extra tag for a completed chunk out. */
    uint8_t *inbuf = malloc(FOXTROT_FXS1_CHUNK_SIZE);
    uint8_t *outbuf = malloc(FOXTROT_FXS1_CHUNK_SIZE + FOXTROT_TAG_SIZE);
    if (!inbuf || !outbuf) {
        err("out of memory");
        goto done;
    }

    if (write_all(out, header, FOXTROT_FXS1_HEADER_LEN) != 0) {
        err("writing output failed");
        goto done;
    }

    for (;;) {
        size_t n = read_fill(in, inbuf, FOXTROT_FXS1_CHUNK_SIZE);
        if (n == (size_t)-1) {
            err("reading input failed");
            goto done;
        }
        if (n == 0) break;
        size_t produced = 0;
        if (foxtrot_fxs1_encryptor_update(&enc, inbuf, n, outbuf, &produced) != FOXTROT_OK) {
            err("encryption failed");
            goto done;
        }
        if (write_all(out, outbuf, produced) != 0) {
            err("writing output failed");
            goto done;
        }
        if (n < FOXTROT_FXS1_CHUNK_SIZE) break;
    }

    size_t produced = 0;
    if (foxtrot_fxs1_encryptor_finalize(&enc, outbuf, &produced) != FOXTROT_OK) {
        err("encryption failed");
        goto done;
    }
    if (write_all(out, outbuf, produced) != 0) {
        err("writing output failed");
        goto done;
    }
    rc = 0;

done:
    foxtrot_fxs1_encryptor_wipe(&enc);
    free(inbuf);
    free(outbuf);
    return rc;
}

/* Decrypt: read the 9-byte header, build the decryptor, then read segments of
 * CHUNK_SIZE + TAG_LEN bytes with one-segment look-ahead to mark the last. Verify
 * each chunk before writing it. On auth failure, delete any --out file and fail.
 * Constant memory. */
static int do_decrypt(foxtrot_variant variant, const uint8_t *key, const uint8_t *nonce,
                      size_t nonce_len, const uint8_t *aad, size_t aad_len, FILE *in,
                      FILE *out) {
    uint8_t header[FOXTROT_FXS1_HEADER_LEN];
    size_t got = read_fill(in, header, FOXTROT_FXS1_HEADER_LEN);
    if (got == (size_t)-1) return err("reading input failed");
    if (got < FOXTROT_FXS1_HEADER_LEN) return err("input is too short to contain an FXS1 header");

    foxtrot_fxs1_decryptor dec;
    foxtrot_result r = foxtrot_fxs1_decryptor_init(&dec, (int)variant, key, nonce, nonce_len,
                                                   header, FOXTROT_FXS1_HEADER_LEN, aad, aad_len);
    if (r == FOXTROT_ERR_NONCE_SIZE) {
        size_t want = foxtrot_nonce_size(variant);
        fprintf(stderr, "foxtrot: --nonce must be %zu bytes (%zu hex chars) for this variant\n",
                want, want * 2);
        return 1;
    }
    if (r == FOXTROT_ERR_MALFORMED) return err("input is not a valid FXS1 stream");
    if (r != FOXTROT_OK) return err("decryption failed");

    int rc = 1;
    const size_t seg_len = FOXTROT_FXS1_SEGMENT_LEN;
    /* Two segment buffers for one-segment look-ahead, plus a plaintext buffer. */
    uint8_t *cur = malloc(seg_len);
    uint8_t *nxt = malloc(seg_len);
    uint8_t *pt = malloc(FOXTROT_FXS1_CHUNK_SIZE);
    if (!cur || !nxt || !pt) {
        err("out of memory");
        goto done;
    }

    size_t cur_len = read_fill(in, cur, seg_len);
    if (cur_len == (size_t)-1) {
        err("reading input failed");
        goto done;
    }

    for (;;) {
        /* Peek at the next segment to decide if cur is the last. */
        size_t nxt_len = read_fill(in, nxt, seg_len);
        if (nxt_len == (size_t)-1) {
            err("reading input failed");
            goto done;
        }
        int is_last = nxt_len == 0;

        size_t pt_len = 0;
        foxtrot_result dr = foxtrot_fxs1_decrypt_chunk(&dec, cur, cur_len, is_last, pt, &pt_len);
        if (dr != FOXTROT_OK) {
            /* Verify-before-emit failed: write nothing further and fail. main removes
             * any partial --out file. */
            err("authentication failed");
            goto done;
        }
        if (write_all(out, pt, pt_len) != 0) {
            err("writing output failed");
            goto done;
        }

        if (is_last) break;

        /* Advance: the look-ahead segment becomes current. Swap the buffers. */
        uint8_t *tmp = cur;
        cur = nxt;
        nxt = tmp;
        cur_len = nxt_len;
    }
    rc = 0;

done:
    foxtrot_fxs1_decryptor_wipe(&dec);
    free(cur);
    free(nxt);
    free(pt);
    return rc;
}

/* Decrypt a libsodium secretstream file (interop; see foxtrot/secretstream.h). Read
 * the 24-byte header, init the puller, then read fixed chunk + A_LEN byte messages,
 * verify-and-decrypt each, and stop at the FINAL tag. The chunk size must match the
 * encrypter; a wrong size misaligns the first message and fails authentication. On
 * auth failure the caller (main) removes any --out file. The stream is truncated if
 * it ends before a FINAL message. Decrypt only. */
static int do_decrypt_secretstream(const uint8_t *key, size_t chunk, FILE *in, FILE *out) {
    uint8_t header[FOXTROT_SECRETSTREAM_HEADER_LEN];
    size_t got = read_fill(in, header, FOXTROT_SECRETSTREAM_HEADER_LEN);
    if (got == (size_t)-1) return err("reading input failed");
    if (got < FOXTROT_SECRETSTREAM_HEADER_LEN)
        return err("input is too short to contain a secretstream header");

    foxtrot_secretstream_state state;
    foxtrot_result ir =
        foxtrot_secretstream_pull_init(&state, key, header, FOXTROT_SECRETSTREAM_HEADER_LEN);
    if (ir != FOXTROT_OK) return err("input is not a valid secretstream");

    int rc = 1;
    const size_t seg_len = chunk + FOXTROT_SECRETSTREAM_A_LEN;
    uint8_t *msg = malloc(seg_len);
    uint8_t *pt = malloc(chunk ? chunk : 1);
    if (!msg || !pt) {
        err("out of memory");
        goto done;
    }

    for (;;) {
        size_t n = read_fill(in, msg, seg_len);
        if (n == (size_t)-1) {
            err("reading input failed");
            goto done;
        }
        if (n == 0) {
            /* Ran out of input before a FINAL message: truncated stream. */
            err("secretstream is truncated (no final message)");
            goto done;
        }
        uint8_t tag = 0;
        foxtrot_result r =
            foxtrot_secretstream_pull(&state, msg, n, NULL, 0, pt, &tag);
        if (r != FOXTROT_OK) {
            /* Auth failure (or a too-short message): write nothing further and fail.
             * main removes any partial --out file. A wrong --chunk-size lands here. */
            err("authentication failed");
            goto done;
        }
        size_t pt_len = n - FOXTROT_SECRETSTREAM_A_LEN;
        if (write_all(out, pt, pt_len) != 0) {
            err("writing output failed");
            goto done;
        }
        if (tag == FOXTROT_SECRETSTREAM_TAG_FINAL) break;
    }
    rc = 0;

done:
    foxtrot_secretstream_pull_wipe(&state);
    free(msg);
    free(pt);
    return rc;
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
    const char *format_name = NULL, *chunk_str = NULL;
    for (int i = 2; i < argc; i++) {
        const char *flag = argv[i];
        const char **dst = NULL;
        if (strcmp(flag, "--key") == 0) dst = &key_hex;
        else if (strcmp(flag, "--nonce") == 0) dst = &nonce_hex;
        else if (strcmp(flag, "--aad") == 0) dst = &aad_hex;
        else if (strcmp(flag, "--variant") == 0) dst = &variant_name;
        else if (strcmp(flag, "--format") == 0) dst = &format_name;
        else if (strcmp(flag, "--chunk-size") == 0) dst = &chunk_str;
        else if (strcmp(flag, "--in") == 0) dst = &in_path;
        else if (strcmp(flag, "--out") == 0) dst = &out_path;
        else return err("unknown option");
        if (i + 1 >= argc) return err("option needs a value");
        *dst = argv[++i];
    }

    /* Resolve the output format. The libsodium secretstream interop path is decrypt
     * only and uses only --key (and --chunk-size); --nonce/--variant/--aad do not
     * apply. The default fxs1 path is unchanged. */
    int secretstream;
    if (format_name == NULL || strcmp(format_name, "fxs1") == 0) {
        secretstream = 0;
    } else if (strcmp(format_name, "secretstream") == 0) {
        secretstream = 1;
    } else {
        return err("unknown --format (fxs1|secretstream)");
    }

    if (secretstream) {
        if (encrypting)
            return err(
                "--format secretstream is decrypt-only (foxtrot does not produce "
                "secretstream files)");
        if (!key_hex) return err("--key is required");
        size_t chunk = 4096;
        if (chunk_str) {
            char *end = NULL;
            long v = strtol(chunk_str, &end, 10);
            if (end == chunk_str || *end != '\0' || v <= 0)
                return err("--chunk-size must be a positive integer");
            chunk = (size_t)v;
        }

        uint8_t *key = NULL;
        size_t key_len = 0;
        FILE *in = NULL, *out = NULL;
        int rc = 1;
        if (unhex(key_hex, &key, &key_len) != 0) {
            err("key: invalid hex");
            goto ss_done;
        }
        if (key_len != 32) {
            err("key must be 32 bytes");
            goto ss_done;
        }
        (void)mlock(key, key_len);
        in = in_path ? fopen(in_path, "rb") : stdin;
        if (!in) {
            err("reading input failed");
            goto ss_done;
        }
        out = out_path ? fopen(out_path, "wb") : stdout;
        if (!out) {
            err("writing output failed");
            goto ss_done;
        }
        rc = do_decrypt_secretstream(key, chunk, in, out);

        if (out == stdout) {
            if (fflush(stdout) != 0 && rc == 0) {
                err("writing output failed");
                rc = 1;
            }
        } else if (out) {
            if (fclose(out) != 0 && rc == 0) {
                err("writing output failed");
                rc = 1;
            }
            out = NULL;
        }
        if (rc != 0 && out_path) remove(out_path);

    ss_done:
        if (in && in != stdin) fclose(in);
        if (out && out != stdout) fclose(out);
        if (key) {
            foxtrot_wipe(key, key_len);
            munlock(key, key_len);
        }
        free(key);
        return rc;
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

    uint8_t *key = NULL, *nonce = NULL, *aad = NULL;
    size_t key_len = 0, nonce_len = 0, aad_len = 0;
    FILE *in = NULL, *out = NULL;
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

    in = in_path ? fopen(in_path, "rb") : stdin;
    if (!in) {
        err("reading input failed");
        goto done;
    }
    out = out_path ? fopen(out_path, "wb") : stdout;
    if (!out) {
        err("writing output failed");
        goto done;
    }

    if (encrypting) {
        rc = do_encrypt(variant, key, nonce, nonce_len, aad, aad_len, in, out);
    } else {
        rc = do_decrypt(variant, key, nonce, nonce_len, aad, aad_len, in, out);
    }

    /* Flush/close the output, then on any failure remove a partial --out file. */
    if (out == stdout) {
        if (fflush(stdout) != 0 && rc == 0) {
            err("writing output failed");
            rc = 1;
        }
    } else if (out) {
        if (fclose(out) != 0 && rc == 0) {
            err("writing output failed");
            rc = 1;
        }
        out = NULL; /* closed; do not close again below */
    }
    if (rc != 0 && out_path) remove(out_path);

done:
    if (in && in != stdin) fclose(in);
    if (out && out != stdout) fclose(out);
    if (key) {
        /* Wipe the decoded key (compiler-resistant) and release the swap lock before
         * freeing. munlock pairs with the best-effort mlock above. */
        foxtrot_wipe(key, key_len);
        munlock(key, key_len);
    }
    free(key);
    free(nonce);
    free(aad);
    return rc;
}
