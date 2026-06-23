/* Decrypt ("pull") side of libsodium's crypto_secretstream_xchacha20poly1305.
 *
 * This is interop, not a foxtrot format: it lets foxtrot decrypt read files produced
 * by libsodium's secretstream. It adds NO new cryptography. It reuses foxtrot's
 * existing primitives (foxtrot_hchacha20, the ChaCha20 keystream via
 * foxtrot_chacha_block / foxtrot_chacha_apply at 20 rounds, and the incremental
 * foxtrot_poly1305); only the libsodium-specific per-message framing and the rolling
 * nonce/rekey state machine live here.
 *
 * secretstream is a streaming API, not a fixed file container: it defines a 24-byte
 * header and a sequence of messages, but not how a file lays them out. The common
 * convention (and what the CLI assumes) is fixed-size messages, so the caller drives
 * foxtrot_secretstream_pull one stored message at a time and is told the chunk size
 * out of band.
 *
 * Decrypt only: foxtrot does not produce secretstream files. This is the hosted
 * construction side (like stream.c), not a bare primitive. C port of the foxtrot
 * reference (Rust) secretstream module. Educational and unaudited. */
#ifndef FOXTROT_SECRETSTREAM_H
#define FOXTROT_SECRETSTREAM_H

#include <stddef.h>
#include <stdint.h>

#include "foxtrot/chacha20poly1305.h"

/* secretstream header length (a 24-byte init nonce). */
#define FOXTROT_SECRETSTREAM_HEADER_LEN 24

/* Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag. */
#define FOXTROT_SECRETSTREAM_A_LEN 17

/* Message tags. */
#define FOXTROT_SECRETSTREAM_TAG_MESSAGE 0x00 /* normal message */
#define FOXTROT_SECRETSTREAM_TAG_PUSH 0x01    /* logical boundary; no special handling */
#define FOXTROT_SECRETSTREAM_TAG_REKEY 0x02   /* the key is ratcheted after this message */
#define FOXTROT_SECRETSTREAM_TAG_FINAL 0x03   /* the last message of the stream */

/* The pull (decrypt) half of a secretstream. Holds the rolling subkey and nonce.
 * Stack-allocatable. The subkey is secret; wipe the state when done. The type is
 * named foxtrot_secretstream_state because C cannot share an identifier with the
 * foxtrot_secretstream_pull function. */
typedef struct {
    uint8_t subkey[32];
    /* 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce. */
    uint8_t nonce[12];
} foxtrot_secretstream_state;

/* Initialize from the 32-byte key and the 24-byte stream header. The subkey is
 * HChaCha20(key, header[0..16]), the counter starts at 1, and the inonce is
 * header[16..24]. Returns FOXTROT_ERR_MALFORMED if header_len is wrong. */
foxtrot_result foxtrot_secretstream_pull_init(foxtrot_secretstream_state *state,
                                              const uint8_t key[32],
                                              const uint8_t *header, size_t header_len);

/* Verify and decrypt one stored message (encTag || ciphertext || mac) with the given
 * associated data. message_len must be at least FOXTROT_SECRETSTREAM_A_LEN; the
 * plaintext length is message_len - A_LEN. On success, out_plaintext (which must hold
 * at least message_len - A_LEN bytes) receives the plaintext, out_tag receives the
 * message tag, and the rolling state is advanced (rekeying after a REKEY message, a
 * FINAL message, or a counter wrap, exactly as libsodium does). The tag is verified
 * before any plaintext is produced; on a mismatch this returns FOXTROT_ERR_AUTH and
 * writes no plaintext. Returns FOXTROT_ERR_MALFORMED if message_len < A_LEN. */
foxtrot_result foxtrot_secretstream_pull(foxtrot_secretstream_state *state,
                                         const uint8_t *message, size_t message_len,
                                         const uint8_t *ad, size_t ad_len,
                                         uint8_t *out_plaintext, uint8_t *out_tag);

/* Wipe the secret state (the subkey). Best-effort, compiler-resistant. */
void foxtrot_secretstream_pull_wipe(foxtrot_secretstream_state *state);

#endif /* FOXTROT_SECRETSTREAM_H */
