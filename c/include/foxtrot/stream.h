/* FXS1 chunked streaming AEAD.
 *
 * FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
 * built on foxtrot's existing one-shot ChaCha-Poly1305 primitive. It lets
 * arbitrarily large inputs be encrypted and decrypted in constant memory, on pipes,
 * with each chunk authenticated before its plaintext is released.
 *
 * A file is `header || segment_0 || segment_1 || ... || segment_last`. The 9-byte
 * header is `"FXS1" || variant (1 byte) || chunkSize (u32 BE)`. From the key and
 * nonce a per-file subkey is derived with foxtrot_hchacha20, so per-chunk nonces are
 * a pure counter with no reuse risk. Each segment is one ordinary foxtrot_seal
 * message over that subkey:
 *
 *   - The per-chunk round count is the variant's, except XChaCha20 maps to 20-round
 *     ChaCha20 (its "X" is already spent on the subkey step).
 *   - The 12-byte per-chunk nonce is `counter (11 bytes BE) || lastFlag (1 byte)`,
 *     where lastFlag is 0x01 on the final segment and 0x00 otherwise.
 *   - Segment 0 authenticates `header || userAad` as its AAD; later segments use
 *     empty AAD.
 *   - On disk a segment is `chunkCiphertext || 16-byte tag`.
 *
 * The one-shot foxtrot_seal/foxtrot_open remain the per-chunk primitive (and stay
 * pinned to the published RFC vectors); this layer only frames them. Truncation,
 * reordering, duplication, and splicing all change a nonce or drop the lastFlag, so
 * they fail a tag and are detected.
 *
 * This is the hosted streaming layer. The struct holds a fixed-size chunk buffer and
 * the per-file subkey; init/update/finalize and init/decrypt_chunk write into
 * caller-provided output buffers, so the layer itself does not allocate. Educational
 * and unaudited. */
#ifndef FOXTROT_STREAM_H
#define FOXTROT_STREAM_H

#include <stddef.h>
#include <stdint.h>

#include "foxtrot/chacha20poly1305.h"

/* The FXS1 header magic: ASCII "FXS1". */
#define FOXTROT_FXS1_MAGIC "FXS1"

/* The plaintext bytes per full chunk. The reference and all ports use 64 KiB. */
#define FOXTROT_FXS1_CHUNK_SIZE 65536u

/* The FXS1 header length in bytes (magic || variant || chunkSize). */
#define FOXTROT_FXS1_HEADER_LEN 9

/* The on-disk size of a full segment: chunkSize plaintext plus a 16-byte tag. */
#define FOXTROT_FXS1_SEGMENT_LEN (FOXTROT_FXS1_CHUNK_SIZE + FOXTROT_TAG_SIZE)

/* A parsed FXS1 header. */
typedef struct {
    foxtrot_variant variant; /* the AEAD variant the file was sealed with */
    uint32_t chunk_size;     /* plaintext bytes per full chunk, read from the file */
} foxtrot_fxs1_header;

/* Encode the FXS1 header for variant and FOXTROT_FXS1_CHUNK_SIZE into the 9-byte
 * out buffer. */
void foxtrot_fxs1_encode_header(foxtrot_variant variant, uint8_t out[9]);

/* Decode and validate a 9-byte FXS1 header: check the magic, read the variant and
 * chunk size. Returns FOXTROT_OK on success and fills hdr; returns
 * FOXTROT_ERR_MALFORMED on a bad magic, unknown variant, short input, or zero chunk
 * size. */
foxtrot_result foxtrot_fxs1_decode_header(const uint8_t *bytes, size_t len,
                                          foxtrot_fxs1_header *hdr);

/* FXS1 streaming encryptor. Buffers up to one chunk of plaintext, emits each full
 * non-last chunk from update, and seals the final chunk in finalize. Holds the
 * per-file subkey; wipe it with foxtrot_fxs1_encryptor_wipe when done. */
typedef struct {
    foxtrot_variant variant;
    uint8_t subkey[32];
    uint64_t counter;
    uint8_t header[FOXTROT_FXS1_HEADER_LEN];
    const uint8_t *user_aad;
    size_t user_aad_len;
    uint8_t buf[FOXTROT_FXS1_CHUNK_SIZE];
    size_t buf_len;
    int finished;
} foxtrot_fxs1_encryptor;

/* Initialize an encryptor and write the 9-byte header to header_out. Derives the
 * subkey from key + nonce; aad is borrowed (must outlive the encryptor) and is
 * authenticated as part of segment 0. Returns FOXTROT_OK, or FOXTROT_ERR_NONCE_SIZE
 * if the nonce length is wrong for the variant. */
foxtrot_result foxtrot_fxs1_encryptor_init(foxtrot_fxs1_encryptor *enc,
                                           foxtrot_variant variant,
                                           const uint8_t key[32],
                                           const uint8_t *nonce, size_t nonce_len,
                                           const uint8_t *aad, size_t aad_len,
                                           uint8_t header_out[9]);

/* Buffer data and emit any full non-last segments into out, advancing *out_len by
 * the number of bytes written. out must have room for the worst case: feeding n
 * bytes can emit at most n + FOXTROT_TAG_SIZE bytes (each completed chunk adds a
 * 16-byte tag). The trailing bytes are held back so the final chunk is always sealed
 * by finalize. Returns FOXTROT_OK. */
foxtrot_result foxtrot_fxs1_encryptor_update(foxtrot_fxs1_encryptor *enc,
                                             const uint8_t *data, size_t data_len,
                                             uint8_t *out, size_t *out_len);

/* Seal the buffered remainder (0..chunkSize bytes) as the LAST segment into out and
 * set *out_len to the bytes written (the remainder length plus FOXTROT_TAG_SIZE; out
 * needs room for chunkSize + FOXTROT_TAG_SIZE). Always emits exactly one final
 * segment, even for empty input. The encryptor must not be updated after this. */
foxtrot_result foxtrot_fxs1_encryptor_finalize(foxtrot_fxs1_encryptor *enc,
                                               uint8_t *out, size_t *out_len);

/* Wipe the encryptor's subkey. Call when done; safe to call more than once. */
void foxtrot_fxs1_encryptor_wipe(foxtrot_fxs1_encryptor *enc);

/* FXS1 streaming decryptor. Built from the file's header; verifies and decrypts one
 * segment at a time. Holds the per-file subkey; wipe it with
 * foxtrot_fxs1_decryptor_wipe when done. */
typedef struct {
    foxtrot_variant variant;
    uint8_t subkey[32];
    uint64_t counter;
    uint8_t header[FOXTROT_FXS1_HEADER_LEN];
    const uint8_t *user_aad;
    size_t user_aad_len;
} foxtrot_fxs1_decryptor;

/* Parse and validate header, derive the subkey from key + nonce, and start at
 * counter 0. If expect_variant is non-negative it must equal the header's variant
 * (pass -1 to accept whatever the header says). aad is borrowed (must outlive the
 * decryptor). Returns FOXTROT_OK, FOXTROT_ERR_MALFORMED (bad header or variant
 * mismatch), or FOXTROT_ERR_NONCE_SIZE. */
foxtrot_result foxtrot_fxs1_decryptor_init(foxtrot_fxs1_decryptor *dec,
                                           int expect_variant,
                                           const uint8_t key[32],
                                           const uint8_t *nonce, size_t nonce_len,
                                           const uint8_t *header, size_t header_len,
                                           const uint8_t *aad, size_t aad_len);

/* The variant read from the header. */
foxtrot_variant foxtrot_fxs1_decryptor_variant(const foxtrot_fxs1_decryptor *dec);

/* Verify and decrypt one segment (ct || tag on disk). is_last marks the final
 * segment, determined by the caller via I/O look-ahead. On success the counter
 * advances and the plaintext is written to out (out needs room for
 * segment_len - FOXTROT_TAG_SIZE bytes), with *out_len set to the plaintext length.
 * Returns FOXTROT_ERR_AUTH on a bad tag (out untouched), or FOXTROT_ERR_MALFORMED if
 * the segment is shorter than the 16-byte tag. */
foxtrot_result foxtrot_fxs1_decrypt_chunk(foxtrot_fxs1_decryptor *dec,
                                          const uint8_t *segment, size_t segment_len,
                                          int is_last, uint8_t *out, size_t *out_len);

/* Wipe the decryptor's subkey. Call when done; safe to call more than once. */
void foxtrot_fxs1_decryptor_wipe(foxtrot_fxs1_decryptor *dec);

#endif /* FOXTROT_STREAM_H */
