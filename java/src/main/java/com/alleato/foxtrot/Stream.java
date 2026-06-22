package com.alleato.foxtrot;

import com.alleato.foxtrot.ChaChaPoly1305.Variant;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * FXS1 chunked streaming AEAD.
 *
 * <p>FXS1 is the STREAM construction (as used by age and libsodium's
 * secretstream), built on foxtrot's existing one-shot {@link ChaChaPoly1305}
 * primitive. It lets arbitrarily large inputs be encrypted and decrypted in
 * constant memory, on pipes, with each chunk authenticated before its plaintext is
 * released.
 *
 * <p>A file is {@code header || segment_0 || ... || segment_last}. The 9-byte
 * header is {@code "FXS1" || variant (1 byte) || chunkSize (u32 BE)}. From the key
 * and nonce a per-file subkey is derived with {@link ChaCha#hChaCha20}, so
 * per-chunk nonces are a pure counter with no reuse risk. Each segment is one
 * ordinary {@link ChaChaPoly1305#seal} message over that subkey:
 *
 * <ul>
 *   <li>The per-chunk round count is the variant's, except XChaCha20 maps to
 *       20-round ChaCha20 (its "X" is already spent on the subkey step).
 *   <li>The 12-byte per-chunk nonce is {@code counter (11 bytes BE) || lastFlag
 *       (1 byte)}, where {@code lastFlag} is {@code 0x01} on the final segment and
 *       {@code 0x00} otherwise.
 *   <li>Segment 0 authenticates {@code header || userAad} as its AAD; later
 *       segments use empty AAD.
 *   <li>On disk a segment is {@code chunkCiphertext || 16-byte tag}.
 * </ul>
 *
 * <p>The one-shot {@code seal}/{@code open} remain the per-chunk primitive (and
 * stay pinned to the published RFC vectors); this layer only frames them.
 * Truncation, reordering, duplication, and splicing all change a nonce or drop the
 * {@code lastFlag}, so they fail a tag and are detected.
 *
 * <p>This is the Java port of the foxtrot reference (Rust) stream module.
 * Educational and unaudited.
 */
public final class Stream {

    /** The FXS1 header magic: ASCII "FXS1". */
    public static final byte[] MAGIC = {0x46, 0x58, 0x53, 0x31};

    /** The plaintext bytes per full chunk. The reference and all ports use 64 KiB. */
    public static final int CHUNK_SIZE = 65536;

    /** The FXS1 header length in bytes ({@code magic || variant || chunkSize}). */
    public static final int HEADER_LEN = 9;

    private Stream() {
    }

    /** The encode of a {@link Variant} into the header's variant byte. */
    private static byte variantByte(Variant variant) {
        return switch (variant) {
            case CHACHA8_POLY1305 -> 0;
            case CHACHA12_POLY1305 -> 1;
            case CHACHA20_POLY1305 -> 2;
            case XCHACHA20_POLY1305 -> 3;
        };
    }

    /** The decode of the header's variant byte; {@code null} for an unknown value. */
    private static Variant variantFromByte(int b) {
        return switch (b) {
            case 0 -> Variant.CHACHA8_POLY1305;
            case 1 -> Variant.CHACHA12_POLY1305;
            case 2 -> Variant.CHACHA20_POLY1305;
            case 3 -> Variant.XCHACHA20_POLY1305;
            default -> null;
        };
    }

    /** Encode the FXS1 header for {@code variant} and {@link #CHUNK_SIZE}. */
    public static byte[] encodeHeader(Variant variant) {
        byte[] h = new byte[HEADER_LEN];
        System.arraycopy(MAGIC, 0, h, 0, 4);
        h[4] = variantByte(variant);
        h[5] = (byte) (CHUNK_SIZE >>> 24);
        h[6] = (byte) (CHUNK_SIZE >>> 16);
        h[7] = (byte) (CHUNK_SIZE >>> 8);
        h[8] = (byte) CHUNK_SIZE;
        return h;
    }

    /** A parsed FXS1 header. */
    public record Header(Variant variant, int chunkSize) {
    }

    /**
     * Decode and validate a 9-byte FXS1 header: check the magic, read the variant
     * and chunk size. Throws {@link MalformedStreamException} on a bad magic,
     * unknown variant, short input, or a zero chunk size.
     */
    public static Header decodeHeader(byte[] bytes) throws MalformedStreamException {
        if (bytes.length < HEADER_LEN
                || bytes[0] != MAGIC[0] || bytes[1] != MAGIC[1]
                || bytes[2] != MAGIC[2] || bytes[3] != MAGIC[3]) {
            throw new MalformedStreamException("input is not a valid FXS1 stream");
        }
        Variant variant = variantFromByte(bytes[4] & 0xff);
        if (variant == null) {
            throw new MalformedStreamException("input is not a valid FXS1 stream");
        }
        long chunkSize = ((long) (bytes[5] & 0xff) << 24)
            | ((bytes[6] & 0xff) << 16)
            | ((bytes[7] & 0xff) << 8)
            | (bytes[8] & 0xff);
        if (chunkSize == 0) {
            throw new MalformedStreamException("input is not a valid FXS1 stream");
        }
        return new Header(variant, (int) chunkSize);
    }

    /**
     * Derive the per-file subkey: {@code subkey = hChaCha20(key, H)}, where
     * {@code H} is {@code nonce[0..16]} for XChaCha20 and
     * {@code nonce[0..12] || 0x00000000} otherwise. Throws on a wrong nonce length.
     */
    private static byte[] deriveSubkey(Variant variant, byte[] key, byte[] nonce) {
        if (nonce.length != variant.nonceSize()) {
            throw new IllegalArgumentException("incorrect nonce length for variant: expected "
                + variant.nonceSize() + " bytes, got " + nonce.length);
        }
        byte[] h = new byte[16];
        if (variant == Variant.XCHACHA20_POLY1305) {
            System.arraycopy(nonce, 0, h, 0, 16);
        } else {
            System.arraycopy(nonce, 0, h, 0, 12);
        }
        return ChaCha.hChaCha20(key, h);
    }

    /**
     * The per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its extended
     * nonce is already folded into the subkey); every other variant is unchanged.
     */
    private static Variant chunkVariant(Variant variant) {
        return variant == Variant.XCHACHA20_POLY1305 ? Variant.CHACHA20_POLY1305 : variant;
    }

    /**
     * The 12-byte per-chunk nonce: {@code counter (11 bytes BE) || lastFlag
     * (1 byte)}. The 8-byte counter is right-aligned in the 11 counter bytes.
     */
    private static byte[] chunkNonce(long counter, boolean isLast) {
        byte[] n = new byte[12];
        // 11-byte big-endian counter: the high three bytes stay zero (a long
        // cannot exceed them); the low eight hold the counter.
        for (int i = 0; i < 8; i++) {
            n[10 - i] = (byte) (counter >>> (8 * i));
        }
        n[11] = isLast ? (byte) 0x01 : (byte) 0x00;
        return n;
    }

    /**
     * FXS1 streaming encryptor. Buffers plaintext, emits each full non-last chunk
     * from {@link #update}, and seals the final chunk in {@link #finalizeStream}.
     * Holds the per-file subkey; call {@link #wipe} when done (or rely on
     * {@code finalizeStream}, which wipes it after the final segment).
     */
    public static final class StreamEncryptor {
        private final Variant variant;
        private final byte[] subkey;
        private long counter;
        private final byte[] header;
        private final byte[] userAad;
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private boolean finished;

        /**
         * Create an encryptor. Derives the subkey from {@code key} + {@code nonce};
         * throws {@link IllegalArgumentException} if the nonce length is wrong for
         * {@code variant}.
         */
        public StreamEncryptor(Variant variant, byte[] key, byte[] nonce, byte[] aad) {
            this.variant = variant;
            this.subkey = deriveSubkey(variant, key, nonce);
            this.counter = 0;
            this.header = encodeHeader(variant);
            this.userAad = aad.clone();
        }

        /** The 9-byte FXS1 header to write before any segments. */
        public byte[] header() {
            return header.clone();
        }

        /** The AAD for the chunk at the current counter: header||userAad for 0, else empty. */
        private byte[] aadForCounter() {
            if (counter == 0) {
                byte[] aad = new byte[HEADER_LEN + userAad.length];
                System.arraycopy(header, 0, aad, 0, HEADER_LEN);
                System.arraycopy(userAad, 0, aad, HEADER_LEN, userAad.length);
                return aad;
            }
            return new byte[0];
        }

        /** Seal one chunk at the current counter, returning {@code ct || tag}, and advance. */
        private byte[] sealChunk(byte[] plaintext, boolean isLast) {
            byte[] aad = aadForCounter();
            byte[] nonce = chunkNonce(counter, isLast);
            byte[] seg = ChaChaPoly1305.seal(chunkVariant(variant), subkey, nonce, aad, plaintext);
            counter++;
            return seg;
        }

        /**
         * Buffer {@code data} and emit any full non-last chunks. While MORE than one
         * full chunk is buffered, a {@link #CHUNK_SIZE}-byte chunk is sealed as
         * non-last and its {@code ct || tag} appended to the result. The trailing
         * bytes are held back so the final chunk is always sealed by
         * {@link #finalizeStream}.
         */
        public byte[] update(byte[] data) {
            if (finished) {
                throw new IllegalStateException("update called after finalize");
            }
            buf.write(data, 0, data.length);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            // Strictly greater than CHUNK_SIZE: keep at least one byte (or one full
            // chunk) back so finalize always has the last segment to seal.
            while (buf.size() > CHUNK_SIZE) {
                byte[] all = buf.toByteArray();
                byte[] full = Arrays.copyOfRange(all, 0, CHUNK_SIZE);
                byte[] rest = Arrays.copyOfRange(all, CHUNK_SIZE, all.length);
                buf.reset();
                buf.write(rest, 0, rest.length);
                byte[] seg = sealChunk(full, false);
                out.write(seg, 0, seg.length);
                Arrays.fill(full, (byte) 0);
            }
            return out.toByteArray();
        }

        /**
         * Seal the buffered remainder ({@code 0..CHUNK_SIZE} bytes) as the LAST
         * chunk and return its {@code ct || tag}. Always emits exactly one final
         * segment, even for empty input. Wipes the subkey; the encryptor must not be
         * used after this.
         */
        public byte[] finalizeStream() {
            if (finished) {
                throw new IllegalStateException("finalize called twice");
            }
            finished = true;
            byte[] remaining = buf.toByteArray();
            buf.reset();
            byte[] seg = sealChunk(remaining, true);
            Arrays.fill(remaining, (byte) 0);
            wipe();
            return seg;
        }

        /** Best-effort zeroing of the per-file subkey. */
        public void wipe() {
            Arrays.fill(subkey, (byte) 0);
        }
    }

    /**
     * FXS1 streaming decryptor. Built from the file's header; verifies and decrypts
     * one segment at a time. Holds the per-file subkey; call {@link #wipe} when
     * done.
     */
    public static final class StreamDecryptor {
        private final Variant variant;
        private final byte[] subkey;
        private long counter;
        private final byte[] header;
        private final byte[] userAad;

        /**
         * Parse and validate {@code header}, derive the subkey from {@code key} +
         * {@code nonce}, and start at counter 0. If {@code variant} is non-null it
         * must equal the header's variant. Throws {@link MalformedStreamException}
         * (bad header or variant mismatch) or {@link IllegalArgumentException} (bad
         * nonce length).
         */
        public StreamDecryptor(Variant variant, byte[] key, byte[] nonce, byte[] header, byte[] aad)
                throws MalformedStreamException {
            Header parsed = decodeHeader(header);
            if (variant != null && variant != parsed.variant()) {
                throw new MalformedStreamException("input is not a valid FXS1 stream");
            }
            this.variant = parsed.variant();
            this.subkey = deriveSubkey(parsed.variant(), key, nonce);
            this.counter = 0;
            this.header = Arrays.copyOfRange(header, 0, HEADER_LEN);
            this.userAad = aad.clone();
        }

        /** The variant read from the header. */
        public Variant variant() {
            return variant;
        }

        /**
         * Verify and decrypt one segment ({@code ct || tag} on disk). {@code isLast}
         * marks the final segment, determined by the caller via I/O look-ahead. On
         * success the counter advances and the plaintext is returned. Throws
         * {@link AuthenticationException} on a bad tag and
         * {@link MalformedStreamException} if the segment is too short to hold a tag.
         */
        public byte[] decryptChunk(byte[] segment, boolean isLast)
                throws AuthenticationException, MalformedStreamException {
            if (segment.length < ChaChaPoly1305.TAG_SIZE) {
                throw new MalformedStreamException("segment is too short to contain a tag");
            }
            byte[] aad;
            if (counter == 0) {
                aad = new byte[HEADER_LEN + userAad.length];
                System.arraycopy(header, 0, aad, 0, HEADER_LEN);
                System.arraycopy(userAad, 0, aad, HEADER_LEN, userAad.length);
            } else {
                aad = new byte[0];
            }
            byte[] nonce = chunkNonce(counter, isLast);
            byte[] pt = ChaChaPoly1305.open(chunkVariant(variant), subkey, nonce, aad, segment);
            counter++;
            return pt;
        }

        /** Best-effort zeroing of the per-file subkey. */
        public void wipe() {
            Arrays.fill(subkey, (byte) 0);
        }
    }
}
