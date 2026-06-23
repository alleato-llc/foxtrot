package com.alleato.foxtrot;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Decrypt ("pull") side of libsodium's {@code crypto_secretstream_xchacha20poly1305}.
 *
 * <p>This is interop, not a foxtrot format: it lets {@code foxtrot decrypt} read
 * files produced by libsodium's secretstream. It adds NO new cryptography. It reuses
 * foxtrot's existing primitives ({@link ChaCha#hChaCha20}, the ChaCha20 keystream via
 * {@link ChaCha#block}/{@link ChaCha#apply}, both 20 rounds, and the incremental
 * {@link Poly1305}); only the libsodium-specific per-message framing and the rolling
 * nonce/rekey state machine live here.
 *
 * <p>secretstream is a streaming API, not a fixed file container: it defines a
 * 24-byte header and a sequence of messages, but not how a file lays them out. The
 * common convention (and what the CLI assumes) is fixed-size messages, so the caller
 * drives {@link Pull#pull} one stored message at a time and is told the chunk size
 * out of band.
 *
 * <p>Decrypt only: foxtrot does not produce secretstream files. This is the Java port
 * of the foxtrot reference (Rust) secretstream module.
 */
public final class SecretStream {

    /** secretstream header length (a 24-byte init nonce). */
    public static final int HEADER_LEN = 24;
    /** Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag. */
    public static final int A_LEN = 17;

    /** Normal message tag. */
    public static final byte TAG_MESSAGE = 0x00;
    /** "Push" tag: marks a logical boundary; no special handling on decrypt. */
    public static final byte TAG_PUSH = 0x01;
    /** Rekey tag: the key is ratcheted after this message. */
    public static final byte TAG_REKEY = 0x02;
    /** Final tag: the last message of the stream. */
    public static final byte TAG_FINAL = 0x03;

    private SecretStream() {
    }

    /** The recovered plaintext of one message plus its 1-byte secretstream tag. */
    public record Message(byte[] plaintext, byte tag) {
    }

    /**
     * The pull (decrypt) half of a secretstream. Holds the rolling subkey and nonce;
     * call {@link #wipe} when done to best-effort clear the subkey.
     */
    public static final class Pull {

        private final byte[] subkey = new byte[32];
        /** 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce. */
        private final byte[] nonce = new byte[12];

        /**
         * Initialize from the 32-byte key and the 24-byte stream header. The subkey is
         * {@code HChaCha20(key, header[0..16])}, the counter starts at 1, and the
         * inonce is {@code header[16..24]}. Throws if a length is wrong.
         */
        public Pull(byte[] key, byte[] header) throws MalformedStreamException {
            if (key.length != 32) {
                throw new IllegalArgumentException("key must be 32 bytes, got " + key.length);
            }
            if (header.length != HEADER_LEN) {
                throw new MalformedStreamException(
                    "secretstream header must be " + HEADER_LEN + " bytes, got " + header.length);
            }
            byte[] n16 = Arrays.copyOfRange(header, 0, 16);
            byte[] sub = ChaCha.hChaCha20(key, n16);
            System.arraycopy(sub, 0, subkey, 0, 32);
            Arrays.fill(sub, (byte) 0);
            nonce[0] = 1; // counter = 1, little-endian
            System.arraycopy(header, 16, nonce, 4, 8);
        }

        /**
         * Verify and decrypt one stored message ({@code encTag || ciphertext || mac})
         * with the given associated data, returning the plaintext and the 1-byte tag.
         * The MAC is verified before any plaintext is produced. Advances the rolling
         * state, rekeying after a {@link #TAG_REKEY} message (or {@link #TAG_FINAL},
         * which carries the rekey bit) or a counter wrap, exactly as libsodium does.
         *
         * @throws MalformedStreamException if the message is shorter than {@link #A_LEN}
         * @throws AuthenticationException  if the MAC does not match
         */
        public Message pull(byte[] message, byte[] ad)
                throws MalformedStreamException, AuthenticationException {
            if (message.length < A_LEN) {
                throw new MalformedStreamException(
                    "secretstream message is shorter than the " + A_LEN + "-byte overhead");
            }
            int mlen = message.length - A_LEN;
            byte encTag = message[0];
            byte[] ciphertext = Arrays.copyOfRange(message, 1, 1 + mlen);
            byte[] mac = Arrays.copyOfRange(message, 1 + mlen, message.length);

            // One-time Poly1305 key: first 32 bytes of keystream block 0.
            byte[] block0 = ChaCha.block(subkey, 0, nonce, ChaCha.ROUNDS_20);
            byte[] otk = Arrays.copyOfRange(block0, 0, 32);
            Poly1305 poly = new Poly1305(otk);
            Arrays.fill(otk, (byte) 0);

            byte[] zeros = new byte[16];
            // aad || pad16: the AD is padded UP to a 16-byte boundary (standard).
            poly.update(ad);
            poly.update(zeros, 0, (16 - ad.length % 16) % 16);

            // The 64-byte tag block: decrypt the tag byte (keystream block at counter
            // 1), then authenticate the block with the ciphertext tag byte restored,
            // matching the push side.
            byte[] block = new byte[64];
            block[0] = encTag;
            ChaCha.apply(subkey, 1, nonce, ChaCha.ROUNDS_20, block);
            byte tag = block[0];
            block[0] = encTag;
            poly.update(block);

            // ciphertext, then libsodium's secretstream padding. Note the asymmetry,
            // verified against libsodium: the AD above is padded UP to a 16-byte
            // boundary, but here the ciphertext pad is `mlen mod 16` (the remainder),
            // NOT `(16 - mlen mod 16)`. The length field is 64 + mlen (the tag block
            // plus the message).
            poly.update(ciphertext);
            poly.update(zeros, 0, mlen % 16);

            // len(aad) || len(64 + mlen), each 8-byte little-endian.
            poly.update(le64(ad.length));
            poly.update(le64(64L + mlen));

            byte[] expected = poly.finalizeTag();
            if (!MessageDigest.isEqual(expected, mac)) {
                throw new AuthenticationException("secretstream message authentication failed");
            }

            // Verified: decrypt the body (keystream from counter 2).
            byte[] plaintext = ciphertext; // ciphertext is a private copy; reuse it
            ChaCha.apply(subkey, 2, nonce, ChaCha.ROUNDS_20, plaintext);

            // Roll the state: inonce ^= expected[0..8]; counter += 1 (little-endian).
            for (int i = 0; i < 8; i++) {
                nonce[4 + i] ^= expected[i];
            }
            int counter = (nonce[0] & 0xff)
                | (nonce[1] & 0xff) << 8
                | (nonce[2] & 0xff) << 16
                | (nonce[3] & 0xff) << 24;
            counter += 1;
            nonce[0] = (byte) counter;
            nonce[1] = (byte) (counter >>> 8);
            nonce[2] = (byte) (counter >>> 16);
            nonce[3] = (byte) (counter >>> 24);

            // Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or
            // if the counter wrapped to zero.
            if ((tag & TAG_REKEY) != 0 || counter == 0) {
                rekey();
            }

            return new Message(plaintext, tag);
        }

        /**
         * Ratchet the key: derive a new subkey and inonce from a keystream block over
         * {@code subkey || inonce}, then reset the counter to 1.
         */
        private void rekey() {
            byte[] buf = new byte[40];
            System.arraycopy(subkey, 0, buf, 0, 32);
            System.arraycopy(nonce, 4, buf, 32, 8);
            ChaCha.apply(subkey, 0, nonce, ChaCha.ROUNDS_20, buf);
            System.arraycopy(buf, 0, subkey, 0, 32);
            System.arraycopy(buf, 32, nonce, 4, 8);
            nonce[0] = 1;
            nonce[1] = 0;
            nonce[2] = 0;
            nonce[3] = 0;
            Arrays.fill(buf, (byte) 0);
        }

        /** Best-effort wipe of the rolling subkey. */
        public void wipe() {
            Arrays.fill(subkey, (byte) 0);
        }

        private static byte[] le64(long v) {
            byte[] out = new byte[8];
            for (int i = 0; i < 8; i++) {
                out[i] = (byte) (v >>> (8 * i));
            }
            return out;
        }
    }
}
