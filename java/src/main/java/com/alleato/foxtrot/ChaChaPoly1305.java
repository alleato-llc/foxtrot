package com.alleato.foxtrot;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * From-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
 * reduced-round and XChaCha20 variants), built from {@link ChaCha} and
 * {@link Poly1305}.
 *
 * <p>All variants share one construction: the cipher mints a fresh one-time
 * Poly1305 key per message (keystream block 0), encrypts from block 1, and
 * authenticates the associated data and ciphertext together. The {@link Variant}
 * only changes how the keystream is produced; Poly1305 and the framing are
 * identical for all four. ChaCha20Poly1305 is the standard (RFC 8439) and
 * XChaCha20Poly1305 is the IETF-draft extended-nonce construction, both verified
 * against published vectors; the ChaCha8/12 variants are nonstandard with no
 * official vectors.
 *
 * <p>This is the Java port of the foxtrot reference (Rust). Educational and
 * unaudited.
 */
public final class ChaChaPoly1305 {

    public static final int KEY_SIZE = 32;
    public static final int TAG_SIZE = 16;

    /**
     * The longest message one seal or open can take, in bytes: 2^38 - 64, the RFC
     * 8439 limit. The data is encrypted from keystream block 1 and the block
     * counter is 32 bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer
     * message would wrap the counter to 0 and reuse keystream, including the block
     * the one-time Poly1305 key comes from. Unreachable in Java, whose arrays stop
     * near 2^31 bytes, but checked for parity with the other ports.
     */
    public static final long MAX_MESSAGE_LEN = (1L << 38) - 64;

    private ChaChaPoly1305() {
    }

    /**
     * A member of the ChaCha-Poly1305 family. The declaration order is the
     * cross-port variant index (0=ChaCha8, 1=ChaCha12, 2=ChaCha20, 3=XChaCha20)
     * and must not change.
     */
    public enum Variant {
        CHACHA8_POLY1305(ChaCha.ROUNDS_8, 12),
        CHACHA12_POLY1305(ChaCha.ROUNDS_12, 12),
        CHACHA20_POLY1305(ChaCha.ROUNDS_20, 12),
        XCHACHA20_POLY1305(ChaCha.ROUNDS_20, 24);

        private final int rounds;
        private final int nonceSize;

        Variant(int rounds, int nonceSize) {
            this.rounds = rounds;
            this.nonceSize = nonceSize;
        }

        /** Nonce length the variant expects (12, or 24 for XChaCha20). */
        public int nonceSize() {
            return nonceSize;
        }

        int rounds() {
            return rounds;
        }
    }

    /**
     * Refuses a message the 32-bit block counter cannot cover. Takes a long so the
     * boundary can be tested without a 256 GiB array.
     */
    static void checkLen(long len) {
        if (len > MAX_MESSAGE_LEN) {
            throw new MessageTooLongException("message too long: " + len
                + " bytes, the limit is " + MAX_MESSAGE_LEN);
        }
    }

    /** The inner (key, 12-byte nonce, rounds) actually fed to ChaCha. */
    private record Inner(byte[] key, byte[] nonce, int rounds) {
    }

    private static Inner resolve(Variant variant, byte[] key, byte[] nonce) {
        if (key.length != KEY_SIZE) {
            throw new IllegalArgumentException("key must be " + KEY_SIZE + " bytes, got " + key.length);
        }
        if (nonce.length != variant.nonceSize()) {
            throw new IllegalArgumentException("incorrect nonce length for variant: expected "
                + variant.nonceSize() + " bytes, got " + nonce.length);
        }
        if (variant == Variant.XCHACHA20_POLY1305) {
            byte[] n16 = new byte[16];
            System.arraycopy(nonce, 0, n16, 0, 16);
            byte[] innerKey = ChaCha.hChaCha20(key, n16);
            byte[] innerNonce = new byte[12];
            System.arraycopy(nonce, 16, innerNonce, 4, 8);
            return new Inner(innerKey, innerNonce, ChaCha.ROUNDS_20);
        }
        byte[] innerNonce = new byte[12];
        System.arraycopy(nonce, 0, innerNonce, 0, 12);
        return new Inner(key.clone(), innerNonce, variant.rounds());
    }

    /** Derives the one-time Poly1305 key (keystream block 0). */
    private static byte[] polyKey(Inner in) {
        byte[] blk = ChaCha.block(in.key(), 0, in.nonce(), in.rounds());
        byte[] k = new byte[32];
        System.arraycopy(blk, 0, k, 0, 32);
        return k;
    }

    /**
     * Authenticates aad and ciphertext the RFC way: aad || pad16 || ciphertext ||
     * pad16 || u64le(len aad) || u64le(len ct), fed incrementally so nothing is
     * assembled in memory.
     */
    private static byte[] computeTag(byte[] otk, byte[] aad, byte[] ciphertext) {
        byte[] zeros = new byte[16];
        Poly1305 p = new Poly1305(otk);
        p.update(aad);
        p.update(zeros, 0, (16 - aad.length % 16) % 16);
        p.update(ciphertext);
        p.update(zeros, 0, (16 - ciphertext.length % 16) % 16);
        byte[] lens = new byte[16];
        putU64le(lens, 0, aad.length);
        putU64le(lens, 8, ciphertext.length);
        p.update(lens);
        return p.finalizeTag();
    }

    private static void putU64le(byte[] dst, int off, long v) {
        for (int i = 0; i < 8; i++) {
            dst[off + i] = (byte) (v >>> (8 * i));
        }
    }

    /**
     * Encrypts and authenticates in place: {@code buf} holds the plaintext on
     * entry and the ciphertext on return; the 16-byte tag is returned.
     * Allocation-light. Throws on a wrong nonce or key length, or {@link
     * MessageTooLongException} if {@code buf} is longer than {@link
     * #MAX_MESSAGE_LEN}; {@code buf} is unchanged on error.
     */
    public static byte[] sealInPlace(Variant variant, byte[] key, byte[] nonce, byte[] aad, byte[] buf) {
        checkLen(buf.length);
        Inner in = resolve(variant, key, nonce);
        byte[] otk = polyKey(in);
        try {
            ChaCha.apply(in.key(), 1, in.nonce(), in.rounds(), buf);
            return computeTag(otk, aad, buf);
        } finally {
            // Best-effort defense in depth: zero the transient one-time Poly1305
            // key and the library-owned inner key (the derived XChaCha20 subkey, or
            // the clone of the caller's key for the other variants). The caller's
            // own key argument is not owned here and is left untouched.
            Arrays.fill(otk, (byte) 0);
            Arrays.fill(in.key(), (byte) 0);
        }
    }

    /**
     * Verifies and decrypts in place: {@code buf} holds the ciphertext on entry
     * and, on success, the plaintext on return. Throws {@link
     * AuthenticationException} (leaving {@code buf} unchanged) if the tag does
     * not match, and {@link MessageTooLongException} if {@code buf} is longer
     * than {@link #MAX_MESSAGE_LEN}.
     */
    public static void openInPlace(Variant variant, byte[] key, byte[] nonce, byte[] aad, byte[] buf, byte[] tag)
            throws AuthenticationException {
        checkLen(buf.length);
        Inner in = resolve(variant, key, nonce);
        byte[] otk = polyKey(in);
        try {
            byte[] expected = computeTag(otk, aad, buf);
            if (!MessageDigest.isEqual(expected, tag)) {
                throw new AuthenticationException("message authentication failed");
            }
            ChaCha.apply(in.key(), 1, in.nonce(), in.rounds(), buf);
        } finally {
            // Best-effort defense in depth: zero the transient one-time Poly1305
            // key and the library-owned inner key (the derived XChaCha20 subkey, or
            // the clone of the caller's key for the other variants). The caller's
            // own key argument is not owned here and is left untouched.
            Arrays.fill(otk, (byte) 0);
            Arrays.fill(in.key(), (byte) 0);
        }
    }

    /** Encrypts and authenticates, returning ciphertext followed by the tag. */
    public static byte[] seal(Variant variant, byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        checkLen(plaintext.length);
        byte[] buf = plaintext.clone();
        byte[] tag = sealInPlace(variant, key, nonce, aad, buf);
        byte[] out = new byte[buf.length + TAG_SIZE];
        System.arraycopy(buf, 0, out, 0, buf.length);
        System.arraycopy(tag, 0, out, buf.length, TAG_SIZE);
        return out;
    }

    /**
     * Verifies and decrypts ciphertext||tag, returning the plaintext. Throws
     * {@link AuthenticationException} on a bad tag.
     */
    public static byte[] open(Variant variant, byte[] key, byte[] nonce, byte[] aad, byte[] ciphertextAndTag)
            throws AuthenticationException {
        if (ciphertextAndTag.length < TAG_SIZE) {
            throw new AuthenticationException("input is too short to contain a tag");
        }
        int ctLen = ciphertextAndTag.length - TAG_SIZE;
        checkLen(ctLen);
        byte[] buf = new byte[ctLen];
        System.arraycopy(ciphertextAndTag, 0, buf, 0, ctLen);
        byte[] tag = new byte[TAG_SIZE];
        System.arraycopy(ciphertextAndTag, ctLen, tag, 0, TAG_SIZE);
        openInPlace(variant, key, nonce, aad, buf, tag);
        return buf;
    }
}
