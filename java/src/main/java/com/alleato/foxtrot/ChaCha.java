package com.alleato.foxtrot;

/**
 * From-scratch ChaCha stream cipher (RFC 8439). A pure ARX design (add / rotate
 * / xor) with no lookup tables. The round count is selectable: 20 is the
 * standard ChaCha20 (verified against the RFC test vectors); 12 and 8 are
 * reduced-round speed variants with smaller security margins and no official
 * test vectors. HChaCha20 derives a subkey for the XChaCha20 extended-nonce
 * construction.
 *
 * <p>Words are held in {@code int}: every {@code +}, {@code ^}, and rotate is
 * 32-bit two's-complement wrapping arithmetic, which matches unsigned 32-bit
 * ChaCha. The mask to {@code long} only happens in little-endian load/store.
 *
 * <p>This is the Java port of the foxtrot reference (Rust) chacha module.
 */
public final class ChaCha {

    private ChaCha() {
    }

    /** The four ChaCha constants: ASCII of "expand 32-byte k", little-endian. */
    private static final int[] CONSTANTS = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
    };

    /** Standard ChaCha20 (10 double-rounds), RFC 8439. */
    public static final int ROUNDS_20 = 20;
    /** ChaCha12 (6 double-rounds): reduced margin, nonstandard. */
    public static final int ROUNDS_12 = 12;
    /** ChaCha8 (4 double-rounds): reduced margin, nonstandard. */
    public static final int ROUNDS_8 = 8;

    private static int load32(byte[] src, int off) {
        return (src[off] & 0xff)
            | (src[off + 1] & 0xff) << 8
            | (src[off + 2] & 0xff) << 16
            | (src[off + 3] & 0xff) << 24;
    }

    private static void store32(byte[] dst, int off, int v) {
        dst[off] = (byte) v;
        dst[off + 1] = (byte) (v >>> 8);
        dst[off + 2] = (byte) (v >>> 16);
        dst[off + 3] = (byte) (v >>> 24);
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b];
        s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d];
        s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b];
        s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d];
        s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
    }

    /** Applies rounds/2 column+diagonal double-rounds to the working state. */
    private static void permute(int[] s, int rounds) {
        for (int i = 0; i < rounds / 2; i++) {
            // Column rounds.
            quarterRound(s, 0, 4, 8, 12);
            quarterRound(s, 1, 5, 9, 13);
            quarterRound(s, 2, 6, 10, 14);
            quarterRound(s, 3, 7, 11, 15);
            // Diagonal rounds.
            quarterRound(s, 0, 5, 10, 15);
            quarterRound(s, 1, 6, 11, 12);
            quarterRound(s, 2, 7, 8, 13);
            quarterRound(s, 3, 4, 9, 14);
        }
    }

    private static void initState(int[] state, byte[] key) {
        state[0] = CONSTANTS[0];
        state[1] = CONSTANTS[1];
        state[2] = CONSTANTS[2];
        state[3] = CONSTANTS[3];
        for (int i = 0; i < 8; i++) {
            state[4 + i] = load32(key, i * 4);
        }
    }

    /**
     * Produces one 64-byte keystream block for the 32-byte key, 32-bit block
     * counter, 12-byte nonce, and round count.
     */
    public static byte[] block(byte[] key, int counter, byte[] nonce, int rounds) {
        int[] state = new int[16];
        initState(state, key);
        state[12] = counter;
        state[13] = load32(nonce, 0);
        state[14] = load32(nonce, 4);
        state[15] = load32(nonce, 8);

        int[] working = state.clone();
        permute(working, rounds);

        byte[] out = new byte[64];
        for (int i = 0; i < 16; i++) {
            store32(out, i * 4, working[i] + state[i]);
        }
        return out;
    }

    /**
     * XORs ChaCha keystream into {@code data} in place, starting at
     * {@code counter}. Encryption and decryption are the same operation.
     */
    public static void apply(byte[] key, int counter, byte[] nonce, int rounds, byte[] data) {
        int blk = 0;
        int pos = 0;
        while (pos < data.length) {
            byte[] ks = block(key, counter + blk, nonce, rounds);
            int n = Math.min(data.length - pos, 64);
            for (int j = 0; j < n; j++) {
                data[pos + j] ^= ks[j];
            }
            pos += n;
            blk++;
        }
    }

    /**
     * Derives a 256-bit subkey from the key and a 16-byte nonce, for the
     * XChaCha20 extended-nonce construction. Runs the 20-round ChaCha
     * permutation on constants||key||nonce and returns the eight words that do
     * not contain the key (0..4 and 12..16), WITHOUT the final feed-forward add.
     * Always 20 rounds.
     */
    public static byte[] hChaCha20(byte[] key, byte[] nonce) {
        int[] state = new int[16];
        initState(state, key);
        state[12] = load32(nonce, 0);
        state[13] = load32(nonce, 4);
        state[14] = load32(nonce, 8);
        state[15] = load32(nonce, 12);

        permute(state, ROUNDS_20);

        byte[] out = new byte[32];
        store32(out, 0, state[0]);
        store32(out, 4, state[1]);
        store32(out, 8, state[2]);
        store32(out, 12, state[3]);
        store32(out, 16, state[12]);
        store32(out, 20, state[13]);
        store32(out, 24, state[14]);
        store32(out, 28, state[15]);
        return out;
    }
}
