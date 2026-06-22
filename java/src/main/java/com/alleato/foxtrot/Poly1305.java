package com.alleato.foxtrot;

/**
 * From-scratch Poly1305 one-time MAC (RFC 8439), verified against the RFC test
 * vectors. Arithmetic is modulo 2^130-5 in five 26-bit limbs (the standard
 * reference representation).
 *
 * <p>Poly1305 is a ONE-TIME MAC: each key must authenticate exactly one
 * message. This type is incremental and fixed-size; {@link #mac} is the
 * one-shot wrapper.
 *
 * <p>Limbs are held in {@code int} (their 26-bit values fit), masked with
 * {@code & 0xffffffffL} when widened to {@code long} for the limb multiplies and
 * little-endian loads. This is the Java port of the foxtrot reference (Rust)
 * poly1305 module.
 */
public final class Poly1305 {

    private static final int MASK26 = 0x3ffffff;

    private final int[] r = new int[5]; // clamped key r, as 26-bit limbs
    private final int[] s = new int[4]; // r1..r4 each times 5
    private final int[] h = new int[5]; // accumulator
    private final byte[] pad = new byte[16]; // key's high half s
    private final byte[] buffer = new byte[16];
    private int bufferLen;

    private static int load32(byte[] src, int off) {
        return (src[off] & 0xff)
            | (src[off + 1] & 0xff) << 8
            | (src[off + 2] & 0xff) << 16
            | (src[off + 3] & 0xff) << 24;
    }

    private static long u32(int v) {
        return v & 0xffffffffL;
    }

    /**
     * Starts a MAC under the 32-byte one-time key (r in the low 16 bytes, s in
     * the high 16).
     */
    public Poly1305(byte[] key) {
        if (key.length != 32) {
            throw new IllegalArgumentException("poly1305 key must be 32 bytes, got " + key.length);
        }
        int t0 = load32(key, 0);
        int t1 = load32(key, 4);
        int t2 = load32(key, 8);
        int t3 = load32(key, 12);
        r[0] = t0 & 0x3ffffff;
        r[1] = ((t0 >>> 26) | (t1 << 6)) & 0x3ffff03;
        r[2] = ((t1 >>> 20) | (t2 << 12)) & 0x3ffc0ff;
        r[3] = ((t2 >>> 14) | (t3 << 18)) & 0x3f03fff;
        r[4] = (t3 >>> 8) & 0x00fffff;
        s[0] = r[1] * 5;
        s[1] = r[2] * 5;
        s[2] = r[3] * 5;
        s[3] = r[4] * 5;
        System.arraycopy(key, 16, pad, 0, 16);
    }

    /**
     * Absorbs one block of 1..16 bytes. A full 16-byte block adds 2^128; a
     * shorter (final) block puts the 1 bit just past its last byte.
     */
    private void block(byte[] chunk, int off, int len) {
        int r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
        int s1 = s[0], s2 = s[1], s3 = s[2], s4 = s[3];
        int h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        byte[] blk = new byte[17];
        System.arraycopy(chunk, off, blk, 0, len);
        blk[len] = 1;
        int t0 = load32(blk, 0);
        int t1 = load32(blk, 4);
        int t2 = load32(blk, 8);
        int t3 = load32(blk, 12);
        int hibit = blk[16] & 0xff;

        h0 += t0 & MASK26;
        h1 += ((t0 >>> 26) | (t1 << 6)) & MASK26;
        h2 += ((t1 >>> 20) | (t2 << 12)) & MASK26;
        h3 += ((t2 >>> 14) | (t3 << 18)) & MASK26;
        h4 += (t3 >>> 8) | (hibit << 24);

        long d0 = u32(h0) * u32(r0) + u32(h1) * u32(s4) + u32(h2) * u32(s3)
            + u32(h3) * u32(s2) + u32(h4) * u32(s1);
        long d1 = u32(h0) * u32(r1) + u32(h1) * u32(r0) + u32(h2) * u32(s4)
            + u32(h3) * u32(s3) + u32(h4) * u32(s2);
        long d2 = u32(h0) * u32(r2) + u32(h1) * u32(r1) + u32(h2) * u32(r0)
            + u32(h3) * u32(s4) + u32(h4) * u32(s3);
        long d3 = u32(h0) * u32(r3) + u32(h1) * u32(r2) + u32(h2) * u32(r1)
            + u32(h3) * u32(r0) + u32(h4) * u32(s4);
        long d4 = u32(h0) * u32(r4) + u32(h1) * u32(r3) + u32(h2) * u32(r2)
            + u32(h3) * u32(r1) + u32(h4) * u32(r0);

        int c = (int) (d0 >>> 26);
        h0 = (int) d0 & MASK26;
        d1 += u32(c);
        c = (int) (d1 >>> 26);
        h1 = (int) d1 & MASK26;
        d2 += u32(c);
        c = (int) (d2 >>> 26);
        h2 = (int) d2 & MASK26;
        d3 += u32(c);
        c = (int) (d3 >>> 26);
        h3 = (int) d3 & MASK26;
        d4 += u32(c);
        c = (int) (d4 >>> 26);
        h4 = (int) d4 & MASK26;
        h0 += c * 5;
        c = h0 >>> 26;
        h0 &= MASK26;
        h1 += c;

        h[0] = h0;
        h[1] = h1;
        h[2] = h2;
        h[3] = h3;
        h[4] = h4;
    }

    /**
     * Feeds message bytes. Full 16-byte blocks are absorbed immediately; a
     * remainder is buffered until the next call or {@link #finalizeTag}.
     */
    public void update(byte[] data) {
        update(data, 0, data.length);
    }

    public void update(byte[] data, int off, int len) {
        int pos = off;
        int end = off + len;
        if (bufferLen > 0) {
            int take = Math.min(16 - bufferLen, end - pos);
            System.arraycopy(data, pos, buffer, bufferLen, take);
            bufferLen += take;
            pos += take;
            if (bufferLen < 16) {
                return;
            }
            block(buffer, 0, 16);
            bufferLen = 0;
        }
        while (end - pos >= 16) {
            block(data, pos, 16);
            pos += 16;
        }
        if (end - pos > 0) {
            int rem = end - pos;
            System.arraycopy(data, pos, buffer, 0, rem);
            bufferLen = rem;
        }
    }

    /** Absorbs any buffered final block and returns the 16-byte tag. */
    public byte[] finalizeTag() {
        if (bufferLen > 0) {
            block(buffer, 0, bufferLen);
        }
        int h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];

        int c = h1 >>> 26;
        h1 &= MASK26;
        h2 += c;
        c = h2 >>> 26;
        h2 &= MASK26;
        h3 += c;
        c = h3 >>> 26;
        h3 &= MASK26;
        h4 += c;
        c = h4 >>> 26;
        h4 &= MASK26;
        h0 += c * 5;
        c = h0 >>> 26;
        h0 &= MASK26;
        h1 += c;

        // g = h - p (subtract 2^130-5); keep g if h >= p.
        int g0 = h0 + 5;
        c = g0 >>> 26;
        g0 &= MASK26;
        int g1 = h1 + c;
        c = g1 >>> 26;
        g1 &= MASK26;
        int g2 = h2 + c;
        c = g2 >>> 26;
        g2 &= MASK26;
        int g3 = h3 + c;
        c = g3 >>> 26;
        g3 &= MASK26;
        int g4 = h4 + c - (1 << 26); // int subtraction wraps

        int mask = (g4 >>> 31) - 1; // all-ones if h >= p (use g), else 0 (keep h)
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        int nmask = ~mask;
        h0 = (h0 & nmask) | g0;
        h1 = (h1 & nmask) | g1;
        h2 = (h2 & nmask) | g2;
        h3 = (h3 & nmask) | g3;
        h4 = (h4 & nmask) | g4;

        // Pack the 26-bit limbs into 32-bit words.
        h0 |= h1 << 26;
        h1 = (h1 >>> 6) | (h2 << 20);
        h2 = (h2 >>> 12) | (h3 << 14);
        h3 = (h3 >>> 18) | (h4 << 8);

        // tag = (h + s) mod 2^128.
        long f = u32(h0) + u32(load32(pad, 0));
        h0 = (int) f;
        f = u32(h1) + u32(load32(pad, 4)) + (f >>> 32);
        h1 = (int) f;
        f = u32(h2) + u32(load32(pad, 8)) + (f >>> 32);
        h2 = (int) f;
        f = u32(h3) + u32(load32(pad, 12)) + (f >>> 32);
        h3 = (int) f;

        byte[] tag = new byte[16];
        store32(tag, 0, h0);
        store32(tag, 4, h1);
        store32(tag, 8, h2);
        store32(tag, 12, h3);
        return tag;
    }

    private static void store32(byte[] dst, int off, int v) {
        dst[off] = (byte) v;
        dst[off + 1] = (byte) (v >>> 8);
        dst[off + 2] = (byte) (v >>> 16);
        dst[off + 3] = (byte) (v >>> 24);
    }

    /** Computes the 16-byte Poly1305 tag of {@code msg} under the one-time key. */
    public static byte[] mac(byte[] key, byte[] msg) {
        Poly1305 p = new Poly1305(key);
        p.update(msg);
        return p.finalizeTag();
    }
}
