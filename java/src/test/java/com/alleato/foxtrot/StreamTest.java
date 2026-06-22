package com.alleato.foxtrot;

import com.alleato.foxtrot.ChaChaPoly1305.Variant;
import com.alleato.foxtrot.Stream.StreamDecryptor;
import com.alleato.foxtrot.Stream.StreamEncryptor;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests for the FXS1 chunked streaming format. The per-chunk primitive (seal/open)
 * is covered by the RFC vector tests; these exercise the framing.
 */
final class StreamTest {

    private static final byte[] KEY =
        TestUtil.unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static final byte[] NONCE12 = new byte[12];
    private static final byte[] NONCE24 = new byte[24];
    private static final byte[] AAD = TestUtil.unhex("f0f1f2f3");
    private static final int CS = Stream.CHUNK_SIZE;
    private static final int TAG = ChaChaPoly1305.TAG_SIZE;
    private static final int HDR = Stream.HEADER_LEN;

    private static final Variant[] ALL = {
        Variant.CHACHA8_POLY1305,
        Variant.CHACHA12_POLY1305,
        Variant.CHACHA20_POLY1305,
        Variant.XCHACHA20_POLY1305,
    };

    private static byte[] nonceFor(Variant v) {
        return v == Variant.XCHACHA20_POLY1305 ? NONCE24 : NONCE12;
    }

    /** Encrypt end to end, feeding the encryptor in a single update. */
    private static byte[] encryptAll(Variant v, byte[] aad, byte[] pt) {
        StreamEncryptor enc = new StreamEncryptor(v, KEY, nonceFor(v), aad);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(enc.header());
        out.writeBytes(enc.update(pt));
        out.writeBytes(enc.finalizeStream());
        return out.toByteArray();
    }

    /** Decrypt a whole FXS1 file with the same one-segment look-ahead the CLI uses. */
    private static byte[] decryptAll(Variant v, byte[] aad, byte[] file)
            throws AuthenticationException, MalformedStreamException {
        int segLen = CS + TAG;
        byte[] header = java.util.Arrays.copyOfRange(file, 0, HDR);
        StreamDecryptor dec = new StreamDecryptor(v, KEY, nonceFor(v), header, aad);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int pos = HDR;
        int bodyLen = file.length - HDR;
        int consumed = 0;
        while (true) {
            int take = Math.min(bodyLen - consumed, segLen);
            byte[] segment = java.util.Arrays.copyOfRange(file, pos, pos + take);
            consumed += take;
            pos += take;
            boolean isLast = consumed >= bodyLen;
            out.writeBytes(dec.decryptChunk(segment, isLast));
            if (isLast) {
                break;
            }
        }
        return out.toByteArray();
    }

    private static byte[] ramp(int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) (i % 251);
        }
        return b;
    }

    private static void roundTrip(Variant v, byte[] pt) throws Exception {
        byte[] file = encryptAll(v, AAD, pt);
        assertArrayEquals(pt, decryptAll(v, AAD, file), "round-trip mismatch for " + v);
    }

    // FXS1 single-chunk known-answer: encrypt of the fixture inputs equals the exact
    // hex the Rust reference produces, per variant.
    @Test
    void fxs1KnownAnswerFixtures() {
        byte[] pt = TestUtil.ascii("foxtrot cross-port vector");
        assertEquals(
            "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af7371c7a52442ca2363433ed3266a62442abe",
            TestUtil.hex(encryptAll(Variant.CHACHA8_POLY1305, AAD, pt)));
        assertEquals(
            "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab02503996c3e65de25b01235bffd5631050",
            TestUtil.hex(encryptAll(Variant.CHACHA12_POLY1305, AAD, pt)));
        assertEquals(
            "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f620be7bd1d260fd70b991543b30845c5f3",
            TestUtil.hex(encryptAll(Variant.CHACHA20_POLY1305, AAD, pt)));
        assertEquals(
            "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6299cd618d08c1ff5a10f88a24e7947cdb",
            TestUtil.hex(encryptAll(Variant.XCHACHA20_POLY1305, AAD, pt)));
    }

    // Single-chunk self-check: header encode/decode round-trips; deterministic.
    @Test
    void singleChunkSelfCheck() throws Exception {
        byte[] pt = TestUtil.ascii("foxtrot cross-port vector");
        for (Variant v : ALL) {
            byte[] file = encryptAll(v, AAD, pt);
            assertEquals(HDR + pt.length + TAG, file.length);
            Stream.Header hdr = Stream.decodeHeader(java.util.Arrays.copyOfRange(file, 0, HDR));
            assertEquals(v, hdr.variant());
            assertEquals(CS, hdr.chunkSize());
            assertArrayEquals(file, encryptAll(v, AAD, pt), "encrypt is deterministic");
            assertArrayEquals(pt, decryptAll(v, AAD, file));
        }
    }

    // Round-trips across the chunk boundary.
    @Test
    void multiChunkRoundTrips() throws Exception {
        int[] sizes = {CS - 1, CS, CS + 1, 2 * CS, 3 * CS + 123};
        for (Variant v : ALL) {
            for (int n : sizes) {
                roundTrip(v, ramp(n));
            }
        }
    }

    // Empty plaintext round-trips as one empty final segment.
    @Test
    void emptyRoundTrips() throws Exception {
        for (Variant v : ALL) {
            byte[] file = encryptAll(v, AAD, new byte[0]);
            assertEquals(HDR + TAG, file.length);
            assertArrayEquals(new byte[0], decryptAll(v, AAD, file));
        }
    }

    // Exact multiple of chunkSize: the final full chunk is the last (no extra empty
    // trailing segment), and it round-trips.
    @Test
    void exactMultipleNoTrailingSegment() throws Exception {
        Variant v = Variant.CHACHA20_POLY1305;
        byte[] pt = ramp(2 * CS);
        byte[] file = encryptAll(v, AAD, pt);
        assertEquals(HDR + 2 * (CS + TAG), file.length);
        assertArrayEquals(pt, decryptAll(v, AAD, file));
    }

    // Dropping the final segment (truncation) fails decrypt.
    @Test
    void truncationDetected() {
        Variant v = Variant.CHACHA20_POLY1305;
        byte[] pt = ramp(2 * CS + 7);
        byte[] file = encryptAll(v, AAD, pt);
        // Three segments: full, full, partial. Drop the last; the now-final full
        // segment carries lastFlag=0, so its tag fails.
        byte[] truncated = java.util.Arrays.copyOfRange(file, 0, HDR + 2 * (CS + TAG));
        assertThrows(AuthenticationException.class, () -> decryptAll(v, AAD, truncated));

        // Chop the trailing byte of the final tag: auth/malformed failure.
        byte[] chopped = java.util.Arrays.copyOfRange(file, 0, file.length - 1);
        assertThrows(Exception.class, () -> decryptAll(v, AAD, chopped));
    }

    // Flipping any byte fails decrypt.
    @Test
    void tamperDetected() {
        Variant v = Variant.CHACHA20_POLY1305;
        byte[] pt = ramp(CS + 50);
        byte[] file = encryptAll(v, AAD, pt);

        byte[] t1 = file.clone();
        t1[HDR + 5] ^= 0x01;
        assertThrows(Exception.class, () -> decryptAll(v, AAD, t1));

        // Flip the header variant byte: changes AAD of segment 0.
        byte[] t2 = file.clone();
        t2[4] ^= 0x01;
        assertThrows(Exception.class, () -> decryptAll(v, AAD, t2));

        // Flip a byte in the final segment's tag.
        byte[] t3 = file.clone();
        t3[t3.length - 1] ^= 0x01;
        assertThrows(Exception.class, () -> decryptAll(v, AAD, t3));
    }

    // Wrong user AAD fails.
    @Test
    void wrongAadDetected() {
        Variant v = Variant.CHACHA20_POLY1305;
        byte[] file = encryptAll(v, AAD, TestUtil.ascii("hello world"));
        assertThrows(AuthenticationException.class,
            () -> decryptAll(v, TestUtil.unhex("ffffffff"), file));
    }

    // update()-chunking independence: arbitrary update sizes equal one update.
    @Test
    void updateChunkingIndependence() {
        Variant v = Variant.CHACHA20_POLY1305;
        byte[] pt = ramp(3 * CS + 123);
        byte[] reference = encryptAll(v, AAD, pt);

        int[] steps = {1, 7, 1000, CS - 1, CS, CS + 1, 100000};
        for (int step : steps) {
            StreamEncryptor enc = new StreamEncryptor(v, KEY, nonceFor(v), AAD);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.writeBytes(enc.header());
            int off = 0;
            while (off < pt.length) {
                int end = Math.min(off + step, pt.length);
                out.writeBytes(enc.update(java.util.Arrays.copyOfRange(pt, off, end)));
                off = end;
            }
            out.writeBytes(enc.finalizeStream());
            assertArrayEquals(reference, out.toByteArray(), "step " + step + " differs");
        }
    }

    // Header decode rejects bad magic, unknown variant, short input, zero chunkSize.
    @Test
    void headerValidation() {
        assertThrows(MalformedStreamException.class,
            () -> Stream.decodeHeader(TestUtil.unhex("58585858" + "02" + "00010000")));
        assertThrows(MalformedStreamException.class,
            () -> Stream.decodeHeader(TestUtil.unhex("46585331" + "ff" + "00010000")));
        assertThrows(MalformedStreamException.class,
            () -> Stream.decodeHeader(TestUtil.unhex("46585331" + "02")));
        assertThrows(MalformedStreamException.class,
            () -> Stream.decodeHeader(TestUtil.unhex("46585331" + "02" + "00000000")));
    }

    // A variant override that disagrees with the header is rejected.
    @Test
    void variantMismatchRejected() {
        byte[] file = encryptAll(Variant.CHACHA20_POLY1305, AAD, TestUtil.ascii("x"));
        byte[] header = java.util.Arrays.copyOfRange(file, 0, HDR);
        assertThrows(MalformedStreamException.class,
            () -> new StreamDecryptor(Variant.CHACHA8_POLY1305, KEY, NONCE12, header, AAD));
    }

    // A segment too short to hold a tag is malformed.
    @Test
    void shortSegmentMalformed() throws Exception {
        StreamDecryptor dec = new StreamDecryptor(null, KEY, NONCE12,
            Stream.encodeHeader(Variant.CHACHA20_POLY1305), AAD);
        assertThrows(MalformedStreamException.class, () -> dec.decryptChunk(new byte[4], true));
    }

    // Wrong nonce length is a typed error, not silent.
    @Test
    void badNonceLength() {
        assertThrows(IllegalArgumentException.class,
            () -> new StreamEncryptor(Variant.CHACHA20_POLY1305, KEY, NONCE24, AAD));
    }
}
