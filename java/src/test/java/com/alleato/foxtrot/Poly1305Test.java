package com.alleato.foxtrot;

import org.junit.jupiter.api.Test;

import static com.alleato.foxtrot.TestUtil.ascii;
import static com.alleato.foxtrot.TestUtil.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;

class Poly1305Test {

    // Case 5: Poly1305 tag, RFC 8439 section 2.5.2.
    @Test
    void rfc8439Tag() {
        byte[] key = unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        byte[] msg = ascii("Cryptographic Forum Research Group");
        byte[] want = unhex("a8061dc1305136c6c22b8baf0c0127a9");

        assertArrayEquals(want, Poly1305.mac(key, msg));
    }

    // Case 6: incremental == one-shot across several chunk sizes.
    @Test
    void incrementalMatchesOneShot() {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 0x24);
        byte[] msg = new byte[200];
        for (int i = 0; i < msg.length; i++) {
            msg[i] = (byte) i;
        }
        byte[] want = Poly1305.mac(key, msg);

        for (int step : new int[] {1, 3, 7, 16, 31, 64}) {
            Poly1305 p = new Poly1305(key);
            for (int i = 0; i < msg.length; i += step) {
                int n = Math.min(step, msg.length - i);
                p.update(msg, i, n);
            }
            assertArrayEquals(want, p.finalizeTag(), "mismatch at step " + step);
        }
    }
}
