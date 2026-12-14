package com.alleato.foxtrot.cli;

import com.alleato.foxtrot.Poly1305;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * Poly1305 one-time MAC (RFC 8439) CLI over a file or stdin. Uses only the
 * standard library plus the foxtrot Poly1305.
 *
 * <p>Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message.
 * Reusing a key for a second message leaks the key and is a complete break. This
 * tool exposes the raw primitive; for general use prefer the foxtrot AEAD, which
 * derives a fresh one-time key per message.
 */
public final class Signet {

    private static final String VERSION = "0.1.0";
    private static final int TAG_SIZE = 16;

    private static final String USAGE = """
        signet - Poly1305 one-time MAC (RFC 8439)

        An educational implementation that has not been audited: do not use it to
        protect real data.

        USAGE:
            signet --key <hex> [--in <path>] [--verify <hex>]

        Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key.

        WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one
        message; reusing a key for a second message leaks the key and is a complete
        break. If that is not exactly what you want, use the foxtrot AEAD instead, which
        derives a fresh one-time key per message for you.

        OPTIONS:
            --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) [required]
            --in <path>      message file                                    [default: stdin]
            --verify <hex>   expected tag (32 hex chars); compares in constant time and
                             exits 0 on match, 1 on mismatch (prints nothing on stdout)
            -h, --help       print this help and exit
            --version        print the version and exit

        With no --verify, prints the tag as lowercase hex.""";

    private Signet() {
    }

    public static void main(String[] args) {
        try {
            boolean ok = run(args);
            if (!ok) {
                System.exit(1);
            }
        } catch (CliError e) {
            System.err.println("signet: " + e.getMessage());
            System.exit(1);
        }
    }

    /** Returns false only for a clean verification mismatch (exit 1, no error). */
    private static boolean run(String[] args) throws CliError {
        for (String a : args) {
            if (a.equals("-h") || a.equals("--help")) {
                System.out.println(USAGE);
                return true;
            }
            if (a.equals("--version")) {
                System.out.println("signet " + VERSION);
                return true;
            }
        }

        String keyHex = null, inPath = null, verifyHex = null;
        for (int i = 0; i < args.length; i++) {
            String flag = args[i];
            switch (flag) {
                case "--key" -> keyHex = value(args, ++i, flag);
                case "--in" -> inPath = value(args, ++i, flag);
                case "--verify" -> verifyHex = value(args, ++i, flag);
                default -> throw new CliError("unknown option \"" + flag + "\"\n\n" + USAGE);
            }
        }

        if (keyHex == null) {
            throw new CliError("--key is required");
        }
        byte[] key = unhex(keyHex, "key");
        if (key.length != 32) {
            throw new CliError("key must be 32 bytes, got " + key.length);
        }

        // Best-effort: wipe the decoded key buffer after the operation, even on
        // error paths. The immutable --key String holding the original hex cannot
        // be cleared, and the JVM may have copied the bytes; this is not a guarantee.
        try {
            byte[] message = readInput(inPath);
            byte[] tag = Poly1305.mac(key, message);

            if (verifyHex == null) {
                System.out.println(toHex(tag));
                return true;
            }

            byte[] expected = unhex(verifyHex, "verify");
            if (expected.length != TAG_SIZE) {
                throw new CliError("expected tag must be " + TAG_SIZE + " bytes, got " + expected.length);
            }
            return MessageDigest.isEqual(tag, expected);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static String value(String[] args, int i, String flag) throws CliError {
        if (i >= args.length) {
            throw new CliError(flag + " needs a value");
        }
        return args[i];
    }

    private static byte[] unhex(String s, String label) throws CliError {
        String cleaned = s.replaceAll("\\s", "");
        if (cleaned.length() % 2 != 0) {
            throw new CliError(label + ": odd-length hex string");
        }
        byte[] out = new byte[cleaned.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(cleaned.charAt(i * 2), 16);
            int lo = Character.digit(cleaned.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new CliError(label + ": invalid hex");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xf, 16));
            sb.append(Character.forDigit(x & 0xf, 16));
        }
        return sb.toString();
    }

    private static byte[] readInput(String path) throws CliError {
        try {
            if (path == null) {
                return System.in.readAllBytes();
            }
            return Files.readAllBytes(Path.of(path));
        } catch (IOException e) {
            throw new CliError("reading " + (path == null ? "stdin" : path) + ": " + e.getMessage());
        }
    }

    private static final class CliError extends Exception {
        CliError(String message) {
            super(message);
        }
    }
}
