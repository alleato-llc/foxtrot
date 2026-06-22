package com.alleato.foxtrot.cli;

import com.alleato.foxtrot.AuthenticationException;
import com.alleato.foxtrot.ChaChaPoly1305;
import com.alleato.foxtrot.ChaChaPoly1305.Variant;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * ChaCha-Poly1305 authenticated-encryption CLI over files or stdio. Supports the
 * ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via --variant, using
 * only the standard library plus the foxtrot AEAD.
 *
 * <p>The on-disk layout is the standard combined-AEAD framing: encrypt writes the
 * ciphertext followed by the 16-byte tag, and decrypt expects the same. The other
 * foxtrot ports use the identical layout and variants, so their outputs decrypt
 * across all ports.
 */
public final class Foxtrot {

    private static final String VERSION = "0.1.0";

    private static final String USAGE = """
        foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)

        USAGE:
            foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]

        ARGS:
            encrypt    input is plaintext; output is ciphertext followed by the 16-byte tag
            decrypt    input is ciphertext followed by the 16-byte tag; output is plaintext

        OPTIONS:
            --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]
            --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or
                              24 bytes (48 hex chars) for xchacha20           [required]
            --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]
            --aad <hex>       associated data, hex-encoded                    [default: empty]
            --in <path>       input file                                      [default: stdin]
            --out <path>      output file                                     [default: stdout]
            -h, --help        print this help and exit
            --version         print the version and exit

        VARIANTS:
            chacha20    the standard ChaCha20-Poly1305 (RFC 8439)
            xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified
            chacha12    reduced-round speed variant; nonstandard, no official vectors
            chacha8     reduced-round speed variant; nonstandard, no official vectors

        A key and nonce must never be reused together for two different messages.""";

    private Foxtrot() {
    }

    public static void main(String[] args) {
        try {
            run(args);
        } catch (CliError e) {
            System.err.println("foxtrot: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void run(String[] args) throws CliError {
        for (String a : args) {
            if (a.equals("-h") || a.equals("--help")) {
                System.out.println(USAGE);
                return;
            }
            if (a.equals("--version")) {
                System.out.println("foxtrot " + VERSION);
                return;
            }
        }

        if (args.length == 0) {
            throw new CliError("missing command\n\n" + USAGE);
        }
        String cmd = args[0];
        boolean encrypting;
        switch (cmd) {
            case "encrypt" -> encrypting = true;
            case "decrypt" -> encrypting = false;
            default -> throw new CliError("unknown command \"" + cmd + "\"\n\n" + USAGE);
        }

        String keyHex = null, nonceHex = null, aadHex = null, variantName = null, inPath = null, outPath = null;
        for (int i = 1; i < args.length; i++) {
            String flag = args[i];
            switch (flag) {
                case "--key" -> keyHex = value(args, ++i, flag);
                case "--nonce" -> nonceHex = value(args, ++i, flag);
                case "--aad" -> aadHex = value(args, ++i, flag);
                case "--variant" -> variantName = value(args, ++i, flag);
                case "--in" -> inPath = value(args, ++i, flag);
                case "--out" -> outPath = value(args, ++i, flag);
                default -> throw new CliError("unknown option \"" + flag + "\"\n\n" + USAGE);
            }
        }

        Variant variant = parseVariant(variantName);

        if (keyHex == null) {
            throw new CliError("--key is required");
        }
        if (nonceHex == null) {
            throw new CliError("--nonce is required");
        }
        byte[] key = unhex(keyHex, "key");
        if (key.length != 32) {
            throw new CliError("key must be 32 bytes, got " + key.length);
        }
        // Best-effort: wipe the decoded key buffer after the operation, even on
        // error paths. The immutable --key String holding the original hex cannot
        // be cleared, and the JVM may have copied the bytes; this is not a guarantee.
        try {
            byte[] nonce = unhex(nonceHex, "nonce");
            byte[] aad = aadHex == null ? new byte[0] : unhex(aadHex, "aad");

            byte[] input = readInput(inPath);

            byte[] output;
            if (encrypting) {
                try {
                    output = ChaChaPoly1305.seal(variant, key, nonce, aad, input);
                } catch (IllegalArgumentException e) {
                    throw nonceErr(e, variant);
                }
            } else {
                if (input.length < ChaChaPoly1305.TAG_SIZE) {
                    throw new CliError("input is too short to contain a tag");
                }
                try {
                    output = ChaChaPoly1305.open(variant, key, nonce, aad, input);
                } catch (AuthenticationException e) {
                    throw new CliError("authentication failed");
                } catch (IllegalArgumentException e) {
                    throw nonceErr(e, variant);
                }
            }

            writeOutput(outPath, output);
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

    private static CliError nonceErr(IllegalArgumentException e, Variant variant) {
        String msg = e.getMessage();
        if (msg != null && msg.contains("nonce")) {
            int n = variant.nonceSize();
            return new CliError("--nonce must be " + n + " bytes (" + (n * 2) + " hex chars) for this variant");
        }
        return new CliError(msg);
    }

    private static Variant parseVariant(String name) throws CliError {
        if (name == null) {
            return Variant.CHACHA20_POLY1305;
        }
        return switch (name) {
            case "chacha20" -> Variant.CHACHA20_POLY1305;
            case "chacha8" -> Variant.CHACHA8_POLY1305;
            case "chacha12" -> Variant.CHACHA12_POLY1305;
            case "xchacha20" -> Variant.XCHACHA20_POLY1305;
            default -> throw new CliError("unknown variant \"" + name + "\" (chacha8|chacha12|chacha20|xchacha20)");
        };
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

    private static void writeOutput(String path, byte[] data) throws CliError {
        try {
            if (path == null) {
                PrintStream out = System.out;
                out.write(data);
                out.flush();
                return;
            }
            Files.write(Path.of(path), data);
        } catch (IOException e) {
            throw new CliError("writing " + (path == null ? "stdout" : path) + ": " + e.getMessage());
        }
    }

    private static final class CliError extends Exception {
        CliError(String message) {
            super(message);
        }
    }
}
