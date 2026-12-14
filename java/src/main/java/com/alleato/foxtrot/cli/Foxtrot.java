package com.alleato.foxtrot.cli;

import com.alleato.foxtrot.AuthenticationException;
import com.alleato.foxtrot.ChaChaPoly1305;
import com.alleato.foxtrot.ChaChaPoly1305.Variant;
import com.alleato.foxtrot.MalformedStreamException;
import com.alleato.foxtrot.SecretStream;
import com.alleato.foxtrot.Stream;
import com.alleato.foxtrot.Stream.StreamDecryptor;
import com.alleato.foxtrot.Stream.StreamEncryptor;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio, using
 * the FXS1 chunked streaming format. Supports the ChaCha8/12/20-Poly1305 and
 * XChaCha20-Poly1305 variants via --variant, using only the standard library plus
 * the foxtrot library.
 *
 * <p>The on-disk layout is FXS1 (a 9-byte header then authenticated chunks). Both
 * directions run in constant memory and work on pipes: encrypt writes the header
 * then each chunk's {@code ct || tag} as it is sealed, and decrypt verifies each
 * chunk before releasing its plaintext. The Go, Rust, and TypeScript foxtrot CLIs
 * use the identical format and variants, so their outputs decrypt across all ports.
 */
public final class Foxtrot {

    private static final String VERSION = "0.1.0";

    private static final String USAGE = """
        foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)

        An educational implementation that has not been audited: do not use it to
        protect real data.

        USAGE:
            foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] [--aad <hex>] [--in <path>] [--out <path>]

        ARGS:
            encrypt    input is plaintext; output is an FXS1 stream (header + authenticated chunks)
            decrypt    input is an FXS1 stream; output is the recovered plaintext

        OPTIONS:
            --key <hex>       32-byte key, hex-encoded (64 hex chars)         [required]
            --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or
                              24 bytes (48 hex chars) for xchacha20           [required]
            --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: chacha20]
            --aad <hex>       associated data, hex-encoded                    [default: empty]
            --format <name>   fxs1 (default) | secretstream                   [default: fxs1]
            --chunk-size <n>  secretstream message size, bytes (decrypt only) [default: 4096]
            --in <path>       input file                                      [default: stdin]
            --out <path>      output file                                     [default: stdout]
            -h, --help        print this help and exit
            --version         print the version and exit

        INTEROP:
            --format secretstream  decrypt a libsodium crypto_secretstream file (decrypt
                                   only; needs --key and the --chunk-size used to encrypt;
                                   --nonce/--variant/--aad do not apply).

        VARIANTS:
            chacha20    the standard ChaCha20-Poly1305 (RFC 8439)
            xchacha20   24-byte nonce (safe to pick at random); standard, draft-verified
            chacha12    reduced-round speed variant; nonstandard, no official vectors
            chacha8     reduced-round speed variant; nonstandard, no official vectors

        The output is the FXS1 chunked streaming format: a 9-byte header followed by
        64 KiB plaintext chunks, each authenticated. Large files encrypt and decrypt in
        constant memory, on pipes, with each chunk verified before its plaintext is
        released. A key and nonce must never be reused together for two different messages.""";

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
        String formatName = null, chunkSizeStr = null;
        for (int i = 1; i < args.length; i++) {
            String flag = args[i];
            switch (flag) {
                case "--key" -> keyHex = value(args, ++i, flag);
                case "--nonce" -> nonceHex = value(args, ++i, flag);
                case "--aad" -> aadHex = value(args, ++i, flag);
                case "--variant" -> variantName = value(args, ++i, flag);
                case "--format" -> formatName = value(args, ++i, flag);
                case "--chunk-size" -> chunkSizeStr = value(args, ++i, flag);
                case "--in" -> inPath = value(args, ++i, flag);
                case "--out" -> outPath = value(args, ++i, flag);
                default -> throw new CliError("unknown option \"" + flag + "\"\n\n" + USAGE);
            }
        }

        // The libsodium secretstream interop path: decrypt only, key + chunk size, no
        // nonce/variant/aad. (See SecretStream.)
        if ("secretstream".equals(formatName)) {
            if (encrypting) {
                throw new CliError(
                    "--format secretstream is decrypt-only (foxtrot does not produce secretstream files)");
            }
            if (keyHex == null) {
                throw new CliError("--key is required");
            }
            byte[] ssKey = unhex(keyHex, "key");
            if (ssKey.length != 32) {
                throw new CliError("key must be 32 bytes, got " + ssKey.length);
            }
            int chunk;
            if (chunkSizeStr == null) {
                chunk = 4096;
            } else {
                try {
                    chunk = Integer.parseInt(chunkSizeStr);
                } catch (NumberFormatException e) {
                    throw new CliError("--chunk-size must be a positive integer");
                }
                if (chunk <= 0) {
                    throw new CliError("--chunk-size must be a positive integer");
                }
            }
            try {
                doDecryptSecretStream(ssKey, chunk, inPath, outPath);
            } finally {
                Arrays.fill(ssKey, (byte) 0);
            }
            return;
        }
        if (formatName != null && !formatName.equals("fxs1")) {
            throw new CliError("unknown --format \"" + formatName + "\" (fxs1|secretstream)");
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

            if (encrypting) {
                doEncrypt(variant, key, nonce, aad, inPath, outPath);
            } else {
                doDecrypt(variant, key, nonce, aad, inPath, outPath);
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * Encrypt: write the header, read CHUNK_SIZE plaintext at a time, feed the
     * encryptor, and write each {@code ct || tag} as it comes. Constant memory.
     */
    private static void doEncrypt(Variant variant, byte[] key, byte[] nonce, byte[] aad,
            String inPath, String outPath) throws CliError {
        StreamEncryptor enc;
        try {
            enc = new StreamEncryptor(variant, key, nonce, aad);
        } catch (IllegalArgumentException e) {
            throw nonceErr(e, variant);
        }
        try (InputStream in = openInput(inPath);
                OutputStream out = openOutput(outPath)) {
            out.write(enc.header());
            byte[] buf = new byte[Stream.CHUNK_SIZE];
            while (true) {
                int n = readFill(in, buf);
                if (n == 0) {
                    break;
                }
                byte[] emitted = enc.update(n == buf.length ? buf : Arrays.copyOf(buf, n));
                if (emitted.length > 0) {
                    out.write(emitted);
                }
                if (n < buf.length) {
                    break;
                }
            }
            out.write(enc.finalizeStream());
            out.flush();
        } catch (IOException e) {
            enc.wipe();
            throw new CliError("io error: " + e.getMessage());
        }
    }

    /**
     * Decrypt: read the 9-byte header, build the decryptor, then read segments of
     * CHUNK_SIZE + TAG_SIZE bytes with one-segment look-ahead to mark the last.
     * Verify each chunk before writing it. On auth failure, delete any --out file
     * and exit 1. Constant memory; works on pipes both ways.
     */
    private static void doDecrypt(Variant variant, byte[] key, byte[] nonce, byte[] aad,
            String inPath, String outPath) throws CliError {
        int segLen = Stream.CHUNK_SIZE + ChaChaPoly1305.TAG_SIZE;
        StreamDecryptor dec = null;
        try (InputStream in = openInput(inPath)) {
            byte[] header = new byte[Stream.HEADER_LEN];
            int got = readFill(in, header);
            if (got < Stream.HEADER_LEN) {
                throw new CliError("input is too short to contain an FXS1 header");
            }
            // Validate the header up front for a clear error before touching output.
            Stream.decodeHeader(header);
            try {
                dec = new StreamDecryptor(variant, key, nonce, header, aad);
            } catch (IllegalArgumentException e) {
                throw nonceErr(e, variant);
            }

            try (OutputStream out = openOutput(outPath)) {
                // One-segment look-ahead: hold a segment until we know whether more
                // bytes follow. A segment is the last iff the next read yields zero.
                byte[] current = new byte[segLen];
                int curLen = readFill(in, current);
                while (true) {
                    byte[] next = new byte[segLen];
                    int nextLen = readFill(in, next);
                    boolean isLast = nextLen == 0;

                    byte[] segment = curLen == current.length ? current : Arrays.copyOf(current, curLen);
                    byte[] pt;
                    try {
                        pt = dec.decryptChunk(segment, isLast);
                    } catch (AuthenticationException | MalformedStreamException e) {
                        // Verify-before-emit failed: write nothing further, close the
                        // output, and remove a partial --out file.
                        out.flush();
                        throw new AuthFailure();
                    }
                    out.write(pt);

                    if (isLast) {
                        break;
                    }
                    current = next;
                    curLen = nextLen;
                }
                out.flush();
            } catch (AuthFailure e) {
                if (outPath != null) {
                    deleteQuietly(outPath);
                }
                throw new CliError("authentication failed");
            }
        } catch (MalformedStreamException e) {
            throw new CliError("input is not a valid FXS1 stream");
        } catch (IOException e) {
            throw new CliError("io error: " + e.getMessage());
        } finally {
            if (dec != null) {
                dec.wipe();
            }
        }
    }

    /**
     * Decrypt a libsodium secretstream file (interop). Read the 24-byte header, then
     * read fixed {@code chunk + A_LEN} byte messages, verify-and-decrypt each, and
     * stop at the FINAL tag. The chunk size must match the encrypter; a wrong size
     * fails the first message's authentication. On auth failure (or a truncated
     * stream), delete any --out file and exit 1. The stream is truncated if it ends
     * before a FINAL message.
     */
    private static void doDecryptSecretStream(byte[] key, int chunk, String inPath, String outPath)
            throws CliError {
        SecretStream.Pull pull = null;
        try (InputStream in = openInput(inPath)) {
            byte[] header = new byte[SecretStream.HEADER_LEN];
            int got = readFill(in, header);
            if (got < SecretStream.HEADER_LEN) {
                throw new CliError("input is too short to contain a secretstream header");
            }
            try {
                pull = new SecretStream.Pull(key, header);
            } catch (MalformedStreamException e) {
                throw new CliError("input is not a valid secretstream");
            }

            int segLen = chunk + SecretStream.A_LEN;
            try (OutputStream out = openOutput(outPath)) {
                byte[] buf = new byte[segLen];
                while (true) {
                    int n = readFill(in, buf);
                    if (n == 0) {
                        // Ran out of input before a FINAL message: truncated stream.
                        out.flush();
                        throw new StreamFailure("secretstream is truncated (no final message)");
                    }
                    byte[] message = n == buf.length ? buf : Arrays.copyOf(buf, n);
                    SecretStream.Message msg;
                    try {
                        msg = pull.pull(message, new byte[0]);
                    } catch (AuthenticationException e) {
                        out.flush();
                        throw new StreamFailure("authentication failed");
                    } catch (MalformedStreamException e) {
                        out.flush();
                        throw new StreamFailure("input is not a valid secretstream");
                    }
                    out.write(msg.plaintext());
                    if (msg.tag() == SecretStream.TAG_FINAL) {
                        break;
                    }
                }
                out.flush();
            } catch (StreamFailure e) {
                if (outPath != null) {
                    deleteQuietly(outPath);
                }
                throw new CliError(e.getMessage());
            }
        } catch (IOException e) {
            throw new CliError("io error: " + e.getMessage());
        } finally {
            if (pull != null) {
                pull.wipe();
            }
        }
    }

    /** Marker for an authentication failure inside decrypt, handled at the boundary. */
    private static final class AuthFailure extends IOException {
    }

    /** Carries a secretstream failure (auth or truncation) out to the --out cleanup. */
    private static final class StreamFailure extends IOException {
        StreamFailure(String message) {
            super(message);
        }
    }

    /** Read until {@code buf} is full or EOF; returns the number of bytes filled. */
    private static int readFill(InputStream in, byte[] buf) throws IOException {
        int filled = 0;
        while (filled < buf.length) {
            int n = in.read(buf, filled, buf.length - filled);
            if (n < 0) {
                break;
            }
            filled += n;
        }
        return filled;
    }

    private static InputStream openInput(String path) throws CliError {
        try {
            if (path == null) {
                return new BufferedInputStream(System.in);
            }
            return new BufferedInputStream(Files.newInputStream(Path.of(path)));
        } catch (IOException e) {
            throw new CliError("reading " + path + ": " + e.getMessage());
        }
    }

    private static OutputStream openOutput(String path) throws CliError {
        try {
            if (path == null) {
                return new BufferedOutputStream(System.out);
            }
            return new BufferedOutputStream(Files.newOutputStream(Path.of(path)));
        } catch (IOException e) {
            throw new CliError("writing " + path + ": " + e.getMessage());
        }
    }

    private static void deleteQuietly(String path) {
        try {
            Files.deleteIfExists(Path.of(path));
        } catch (IOException ignored) {
            // Best-effort cleanup.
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

    private static final class CliError extends Exception {
        CliError(String message) {
            super(message);
        }
    }
}
