// foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio,
// using the FXS1 chunked streaming format. Supports the ChaCha8/12/20-Poly1305
// and XChaCha20-Poly1305 variants via --variant. Node only (uses node:fs); no
// third-party runtime dependencies.
//
// The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see
// ../stream. Both directions run in constant memory and work on pipes: encrypt
// writes the header then each chunk's `ct || tag` as it is sealed, and decrypt
// verifies each chunk before releasing its plaintext. The Rust and Go foxtrot
// CLIs use the identical format and variants, so their outputs decrypt across all
// three.

import { openSync, readSync, writeSync, closeSync, unlinkSync } from "node:fs";
import {
  StreamEncryptor,
  StreamDecryptor,
  MalformedStreamError,
  CHUNK_SIZE,
  HEADER_LEN,
} from "../stream";
import { AuthError, NonceLengthError, TAG_LEN, type Variant } from "../chacha20poly1305";
import {
  SecretStreamPull,
  A_LEN as SS_A_LEN,
  HEADER_LEN as SS_HEADER_LEN,
  TAG_FINAL,
  MalformedStreamError as SSMalformedStreamError,
  AuthError as SSAuthError,
} from "../secretstream";
import { hexToBytes } from "../bytes";

const VERSION = "0.1.0";
const VARIANTS: Variant[] = ["chacha8", "chacha12", "chacha20", "xchacha20"];

const USAGE = `foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)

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
released. A key and nonce must never be reused together for two different messages.`;

function fail(msg: string): never {
  process.stderr.write(`foxtrot: ${msg}\n`);
  process.exit(1);
}

// Read exactly buf.length bytes into buf, or fewer at EOF. Returns the count.
function readFill(fd: number, buf: Uint8Array): number {
  let filled = 0;
  while (filled < buf.length) {
    let n: number;
    try {
      n = readSync(fd, buf, filled, buf.length - filled, null);
    } catch (e) {
      const err = e as NodeJS.ErrnoException;
      if (err.code === "EINTR" || err.code === "EAGAIN") continue;
      throw e;
    }
    if (n === 0) break;
    filled += n;
  }
  return filled;
}

function writeAll(fd: number, buf: Uint8Array): void {
  let off = 0;
  while (off < buf.length) {
    off += writeSync(fd, buf, off, buf.length - off, null);
  }
}

function openReader(path: string | undefined): number {
  if (path === undefined) return 0; // stdin
  try {
    return openSync(path, "r");
  } catch {
    fail(`reading ${path}: cannot open file`);
  }
}

function openWriter(path: string | undefined): number {
  if (path === undefined) return 1; // stdout
  try {
    return openSync(path, "w");
  } catch {
    fail(`writing ${path}: cannot open file`);
  }
}

function closeIfFile(fd: number): void {
  if (fd > 2) {
    try {
      closeSync(fd);
    } catch {
      /* ignore */
    }
  }
}

// Encrypt: write the header, read CHUNK_SIZE plaintext at a time, feed the
// encryptor, write each emitted segment, then write finalize(). Constant memory.
function doEncrypt(
  variant: Variant,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  inPath: string | undefined,
  outPath: string | undefined,
): void {
  let enc: StreamEncryptor;
  try {
    enc = new StreamEncryptor(variant, key, nonce, aad);
  } catch (e) {
    return handleSetupError(e, variant);
  }

  const inFd = openReader(inPath);
  const outFd = openWriter(outPath);
  try {
    writeAll(outFd, enc.header);
    const buf = new Uint8Array(CHUNK_SIZE);
    for (;;) {
      const n = readFill(inFd, buf);
      if (n === 0) break;
      const out = enc.update(buf.subarray(0, n));
      if (out.length > 0) writeAll(outFd, out);
      if (n < buf.length) break;
    }
    writeAll(outFd, enc.finalize());
  } finally {
    closeIfFile(inFd);
    closeIfFile(outFd);
  }
}

// Decrypt: read the 9-byte header, build the decryptor, then read segments of
// CHUNK_SIZE + TAG_LEN bytes with one-segment look-ahead to mark the last. Verify
// each chunk before writing it. On auth failure, delete any --out file and exit 1.
function doDecrypt(
  variant: Variant,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  inPath: string | undefined,
  outPath: string | undefined,
): void {
  const inFd = openReader(inPath);

  const header = new Uint8Array(HEADER_LEN);
  const got = readFill(inFd, header);
  if (got < HEADER_LEN) {
    closeIfFile(inFd);
    fail("input is too short to contain an FXS1 header");
  }

  let dec: StreamDecryptor;
  try {
    dec = new StreamDecryptor(variant, key, nonce, header, aad);
  } catch (e) {
    closeIfFile(inFd);
    return handleSetupError(e, variant);
  }

  const outFd = openWriter(outPath);
  const segLen = CHUNK_SIZE + TAG_LEN;

  // One-segment look-ahead: hold a segment until we know whether more bytes
  // follow. A segment is the last iff the read after it yields nothing.
  let current = new Uint8Array(segLen);
  let curLen = readFill(inFd, current);

  try {
    for (;;) {
      const next = new Uint8Array(segLen);
      const nextLen = readFill(inFd, next);
      const isLast = nextLen === 0;

      let pt: Uint8Array;
      try {
        pt = dec.decryptChunk(current.subarray(0, curLen), isLast);
      } catch (e) {
        if (e instanceof AuthError || e instanceof MalformedStreamError) {
          // Verify-before-emit failed: nothing further is written. Close and
          // remove a partial --out file before exiting.
          closeIfFile(outFd);
          if (outPath !== undefined) {
            try {
              unlinkSync(outPath);
            } catch {
              /* ignore */
            }
          }
          closeIfFile(inFd);
          fail("authentication failed");
        }
        throw e;
      }
      writeAll(outFd, pt);

      if (isLast) break;
      current = next;
      curLen = nextLen;
    }
  } finally {
    closeIfFile(inFd);
    closeIfFile(outFd);
  }
}

// Decrypt a libsodium secretstream file (interop). Read the 24-byte header, then
// read fixed `chunk + A_LEN` byte messages, verify-and-decrypt each, and stop at
// the FINAL tag. The chunk size must match the encrypter; a wrong size fails the
// first message's authentication. On auth failure, delete any --out file. The
// stream is truncated if it ends before a FINAL message.
function doDecryptSecretstream(
  key: Uint8Array,
  chunk: number,
  inPath: string | undefined,
  outPath: string | undefined,
): void {
  const inFd = openReader(inPath);

  const header = new Uint8Array(SS_HEADER_LEN);
  const got = readFill(inFd, header);
  if (got < SS_HEADER_LEN) {
    closeIfFile(inFd);
    fail("input is too short to contain a secretstream header");
  }

  let pull: SecretStreamPull;
  try {
    pull = new SecretStreamPull(key, header);
  } catch (e) {
    closeIfFile(inFd);
    if (e instanceof SSMalformedStreamError) fail("input is not a valid secretstream");
    throw e;
  }

  const outFd = openWriter(outPath);
  const segLen = chunk + SS_A_LEN;
  const buf = new Uint8Array(segLen);
  const noAd = new Uint8Array(0);

  const cleanup = (): void => {
    closeIfFile(outFd);
    if (outPath !== undefined) {
      try {
        unlinkSync(outPath);
      } catch {
        /* ignore */
      }
    }
    closeIfFile(inFd);
  };

  try {
    for (;;) {
      const n = readFill(inFd, buf);
      if (n === 0) {
        // Ran out of input before a FINAL message: truncated stream.
        cleanup();
        fail("secretstream is truncated (no final message)");
      }

      let result: { plaintext: Uint8Array; tag: number };
      try {
        result = pull.pull(buf.subarray(0, n), noAd);
      } catch (e) {
        if (e instanceof SSAuthError) {
          cleanup();
          fail("authentication failed");
        }
        if (e instanceof SSMalformedStreamError) {
          cleanup();
          fail("input is not a valid secretstream");
        }
        throw e;
      }
      writeAll(outFd, result.plaintext);
      if (result.tag === TAG_FINAL) break;
    }
  } finally {
    closeIfFile(inFd);
    closeIfFile(outFd);
  }
}

function handleSetupError(e: unknown, variant: Variant): never {
  if (e instanceof NonceLengthError || e instanceof MalformedStreamError) {
    // MalformedStreamError carries the bad-nonce detail for the wrong-length case;
    // strip the "foxtrot: " prefix that fail() re-adds.
    fail((e as Error).message.replace(/^foxtrot: /, ""));
  }
  throw e;
}

function main(argv: string[]): void {
  if (argv.some((a) => a === "-h" || a === "--help")) {
    process.stdout.write(USAGE + "\n");
    return;
  }
  if (argv.some((a) => a === "--version")) {
    process.stdout.write(`foxtrot ${VERSION}\n`);
    return;
  }

  const cmd = argv[0];
  if (cmd === undefined) fail(`missing command\n\n${USAGE}`);
  if (cmd !== "encrypt" && cmd !== "decrypt") fail(`unknown command '${cmd}'\n\n${USAGE}`);
  const encrypting = cmd === "encrypt";

  let keyHex: string | undefined;
  let nonceHex: string | undefined;
  let aadHex: string | undefined;
  let variant: Variant = "chacha20";
  let format = "fxs1";
  let chunkStr: string | undefined;
  let inPath: string | undefined;
  let outPath: string | undefined;

  const rest = argv.slice(1);
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    const val = (): string => {
      if (i + 1 >= rest.length) fail(`${flag} needs a value`);
      return rest[++i];
    };
    switch (flag) {
      case "--key": keyHex = val(); break;
      case "--nonce": nonceHex = val(); break;
      case "--aad": aadHex = val(); break;
      case "--variant": {
        const v = val();
        if (!VARIANTS.includes(v as Variant)) {
          fail(`unknown variant '${v}' (chacha8|chacha12|chacha20|xchacha20)`);
        }
        variant = v as Variant;
        break;
      }
      case "--format": format = val(); break;
      case "--chunk-size": chunkStr = val(); break;
      case "--in": inPath = val(); break;
      case "--out": outPath = val(); break;
      default: fail(`unknown option '${flag}'\n\n${USAGE}`);
    }
  }

  if (keyHex === undefined) fail("--key is required");
  const key = hexToBytes(keyHex);
  if (key.length !== 32) fail(`key must be 32 bytes, got ${key.length}`);

  // The libsodium secretstream interop path: decrypt only, key + chunk size, no
  // nonce/variant/aad. (See ../secretstream.)
  if (format === "secretstream") {
    try {
      if (encrypting) {
        fail(
          "--format secretstream is decrypt-only (foxtrot does not produce secretstream files)",
        );
      }
      let chunk = 4096;
      if (chunkStr !== undefined) {
        chunk = Number(chunkStr);
        if (!Number.isInteger(chunk) || chunk <= 0) {
          fail("--chunk-size must be a positive integer");
        }
      }
      doDecryptSecretstream(key, chunk, inPath, outPath);
    } finally {
      key.fill(0);
    }
    return;
  }
  if (format !== "fxs1") fail(`unknown --format '${format}' (fxs1|secretstream)`);

  if (nonceHex === undefined) fail("--nonce is required");
  const nonce = hexToBytes(nonceHex);
  const aad = aadHex === undefined ? new Uint8Array(0) : hexToBytes(aadHex);

  try {
    if (encrypting) doEncrypt(variant, key, nonce, aad, inPath, outPath);
    else doDecrypt(variant, key, nonce, aad, inPath, outPath);
  } finally {
    // Best-effort: overwrite the decoded key buffer. This is weak in a GC runtime
    // (V8 may have copied the bytes, and the --key string cannot be wiped); there
    // is no memory locking. Defense in depth, not a guarantee.
    key.fill(0);
  }
}

main(process.argv.slice(2));
