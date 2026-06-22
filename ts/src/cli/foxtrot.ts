// foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio.
// Supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via
// --variant. Node only (uses node:fs); no third-party runtime dependencies.
//
// The on-disk layout is the standard combined-AEAD framing: encrypt writes the
// ciphertext followed by the 16-byte tag, and decrypt expects the same. The Rust
// and Go foxtrot CLIs use the identical layout and variants, so their outputs
// decrypt across all three.

import { readFileSync, writeFileSync } from "node:fs";
import {
  seal,
  open,
  nonceLen,
  AuthError,
  NonceLengthError,
  TAG_LEN,
  type Variant,
} from "../chacha20poly1305";
import { hexToBytes } from "../bytes";

const VERSION = "0.1.0";
const VARIANTS: Variant[] = ["chacha8", "chacha12", "chacha20", "xchacha20"];

const USAGE = `foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)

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

A key and nonce must never be reused together for two different messages.`;

function fail(msg: string): never {
  process.stderr.write(`foxtrot: ${msg}\n`);
  process.exit(1);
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
      case "--in": inPath = val(); break;
      case "--out": outPath = val(); break;
      default: fail(`unknown option '${flag}'\n\n${USAGE}`);
    }
  }

  if (keyHex === undefined) fail("--key is required");
  if (nonceHex === undefined) fail("--nonce is required");
  const key = hexToBytes(keyHex);
  if (key.length !== 32) fail(`key must be 32 bytes, got ${key.length}`);
  const nonce = hexToBytes(nonceHex);
  const aad = aadHex === undefined ? new Uint8Array(0) : hexToBytes(aadHex);

  // fd 0 is stdin; readFileSync on it returns all of stdin as a Buffer.
  const input = new Uint8Array(inPath === undefined ? readFileSync(0) : readFileSync(inPath));

  let output: Uint8Array;
  try {
    if (encrypting) {
      const [ct, tag] = seal(variant, key, nonce, aad, input);
      output = new Uint8Array(ct.length + tag.length);
      output.set(ct, 0);
      output.set(tag, ct.length);
    } else {
      if (input.length < TAG_LEN) fail("input is too short to contain a tag");
      const ct = input.subarray(0, input.length - TAG_LEN);
      const tag = input.subarray(input.length - TAG_LEN);
      output = open(variant, key, nonce, aad, ct, tag);
    }
  } catch (e) {
    if (e instanceof NonceLengthError) {
      const n = nonceLen(variant);
      fail(`--nonce must be ${n} bytes (${n * 2} hex chars) for this variant`);
    }
    if (e instanceof AuthError) fail("authentication failed");
    throw e;
  } finally {
    // Best-effort: overwrite the decoded key buffer. This is weak in a GC runtime
    // (V8 may have copied the bytes, and the --key string cannot be wiped); there
    // is no memory locking. Defense in depth, not a guarantee.
    key.fill(0);
  }

  if (outPath === undefined) process.stdout.write(output);
  else writeFileSync(outPath, output);
}

main(process.argv.slice(2));
