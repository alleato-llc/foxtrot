// foxtrot CLI: ChaCha20-Poly1305 (RFC 8439) authenticated encryption over files
// or stdio. Node only (uses node:fs); no third-party runtime dependencies.
//
// The on-disk layout is the standard combined-AEAD framing: encrypt writes the
// ciphertext followed by the 16-byte tag, and decrypt expects the same. The Rust
// and Go foxtrot CLIs use the identical layout, so their outputs decrypt across
// all three.

import { readFileSync, writeFileSync } from "node:fs";
import { seal, open, TAG_LEN } from "../chacha20poly1305";
import { hexToBytes } from "../bytes";

const VERSION = "0.1.0";

const USAGE = `foxtrot - ChaCha20-Poly1305 (RFC 8439) authenticated encryption

USAGE:
    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--aad <hex>] [--in <path>] [--out <path>]

ARGS:
    encrypt    input is plaintext; output is ciphertext followed by the 16-byte tag
    decrypt    input is ciphertext followed by the 16-byte tag; output is plaintext

OPTIONS:
    --key <hex>      32-byte key, hex-encoded (64 hex chars)   [required]
    --nonce <hex>    12-byte nonce, hex-encoded (24 hex chars) [required]
    --aad <hex>      associated data, hex-encoded              [default: empty]
    --in <path>      input file                                [default: stdin]
    --out <path>     output file                               [default: stdout]
    -h, --help       print this help and exit
    --version        print the version and exit

A key and nonce must never be reused together for two different messages.`;

function fail(msg: string): never {
  process.stderr.write(`foxtrot: ${msg}\n`);
  process.exit(1);
}

function fixed(bytes: Uint8Array, len: number, what: string): Uint8Array {
  if (bytes.length !== len) fail(`${what} must be ${len} bytes, got ${bytes.length}`);
  return bytes;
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
      case "--in": inPath = val(); break;
      case "--out": outPath = val(); break;
      default: fail(`unknown option '${flag}'\n\n${USAGE}`);
    }
  }

  if (keyHex === undefined) fail("--key is required");
  if (nonceHex === undefined) fail("--nonce is required");
  const key = fixed(hexToBytes(keyHex), 32, "key");
  const nonce = fixed(hexToBytes(nonceHex), 12, "nonce");
  const aad = aadHex === undefined ? new Uint8Array(0) : hexToBytes(aadHex);

  // fd 0 is stdin; readFileSync on it returns all of stdin as a Buffer.
  const input = new Uint8Array(inPath === undefined ? readFileSync(0) : readFileSync(inPath));

  let output: Uint8Array;
  if (encrypting) {
    const [ct, tag] = seal(key, nonce, aad, input);
    output = new Uint8Array(ct.length + tag.length);
    output.set(ct, 0);
    output.set(tag, ct.length);
  } else {
    if (input.length < TAG_LEN) fail("input is too short to contain a tag");
    const ct = input.subarray(0, input.length - TAG_LEN);
    const tag = input.subarray(input.length - TAG_LEN);
    try {
      output = open(key, nonce, aad, ct, tag);
    } catch {
      fail("authentication failed");
    }
  }

  if (outPath === undefined) process.stdout.write(output);
  else writeFileSync(outPath, output);
}

main(process.argv.slice(2));
