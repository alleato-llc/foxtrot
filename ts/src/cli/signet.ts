// signet CLI: Poly1305 one-time MAC (RFC 8439) over a file or stdin. Node only.
//
// Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message.
// Reusing a key for a second message leaks the key and is a complete break. This
// tool exposes the raw primitive; for general use prefer the foxtrot AEAD, which
// derives a fresh one-time key per message.

import { readFileSync } from "node:fs";
import { mac } from "../poly1305";
import { hexToBytes, bytesToHex, equalBytes } from "../bytes";

const VERSION = "0.1.0";
const TAG_LEN = 16;

const USAGE = `signet - Poly1305 one-time MAC (RFC 8439)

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

With no --verify, prints the tag as lowercase hex.`;

function fail(msg: string): never {
  process.stderr.write(`signet: ${msg}\n`);
  process.exit(1);
}

function main(argv: string[]): void {
  if (argv.some((a) => a === "-h" || a === "--help")) {
    process.stdout.write(USAGE + "\n");
    return;
  }
  if (argv.some((a) => a === "--version")) {
    process.stdout.write(`signet ${VERSION}\n`);
    return;
  }

  let keyHex: string | undefined;
  let inPath: string | undefined;
  let verifyHex: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const val = (): string => {
      if (i + 1 >= argv.length) fail(`${flag} needs a value`);
      return argv[++i];
    };
    switch (flag) {
      case "--key": keyHex = val(); break;
      case "--in": inPath = val(); break;
      case "--verify": verifyHex = val(); break;
      default: fail(`unknown option '${flag}'\n\n${USAGE}`);
    }
  }

  if (keyHex === undefined) fail("--key is required");
  const key = hexToBytes(keyHex);
  if (key.length !== 32) fail(`key must be 32 bytes, got ${key.length}`);

  // fd 0 is stdin; readFileSync on it returns all of stdin as a Buffer.
  const message = new Uint8Array(inPath === undefined ? readFileSync(0) : readFileSync(inPath));
  const tag = mac(key, message);
  // Best-effort: overwrite the decoded key now that the tag is computed. Weak in a
  // GC runtime (V8 may have copied it; the --key string cannot be wiped) and there
  // is no memory locking. Defense in depth, not a guarantee.
  key.fill(0);

  if (verifyHex === undefined) {
    process.stdout.write(bytesToHex(tag) + "\n");
    return;
  }

  const expected = hexToBytes(verifyHex);
  if (expected.length !== TAG_LEN) fail(`expected tag must be ${TAG_LEN} bytes, got ${expected.length}`);
  process.exit(equalBytes(tag, expected) ? 0 : 1);
}

main(process.argv.slice(2));
