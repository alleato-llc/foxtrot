"""The signet CLI: a Poly1305 one-time MAC (RFC 8439) over a file or stdin. It uses
only the standard library plus the foxtrot poly1305 module.

Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message. Reusing a
key for a second message leaks the key and is a complete break. This tool exposes
the raw primitive; for general use prefer the foxtrot AEAD, which derives a fresh
one-time key per message.
"""

from __future__ import annotations

import hmac
import sys

from .. import poly1305

VERSION = "0.1.0"
TAG_SIZE = 16

USAGE = """signet - Poly1305 one-time MAC (RFC 8439)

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

With no --verify, prints the tag as lowercase hex."""


class _CliError(Exception):
    pass


def _unhex(s: str) -> bytes:
    return bytes.fromhex("".join(s.split()))


def _wipe(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable secret buffer."""
    for i in range(len(buf)):
        buf[i] = 0


def _read_input(path: str) -> bytes:
    if not path:
        return sys.stdin.buffer.read()
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise _CliError(f"reading {path}: {e.strerror or e}")


def _run(args: list[str]) -> bool:
    """Returns ok=False only for a clean verification mismatch (exit 1, no error)."""
    for a in args:
        if a in ("-h", "--help"):
            print(USAGE)
            return True
        if a == "--version":
            print("signet " + VERSION)
            return True

    key_hex = in_path = verify_hex = ""
    i = 0
    while i < len(args):
        flag = args[i]

        def val() -> str:
            nonlocal i
            if i + 1 >= len(args):
                raise _CliError(f"{flag} needs a value")
            i += 1
            return args[i]

        if flag == "--key":
            key_hex = val()
        elif flag == "--in":
            in_path = val()
        elif flag == "--verify":
            verify_hex = val()
        else:
            raise _CliError(f'unknown option "{flag}"\n\n{USAGE}')
        i += 1

    if not key_hex:
        raise _CliError("--key is required")
    try:
        # Hold the key in a mutable buffer so it can be wiped after use.
        key = bytearray(_unhex(key_hex))
    except ValueError as e:
        raise _CliError(f"key: {e}")
    if len(key) != 32:
        raise _CliError(f"key must be 32 bytes, got {len(key)}")

    message = _read_input(in_path)
    try:
        tag = poly1305.mac(key, message)
    finally:
        # Best-effort wipe of the key buffer we own (see README on limitations).
        _wipe(key)

    if not verify_hex:
        print(tag.hex())
        return True

    try:
        expected = _unhex(verify_hex)
    except ValueError as e:
        raise _CliError(f"verify: {e}")
    if len(expected) != TAG_SIZE:
        raise _CliError(f"expected tag must be {TAG_SIZE} bytes, got {len(expected)}")
    return hmac.compare_digest(tag, expected)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        ok = _run(args)
    except _CliError as e:
        print(f"signet: {e}", file=sys.stderr)
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
