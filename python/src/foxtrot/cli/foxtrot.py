"""The foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio.
It supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via
--variant, using only the standard library plus the foxtrot package.

The on-disk layout is the standard combined-AEAD framing: encrypt writes the
ciphertext followed by the 16-byte tag, and decrypt expects the same. The Rust, Go,
and TypeScript foxtrot CLIs use the identical layout and variants, so their outputs
decrypt across all ports.
"""

from __future__ import annotations

import sys

from .. import chacha20poly1305 as aead
from ..chacha20poly1305 import AuthError, NonceSizeError, Variant

VERSION = "0.1.0"

USAGE = """foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)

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

A key and nonce must never be reused together for two different messages."""

_VARIANTS = {
    "": Variant.CHACHA20_POLY1305,
    "chacha20": Variant.CHACHA20_POLY1305,
    "chacha8": Variant.CHACHA8_POLY1305,
    "chacha12": Variant.CHACHA12_POLY1305,
    "xchacha20": Variant.XCHACHA20_POLY1305,
}


class _CliError(Exception):
    pass


def _unhex(s: str) -> bytes:
    return bytes.fromhex("".join(s.split()))


def _wipe(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable secret buffer."""
    for i in range(len(buf)):
        buf[i] = 0


def _parse_variant(name: str) -> Variant:
    try:
        return _VARIANTS[name]
    except KeyError:
        raise _CliError(
            f'unknown variant "{name}" (chacha8|chacha12|chacha20|xchacha20)'
        )


def _read_input(path: str) -> bytes:
    if not path:
        return sys.stdin.buffer.read()
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise _CliError(f"reading {path}: {e.strerror or e}")


def _write_output(path: str, data: bytes) -> None:
    if not path:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    try:
        with open(path, "wb") as f:
            f.write(data)
    except OSError as e:
        raise _CliError(f"writing {path}: {e.strerror or e}")


def _run(args: list[str]) -> None:
    for a in args:
        if a in ("-h", "--help"):
            print(USAGE)
            return
        if a == "--version":
            print("foxtrot " + VERSION)
            return

    if not args:
        raise _CliError(f"missing command\n\n{USAGE}")
    cmd = args[0]
    if cmd == "encrypt":
        encrypting = True
    elif cmd == "decrypt":
        encrypting = False
    else:
        raise _CliError(f'unknown command "{cmd}"\n\n{USAGE}')

    key_hex = nonce_hex = aad_hex = variant_name = in_path = out_path = ""
    rest = args[1:]
    i = 0
    while i < len(rest):
        flag = rest[i]

        def val() -> str:
            nonlocal i
            if i + 1 >= len(rest):
                raise _CliError(f"{flag} needs a value")
            i += 1
            return rest[i]

        if flag == "--key":
            key_hex = val()
        elif flag == "--nonce":
            nonce_hex = val()
        elif flag == "--aad":
            aad_hex = val()
        elif flag == "--variant":
            variant_name = val()
        elif flag == "--in":
            in_path = val()
        elif flag == "--out":
            out_path = val()
        else:
            raise _CliError(f'unknown option "{flag}"\n\n{USAGE}')
        i += 1

    variant = _parse_variant(variant_name)

    if not key_hex:
        raise _CliError("--key is required")
    if not nonce_hex:
        raise _CliError("--nonce is required")
    try:
        # Hold the key in a mutable buffer so it can be wiped after use.
        key = bytearray(_unhex(key_hex))
    except ValueError as e:
        raise _CliError(f"key: {e}")
    if len(key) != 32:
        raise _CliError(f"key must be 32 bytes, got {len(key)}")
    try:
        nonce = _unhex(nonce_hex)
    except ValueError as e:
        raise _CliError(f"nonce: {e}")
    aad = b""
    if aad_hex:
        try:
            aad = _unhex(aad_hex)
        except ValueError as e:
            raise _CliError(f"aad: {e}")

    data = _read_input(in_path)

    try:
        if encrypting:
            ct, tag = aead.seal(variant, key, nonce, aad, data)
            output = ct + tag
        else:
            if len(data) < aead.TAG_SIZE:
                raise _CliError("input is too short to contain a tag")
            ct = data[: len(data) - aead.TAG_SIZE]
            tag = data[len(data) - aead.TAG_SIZE :]
            output = aead.open(variant, key, nonce, aad, ct, tag)
    except NonceSizeError:
        n = variant.nonce_size()
        raise _CliError(
            f"--nonce must be {n} bytes ({n * 2} hex chars) for this variant"
        )
    except AuthError:
        raise _CliError("authentication failed")
    finally:
        # Best-effort wipe of the key buffer we own (see README on limitations).
        _wipe(key)

    _write_output(out_path, output)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        _run(args)
    except _CliError as e:
        print(f"foxtrot: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
