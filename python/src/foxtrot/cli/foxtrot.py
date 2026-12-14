"""The foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio,
using the FXS1 chunked streaming format. It supports the ChaCha8/12/20-Poly1305 and
XChaCha20-Poly1305 variants via --variant, using only the standard library plus the
foxtrot package.

The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see the
foxtrot.stream module. Both directions run in constant memory and work on pipes:
encrypt writes the header then each chunk's ct || tag as it is sealed, and decrypt
verifies each chunk before releasing its plaintext. The Rust, Go, and TypeScript
foxtrot CLIs use the identical format and variants, so their outputs decrypt across
all ports.
"""

from __future__ import annotations

import os
import sys

from ..chacha20poly1305 import AuthError, NonceSizeError, Variant
from ..stream import (
    CHUNK_SIZE,
    HEADER_LEN,
    MalformedStreamError,
    StreamDecryptor,
    StreamEncryptor,
)
from ..chacha20poly1305 import TAG_SIZE
from .. import secretstream as ss

VERSION = "0.1.0"

USAGE = """foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)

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
released. A key and nonce must never be reused together for two different messages."""

_VARIANTS = {
    "": Variant.CHACHA20_POLY1305,
    "chacha20": Variant.CHACHA20_POLY1305,
    "chacha8": Variant.CHACHA8_POLY1305,
    "chacha12": Variant.CHACHA12_POLY1305,
    "xchacha20": Variant.XCHACHA20_POLY1305,
}

# Read plaintext in CHUNK_SIZE blocks so the encryptor seals one chunk per read.
_READ_SIZE = CHUNK_SIZE
# A full ciphertext segment on disk is one chunk plus its 16-byte tag.
_SEGMENT_SIZE = CHUNK_SIZE + TAG_SIZE
# Default secretstream message (chunk) size, in bytes, for --format secretstream.
_DEFAULT_SS_CHUNK = 4096


class _CliError(Exception):
    pass


class _AuthFailure(Exception):
    """Internal signal: a chunk failed authentication during decrypt."""


def _unhex(s: str) -> bytes:
    return bytes.fromhex("".join(s.split()))


def _wipe(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable secret buffer."""
    for i in range(len(buf)):
        buf[i] = 0


def _parse_chunk_size(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise _CliError("--chunk-size must be a positive integer")
    if n <= 0:
        raise _CliError("--chunk-size must be a positive integer")
    return n


def _parse_variant(name: str) -> Variant:
    try:
        return _VARIANTS[name]
    except KeyError:
        raise _CliError(
            f'unknown variant "{name}" (chacha8|chacha12|chacha20|xchacha20)'
        )


def _open_reader(path: str):
    if not path:
        return sys.stdin.buffer, False
    try:
        return open(path, "rb"), True
    except OSError as e:
        raise _CliError(f"reading {path}: {e.strerror or e}")


def _open_writer(path: str):
    if not path:
        return sys.stdout.buffer, False
    try:
        return open(path, "wb"), True
    except OSError as e:
        raise _CliError(f"writing {path}: {e.strerror or e}")


def _read_fill(reader, size: int) -> bytes:
    """Read up to ``size`` bytes, looping until ``size`` is filled or EOF. A pipe
    can return short reads, so a single ``read`` is not enough."""
    chunks = []
    remaining = size
    while remaining > 0:
        block = reader.read(remaining)
        if not block:
            break
        chunks.append(block)
        remaining -= len(block)
    return b"".join(chunks)


def _do_encrypt(variant, key, nonce, aad, in_path, out_path) -> None:
    """Write the header, read plaintext one chunk at a time, seal each chunk, and
    write ct || tag as it comes. Constant memory; works on pipes."""
    try:
        enc = StreamEncryptor(variant, key, nonce, aad)
    except NonceSizeError:
        raise _nonce_error(variant)

    reader, close_reader = _open_reader(in_path)
    writer, close_writer = _open_writer(out_path)
    try:
        writer.write(enc.header)
        while True:
            data = _read_fill(reader, _READ_SIZE)
            if not data:
                break
            out = enc.update(data)
            if out:
                writer.write(out)
            if len(data) < _READ_SIZE:
                break
        writer.write(enc.finalize())
        writer.flush()
    finally:
        if close_reader:
            reader.close()
        if close_writer:
            writer.close()


def _do_decrypt(variant, key, nonce, aad, in_path, out_path) -> None:
    """Read the 9-byte header, build the decryptor, then read segments of
    CHUNK_SIZE + TAG_SIZE bytes with one-segment look-ahead to mark the last.
    Verify each chunk before writing it. On auth failure, delete any --out file and
    fail. Constant memory; works on pipes."""
    reader, close_reader = _open_reader(in_path)
    writer = None
    close_writer = False
    try:
        header = _read_fill(reader, HEADER_LEN)
        if len(header) < HEADER_LEN:
            raise _CliError("input is too short to contain an FXS1 header")

        try:
            dec = StreamDecryptor(variant, key, nonce, header, aad)
        except MalformedStreamError:
            raise _CliError("input is not a valid FXS1 stream")
        except NonceSizeError:
            raise _nonce_error(variant)

        writer, close_writer = _open_writer(out_path)

        # One-segment look-ahead: hold a segment until we know whether more bytes
        # follow. A segment is the last iff the read after it yields nothing.
        current = _read_fill(reader, _SEGMENT_SIZE)
        while True:
            nxt = _read_fill(reader, _SEGMENT_SIZE)
            is_last = len(nxt) == 0
            try:
                pt = dec.decrypt_chunk(current, is_last)
            except (AuthError, MalformedStreamError):
                raise _AuthFailure()
            writer.write(pt)
            if is_last:
                break
            current = nxt
        writer.flush()
    except _AuthFailure:
        # Verify-before-emit failed: nothing further is written. Close the writer
        # and remove a partial --out file before reporting.
        if writer is not None and close_writer:
            writer.close()
            close_writer = False
        if out_path:
            try:
                os.remove(out_path)
            except OSError:
                pass
        raise _CliError("authentication failed")
    finally:
        if close_reader:
            reader.close()
        if writer is not None and close_writer:
            writer.close()


def _do_decrypt_secretstream(key, chunk_size, in_path, out_path) -> None:
    """Decrypt a libsodium secretstream file (interop). Read the 24-byte header,
    then read fixed chunk + A_LEN byte messages, verify-and-decrypt each, and stop
    at the FINAL tag. The chunk size must match the encrypter; a wrong size fails
    the first message's authentication. On auth failure, delete any --out file. The
    stream is truncated if it ends before a FINAL message."""
    reader, close_reader = _open_reader(in_path)
    writer = None
    close_writer = False
    puller = None
    try:
        header = _read_fill(reader, ss.HEADER_LEN)
        if len(header) < ss.HEADER_LEN:
            raise _CliError("input is too short to contain a secretstream header")

        try:
            puller = ss.SecretStreamPull(bytes(key), header)
        except ss.MalformedStreamError:
            raise _CliError("input is not a valid secretstream")

        writer, close_writer = _open_writer(out_path)
        seg_len = chunk_size + ss.A_LEN
        while True:
            message = _read_fill(reader, seg_len)
            if not message:
                # Ran out of input before a FINAL message: truncated stream.
                raise _AuthFailure("secretstream is truncated (no final message)")
            try:
                plaintext, tag = puller.pull(message, b"")
            except (ss.AuthError, ss.MalformedStreamError):
                raise _AuthFailure("authentication failed")
            writer.write(plaintext)
            if tag == ss.TAG_FINAL:
                break
        writer.flush()
    except _AuthFailure as e:
        # Verify-before-emit (or truncation): remove any partial --out file.
        if writer is not None and close_writer:
            writer.close()
            close_writer = False
        if out_path:
            try:
                os.remove(out_path)
            except OSError:
                pass
        raise _CliError(str(e))
    finally:
        if puller is not None:
            puller.close()
        if close_reader:
            reader.close()
        if writer is not None and close_writer:
            writer.close()


def _nonce_error(variant: Variant) -> _CliError:
    n = variant.nonce_size()
    return _CliError(
        f"--nonce must be {n} bytes ({n * 2} hex chars) for this variant"
    )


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
    format_name = ""
    chunk_str = ""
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
        elif flag == "--format":
            format_name = val()
        elif flag == "--chunk-size":
            chunk_str = val()
        elif flag == "--in":
            in_path = val()
        elif flag == "--out":
            out_path = val()
        else:
            raise _CliError(f'unknown option "{flag}"\n\n{USAGE}')
        i += 1

    # The libsodium secretstream interop path: decrypt only, key + chunk size, no
    # nonce/variant/aad. (See foxtrot.secretstream.)
    if format_name == "secretstream":
        if encrypting:
            raise _CliError(
                "--format secretstream is decrypt-only "
                "(foxtrot does not produce secretstream files)"
            )
        if not key_hex:
            raise _CliError("--key is required")
        try:
            # Hold the key in a mutable buffer so it can be wiped after use.
            key = bytearray(_unhex(key_hex))
        except ValueError as e:
            raise _CliError(f"key: {e}")
        if len(key) != 32:
            raise _CliError(f"key must be 32 bytes, got {len(key)}")
        chunk_size = (
            _DEFAULT_SS_CHUNK if chunk_str == "" else _parse_chunk_size(chunk_str)
        )
        try:
            _do_decrypt_secretstream(key, chunk_size, in_path, out_path)
        finally:
            _wipe(key)
        return
    if format_name not in ("", "fxs1"):
        raise _CliError(f'unknown --format "{format_name}" (fxs1|secretstream)')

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

    try:
        if encrypting:
            _do_encrypt(variant, bytes(key), nonce, aad, in_path, out_path)
        else:
            _do_decrypt(variant, bytes(key), nonce, aad, in_path, out_path)
    finally:
        # Best-effort wipe of the key buffer we own (see README on limitations).
        _wipe(key)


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
