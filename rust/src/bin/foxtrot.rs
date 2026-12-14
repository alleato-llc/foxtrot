//! foxtrot CLI: ChaCha-Poly1305 authenticated encryption over files or stdio,
//! using the FXS1 chunked streaming format. Supports the ChaCha8/12/20-Poly1305
//! and XChaCha20-Poly1305 variants via `--variant`. Dependency-free; argument
//! parsing and hex are done by hand.
//!
//! The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see the
//! `foxtrot::stream` module. Both directions run in constant memory and work on
//! pipes: `encrypt` writes the header then each chunk's `ct || tag` as it is
//! sealed, and `decrypt` verifies each chunk before releasing its plaintext. The Go
//! and TypeScript foxtrot CLIs use the identical format and variants, so their
//! outputs decrypt across all three.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process::ExitCode;

use foxtrot::chacha20poly1305::{Error, Variant, TAG_LEN};
use foxtrot::secretstream::{SecretStreamPull, A_LEN, HEADER_LEN as SS_HEADER_LEN, TAG_FINAL};
use foxtrot::stream::{decode_header, StreamDecryptor, StreamEncryptor, CHUNK_SIZE, HEADER_LEN};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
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
released. A key and nonce must never be reused together for two different messages.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("foxtrot: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--version") {
        println!("foxtrot {VERSION}");
        return Ok(());
    }

    let cmd = args
        .first()
        .ok_or_else(|| format!("missing command\n\n{USAGE}"))?;
    let encrypting = match cmd.as_str() {
        "encrypt" => true,
        "decrypt" => false,
        other => return Err(format!("unknown command '{other}'\n\n{USAGE}")),
    };

    let (mut key_hex, mut nonce_hex, mut aad_hex, mut variant_str) = (None, None, None, None);
    let (mut in_path, mut out_path, mut format_str, mut chunk_str) = (None, None, None, None);
    let mut i = 1;
    while i < args.len() {
        let flag = &args[i];
        let mut value = || {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--key" => key_hex = Some(value()?),
            "--nonce" => nonce_hex = Some(value()?),
            "--aad" => aad_hex = Some(value()?),
            "--variant" => variant_str = Some(value()?),
            "--format" => format_str = Some(value()?),
            "--chunk-size" => chunk_str = Some(value()?),
            "--in" => in_path = Some(value()?),
            "--out" => out_path = Some(value()?),
            other => return Err(format!("unknown option '{other}'\n\n{USAGE}")),
        }
        i += 1;
    }

    // The libsodium secretstream interop path: decrypt only, key + chunk size, no
    // nonce/variant/aad. (See `foxtrot::secretstream`.)
    if format_str.as_deref() == Some("secretstream") {
        if encrypting {
            return Err("--format secretstream is decrypt-only (foxtrot does not produce secretstream files)".into());
        }
        let mut key_bytes = unhex(&key_hex.ok_or("--key is required")?)?;
        let mut key = fixed::<32>(&key_bytes, "key")?;
        wipe(&mut key_bytes);
        let chunk = match chunk_str.as_deref() {
            Some(s) => s
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or("--chunk-size must be a positive integer")?,
            None => 4096,
        };
        let result = do_decrypt_secretstream(&key, chunk, in_path.as_deref(), out_path.as_deref());
        wipe(&mut key);
        return result;
    }
    if let Some(other) = format_str.as_deref() {
        if other != "fxs1" {
            return Err(format!("unknown --format '{other}' (fxs1|secretstream)"));
        }
    }

    let variant = parse_variant(variant_str.as_deref())?;
    let mut key_bytes = unhex(&key_hex.ok_or("--key is required")?)?;
    let mut key = fixed::<32>(&key_bytes, "key")?;
    // The decoded-hex intermediate also held the raw key; wipe it now.
    wipe(&mut key_bytes);
    let nonce = unhex(&nonce_hex.ok_or("--nonce is required")?)?;
    let aad = match aad_hex {
        Some(h) => unhex(&h)?,
        None => Vec::new(),
    };

    let result = if encrypting {
        do_encrypt(
            variant,
            &key,
            &nonce,
            &aad,
            in_path.as_deref(),
            out_path.as_deref(),
        )
    } else {
        do_decrypt(
            variant,
            &key,
            &nonce,
            &aad,
            in_path.as_deref(),
            out_path.as_deref(),
        )
    };

    // The 32-byte key buffer has served its purpose; wipe it before returning.
    wipe(&mut key);
    result
}

/// A readable input: a file or stdin.
fn open_reader(path: Option<&str>) -> Result<Box<dyn Read>, String> {
    match path {
        Some(p) => {
            let f = File::open(p).map_err(|e| format!("reading {p}: {e}"))?;
            Ok(Box::new(BufReader::new(f)))
        }
        None => Ok(Box::new(BufReader::new(io::stdin()))),
    }
}

/// A writable output: a file or stdout.
fn open_writer(path: Option<&str>) -> Result<Box<dyn Write>, String> {
    match path {
        Some(p) => {
            let f = File::create(p).map_err(|e| format!("writing {p}: {e}"))?;
            Ok(Box::new(BufWriter::new(f)))
        }
        None => Ok(Box::new(BufWriter::new(io::stdout()))),
    }
}

/// Read exactly `buf.len()` bytes, or fewer at EOF. Returns the number filled.
fn read_fill(reader: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Encrypt: write the header, read `CHUNK_SIZE` plaintext at a time, seal each
/// chunk, and write `ct || tag` as it comes. Constant memory.
fn do_encrypt(
    variant: Variant,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    in_path: Option<&str>,
    out_path: Option<&str>,
) -> Result<(), String> {
    let (mut enc, header) =
        StreamEncryptor::new(variant, key, nonce, aad).map_err(|e| aead_err(e, variant))?;
    let mut reader = open_reader(in_path)?;
    let mut writer = open_writer(out_path)?;

    writer
        .write_all(&header)
        .map_err(|e| format!("writing output: {e}"))?;

    // Read one chunk's worth at a time; feed the encryptor and flush whatever full
    // non-last chunks it emits. The encryptor holds the trailing bytes back so the
    // final chunk is sealed by finalize().
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    loop {
        let n = read_fill(reader.as_mut(), &mut buf).map_err(|e| format!("reading input: {e}"))?;
        if n == 0 {
            break;
        }
        let out = enc.update(&buf[..n]);
        if !out.is_empty() {
            writer
                .write_all(&out)
                .map_err(|e| format!("writing output: {e}"))?;
        }
        if n < buf.len() {
            break;
        }
    }
    let last = enc.finalize();
    writer
        .write_all(&last)
        .map_err(|e| format!("writing output: {e}"))?;
    writer.flush().map_err(|e| format!("writing output: {e}"))
}

/// Decrypt: read the 9-byte header, build the decryptor, then read segments of
/// `CHUNK_SIZE + TAG_LEN` bytes with one-segment look-ahead to mark the last.
/// Verify each chunk before writing it. On auth failure, delete any `--out` file
/// and fail. Constant memory.
fn do_decrypt(
    variant: Variant,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    in_path: Option<&str>,
    out_path: Option<&str>,
) -> Result<(), String> {
    let mut reader = open_reader(in_path)?;

    let mut header = [0u8; HEADER_LEN];
    let got = read_fill(reader.as_mut(), &mut header).map_err(|e| format!("reading input: {e}"))?;
    if got < HEADER_LEN {
        return Err("input is too short to contain an FXS1 header".into());
    }
    // Validate the header up front for a clear error before touching the output.
    decode_header(&header).map_err(|e| aead_err(e, variant))?;

    let mut dec = StreamDecryptor::new(Some(variant), key, nonce, &header, aad)
        .map_err(|e| aead_err(e, variant))?;

    let mut writer = open_writer(out_path)?;
    let seg_len = CHUNK_SIZE as usize + TAG_LEN;

    // One-segment look-ahead: hold a segment until we know whether more bytes
    // follow. A segment is the last iff the read after it yields nothing.
    let mut current = vec![0u8; seg_len];
    let mut cur_len =
        read_fill(reader.as_mut(), &mut current).map_err(|e| format!("reading input: {e}"))?;

    loop {
        // Peek at the next segment to decide if `current` is the last.
        let mut next = vec![0u8; seg_len];
        let next_len =
            read_fill(reader.as_mut(), &mut next).map_err(|e| format!("reading input: {e}"))?;
        let is_last = next_len == 0;

        match dec.decrypt_chunk(&current[..cur_len], is_last) {
            Ok(pt) => {
                if let Err(e) = writer.write_all(&pt) {
                    return Err(format!("writing output: {e}"));
                }
            }
            Err(_) => {
                // Verify-before-emit failed: nothing further is written. Drop the
                // writer (closing any file) and remove a partial --out file.
                drop(writer);
                if let Some(p) = out_path {
                    let _ = fs::remove_file(p);
                }
                return Err("authentication failed".into());
            }
        }

        if is_last {
            break;
        }
        current = next;
        cur_len = next_len;
    }

    writer.flush().map_err(|e| format!("writing output: {e}"))
}

/// Decrypt a libsodium secretstream file (interop). Read the 24-byte header, then
/// read fixed `chunk + A_LEN` byte messages, verify-and-decrypt each, and stop at
/// the FINAL tag. The chunk size must match the encrypter; a wrong size fails the
/// first message's authentication. On auth failure, delete any `--out` file. The
/// stream is truncated if it ends before a FINAL message.
fn do_decrypt_secretstream(
    key: &[u8; 32],
    chunk: usize,
    in_path: Option<&str>,
    out_path: Option<&str>,
) -> Result<(), String> {
    let mut reader = open_reader(in_path)?;

    let mut header = [0u8; SS_HEADER_LEN];
    let got = read_fill(reader.as_mut(), &mut header).map_err(|e| format!("reading input: {e}"))?;
    if got < SS_HEADER_LEN {
        return Err("input is too short to contain a secretstream header".into());
    }
    let mut pull = SecretStreamPull::new(key, &header).map_err(ss_err)?;

    let mut writer = open_writer(out_path)?;
    let seg_len = chunk + A_LEN;
    let mut buf = vec![0u8; seg_len];

    let fail = |writer: Box<dyn Write>, msg: &str| -> String {
        drop(writer);
        if let Some(p) = out_path {
            let _ = fs::remove_file(p);
        }
        msg.to_string()
    };

    loop {
        let n = read_fill(reader.as_mut(), &mut buf).map_err(|e| format!("reading input: {e}"))?;
        if n == 0 {
            // Ran out of input before a FINAL message: truncated stream.
            return Err(fail(writer, "secretstream is truncated (no final message)"));
        }
        let (plaintext, tag) = match pull.pull(&buf[..n], &[]) {
            Ok(v) => v,
            Err(_) => return Err(fail(writer, "authentication failed")),
        };
        if let Err(e) = writer.write_all(&plaintext) {
            return Err(format!("writing output: {e}"));
        }
        if tag == TAG_FINAL {
            break;
        }
    }
    writer.flush().map_err(|e| format!("writing output: {e}"))
}

/// Map a secretstream error to a CLI message.
fn ss_err(e: Error) -> String {
    match e {
        Error::Auth => "authentication failed".to_string(),
        Error::MalformedStream => "input is not a valid secretstream".to_string(),
        Error::BadNonceLength => "invalid secretstream header".to_string(),
        Error::MessageTooLong => "a secretstream message is too long".to_string(),
    }
}

/// Compiler-resistant zeroing of a byte buffer: volatile per-byte writes plus a
/// `SeqCst` compiler fence so the stores are not optimized away. Best-effort
/// (no mlock; the bytes may already have been copied or swapped).
fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively-owned pointer to one
        // initialized `u8`; `write_volatile` only makes the store un-elidable.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn parse_variant(name: Option<&str>) -> Result<Variant, String> {
    match name {
        None | Some("chacha20") => Ok(Variant::ChaCha20Poly1305),
        Some("chacha8") => Ok(Variant::ChaCha8Poly1305),
        Some("chacha12") => Ok(Variant::ChaCha12Poly1305),
        Some("xchacha20") => Ok(Variant::XChaCha20Poly1305),
        Some(other) => Err(format!(
            "unknown variant '{other}' (chacha8|chacha12|chacha20|xchacha20)"
        )),
    }
}

fn aead_err(e: Error, variant: Variant) -> String {
    match e {
        Error::Auth => "authentication failed".to_string(),
        Error::BadNonceLength => {
            let n = variant.nonce_len();
            format!(
                "--nonce must be {n} bytes ({} hex chars) for this variant",
                n * 2
            )
        }
        Error::MalformedStream => "input is not a valid FXS1 stream".to_string(),
        Error::MessageTooLong => "a chunk is too long for one message".to_string(),
    }
}

/// Decode a hex string (whitespace ignored) into bytes.
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex must have an even number of digits".into());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex digit".to_string())
        })
        .collect()
}

/// Convert a byte slice into a fixed-size array, erroring on a length mismatch.
fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be {N} bytes, got {}", bytes.len()))
}
