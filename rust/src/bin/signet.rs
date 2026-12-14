//! signet CLI: Poly1305 one-time MAC (RFC 8439) over a file or stdin.
//!
//! Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message.
//! Reusing a key for a second message leaks the key and is a complete break.
//! This tool exposes the raw primitive; for general use prefer the `foxtrot` AEAD,
//! which derives a fresh one-time key per message. Dependency-free.

use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use foxtrot::poly1305::mac;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const TAG_LEN: usize = 16;

const USAGE: &str = "\
signet - Poly1305 one-time MAC (RFC 8439)

An educational implementation that has not been audited: do not use it to
protect real data.

USAGE:
    signet --key <hex> [--in <path>] [--verify <hex>]

Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key.

WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one
message; reusing a key for a second message leaks the key and is a complete
break. If that is not exactly what you want, use the `foxtrot` AEAD instead,
which derives a fresh one-time key per message for you.

OPTIONS:
    --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) [required]
    --in <path>      message file                                    [default: stdin]
    --verify <hex>   expected tag (32 hex chars); compares in constant time and
                     exits 0 on match, 1 on mismatch (prints nothing on stdout)
    -h, --help       print this help and exit
    --version        print the version and exit

With no --verify, prints the tag as lowercase hex.";

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("signet: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Returns Ok(false) only for a clean verification mismatch (exit 1, no error).
fn run() -> Result<bool, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(true);
    }
    if args.iter().any(|a| a == "--version") {
        println!("signet {VERSION}");
        return Ok(true);
    }

    let (mut key_hex, mut in_path, mut verify_hex) = (None, None, None);
    let mut i = 0;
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
            "--in" => in_path = Some(value()?),
            "--verify" => verify_hex = Some(value()?),
            other => return Err(format!("unknown option '{other}'\n\n{USAGE}")),
        }
        i += 1;
    }

    let mut key_bytes = unhex(&key_hex.ok_or("--key is required")?)?;
    let mut key = fixed::<32>(&key_bytes, "key")?;
    // The decoded-hex intermediate also held the raw key; wipe it now.
    wipe(&mut key_bytes);
    let message = read_input(in_path.as_deref())?;
    let tag = mac(&key, &message);
    // The 32-byte key buffer has served its purpose; wipe it.
    wipe(&mut key);

    match verify_hex {
        Some(h) => {
            let expected = unhex(&h)?;
            if expected.len() != TAG_LEN {
                return Err(format!(
                    "expected tag must be {TAG_LEN} bytes, got {}",
                    expected.len()
                ));
            }
            Ok(ct_eq(&tag, &expected))
        }
        None => {
            println!("{}", tohex(&tag));
            Ok(true)
        }
    }
}

fn read_input(path: Option<&str>) -> Result<Vec<u8>, String> {
    match path {
        Some(p) => fs::read(p).map_err(|e| format!("reading {p}: {e}")),
        None => {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| format!("reading stdin: {e}"))?;
            Ok(buf)
        }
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

fn tohex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Constant-time byte equality for the tag comparison.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Convert a byte slice into a fixed-size array, erroring on a length mismatch.
fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be {N} bytes, got {}", bytes.len()))
}
