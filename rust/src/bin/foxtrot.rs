//! foxtrot CLI: ChaCha20-Poly1305 (RFC 8439) authenticated encryption over files
//! or stdio. Dependency-free; argument parsing and hex are done by hand.
//!
//! The on-disk layout is the standard combined-AEAD framing: `encrypt` writes the
//! ciphertext followed by the 16-byte tag, and `decrypt` expects the same. The Go
//! and TypeScript foxtrot CLIs use the identical layout, so their outputs decrypt
//! across all three.

use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use foxtrot::chacha20poly1305::{open, seal, TAG_LEN};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
foxtrot - ChaCha20-Poly1305 (RFC 8439) authenticated encryption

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

A key and nonce must never be reused together for two different messages.";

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

    // Help / version come before the subcommand requirement.
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--version") {
        println!("foxtrot {VERSION}");
        return Ok(());
    }

    let cmd = args.first().ok_or_else(|| format!("missing command\n\n{USAGE}"))?;
    let encrypting = match cmd.as_str() {
        "encrypt" => true,
        "decrypt" => false,
        other => return Err(format!("unknown command '{other}'\n\n{USAGE}")),
    };

    let (mut key_hex, mut nonce_hex, mut aad_hex) = (None, None, None);
    let (mut in_path, mut out_path) = (None, None);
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
            "--in" => in_path = Some(value()?),
            "--out" => out_path = Some(value()?),
            other => return Err(format!("unknown option '{other}'\n\n{USAGE}")),
        }
        i += 1;
    }

    let key = fixed::<32>(&unhex(&key_hex.ok_or("--key is required")?)?, "key")?;
    let nonce = fixed::<12>(&unhex(&nonce_hex.ok_or("--nonce is required")?)?, "nonce")?;
    let aad = match aad_hex {
        Some(h) => unhex(&h)?,
        None => Vec::new(),
    };

    let input = read_input(in_path.as_deref())?;

    let output = if encrypting {
        let (mut ct, tag) = seal(&key, &nonce, &aad, &input);
        ct.extend_from_slice(&tag);
        ct
    } else {
        if input.len() < TAG_LEN {
            return Err("input is too short to contain a tag".into());
        }
        let (ct, tag) = input.split_at(input.len() - TAG_LEN);
        open(&key, &nonce, &aad, ct, tag).map_err(|_| "authentication failed".to_string())?
    };

    write_output(out_path.as_deref(), &output)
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

fn write_output(path: Option<&str>, data: &[u8]) -> Result<(), String> {
    match path {
        Some(p) => fs::write(p, data).map_err(|e| format!("writing {p}: {e}")),
        None => io::stdout()
            .write_all(data)
            .map_err(|e| format!("writing stdout: {e}")),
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
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|_| "invalid hex digit".to_string()))
        .collect()
}

/// Convert a byte slice into a fixed-size array, erroring on a length mismatch.
fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be {N} bytes, got {}", bytes.len()))
}
