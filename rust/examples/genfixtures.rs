//! Generates the canonical FXS1 cross-port fixtures: the exact `foxtrot encrypt`
//! output (whole-file hex) for fixed inputs, one per variant. The Rust reference
//! defines these bytes; the Go and TypeScript ports assert the same hex, so
//! cross-port agreement is a committed check.
//!
//! Run with `cargo run --example genfixtures`. Inputs (from STREAMING_SPEC.md):
//!   key       = 000102...1f (32 bytes)
//!   nonce     = all-zero, 12 bytes (or 24 for xchacha20)
//!   aad       = f0f1f2f3
//!   plaintext = "foxtrot cross-port vector"
//! All four fit in a single chunk, so each file is header + one final segment.

use foxtrot::chacha20poly1305::Variant;
use foxtrot::stream::StreamEncryptor;

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn encrypt(variant: Variant, key: &[u8; 32], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let (mut enc, header) = StreamEncryptor::new(variant, key, nonce, aad).unwrap();
    let mut out = header.to_vec();
    out.extend_from_slice(&enc.update(pt));
    out.extend_from_slice(&enc.finalize());
    out
}

fn main() {
    let key: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce12 = [0u8; 12];
    let nonce24 = [0u8; 24];
    let aad = [0xf0u8, 0xf1, 0xf2, 0xf3];
    let pt = b"foxtrot cross-port vector";

    for (name, v) in [
        ("chacha8", Variant::ChaCha8Poly1305),
        ("chacha12", Variant::ChaCha12Poly1305),
        ("chacha20", Variant::ChaCha20Poly1305),
        ("xchacha20", Variant::XChaCha20Poly1305),
    ] {
        let nonce: &[u8] = if v == Variant::XChaCha20Poly1305 {
            &nonce24
        } else {
            &nonce12
        };
        let file = encrypt(v, &key, nonce, &aad, pt);
        println!("{name:<10} = {}", hex(&file));
    }
}
