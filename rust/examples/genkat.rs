//! Generates the known-answer bytes for the reduced-round variants (ChaCha8 and
//! ChaCha12), which have no official test vectors. The Rust reference defines
//! these canonical values; the Go and TypeScript ports assert the same bytes, so
//! cross-port agreement is checked in each port's own unit suite.
//!
//! Run with `cargo run --example genkat`. The inputs mirror the RFC 8439 vectors
//! (so the only difference from the standard ChaCha20 cases is the round count).

use foxtrot::chacha::{self, Rounds};
use foxtrot::chacha20poly1305::{seal, Variant};

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    // Cipher block KAT inputs (RFC 8439 section 2.3.2 inputs, counter = 1).
    let key: [u8; 32] =
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..]
            .try_into()
            .unwrap();
    let nonce: [u8; 12] = unhex("000000090000004a00000000")[..].try_into().unwrap();
    println!(
        "chacha8  block  = {}",
        hex(&chacha::block(&key, 1, &nonce, Rounds::Eight))
    );
    println!(
        "chacha12 block  = {}",
        hex(&chacha::block(&key, 1, &nonce, Rounds::Twelve))
    );

    // AEAD KAT inputs (RFC 8439 section 2.8.2 inputs).
    let akey: [u8; 32] = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        [..]
        .try_into()
        .unwrap();
    let anonce = unhex("070000004041424344454647");
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: \
If I could offer you only one tip for the future, sunscreen would be it.";

    for (name, v) in [
        ("chacha8", Variant::ChaCha8Poly1305),
        ("chacha12", Variant::ChaCha12Poly1305),
    ] {
        let (ct, tag) = seal(v, &akey, &anonce, &aad, pt).unwrap();
        println!("{name} aead ct = {}", hex(&ct));
        println!("{name} aead tag = {}", hex(&tag));
    }
}
