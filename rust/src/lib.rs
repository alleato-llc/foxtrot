//! Foxtrot — a from-scratch implementation of the ChaCha20-Poly1305 AEAD
//! (RFC 8439), with its ChaCha20 stream cipher and Poly1305 one-time MAC.
//!
//! Everything is built from the RFC up: ChaCha20 is a pure ARX design (add /
//! rotate / xor) with no lookup tables, Poly1305 does its arithmetic modulo
//! 2^130 - 5 in five 26-bit limbs, and the AEAD ties them together in the
//! integrated RFC style (a fresh one-time Poly1305 key per message).
//!
//! NOTE: This is an educational implementation, verified against the RFC's test
//! vectors but unaudited. For production use, prefer an audited crate.
//!
//! # Example
//!
//! ```
//! use foxtrot::chacha20poly1305::{seal, open, Variant};
//!
//! let key = [0u8; 32];
//! let nonce = [0u8; 12]; // 24 bytes for Variant::XChaCha20Poly1305
//! let aad = b"header";
//! let v = Variant::ChaCha20Poly1305;
//!
//! let (ciphertext, tag) = seal(v, &key, &nonce, aad, b"secret message").unwrap();
//! let plaintext = open(v, &key, &nonce, aad, &ciphertext, &tag).unwrap();
//! assert_eq!(&plaintext[..], b"secret message");
//! ```

#![cfg_attr(not(test), no_std)]
// `deny`, not `forbid`: the crate is unsafe-free everywhere except one audited
// helper. The compiler-resistant key wipe in `mod zeroize` needs
// `core::ptr::write_volatile` (the one sound, dependency-free way to express a
// store the optimizer must not elide), so that single function carries a
// localized `#[allow(unsafe_code)]`. `forbid` cannot be locally relaxed, so we
// use `deny`, which still rejects any other `unsafe` in the crate.
#![deny(unsafe_code)]
#![warn(missing_docs)]

// The core is allocation-free: ChaCha20, Poly1305, and the AEAD `*_in_place`
// functions all work without a heap. `alloc` (an allocator, not a full std/OS)
// is only needed for the owned-buffer conveniences: the `Vec`-returning AEAD
// `seal` / `open` wrappers. Under `cargo test` the crate is std.
#[cfg(feature = "alloc")]
extern crate alloc;

pub mod chacha;
pub mod chacha20poly1305;
pub mod poly1305;
#[cfg(feature = "alloc")]
pub mod secretstream;
#[cfg(feature = "alloc")]
pub mod stream;
mod zeroize;
