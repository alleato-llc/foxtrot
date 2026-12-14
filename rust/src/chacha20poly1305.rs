//! ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the reduced-round and
//! XChaCha20 variants), built from the from-scratch `chacha` and `poly1305`
//! modules.
//!
//! All variants share one construction: the cipher mints a fresh one-time
//! Poly1305 key per message (from keystream block 0), encrypts the data from
//! block 1 on, and authenticates the associated data and ciphertext together. The
//! [`Variant`] only changes how the keystream is produced:
//!
//! - [`Variant::ChaCha20Poly1305`] - the standard (RFC 8439), verified against the
//!   RFC's test vector.
//! - [`Variant::ChaCha12Poly1305`] / [`Variant::ChaCha8Poly1305`] - the same
//!   construction over reduced-round ChaCha. Smaller security margin, nonstandard,
//!   no official test vectors (validated here only by round-trip and cross-port
//!   agreement).
//! - [`Variant::XChaCha20Poly1305`] - a 24-byte nonce. An HChaCha20 step folds the
//!   key and the first 16 nonce bytes into a subkey; the rest is identical
//!   ChaCha20-Poly1305 on that subkey and a 12-byte nonce of
//!   `0x00000000 || nonce[16..24]`. Verified against the IETF draft vector. The
//!   long nonce is safe to choose at random.
//!
//! Poly1305 itself is unaffected by the variant: its one-time key still comes from
//! keystream block 0 and the tag is computed identically. The `*_in_place`
//! functions are allocation-free (HChaCha20's subkey lives on the stack); the
//! `Vec`-returning [`seal`] / [`open`] are thin `alloc`-gated wrappers.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::chacha::{self, Rounds};
use crate::poly1305;
use crate::zeroize::wipe;

/// Length of the authentication tag.
pub const TAG_LEN: usize = 16;

/// The longest message one seal or open can take, in bytes: 2^38 - 64, the
/// RFC 8439 limit. The data is encrypted from keystream block 1 and the block
/// counter is 32 bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer
/// message would wrap the counter to 0 and reuse keystream, including the block
/// the one-time Poly1305 key comes from. Unreachable on a 32-bit target.
pub const MAX_MESSAGE_LEN: u64 = (1 << 38) - 64;

/// Which member of the ChaCha-Poly1305 family to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// ChaCha8-Poly1305 (12-byte nonce). Reduced margin, nonstandard.
    ChaCha8Poly1305,
    /// ChaCha12-Poly1305 (12-byte nonce). Reduced margin, nonstandard.
    ChaCha12Poly1305,
    /// ChaCha20-Poly1305 (12-byte nonce). The standard, RFC 8439.
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305 (24-byte nonce). Extended nonce via HChaCha20.
    XChaCha20Poly1305,
}

impl Variant {
    /// The nonce length this variant expects, in bytes (12, or 24 for XChaCha20).
    pub const fn nonce_len(self) -> usize {
        match self {
            Variant::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }

    /// The round count of the inner ChaCha. XChaCha20 uses 20-round ChaCha.
    const fn rounds(self) -> Rounds {
        match self {
            Variant::ChaCha8Poly1305 => Rounds::Eight,
            Variant::ChaCha12Poly1305 => Rounds::Twelve,
            Variant::ChaCha20Poly1305 | Variant::XChaCha20Poly1305 => Rounds::Twenty,
        }
    }
}

/// AEAD failure. Allocation-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Authentication failed: wrong key, nonce, or AAD, or the data was tampered.
    Auth,
    /// The nonce length does not match the variant (12 bytes, or 24 for XChaCha20).
    BadNonceLength,
    /// An FXS1 stream is malformed: a bad header (wrong magic, unknown variant, or
    /// truncated), a segment too short to hold a tag, or more chunks than the
    /// 11-byte counter can address. Used only by the [`crate::stream`] layer.
    MalformedStream,
    /// The message is longer than [`MAX_MESSAGE_LEN`], so the 32-bit block
    /// counter would wrap and reuse keystream.
    MessageTooLong,
}

/// Refuse a message the 32-bit block counter cannot cover.
fn check_len(len: usize) -> Result<(), Error> {
    if len as u64 > MAX_MESSAGE_LEN {
        Err(Error::MessageTooLong)
    } else {
        Ok(())
    }
}

/// Resolve a variant and caller nonce into the inner `(key, 12-byte nonce,
/// rounds)` actually fed to ChaCha. For XChaCha20 this runs the HChaCha20 subkey
/// derivation. Returns `None` if the nonce length is wrong for the variant.
fn resolve(variant: Variant, key: &[u8; 32], nonce: &[u8]) -> Option<([u8; 32], [u8; 12], Rounds)> {
    if nonce.len() != variant.nonce_len() {
        return None;
    }
    match variant {
        Variant::XChaCha20Poly1305 => {
            let n16: &[u8; 16] = nonce[0..16].try_into().expect("checked: nonce is 24 bytes");
            let subkey = chacha::hchacha20(key, n16);
            let mut inner = [0u8; 12];
            inner[4..12].copy_from_slice(&nonce[16..24]);
            Some((subkey, inner, Rounds::Twenty))
        }
        other => {
            let inner: [u8; 12] = nonce.try_into().expect("checked: nonce is 12 bytes");
            Some((*key, inner, other.rounds()))
        }
    }
}

/// Derive the one-time Poly1305 key for this message (keystream block 0).
fn poly_key(key: &[u8; 32], nonce: &[u8; 12], rounds: Rounds) -> [u8; 32] {
    chacha::block(key, 0, nonce, rounds)[..32]
        .try_into()
        .expect("invariant: a chacha block is 64 bytes, so [..32] is exactly 32")
}

/// Authenticate `aad` and `ciphertext` the RFC way: aad || pad16 || ciphertext
/// || pad16 || len(aad) || len(ciphertext), each length an 8-byte little-endian
/// integer. Fed to Poly1305 incrementally, so nothing is assembled in memory.
fn compute_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    let zeros = [0u8; 16];
    let mut p = poly1305::Poly1305::new(otk);
    p.update(aad);
    p.update(&zeros[..(16 - aad.len() % 16) % 16]);
    p.update(ciphertext);
    p.update(&zeros[..(16 - ciphertext.len() % 16) % 16]);
    p.update(&(aad.len() as u64).to_le_bytes());
    p.update(&(ciphertext.len() as u64).to_le_bytes());
    p.finalize()
}

/// Constant-time equality for the tag comparison.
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

/// Encrypt and authenticate in place: `buf` holds the plaintext on entry and the
/// ciphertext on return; the 16-byte tag is returned. Allocation-free. Errors
/// if the nonce length is wrong for the variant, or if `buf` is longer than
/// [`MAX_MESSAGE_LEN`]; `buf` is unchanged on error.
pub fn seal_in_place(
    variant: Variant,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    check_len(buf.len())?;
    let (mut k, n, rounds) = resolve(variant, key, nonce).ok_or(Error::BadNonceLength)?;
    let mut otk = poly_key(&k, &n, rounds);
    chacha::apply(&k, 1, &n, rounds, buf);
    let tag = compute_tag(&otk, aad, buf);
    // Wipe the transient derived secrets (the one-time Poly1305 key and, for
    // XChaCha20, the HChaCha20 subkey held in `k`). Defense in depth; the
    // caller-owned `key` is not touched.
    wipe(&mut otk);
    wipe(&mut k);
    Ok(tag)
}

/// Verify and decrypt in place: `buf` holds the ciphertext on entry and, on
/// success, the plaintext on return. Returns [`Error::Auth`] (and leaves `buf`
/// unchanged) if the tag does not match, and [`Error::MessageTooLong`] if `buf`
/// is longer than [`MAX_MESSAGE_LEN`]. Allocation-free.
pub fn open_in_place(
    variant: Variant,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<(), Error> {
    check_len(buf.len())?;
    let (mut k, n, rounds) = resolve(variant, key, nonce).ok_or(Error::BadNonceLength)?;
    let mut otk = poly_key(&k, &n, rounds);
    let expected = compute_tag(&otk, aad, buf);
    let authentic = ct_eq(&expected, tag);
    if authentic {
        chacha::apply(&k, 1, &n, rounds, buf);
    }
    // Wipe the transient derived secrets (the one-time Poly1305 key and, for
    // XChaCha20, the HChaCha20 subkey held in `k`) on both the success and the
    // auth-failure path. The caller-owned `key` is not touched.
    wipe(&mut otk);
    wipe(&mut k);
    if authentic {
        Ok(())
    } else {
        Err(Error::Auth)
    }
}

/// Encrypt and authenticate: returns the ciphertext (same length as plaintext)
/// and a 16-byte tag. Convenience wrapper over [`seal_in_place`] (requires the
/// `alloc` feature).
#[cfg(feature = "alloc")]
pub fn seal(
    variant: Variant,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), Error> {
    let mut buf = plaintext.to_vec();
    let tag = seal_in_place(variant, key, nonce, aad, &mut buf)?;
    Ok((buf, tag))
}

/// Verify and decrypt. Returns the plaintext, or an error if the tag does not
/// match (wrong key, wrong AAD, or tampering). Convenience wrapper over
/// [`open_in_place`] (requires the `alloc` feature).
#[cfg(feature = "alloc")]
pub fn open(
    variant: Variant,
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut buf = ciphertext.to_vec();
    open_in_place(variant, key, nonce, aad, &mut buf, tag)?;
    Ok(buf)
}

#[cfg(test)]
mod tests;
