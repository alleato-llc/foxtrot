//! Decrypt ("pull") side of libsodium's `crypto_secretstream_xchacha20poly1305`.
//!
//! This is interop, not a foxtrot format: it lets `foxtrot decrypt` read files
//! produced by libsodium's secretstream. It adds NO new cryptography. It reuses
//! foxtrot's existing primitives (`hchacha20`, the ChaCha20 keystream via
//! [`chacha::block`]/[`chacha::apply`], and the incremental [`Poly1305`]); only the
//! libsodium-specific per-message framing and the rolling nonce/rekey state machine
//! live here.
//!
//! secretstream is a streaming API, not a fixed file container: it defines a
//! 24-byte header and a sequence of messages, but not how a file lays them out. The
//! common convention (and what the CLI assumes) is fixed-size messages, so the
//! caller drives [`SecretStreamPull::pull`] one stored message at a time and is told
//! the chunk size out of band.
//!
//! Decrypt only: foxtrot does not produce secretstream files.

use alloc::vec::Vec;

use crate::chacha::{self, Rounds};
use crate::chacha20poly1305::Error;
use crate::poly1305::Poly1305;
use crate::zeroize::wipe;

/// secretstream header length (a 24-byte init nonce).
pub const HEADER_LEN: usize = 24;
/// Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag.
pub const A_LEN: usize = 17;

/// Normal message tag.
pub const TAG_MESSAGE: u8 = 0x00;
/// "Push" tag: marks a logical boundary; no special handling on decrypt.
pub const TAG_PUSH: u8 = 0x01;
/// Rekey tag: the key is ratcheted after this message.
pub const TAG_REKEY: u8 = 0x02;
/// Final tag: the last message of the stream.
pub const TAG_FINAL: u8 = 0x03;

/// Constant-time equality (length-checked).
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

/// The pull (decrypt) half of a secretstream. Holds the rolling subkey and nonce;
/// the subkey is wiped on drop.
pub struct SecretStreamPull {
    subkey: [u8; 32],
    /// 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce.
    nonce: [u8; 12],
}

impl SecretStreamPull {
    /// Initialize from the 32-byte key and the 24-byte stream header. The subkey is
    /// `HChaCha20(key, header[0..16])`, the counter starts at 1, and the inonce is
    /// `header[16..24]`. Errors if the header length is wrong.
    pub fn new(key: &[u8; 32], header: &[u8]) -> Result<Self, Error> {
        if header.len() != HEADER_LEN {
            return Err(Error::MalformedStream);
        }
        let mut n16 = [0u8; 16];
        n16.copy_from_slice(&header[0..16]);
        let subkey = chacha::hchacha20(key, &n16);
        let mut nonce = [0u8; 12];
        nonce[0] = 1; // counter = 1, little-endian
        nonce[4..12].copy_from_slice(&header[16..24]);
        Ok(Self { subkey, nonce })
    }

    /// Verify and decrypt one stored message (`encTag || ciphertext || mac`) with
    /// the given associated data, returning `(plaintext, tag)`. The tag is verified
    /// before any plaintext is produced. Advances the rolling state, rekeying after a
    /// `TAG_REKEY` message or a counter wrap, exactly as libsodium does.
    pub fn pull(&mut self, message: &[u8], ad: &[u8]) -> Result<(Vec<u8>, u8), Error> {
        if message.len() < A_LEN {
            return Err(Error::MalformedStream);
        }
        let mlen = message.len() - A_LEN;
        let enc_tag = message[0];
        let ciphertext = &message[1..1 + mlen];
        let mac = &message[1 + mlen..];

        // One-time Poly1305 key: first 32 bytes of keystream block 0.
        let block0 = chacha::block(&self.subkey, 0, &self.nonce, Rounds::Twenty);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&block0[0..32]);
        let mut poly = Poly1305::new(&otk);
        wipe(&mut otk);

        let zeros = [0u8; 16];
        // aad || pad16
        poly.update(ad);
        poly.update(&zeros[..(16 - ad.len() % 16) % 16]);

        // The 64-byte tag block: decrypt the tag byte (keystream block at counter 1),
        // then authenticate the block with the ciphertext tag byte restored, matching
        // the push side.
        let mut block = [0u8; 64];
        block[0] = enc_tag;
        chacha::apply(&self.subkey, 1, &self.nonce, Rounds::Twenty, &mut block);
        let tag = block[0];
        block[0] = enc_tag;
        poly.update(&block);

        // ciphertext, then libsodium's secretstream padding. Note the asymmetry,
        // verified against libsodium: the AD above is padded UP to a 16-byte
        // boundary, but here the ciphertext pad is `mlen mod 16` (the remainder),
        // NOT `(16 - mlen mod 16)`. The length field is 64 + mlen (the tag block
        // plus the message).
        poly.update(ciphertext);
        let mac_block_len = 64 + mlen;
        poly.update(&zeros[..mlen % 16]);

        // len(aad) || len(64 + mlen), each 8-byte little-endian.
        poly.update(&(ad.len() as u64).to_le_bytes());
        poly.update(&(mac_block_len as u64).to_le_bytes());

        let expected = poly.finalize();
        if !ct_eq(&expected, mac) {
            return Err(Error::Auth);
        }

        // Verified: decrypt the body (keystream from counter 2).
        let mut plaintext = ciphertext.to_vec();
        chacha::apply(&self.subkey, 2, &self.nonce, Rounds::Twenty, &mut plaintext);

        // Roll the state: inonce ^= mac[0..8]; counter += 1 (little-endian).
        for (n, e) in self.nonce[4..12].iter_mut().zip(expected.iter()) {
            *n ^= *e;
        }
        let counter =
            u32::from_le_bytes([self.nonce[0], self.nonce[1], self.nonce[2], self.nonce[3]])
                .wrapping_add(1);
        self.nonce[0..4].copy_from_slice(&counter.to_le_bytes());

        // Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if
        // the counter wrapped to zero.
        if tag & TAG_REKEY != 0 || counter == 0 {
            self.rekey();
        }

        Ok((plaintext, tag))
    }

    /// Ratchet the key: derive a new subkey and inonce from a keystream block over
    /// `subkey || inonce`, then reset the counter to 1.
    fn rekey(&mut self) {
        let mut buf = [0u8; 40];
        buf[0..32].copy_from_slice(&self.subkey);
        buf[32..40].copy_from_slice(&self.nonce[4..12]);
        chacha::apply(&self.subkey, 0, &self.nonce, Rounds::Twenty, &mut buf);
        self.subkey.copy_from_slice(&buf[0..32]);
        self.nonce[4..12].copy_from_slice(&buf[32..40]);
        self.nonce[0..4].copy_from_slice(&1u32.to_le_bytes());
        wipe(&mut buf);
    }
}

impl Drop for SecretStreamPull {
    fn drop(&mut self) {
        wipe(&mut self.subkey);
    }
}

#[cfg(test)]
mod tests;
