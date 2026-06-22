//! FXS1 chunked streaming AEAD.
//!
//! FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
//! built on foxtrot's existing one-shot ChaCha-Poly1305 primitive. It lets
//! arbitrarily large inputs be encrypted and decrypted in constant memory, on
//! pipes, with each chunk authenticated before its plaintext is released.
//!
//! A file is `header || segment_0 || segment_1 || ... || segment_last`. The
//! 9-byte header is `"FXS1" || variant (1 byte) || chunkSize (u32 BE)`. From the
//! key and nonce a per-file subkey is derived with [`crate::chacha::hchacha20`], so
//! per-chunk nonces are a pure counter with no reuse risk. Each segment is one
//! ordinary [`crate::chacha20poly1305::seal`] message over that subkey:
//!
//! - The per-chunk round count is the variant's, except XChaCha20 maps to 20-round
//!   ChaCha20 (its "X" is already spent on the subkey step).
//! - The 12-byte per-chunk nonce is `counter (11 bytes BE) || lastFlag (1 byte)`,
//!   where `lastFlag` is `0x01` on the final segment and `0x00` otherwise.
//! - Segment 0 authenticates `header || userAad` as its AAD; later segments use
//!   empty AAD.
//! - On disk a segment is `chunkCiphertext || 16-byte tag`.
//!
//! The one-shot [`seal`](crate::chacha20poly1305::seal) /
//! [`open`](crate::chacha20poly1305::open) remain the per-chunk primitive (and stay
//! pinned to the published RFC vectors); this layer only frames them. Truncation,
//! reordering, duplication, and splicing all change a nonce or drop the `lastFlag`,
//! so they fail a tag and are detected.
//!
//! Educational and unaudited.

use alloc::vec::Vec;

use crate::chacha;
use crate::chacha20poly1305::{self, Error, Variant};
use crate::zeroize::wipe;

/// The FXS1 header magic: ASCII "FXS1".
pub const MAGIC: [u8; 4] = *b"FXS1";

/// The plaintext bytes per full chunk. The reference and all ports use 64 KiB.
pub const CHUNK_SIZE: u32 = 65536;

/// The FXS1 header length in bytes (`magic || variant || chunkSize`).
pub const HEADER_LEN: usize = 9;

/// The encode of [`Variant`] into the header's variant byte.
fn variant_byte(variant: Variant) -> u8 {
    match variant {
        Variant::ChaCha8Poly1305 => 0,
        Variant::ChaCha12Poly1305 => 1,
        Variant::ChaCha20Poly1305 => 2,
        Variant::XChaCha20Poly1305 => 3,
    }
}

/// The decode of the header's variant byte. `None` for an unknown value.
fn variant_from_byte(b: u8) -> Option<Variant> {
    match b {
        0 => Some(Variant::ChaCha8Poly1305),
        1 => Some(Variant::ChaCha12Poly1305),
        2 => Some(Variant::ChaCha20Poly1305),
        3 => Some(Variant::XChaCha20Poly1305),
        _ => None,
    }
}

/// Encode the FXS1 header for `variant` and [`CHUNK_SIZE`].
pub fn encode_header(variant: Variant) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(&MAGIC);
    h[4] = variant_byte(variant);
    h[5..9].copy_from_slice(&CHUNK_SIZE.to_be_bytes());
    h
}

/// A parsed FXS1 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The AEAD variant the file was sealed with.
    pub variant: Variant,
    /// The plaintext bytes per full chunk, read from the file (do not hardcode).
    pub chunk_size: u32,
}

/// Decode and validate a 9-byte FXS1 header: check the magic, read the variant and
/// chunk size. Returns [`Error::MalformedStream`] on a bad magic, unknown variant,
/// short input, or a zero chunk size.
pub fn decode_header(bytes: &[u8]) -> Result<Header, Error> {
    if bytes.len() < HEADER_LEN || bytes[0..4] != MAGIC {
        return Err(Error::MalformedStream);
    }
    let variant = variant_from_byte(bytes[4]).ok_or(Error::MalformedStream)?;
    let chunk_size = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
    if chunk_size == 0 {
        return Err(Error::MalformedStream);
    }
    Ok(Header {
        variant,
        chunk_size,
    })
}

/// Derive the per-file subkey: `subkey = hchacha20(key, H)`, where `H` is
/// `nonce[0..16]` for XChaCha20 and `nonce[0..12] || 0x00000000` otherwise.
/// Errors if the nonce length is wrong for the variant.
fn derive_subkey(variant: Variant, key: &[u8; 32], nonce: &[u8]) -> Result<[u8; 32], Error> {
    if nonce.len() != variant.nonce_len() {
        return Err(Error::BadNonceLength);
    }
    let mut h = [0u8; 16];
    match variant {
        Variant::XChaCha20Poly1305 => h.copy_from_slice(&nonce[0..16]),
        _ => h[0..12].copy_from_slice(&nonce[0..12]),
    }
    Ok(chacha::hchacha20(key, &h))
}

/// The per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its extended nonce
/// is already folded into the subkey), every other variant is unchanged.
fn chunk_variant(variant: Variant) -> Variant {
    match variant {
        Variant::XChaCha20Poly1305 => Variant::ChaCha20Poly1305,
        other => other,
    }
}

/// The 12-byte per-chunk nonce: `counter (11 bytes BE) || lastFlag (1 byte)`.
/// `counter` must fit in 11 bytes (the 8-byte `u64` is right-aligned in those 11).
fn chunk_nonce(counter: u64, is_last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    // 11-byte big-endian counter: the high three of the eleven stay zero (a u64
    // cannot exceed them), the low eight hold the counter.
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = if is_last { 0x01 } else { 0x00 };
    n
}

/// FXS1 streaming encryptor. Buffers plaintext, emits each full non-last chunk
/// from [`update`](StreamEncryptor::update), and seals the final chunk in
/// [`finalize`](StreamEncryptor::finalize). Holds the per-file subkey; wipe it by
/// dropping the encryptor (see [`Drop`]).
pub struct StreamEncryptor {
    variant: Variant,
    subkey: [u8; 32],
    counter: u64,
    buf: Vec<u8>,
    header: [u8; HEADER_LEN],
    user_aad: Vec<u8>,
    finished: bool,
}

impl StreamEncryptor {
    /// Create an encryptor and the header bytes to write first. Derives the subkey
    /// from `key` + `nonce`; errors if the nonce length is wrong for `variant`.
    pub fn new(
        variant: Variant,
        key: &[u8; 32],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<(Self, [u8; HEADER_LEN]), Error> {
        let subkey = derive_subkey(variant, key, nonce)?;
        let header = encode_header(variant);
        let enc = StreamEncryptor {
            variant,
            subkey,
            counter: 0,
            buf: Vec::new(),
            header,
            user_aad: aad.to_vec(),
            finished: false,
        };
        Ok((enc, header))
    }

    /// The AAD for the chunk at the current counter: `header || userAad` for chunk
    /// 0, empty otherwise.
    fn aad_for_counter(&self) -> Vec<u8> {
        if self.counter == 0 {
            let mut aad = Vec::with_capacity(HEADER_LEN + self.user_aad.len());
            aad.extend_from_slice(&self.header);
            aad.extend_from_slice(&self.user_aad);
            aad
        } else {
            Vec::new()
        }
    }

    /// Seal one chunk of `plaintext` at the current counter and append `ct || tag`
    /// to `out`, advancing the counter.
    fn seal_chunk(&mut self, plaintext: &[u8], is_last: bool, out: &mut Vec<u8>) {
        let aad = self.aad_for_counter();
        let nonce = chunk_nonce(self.counter, is_last);
        let (ct, tag) = chacha20poly1305::seal(
            chunk_variant(self.variant),
            &self.subkey,
            &nonce,
            &aad,
            plaintext,
        )
        .expect("subkey and 12-byte chunk nonce are always valid for the chunk variant");
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag);
        self.counter += 1;
    }

    /// Buffer `data` and emit any full non-last chunks. While MORE than one full
    /// chunk is buffered, a `CHUNK_SIZE`-byte chunk is sealed as non-last and its
    /// `ct || tag` returned. The trailing bytes are held back so the final chunk is
    /// always sealed by [`finalize`](StreamEncryptor::finalize).
    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        debug_assert!(!self.finished, "update called after finalize");
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let chunk = CHUNK_SIZE as usize;
        // Strictly greater than `chunk`: keep at least one byte (or one full chunk)
        // back so `finalize` always has the last segment to seal.
        while self.buf.len() > chunk {
            let rest = self.buf.split_off(chunk);
            let full = core::mem::replace(&mut self.buf, rest);
            self.seal_chunk(&full, false, &mut out);
        }
        out
    }

    /// Seal the buffered remainder (`0..=CHUNK_SIZE` bytes) as the LAST chunk and
    /// return its `ct || tag`. Always emits exactly one final segment, even for an
    /// empty input. The encryptor must not be used after this.
    pub fn finalize(mut self) -> Vec<u8> {
        debug_assert!(!self.finished, "finalize called twice");
        self.finished = true;
        let mut out = Vec::new();
        let remaining = core::mem::take(&mut self.buf);
        self.seal_chunk(&remaining, true, &mut out);
        out
    }
}

impl Drop for StreamEncryptor {
    fn drop(&mut self) {
        wipe(&mut self.subkey);
    }
}

/// FXS1 streaming decryptor. Built from the file's header; verifies and decrypts
/// one segment at a time. Holds the per-file subkey; wipe it by dropping the
/// decryptor (see [`Drop`]).
pub struct StreamDecryptor {
    variant: Variant,
    subkey: [u8; 32],
    counter: u64,
    header: [u8; HEADER_LEN],
    user_aad: Vec<u8>,
}

impl StreamDecryptor {
    /// Parse and validate `header`, derive the subkey from `key` + `nonce`, and
    /// start at counter 0. If `variant` was supplied by the caller it must equal the
    /// header's variant. Errors: [`Error::MalformedStream`] (bad header or variant
    /// mismatch) or [`Error::BadNonceLength`].
    pub fn new(
        variant: Option<Variant>,
        key: &[u8; 32],
        nonce: &[u8],
        header: &[u8],
        aad: &[u8],
    ) -> Result<Self, Error> {
        let parsed = decode_header(header)?;
        if let Some(v) = variant {
            if v != parsed.variant {
                return Err(Error::MalformedStream);
            }
        }
        let subkey = derive_subkey(parsed.variant, key, nonce)?;
        let mut hdr = [0u8; HEADER_LEN];
        hdr.copy_from_slice(&header[0..HEADER_LEN]);
        Ok(StreamDecryptor {
            variant: parsed.variant,
            subkey,
            counter: 0,
            header: hdr,
            user_aad: aad.to_vec(),
        })
    }

    /// The variant read from the header.
    pub fn variant(&self) -> Variant {
        self.variant
    }

    /// Verify and decrypt one segment (`ct || tag` on disk). `is_last` marks the
    /// final segment, determined by the caller via I/O look-ahead. On success the
    /// counter advances and the plaintext is returned; on a bad tag the segment is
    /// rejected with [`Error::Auth`]. A segment shorter than the 16-byte tag is
    /// [`Error::MalformedStream`].
    pub fn decrypt_chunk(&mut self, segment: &[u8], is_last: bool) -> Result<Vec<u8>, Error> {
        if segment.len() < chacha20poly1305::TAG_LEN {
            return Err(Error::MalformedStream);
        }
        let (ct, tag) = segment.split_at(segment.len() - chacha20poly1305::TAG_LEN);
        let aad = if self.counter == 0 {
            let mut a = Vec::with_capacity(HEADER_LEN + self.user_aad.len());
            a.extend_from_slice(&self.header);
            a.extend_from_slice(&self.user_aad);
            a
        } else {
            Vec::new()
        };
        let nonce = chunk_nonce(self.counter, is_last);
        let pt = chacha20poly1305::open(
            chunk_variant(self.variant),
            &self.subkey,
            &nonce,
            &aad,
            ct,
            tag,
        )?;
        self.counter += 1;
        Ok(pt)
    }
}

impl Drop for StreamDecryptor {
    fn drop(&mut self) {
        wipe(&mut self.subkey);
    }
}

#[cfg(test)]
mod tests;
