//! WebAssembly bindings for the foxtrot ChaCha-Poly1305 AEAD family. This compiles
//! the reference Rust implementation to WASM so the in-browser demo runs the exact
//! same cipher the CLIs do, in WASM linear memory rather than on the JS heap. The
//! output framing is identical (ciphertext followed by the 16-byte tag), so a file
//! sealed here decrypts with `foxtrot decrypt` in any port, and vice versa.

use foxtrot::chacha20poly1305::{self, Error, Variant, TAG_LEN};
use foxtrot::poly1305;
use foxtrot::stream::{StreamDecryptor, StreamEncryptor, CHUNK_SIZE, HEADER_LEN};
use wasm_bindgen::prelude::*;

/// Map the demo's variant index (matching the order of the `Variant` enum) to a
/// `Variant`. Kept in lockstep with the TS `VARIANTS` list in the demo.
fn variant_from(v: u8) -> Result<Variant, JsError> {
    Ok(match v {
        0 => Variant::ChaCha8Poly1305,
        1 => Variant::ChaCha12Poly1305,
        2 => Variant::ChaCha20Poly1305,
        3 => Variant::XChaCha20Poly1305,
        _ => return Err(JsError::new("unknown variant")),
    })
}

fn key32(key: &[u8]) -> Result<[u8; 32], JsError> {
    key.try_into()
        .map_err(|_| JsError::new("key must be 32 bytes (64 hex chars)"))
}

fn aead_err(e: Error) -> JsError {
    JsError::new(match e {
        Error::Auth => "authentication failed: wrong key, nonce, or AAD, or the data was tampered",
        Error::BadNonceLength => "wrong nonce length for the variant (12 bytes, or 24 for XChaCha20)",
        Error::MalformedStream => "malformed FXS1 stream (bad header or truncated)",
        Error::MessageTooLong => "message too long (the limit is 2^38 - 64 bytes)",
    })
}

/// Seal: returns the ciphertext followed by the 16-byte Poly1305 tag, the same
/// framing the CLIs write, so this output decrypts with `foxtrot decrypt`.
#[wasm_bindgen]
pub fn seal(
    variant: u8,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let v = variant_from(variant)?;
    let key = key32(key)?;
    let (mut ct, tag) = chacha20poly1305::seal(v, &key, nonce, aad, plaintext).map_err(aead_err)?;
    ct.extend_from_slice(&tag);
    Ok(ct)
}

/// Open: input is ciphertext followed by the 16-byte tag. Returns the plaintext,
/// or an error if authentication fails.
#[wasm_bindgen]
pub fn open(
    variant: u8,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, JsError> {
    let v = variant_from(variant)?;
    let key = key32(key)?;
    if sealed.len() < TAG_LEN {
        return Err(JsError::new("input is too short to contain a tag"));
    }
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    chacha20poly1305::open(v, &key, nonce, aad, ct, tag).map_err(aead_err)
}

/// FXS1 seal: returns a complete FXS1 file (header + chunked segments), exactly what
/// `foxtrot encrypt` writes, so this output decrypts with `foxtrot decrypt` in any
/// port. This is the format the CLIs use.
#[wasm_bindgen]
pub fn fxs1_seal(
    variant: u8,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let v = variant_from(variant)?;
    let key = key32(key)?;
    let (mut enc, header) = StreamEncryptor::new(v, &key, nonce, aad).map_err(aead_err)?;
    let mut out = header.to_vec();
    out.extend_from_slice(&enc.update(plaintext));
    out.extend_from_slice(&enc.finalize());
    Ok(out)
}

/// FXS1 open: input is a complete FXS1 file. Returns the plaintext, or an error if
/// any chunk fails authentication or the stream is malformed/truncated.
#[wasm_bindgen]
pub fn fxs1_open(
    variant: u8,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    file: &[u8],
) -> Result<Vec<u8>, JsError> {
    let v = variant_from(variant)?;
    let key = key32(key)?;
    if file.len() < HEADER_LEN {
        return Err(JsError::new("input is too short to contain an FXS1 header"));
    }
    let (header, mut body) = file.split_at(HEADER_LEN);
    let mut dec = StreamDecryptor::new(Some(v), &key, nonce, header, aad).map_err(aead_err)?;
    let seg = CHUNK_SIZE as usize + TAG_LEN; // a full segment on disk
    let mut out = Vec::new();
    // A segment is the last iff no more than one segment of bytes remains.
    while body.len() > seg {
        let (chunk, rest) = body.split_at(seg);
        out.extend_from_slice(&dec.decrypt_chunk(chunk, false).map_err(aead_err)?);
        body = rest;
    }
    if body.len() < TAG_LEN {
        return Err(JsError::new("malformed FXS1 stream (final segment too short)"));
    }
    out.extend_from_slice(&dec.decrypt_chunk(body, true).map_err(aead_err)?);
    Ok(out)
}

/// Poly1305 one-time MAC: the `signet` tool, in the browser. Returns the 16-byte
/// tag. Poly1305 is a one-time MAC: each key authenticates exactly one message.
#[wasm_bindgen]
pub fn poly1305_mac(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = key32(key)?;
    Ok(poly1305::mac(&key, msg).to_vec())
}
