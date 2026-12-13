use super::*;
use crate::chacha20poly1305::TAG_LEN;

const KEY: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

const NONCE12: [u8; 12] = [0u8; 12];
const NONCE24: [u8; 24] = [0u8; 24];
const AAD: [u8; 4] = [0xf0, 0xf1, 0xf2, 0xf3];

fn nonce(variant: Variant) -> &'static [u8] {
    match variant {
        Variant::XChaCha20Poly1305 => &NONCE24,
        _ => &NONCE12,
    }
}

/// Encrypt `plaintext` end to end, feeding the encryptor in a single update.
fn encrypt_all(variant: Variant, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let (mut enc, header) = StreamEncryptor::new(variant, &KEY, nonce(variant), aad).unwrap();
    let mut out = header.to_vec();
    out.extend_from_slice(&enc.update(plaintext));
    out.extend_from_slice(&enc.finalize());
    out
}

/// Decrypt a whole FXS1 file with the same one-segment look-ahead the CLI uses.
fn decrypt_all(variant: Variant, aad: &[u8], file: &[u8]) -> Result<Vec<u8>, Error> {
    let chunk = CHUNK_SIZE as usize;
    let seg_len = chunk + TAG_LEN;
    let (header, mut body) = file.split_at(HEADER_LEN);
    let mut dec = StreamDecryptor::new(Some(variant), &KEY, nonce(variant), header, aad)?;
    let mut out = Vec::new();
    loop {
        let take = body.len().min(seg_len);
        let (segment, rest) = body.split_at(take);
        let is_last = rest.is_empty();
        out.extend_from_slice(&dec.decrypt_chunk(segment, is_last)?);
        if is_last {
            break;
        }
        body = rest;
    }
    Ok(out)
}

fn round_trip(variant: Variant, plaintext: &[u8]) {
    let file = encrypt_all(variant, &AAD, plaintext);
    let got = decrypt_all(variant, &AAD, &file).unwrap();
    assert_eq!(got, plaintext, "round-trip mismatch for {variant:?}");
}

const ALL: [Variant; 4] = [
    Variant::ChaCha8Poly1305,
    Variant::ChaCha12Poly1305,
    Variant::ChaCha20Poly1305,
    Variant::XChaCha20Poly1305,
];

// Case 2 (here, self-checked): header encode/decode and a single-chunk seal are
// deterministic and the file decrypts back to the plaintext.
#[test]
fn single_chunk_self_check() {
    let pt = b"foxtrot cross-port vector";
    for v in ALL {
        let file = encrypt_all(v, &AAD, pt);
        // header + one final segment (ct||tag), ct len == pt len.
        assert_eq!(file.len(), HEADER_LEN + pt.len() + TAG_LEN);
        let hdr = decode_header(&file[0..HEADER_LEN]).unwrap();
        assert_eq!(hdr.variant, v);
        assert_eq!(hdr.chunk_size, CHUNK_SIZE);
        // Re-encrypting gives identical bytes (deterministic).
        assert_eq!(encrypt_all(v, &AAD, pt), file);
        assert_eq!(decrypt_all(v, &AAD, &file).unwrap(), pt);
    }
}

// Case 3: round-trips across the chunk boundary.
#[test]
fn multi_chunk_round_trips() {
    let cs = CHUNK_SIZE as usize;
    let sizes = [cs - 1, cs, cs + 1, 2 * cs, 3 * cs + 123];
    for v in ALL {
        for &n in &sizes {
            let pt: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            round_trip(v, &pt);
        }
    }
}

// Case 4: empty plaintext round-trips as one empty final segment.
#[test]
fn empty_round_trips() {
    for v in ALL {
        let file = encrypt_all(v, &AAD, b"");
        assert_eq!(file.len(), HEADER_LEN + TAG_LEN);
        assert_eq!(decrypt_all(v, &AAD, &file).unwrap(), b"");
    }
}

// Case 5: dropping the final segment (truncation) fails decrypt.
#[test]
fn truncation_detected() {
    let cs = CHUNK_SIZE as usize;
    let pt: Vec<u8> = (0..(2 * cs + 7)).map(|i| (i % 251) as u8).collect();
    let v = Variant::ChaCha20Poly1305;
    let file = encrypt_all(v, &AAD, &pt);
    // Three segments: full, full, partial. Drop the last segment entirely; the
    // now-final full segment carries lastFlag=0, so its tag fails.
    let truncated = &file[..HEADER_LEN + 2 * (cs + TAG_LEN)];
    assert_eq!(decrypt_all(v, &AAD, truncated), Err(Error::Auth));

    // Also drop just the trailing bytes of the final tag: malformed/auth failure.
    let chopped = &file[..file.len() - 1];
    assert!(decrypt_all(v, &AAD, chopped).is_err());
}

// Case 6: flipping any byte fails decrypt.
#[test]
fn tamper_detected() {
    let cs = CHUNK_SIZE as usize;
    let pt: Vec<u8> = (0..(cs + 50)).map(|i| (i % 251) as u8).collect();
    let v = Variant::ChaCha20Poly1305;
    let file = encrypt_all(v, &AAD, &pt);
    // Flip a byte in the first segment's ciphertext.
    let mut t1 = file.clone();
    t1[HEADER_LEN + 5] ^= 0x01;
    assert!(decrypt_all(v, &AAD, &t1).is_err());
    // Flip a byte in the header (variant byte) -> AAD of segment 0 changes.
    let mut t2 = file.clone();
    t2[4] ^= 0x01;
    assert!(decrypt_all(v, &AAD, &t2).is_err());
    // Flip a byte in the final segment's tag.
    let mut t3 = file.clone();
    let last = t3.len() - 1;
    t3[last] ^= 0x01;
    assert!(decrypt_all(v, &AAD, &t3).is_err());
}

// Tamper: wrong user AAD fails.
#[test]
fn wrong_aad_detected() {
    let v = Variant::ChaCha20Poly1305;
    let file = encrypt_all(v, &AAD, b"hello world");
    assert_eq!(decrypt_all(v, b"ffffffff", &file), Err(Error::Auth));
}

// Case 7: feeding update() in arbitrary sizes equals one update.
#[test]
fn update_chunking_independence() {
    let cs = CHUNK_SIZE as usize;
    let pt: Vec<u8> = (0..(3 * cs + 123)).map(|i| (i % 251) as u8).collect();
    let v = Variant::ChaCha20Poly1305;
    let reference = encrypt_all(v, &AAD, &pt);

    for step in [1usize, 7, 1000, cs - 1, cs, cs + 1, 100_000] {
        let (mut enc, header) = StreamEncryptor::new(v, &KEY, nonce(v), &AAD).unwrap();
        let mut out = header.to_vec();
        let mut off = 0;
        while off < pt.len() {
            let end = (off + step).min(pt.len());
            out.extend_from_slice(&enc.update(&pt[off..end]));
            off = end;
        }
        out.extend_from_slice(&enc.finalize());
        assert_eq!(out, reference, "step {step} produced different bytes");
    }
}

// Exact multiple of chunkSize: the final full chunk is the last (no extra empty
// trailing segment), and it round-trips.
#[test]
fn exact_multiple_no_trailing_segment() {
    let cs = CHUNK_SIZE as usize;
    let v = Variant::ChaCha20Poly1305;
    let pt: Vec<u8> = (0..(2 * cs)).map(|i| (i % 251) as u8).collect();
    let file = encrypt_all(v, &AAD, &pt);
    // Exactly two segments, each cs + TAG_LEN.
    assert_eq!(file.len(), HEADER_LEN + 2 * (cs + TAG_LEN));
    assert_eq!(decrypt_all(v, &AAD, &file).unwrap(), pt);
}

// Header decode rejects bad magic, unknown variant, short input.
#[test]
fn header_validation() {
    assert_eq!(
        decode_header(b"XXXX\x02\x00\x01\x00\x00"),
        Err(Error::MalformedStream)
    );
    assert_eq!(
        decode_header(b"FXS1\xff\x00\x01\x00\x00"),
        Err(Error::MalformedStream)
    );
    assert_eq!(decode_header(b"FXS1\x02"), Err(Error::MalformedStream));
    let ok = encode_header(Variant::XChaCha20Poly1305);
    assert_eq!(
        decode_header(&ok).unwrap().variant,
        Variant::XChaCha20Poly1305
    );
}

// A variant override that disagrees with the header is rejected.
#[test]
fn variant_mismatch_rejected() {
    let file = encrypt_all(Variant::ChaCha20Poly1305, &AAD, b"x");
    let err = StreamDecryptor::new(
        Some(Variant::ChaCha8Poly1305),
        &KEY,
        &NONCE12,
        &file[0..HEADER_LEN],
        &AAD,
    );
    assert_eq!(err.err(), Some(Error::MalformedStream));
}

// A segment too short to hold a tag is malformed.
#[test]
fn short_segment_malformed() {
    let mut dec = StreamDecryptor::new(
        None,
        &KEY,
        &NONCE12,
        &encode_header(Variant::ChaCha20Poly1305),
        &AAD,
    )
    .unwrap();
    assert_eq!(
        dec.decrypt_chunk(&[0u8; 4], true),
        Err(Error::MalformedStream)
    );
}

// Wrong nonce length is a typed error, not a panic.
#[test]
fn bad_nonce_length() {
    let err = StreamEncryptor::new(Variant::ChaCha20Poly1305, &KEY, &NONCE24, &AAD);
    assert_eq!(err.err(), Some(Error::BadNonceLength));
}
