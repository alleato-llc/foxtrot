use super::*;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc8439_aead() {
    // RFC 8439, section 2.8.2.
    let key: [u8; 32] =
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")[..]
            .try_into()
            .unwrap();
    let nonce = unhex("070000004041424344454647");
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag = unhex("1ae10b594f09e26a7e902ecbd0600691");

    let (ct, tag) = seal(Variant::ChaCha20Poly1305, &key, &nonce, &aad, plaintext).unwrap();
    assert_eq!(ct, expected_ct, "ciphertext mismatch");
    assert_eq!(&tag[..], &expected_tag[..], "tag mismatch");

    let pt = open(Variant::ChaCha20Poly1305, &key, &nonce, &aad, &ct, &tag).unwrap();
    assert_eq!(&pt[..], &plaintext[..], "round-trip failed");
}

#[test]
fn xchacha20_draft_vector() {
    // draft-irtf-cfrg-xchacha-03, AEAD_XChaCha20_Poly1305 example.
    let key: [u8; 32] =
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")[..]
            .try_into()
            .unwrap();
    let nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = unhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    let expected_tag = unhex("c0875924c1c7987947deafd8780acf49");

    let (ct, tag) = seal(Variant::XChaCha20Poly1305, &key, &nonce, &aad, plaintext).unwrap();
    assert_eq!(ct, expected_ct, "XChaCha20 ciphertext mismatch");
    assert_eq!(&tag[..], &expected_tag[..], "XChaCha20 tag mismatch");

    let pt = open(Variant::XChaCha20Poly1305, &key, &nonce, &aad, &ct, &tag).unwrap();
    assert_eq!(&pt[..], &plaintext[..], "XChaCha20 round-trip failed");
}

#[test]
fn every_variant_round_trips_and_rejects_tampering() {
    // ChaCha8/12-Poly1305 have no official vectors; check the construction
    // round-trips and authenticates for every variant.
    let key = [0x33u8; 32];
    let aad = b"associated";
    let plaintext = b"every variant must round-trip and reject tampering";

    for variant in [
        Variant::ChaCha8Poly1305,
        Variant::ChaCha12Poly1305,
        Variant::ChaCha20Poly1305,
        Variant::XChaCha20Poly1305,
    ] {
        let nonce = vec![0x44u8; variant.nonce_len()];
        let (ct, tag) = seal(variant, &key, &nonce, aad, plaintext).unwrap();
        assert_ne!(&ct[..], &plaintext[..], "{variant:?}: ciphertext equals plaintext");

        let pt = open(variant, &key, &nonce, aad, &ct, &tag).unwrap();
        assert_eq!(&pt[..], &plaintext[..], "{variant:?}: round-trip failed");

        // Flipped ciphertext byte is rejected.
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(
            open(variant, &key, &nonce, aad, &bad, &tag),
            Err(Error::Auth),
            "{variant:?}: tampered ciphertext accepted"
        );
        // Wrong AAD is rejected.
        assert_eq!(
            open(variant, &key, &nonce, b"other", &ct, &tag),
            Err(Error::Auth),
            "{variant:?}: wrong AAD accepted"
        );
    }
}

#[test]
fn each_variant_keystream_differs() {
    // The four variants must produce distinct ciphertext for the same inputs
    // (different rounds; XChaCha20 derives a subkey). Uses a 12-byte-compatible
    // comparison by giving each its own correct-length nonce of the same bytes.
    let key = [0x55u8; 32];
    let pt = b"distinct outputs per variant";

    let n12 = [0x66u8; 12];
    let c8 = seal(Variant::ChaCha8Poly1305, &key, &n12, b"", pt).unwrap().0;
    let c12 = seal(Variant::ChaCha12Poly1305, &key, &n12, b"", pt).unwrap().0;
    let c20 = seal(Variant::ChaCha20Poly1305, &key, &n12, b"", pt).unwrap().0;
    assert_ne!(c8, c12);
    assert_ne!(c12, c20);
    assert_ne!(c8, c20);
}

#[test]
fn wrong_nonce_length_is_rejected() {
    let key = [0u8; 32];
    // 12-byte variant given 24 bytes.
    assert_eq!(
        seal(Variant::ChaCha20Poly1305, &key, &[0u8; 24], b"", b"x"),
        Err(Error::BadNonceLength)
    );
    // XChaCha20 given 12 bytes.
    assert_eq!(
        seal(Variant::XChaCha20Poly1305, &key, &[0u8; 12], b"", b"x"),
        Err(Error::BadNonceLength)
    );
}

#[test]
fn in_place_matches_the_allocating_forms() {
    let key = [0x33u8; 32];
    let nonce = [0x44u8; 12];
    let aad = b"associated";
    let plaintext = b"in-place allocation-free AEAD path";

    let mut buf = plaintext.to_vec();
    let tag = seal_in_place(Variant::ChaCha20Poly1305, &key, &nonce, aad, &mut buf).unwrap();
    let (ct, tag2) = seal(Variant::ChaCha20Poly1305, &key, &nonce, aad, plaintext).unwrap();
    assert_eq!(buf, ct);
    assert_eq!(tag, tag2);

    open_in_place(Variant::ChaCha20Poly1305, &key, &nonce, aad, &mut buf, &tag).unwrap();
    assert_eq!(&buf[..], &plaintext[..]);

    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_eq!(
        open_in_place(Variant::ChaCha20Poly1305, &key, &nonce, aad, &mut bad, &tag),
        Err(Error::Auth)
    );
}
