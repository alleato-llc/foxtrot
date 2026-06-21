use super::*;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc8439_block_function() {
    // RFC 8439, section 2.3.2.
    let key: [u8; 32] =
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..]
            .try_into()
            .unwrap();
    let nonce: [u8; 12] = unhex("000000090000004a00000000")[..].try_into().unwrap();
    let expected = unhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );

    let ks = block(&key, 1, &nonce, Rounds::Twenty);
    assert_eq!(&ks[..], &expected[..], "ChaCha20 keystream block mismatch");
}

#[test]
fn rfc8439_encryption() {
    // RFC 8439, section 2.4.2: the "sunscreen" plaintext.
    let key: [u8; 32] =
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..]
            .try_into()
            .unwrap();
    let nonce: [u8; 12] = unhex("000000000000004a00000000")[..].try_into().unwrap();
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = unhex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );

    let mut buf = plaintext.to_vec();
    apply(&key, 1, &nonce, Rounds::Twenty, &mut buf);
    assert_eq!(buf, expected, "ChaCha20 encryption mismatch");

    // Symmetric: applying again recovers the plaintext.
    apply(&key, 1, &nonce, Rounds::Twenty, &mut buf);
    assert_eq!(&buf[..], &plaintext[..], "ChaCha20 did not round-trip");
}

#[test]
fn hchacha20_draft_vector() {
    // draft-irtf-cfrg-xchacha-03, section 2.2.1.
    let key: [u8; 32] =
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..]
            .try_into()
            .unwrap();
    let nonce: [u8; 16] = unhex("000000090000004a0000000031415927")[..].try_into().unwrap();
    let expected = unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");

    let subkey = hchacha20(&key, &nonce);
    assert_eq!(&subkey[..], &expected[..], "HChaCha20 subkey mismatch");
}

#[test]
fn reduced_rounds_round_trip() {
    // ChaCha8 and ChaCha12 have no official vectors; check they are self-consistent
    // (apply is its own inverse) and produce a different keystream from ChaCha20.
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 12];
    let original: Vec<u8> = (0..200u16).map(|i| i as u8).collect();

    for rounds in [Rounds::Eight, Rounds::Twelve, Rounds::Twenty] {
        let mut buf = original.clone();
        apply(&key, 1, &nonce, rounds, &mut buf);
        assert_ne!(buf, original, "{rounds:?}: ciphertext equals plaintext");
        apply(&key, 1, &nonce, rounds, &mut buf);
        assert_eq!(buf, original, "{rounds:?}: did not round-trip");
    }

    // Different round counts must give different keystreams.
    let ks8 = block(&key, 0, &nonce, Rounds::Eight);
    let ks12 = block(&key, 0, &nonce, Rounds::Twelve);
    let ks20 = block(&key, 0, &nonce, Rounds::Twenty);
    assert_ne!(ks8, ks12);
    assert_ne!(ks12, ks20);
    assert_ne!(ks8, ks20);
}
