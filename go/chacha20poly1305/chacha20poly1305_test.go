package chacha20poly1305

import (
	"bytes"
	"crypto/cipher"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func TestRFC8439AEAD(t *testing.T) {
	// RFC 8439, section 2.8.2.
	key := unhex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex(t, "070000004041424344454647")
	aad := unhex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: " +
		"If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := unhex(t,
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"+
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"+
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"+
			"3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag := unhex(t, "1ae10b594f09e26a7e902ecbd0600691")

	ct, tag, err := Seal(ChaCha20Poly1305, (*[32]byte)(key), nonce, aad, pt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, wantCT) {
		t.Fatalf("ciphertext mismatch:\n got %x\nwant %x", ct, wantCT)
	}
	if !bytes.Equal(tag[:], wantTag) {
		t.Fatalf("tag mismatch:\n got %x\nwant %x", tag[:], wantTag)
	}

	got, err := Open(ChaCha20Poly1305, (*[32]byte)(key), nonce, aad, ct, tag[:])
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("round-trip failed")
	}
}

func TestXChaCha20DraftVector(t *testing.T) {
	// draft-irtf-cfrg-xchacha-03, AEAD_XChaCha20_Poly1305 example.
	key := unhex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	aad := unhex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: " +
		"If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := unhex(t,
		"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"+
			"731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"+
			"2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"+
			"21f9664c97637da9768812f615c68b13b52e")
	wantTag := unhex(t, "c0875924c1c7987947deafd8780acf49")

	ct, tag, err := Seal(XChaCha20Poly1305, (*[32]byte)(key), nonce, aad, pt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, wantCT) {
		t.Fatalf("XChaCha20 ciphertext mismatch:\n got %x\nwant %x", ct, wantCT)
	}
	if !bytes.Equal(tag[:], wantTag) {
		t.Fatalf("XChaCha20 tag mismatch:\n got %x\nwant %x", tag[:], wantTag)
	}

	got, err := Open(XChaCha20Poly1305, (*[32]byte)(key), nonce, aad, ct, tag[:])
	if err != nil {
		t.Fatalf("XChaCha20 open failed: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatal("XChaCha20 round-trip failed")
	}
}

func TestEveryVariantRoundTripsAndRejectsTampering(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = 0x33
	}
	aad := []byte("associated")
	pt := []byte("every variant must round-trip and reject tampering")

	for _, v := range []Variant{ChaCha8Poly1305, ChaCha12Poly1305, ChaCha20Poly1305, XChaCha20Poly1305} {
		nonce := bytes.Repeat([]byte{0x44}, v.NonceSize())
		ct, tag, err := Seal(v, &key, nonce, aad, pt)
		if err != nil {
			t.Fatalf("variant %d: seal failed: %v", v, err)
		}
		if bytes.Equal(ct, pt) {
			t.Fatalf("variant %d: ciphertext equals plaintext", v)
		}
		got, err := Open(v, &key, nonce, aad, ct, tag[:])
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("variant %d: round-trip failed: %v", v, err)
		}
		bad := append([]byte(nil), ct...)
		bad[0] ^= 1
		if _, err := Open(v, &key, nonce, aad, bad, tag[:]); err == nil {
			t.Fatalf("variant %d: tampered ciphertext accepted", v)
		}
		if _, err := Open(v, &key, nonce, []byte("other"), ct, tag[:]); err == nil {
			t.Fatalf("variant %d: wrong AAD accepted", v)
		}
	}
}

func TestWrongNonceSizeRejected(t *testing.T) {
	var key [32]byte
	if _, _, err := Seal(ChaCha20Poly1305, &key, make([]byte, 24), nil, []byte("x")); err != ErrNonceSize {
		t.Fatalf("chacha20 with 24-byte nonce: want ErrNonceSize, got %v", err)
	}
	if _, _, err := Seal(XChaCha20Poly1305, &key, make([]byte, 12), nil, []byte("x")); err != ErrNonceSize {
		t.Fatalf("xchacha20 with 12-byte nonce: want ErrNonceSize, got %v", err)
	}
}

// The cipher.AEAD adapter agrees with the stdlib's interface (appends the tag),
// for both the default and an explicit XChaCha20 variant.
func TestStdlibAEADInterface(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 32)
	for _, a := range mustAEADs(t, key) {
		nonce := bytes.Repeat([]byte{0x44}, a.NonceSize())
		pt := []byte("aead interface payload")
		aad := []byte("hdr")

		sealed := a.Seal(nil, nonce, pt, aad)
		if len(sealed) != len(pt)+a.Overhead() {
			t.Fatalf("sealed length %d, want %d", len(sealed), len(pt)+a.Overhead())
		}
		opened, err := a.Open(nil, nonce, sealed, aad)
		if err != nil {
			t.Fatalf("open failed: %v", err)
		}
		if !bytes.Equal(opened, pt) {
			t.Fatal("AEAD round-trip failed")
		}
		sealed[0] ^= 1
		if _, err := a.Open(nil, nonce, sealed, aad); err == nil {
			t.Fatal("tampering accepted via AEAD interface")
		}
	}
}

func mustAEADs(t *testing.T, key []byte) []cipher.AEAD {
	t.Helper()
	def, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	x, err := NewVariant(XChaCha20Poly1305, key)
	if err != nil {
		t.Fatal(err)
	}
	return []cipher.AEAD{def, x}
}
