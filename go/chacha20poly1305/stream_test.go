package chacha20poly1305

import (
	"bytes"
	"encoding/hex"
	"testing"
)

var streamKey = [32]byte{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
}

var (
	nonce12   = make([]byte, 12)
	nonce24   = make([]byte, 24)
	streamAad = []byte{0xf0, 0xf1, 0xf2, 0xf3}
)

var allVariants = []Variant{ChaCha8Poly1305, ChaCha12Poly1305, ChaCha20Poly1305, XChaCha20Poly1305}

func streamNonce(v Variant) []byte {
	if v == XChaCha20Poly1305 {
		return nonce24
	}
	return nonce12
}

// encryptAll encrypts plaintext end to end, feeding the encryptor in a single Update.
func encryptAll(t *testing.T, v Variant, aad, plaintext []byte) []byte {
	t.Helper()
	enc, header, err := NewStreamEncryptor(v, &streamKey, streamNonce(v), aad)
	if err != nil {
		t.Fatalf("NewStreamEncryptor: %v", err)
	}
	out := append([]byte(nil), header[:]...)
	out = append(out, enc.Update(plaintext)...)
	out = append(out, enc.Finalize()...)
	return out
}

// decryptAll decrypts a whole FXS1 file with the same one-segment look-ahead the
// CLI uses.
func decryptAll(v Variant, aad, file []byte) ([]byte, error) {
	chunk := int(ChunkSize)
	segLen := chunk + TagSize
	header := file[:HeaderSize]
	body := file[HeaderSize:]
	dec, err := NewStreamDecryptor(&v, &streamKey, streamNonce(v), header, aad)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		take := len(body)
		if take > segLen {
			take = segLen
		}
		segment := body[:take]
		rest := body[take:]
		isLast := len(rest) == 0
		pt, err := dec.DecryptChunk(segment, isLast)
		if err != nil {
			return nil, err
		}
		out = append(out, pt...)
		if isLast {
			break
		}
		body = rest
	}
	return out, nil
}

func roundTrip(t *testing.T, v Variant, plaintext []byte) {
	t.Helper()
	file := encryptAll(t, v, streamAad, plaintext)
	got, err := decryptAll(v, streamAad, file)
	if err != nil {
		t.Fatalf("decrypt for %v: %v", v, err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch for %v", v)
	}
}

func patternBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

// Case 2 (here self-checked): header encode/decode and a single-chunk seal are
// deterministic and the file decrypts back to the plaintext.
func TestSingleChunkSelfCheck(t *testing.T) {
	pt := []byte("foxtrot cross-port vector")
	for _, v := range allVariants {
		file := encryptAll(t, v, streamAad, pt)
		if len(file) != HeaderSize+len(pt)+TagSize {
			t.Fatalf("%v: unexpected file len %d", v, len(file))
		}
		hdr, err := DecodeHeader(file[:HeaderSize])
		if err != nil {
			t.Fatalf("%v: DecodeHeader: %v", v, err)
		}
		if hdr.Variant != v || hdr.ChunkSize != ChunkSize {
			t.Fatalf("%v: header mismatch %+v", v, hdr)
		}
		if !bytes.Equal(encryptAll(t, v, streamAad, pt), file) {
			t.Fatalf("%v: encryption not deterministic", v)
		}
		got, err := decryptAll(v, streamAad, file)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("%v: decrypt mismatch err=%v", v, err)
		}
	}
}

// Case 2: FXS1 single-chunk known-answer pinned to the Rust reference fixtures.
func TestFXS1Fixtures(t *testing.T) {
	pt := []byte("foxtrot cross-port vector")
	fixtures := map[Variant]string{
		ChaCha8Poly1305:   "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af7371c7a52442ca2363433ed3266a62442abe",
		ChaCha12Poly1305:  "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47ab02503996c3e65de25b01235bffd5631050",
		ChaCha20Poly1305:  "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f620be7bd1d260fd70b991543b30845c5f3",
		XChaCha20Poly1305: "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4f6299cd618d08c1ff5a10f88a24e7947cdb",
	}
	for _, v := range allVariants {
		want, _ := hex.DecodeString(fixtures[v])
		got := encryptAll(t, v, streamAad, pt)
		if !bytes.Equal(got, want) {
			t.Fatalf("%v fixture mismatch:\n got %x\nwant %x", v, got, want)
		}
		// And it decrypts back.
		back, err := decryptAll(v, streamAad, got)
		if err != nil || !bytes.Equal(back, pt) {
			t.Fatalf("%v fixture did not decrypt: %v", v, err)
		}
	}
}

// Case 3: round-trips across the chunk boundary.
func TestMultiChunkRoundTrips(t *testing.T) {
	cs := int(ChunkSize)
	sizes := []int{cs - 1, cs, cs + 1, 2 * cs, 3*cs + 123}
	for _, v := range allVariants {
		for _, n := range sizes {
			roundTrip(t, v, patternBytes(n))
		}
	}
}

// Case 4: empty plaintext round-trips as one empty final segment.
func TestEmptyRoundTrips(t *testing.T) {
	for _, v := range allVariants {
		file := encryptAll(t, v, streamAad, []byte{})
		if len(file) != HeaderSize+TagSize {
			t.Fatalf("%v: empty file len %d, want %d", v, len(file), HeaderSize+TagSize)
		}
		got, err := decryptAll(v, streamAad, file)
		if err != nil || len(got) != 0 {
			t.Fatalf("%v: empty decrypt err=%v len=%d", v, err, len(got))
		}
	}
}

// Exact multiple of chunkSize: the final full chunk is the last (no extra empty
// trailing segment), and it round-trips.
func TestExactMultipleNoTrailingSegment(t *testing.T) {
	cs := int(ChunkSize)
	v := ChaCha20Poly1305
	pt := patternBytes(2 * cs)
	file := encryptAll(t, v, streamAad, pt)
	if len(file) != HeaderSize+2*(cs+TagSize) {
		t.Fatalf("exact-multiple file len %d, want %d", len(file), HeaderSize+2*(cs+TagSize))
	}
	got, err := decryptAll(v, streamAad, file)
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("exact-multiple decrypt err=%v", err)
	}
}

// Case 5: dropping the final segment (truncation) fails decrypt.
func TestTruncationDetected(t *testing.T) {
	cs := int(ChunkSize)
	v := ChaCha20Poly1305
	pt := patternBytes(2*cs + 7)
	file := encryptAll(t, v, streamAad, pt)
	// Three segments: full, full, partial. Drop the last segment entirely; the
	// now-final full segment carries lastFlag=0, so its tag fails.
	truncated := file[:HeaderSize+2*(cs+TagSize)]
	if _, err := decryptAll(v, streamAad, truncated); err == nil {
		t.Fatalf("truncation not detected")
	}
	// Drop just the trailing byte of the final tag: malformed/auth failure.
	chopped := file[:len(file)-1]
	if _, err := decryptAll(v, streamAad, chopped); err == nil {
		t.Fatalf("chopped tag not detected")
	}
}

// Case 6: flipping any byte fails decrypt.
func TestTamperDetected(t *testing.T) {
	cs := int(ChunkSize)
	v := ChaCha20Poly1305
	pt := patternBytes(cs + 50)
	file := encryptAll(t, v, streamAad, pt)

	t1 := append([]byte(nil), file...)
	t1[HeaderSize+5] ^= 0x01
	if _, err := decryptAll(v, streamAad, t1); err == nil {
		t.Fatalf("ciphertext tamper not detected")
	}

	t2 := append([]byte(nil), file...)
	t2[4] ^= 0x01 // header variant byte -> changes both AAD and (after decode) variant
	if _, err := decryptAll(v, streamAad, t2); err == nil {
		t.Fatalf("header tamper not detected")
	}

	t3 := append([]byte(nil), file...)
	t3[len(t3)-1] ^= 0x01
	if _, err := decryptAll(v, streamAad, t3); err == nil {
		t.Fatalf("final tag tamper not detected")
	}
}

// Wrong user AAD fails.
func TestWrongAadDetected(t *testing.T) {
	v := ChaCha20Poly1305
	file := encryptAll(t, v, streamAad, []byte("hello world"))
	if _, err := decryptAll(v, []byte{0xff, 0xff, 0xff, 0xff}, file); err == nil {
		t.Fatalf("wrong AAD not detected")
	}
}

// Case 7: feeding Update in arbitrary sizes equals one Update.
func TestUpdateChunkingIndependence(t *testing.T) {
	cs := int(ChunkSize)
	v := ChaCha20Poly1305
	pt := patternBytes(3*cs + 123)
	reference := encryptAll(t, v, streamAad, pt)

	for _, step := range []int{1, 7, 1000, cs - 1, cs, cs + 1, 100000} {
		enc, header, err := NewStreamEncryptor(v, &streamKey, streamNonce(v), streamAad)
		if err != nil {
			t.Fatalf("NewStreamEncryptor: %v", err)
		}
		out := append([]byte(nil), header[:]...)
		for off := 0; off < len(pt); {
			end := off + step
			if end > len(pt) {
				end = len(pt)
			}
			out = append(out, enc.Update(pt[off:end])...)
			off = end
		}
		out = append(out, enc.Finalize()...)
		if !bytes.Equal(out, reference) {
			t.Fatalf("step %d produced different bytes", step)
		}
	}
}

// Header decode rejects bad magic, unknown variant, short input.
func TestHeaderValidation(t *testing.T) {
	if _, err := DecodeHeader([]byte("XXXX\x02\x00\x01\x00\x00")); err != ErrMalformedStream {
		t.Fatalf("bad magic not rejected: %v", err)
	}
	if _, err := DecodeHeader([]byte("FXS1\xff\x00\x01\x00\x00")); err != ErrMalformedStream {
		t.Fatalf("unknown variant not rejected: %v", err)
	}
	if _, err := DecodeHeader([]byte("FXS1\x02")); err != ErrMalformedStream {
		t.Fatalf("short header not rejected: %v", err)
	}
	ok := EncodeHeader(XChaCha20Poly1305)
	hdr, err := DecodeHeader(ok[:])
	if err != nil || hdr.Variant != XChaCha20Poly1305 {
		t.Fatalf("valid header decode: %v %+v", err, hdr)
	}
}

// A variant override that disagrees with the header is rejected.
func TestVariantMismatchRejected(t *testing.T) {
	file := encryptAll(t, ChaCha20Poly1305, streamAad, []byte("x"))
	override := ChaCha8Poly1305
	_, err := NewStreamDecryptor(&override, &streamKey, nonce12, file[:HeaderSize], streamAad)
	if err != ErrMalformedStream {
		t.Fatalf("variant mismatch not rejected: %v", err)
	}
}

// A segment too short to hold a tag is malformed.
func TestShortSegmentMalformed(t *testing.T) {
	hdr := EncodeHeader(ChaCha20Poly1305)
	dec, err := NewStreamDecryptor(nil, &streamKey, nonce12, hdr[:], streamAad)
	if err != nil {
		t.Fatalf("NewStreamDecryptor: %v", err)
	}
	if _, err := dec.DecryptChunk(make([]byte, 4), true); err != ErrMalformedStream {
		t.Fatalf("short segment not malformed: %v", err)
	}
}

// Wrong nonce length is a typed error, not a panic.
func TestStreamBadNonceLength(t *testing.T) {
	_, _, err := NewStreamEncryptor(ChaCha20Poly1305, &streamKey, nonce24, streamAad)
	if err != ErrNonceSize {
		t.Fatalf("bad nonce length: %v", err)
	}
}
