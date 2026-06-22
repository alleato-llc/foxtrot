package chacha20poly1305

// FXS1 chunked streaming AEAD.
//
// FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
// built on foxtrot's existing one-shot ChaCha-Poly1305 primitive (Seal/Open). It
// lets arbitrarily large inputs be encrypted and decrypted in constant memory, on
// pipes, with each chunk authenticated before its plaintext is released.
//
// A file is header || segment_0 || segment_1 || ... || segment_last. The 9-byte
// header is "FXS1" || variant (1 byte) || chunkSize (uint32 BE). From the key and
// nonce a per-file subkey is derived with chacha.HChaCha20, so per-chunk nonces are
// a pure counter with no reuse risk. Each segment is one ordinary Seal message over
// that subkey:
//
//   - The per-chunk round count is the variant's, except XChaCha20 maps to 20-round
//     ChaCha20 (its "X" is already spent on the subkey step).
//   - The 12-byte per-chunk nonce is counter (11 bytes BE) || lastFlag (1 byte),
//     where lastFlag is 0x01 on the final segment and 0x00 otherwise.
//   - Segment 0 authenticates header || userAad as its AAD; later segments use
//     empty AAD.
//   - On disk a segment is chunkCiphertext || 16-byte tag.
//
// Seal/Open (and the in-place forms) remain the per-chunk primitive and stay pinned
// to the published RFC vectors; this layer only frames them. Truncation, reordering,
// duplication, and splicing all change a nonce or drop the lastFlag, so they fail a
// tag and are detected.
//
// Educational and unaudited.

import (
	"encoding/binary"
	"errors"

	"github.com/alleato-llc/foxtrot/go/chacha"
	"github.com/alleato-llc/foxtrot/go/internal/wipe"
)

// Magic is the FXS1 header magic: ASCII "FXS1".
var Magic = [4]byte{0x46, 0x58, 0x53, 0x31}

// ChunkSize is the plaintext bytes per full chunk. The reference and all ports use
// 64 KiB.
const ChunkSize uint32 = 65536

// HeaderSize is the FXS1 header length in bytes (magic || variant || chunkSize).
const HeaderSize = 9

// ErrMalformedStream is returned for a bad header, an unknown variant, a segment
// too short to hold a tag, or a header-vs-variant mismatch.
var ErrMalformedStream = errors.New("chacha20poly1305: malformed FXS1 stream")

// variantByte encodes a Variant into the header's variant byte.
func variantByte(v Variant) byte {
	switch v {
	case ChaCha8Poly1305:
		return 0
	case ChaCha12Poly1305:
		return 1
	case ChaCha20Poly1305:
		return 2
	case XChaCha20Poly1305:
		return 3
	default:
		return 0xff
	}
}

// variantFromByte decodes the header's variant byte. The bool is false for an
// unknown value.
func variantFromByte(b byte) (Variant, bool) {
	switch b {
	case 0:
		return ChaCha8Poly1305, true
	case 1:
		return ChaCha12Poly1305, true
	case 2:
		return ChaCha20Poly1305, true
	case 3:
		return XChaCha20Poly1305, true
	default:
		return 0, false
	}
}

// EncodeHeader returns the FXS1 header for variant and ChunkSize.
func EncodeHeader(v Variant) [HeaderSize]byte {
	var h [HeaderSize]byte
	copy(h[0:4], Magic[:])
	h[4] = variantByte(v)
	binary.BigEndian.PutUint32(h[5:9], ChunkSize)
	return h
}

// Header is a parsed FXS1 header.
type Header struct {
	// Variant is the AEAD variant the file was sealed with.
	Variant Variant
	// ChunkSize is the plaintext bytes per full chunk, read from the file (do not
	// hardcode it on the read path).
	ChunkSize uint32
}

// DecodeHeader decodes and validates a 9-byte FXS1 header: it checks the magic and
// reads the variant and chunk size. It returns ErrMalformedStream on a bad magic,
// unknown variant, short input, or a zero chunk size.
func DecodeHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize || b[0] != Magic[0] || b[1] != Magic[1] || b[2] != Magic[2] || b[3] != Magic[3] {
		return Header{}, ErrMalformedStream
	}
	v, ok := variantFromByte(b[4])
	if !ok {
		return Header{}, ErrMalformedStream
	}
	cs := binary.BigEndian.Uint32(b[5:9])
	if cs == 0 {
		return Header{}, ErrMalformedStream
	}
	return Header{Variant: v, ChunkSize: cs}, nil
}

// deriveSubkey derives the per-file subkey: subkey = HChaCha20(key, H), where H is
// nonce[0:16] for XChaCha20 and nonce[0:12] || 0x00000000 otherwise. It errors if
// the nonce length is wrong for the variant.
func deriveSubkey(v Variant, key *[32]byte, nonce []byte) ([32]byte, error) {
	if len(nonce) != v.NonceSize() {
		return [32]byte{}, ErrNonceSize
	}
	var h [16]byte
	if v == XChaCha20Poly1305 {
		copy(h[:], nonce[0:16])
	} else {
		copy(h[0:12], nonce[0:12])
	}
	return chacha.HChaCha20(key, &h), nil
}

// chunkVariant is the per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its
// extended nonce is already folded into the subkey), every other variant unchanged.
func chunkVariant(v Variant) Variant {
	if v == XChaCha20Poly1305 {
		return ChaCha20Poly1305
	}
	return v
}

// chunkNonce builds the 12-byte per-chunk nonce: counter (11 bytes BE) || lastFlag.
func chunkNonce(counter uint64, isLast bool) [12]byte {
	var n [12]byte
	// 11-byte big-endian counter: the high three of the eleven stay zero (a uint64
	// cannot exceed them), the low eight hold the counter.
	binary.BigEndian.PutUint64(n[3:11], counter)
	if isLast {
		n[11] = 0x01
	}
	return n
}

// StreamEncryptor is an FXS1 streaming encryptor. It buffers plaintext, emits each
// full non-last chunk from Update, and seals the final chunk in Finalize. It holds
// the per-file subkey; call Finalize (which wipes it) or Wipe when done.
type StreamEncryptor struct {
	variant  Variant
	subkey   [32]byte
	counter  uint64
	buf      []byte
	header   [HeaderSize]byte
	userAad  []byte
	finished bool
}

// NewStreamEncryptor creates an encryptor and returns the header bytes to write
// first. It derives the subkey from key + nonce; it errors if the nonce length is
// wrong for the variant.
func NewStreamEncryptor(v Variant, key *[32]byte, nonce, aad []byte) (*StreamEncryptor, [HeaderSize]byte, error) {
	subkey, err := deriveSubkey(v, key, nonce)
	if err != nil {
		return nil, [HeaderSize]byte{}, err
	}
	header := EncodeHeader(v)
	enc := &StreamEncryptor{
		variant: v,
		subkey:  subkey,
		counter: 0,
		header:  header,
		userAad: append([]byte(nil), aad...),
	}
	return enc, header, nil
}

// aadForCounter returns the AAD for the chunk at the current counter: header ||
// userAad for chunk 0, empty otherwise.
func (e *StreamEncryptor) aadForCounter() []byte {
	if e.counter == 0 {
		aad := make([]byte, 0, HeaderSize+len(e.userAad))
		aad = append(aad, e.header[:]...)
		aad = append(aad, e.userAad...)
		return aad
	}
	return nil
}

// sealChunk seals one chunk of plaintext at the current counter, appends ct || tag
// to out, and advances the counter.
func (e *StreamEncryptor) sealChunk(plaintext []byte, isLast bool, out []byte) []byte {
	aad := e.aadForCounter()
	nonce := chunkNonce(e.counter, isLast)
	ct, tag, err := Seal(chunkVariant(e.variant), &e.subkey, nonce[:], aad, plaintext)
	if err != nil {
		// The subkey and a 12-byte chunk nonce are always valid for the chunk
		// variant, so Seal cannot fail here.
		panic("chacha20poly1305: FXS1 seal of a chunk failed: " + err.Error())
	}
	out = append(out, ct...)
	out = append(out, tag[:]...)
	e.counter++
	return out
}

// Update buffers data and returns any full non-last chunks. While MORE than one
// full chunk is buffered, a ChunkSize-byte chunk is sealed as non-last and its ct
// || tag appended to the returned bytes. The trailing bytes are held back so the
// final chunk is always sealed by Finalize.
func (e *StreamEncryptor) Update(data []byte) []byte {
	if e.finished {
		panic("chacha20poly1305: StreamEncryptor.Update called after Finalize")
	}
	e.buf = append(e.buf, data...)
	var out []byte
	chunk := int(ChunkSize)
	// Strictly greater than chunk: keep at least one byte (or one full chunk) back
	// so Finalize always has the last segment to seal.
	for len(e.buf) > chunk {
		out = e.sealChunk(e.buf[:chunk], false, out)
		// Retain the held-back bytes; copy to release the head for GC.
		rest := append([]byte(nil), e.buf[chunk:]...)
		e.buf = rest
	}
	return out
}

// Finalize seals the buffered remainder (0..ChunkSize bytes) as the LAST chunk and
// returns its ct || tag. It always emits exactly one final segment, even for empty
// input, then wipes the subkey. The encryptor must not be used after this.
func (e *StreamEncryptor) Finalize() []byte {
	if e.finished {
		panic("chacha20poly1305: StreamEncryptor.Finalize called twice")
	}
	e.finished = true
	out := e.sealChunk(e.buf, true, nil)
	e.buf = nil
	wipe.Bytes(e.subkey[:])
	return out
}

// Wipe zeroes the encryptor's subkey. Safe to call even after Finalize.
func (e *StreamEncryptor) Wipe() {
	wipe.Bytes(e.subkey[:])
}

// StreamDecryptor is an FXS1 streaming decryptor. It is built from the file's
// header and verifies and decrypts one segment at a time. It holds the per-file
// subkey; call Wipe when done.
type StreamDecryptor struct {
	variant Variant
	subkey  [32]byte
	counter uint64
	header  [HeaderSize]byte
	userAad []byte
}

// NewStreamDecryptor parses and validates header, derives the subkey from key +
// nonce, and starts at counter 0. If variantOverride is non-nil it must equal the
// header's variant. Errors: ErrMalformedStream (bad header or variant mismatch) or
// ErrNonceSize.
func NewStreamDecryptor(variantOverride *Variant, key *[32]byte, nonce, header, aad []byte) (*StreamDecryptor, error) {
	parsed, err := DecodeHeader(header)
	if err != nil {
		return nil, err
	}
	if variantOverride != nil && *variantOverride != parsed.Variant {
		return nil, ErrMalformedStream
	}
	subkey, err := deriveSubkey(parsed.Variant, key, nonce)
	if err != nil {
		return nil, err
	}
	d := &StreamDecryptor{
		variant: parsed.Variant,
		subkey:  subkey,
		counter: 0,
		userAad: append([]byte(nil), aad...),
	}
	copy(d.header[:], header[0:HeaderSize])
	return d, nil
}

// Variant returns the variant read from the header.
func (d *StreamDecryptor) Variant() Variant { return d.variant }

// DecryptChunk verifies and decrypts one segment (ct || tag on disk). isLast marks
// the final segment, determined by the caller via I/O look-ahead. On success the
// counter advances and the plaintext is returned; on a bad tag the segment is
// rejected with ErrOpen. A segment shorter than the 16-byte tag is
// ErrMalformedStream.
func (d *StreamDecryptor) DecryptChunk(segment []byte, isLast bool) ([]byte, error) {
	if len(segment) < TagSize {
		return nil, ErrMalformedStream
	}
	ct := segment[:len(segment)-TagSize]
	tag := segment[len(segment)-TagSize:]
	var aad []byte
	if d.counter == 0 {
		aad = make([]byte, 0, HeaderSize+len(d.userAad))
		aad = append(aad, d.header[:]...)
		aad = append(aad, d.userAad...)
	}
	nonce := chunkNonce(d.counter, isLast)
	pt, err := Open(chunkVariant(d.variant), &d.subkey, nonce[:], aad, ct, tag)
	if err != nil {
		return nil, err
	}
	d.counter++
	return pt, nil
}

// Wipe zeroes the decryptor's subkey.
func (d *StreamDecryptor) Wipe() {
	wipe.Bytes(d.subkey[:])
}
