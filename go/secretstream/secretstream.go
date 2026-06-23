// Package secretstream is the decrypt ("pull") side of libsodium's
// crypto_secretstream_xchacha20poly1305.
//
// This is interop, not a foxtrot format: it lets foxtrot decrypt read files
// produced by libsodium's secretstream. It adds NO new cryptography. It reuses
// foxtrot's existing primitives (HChaCha20, the ChaCha20 keystream via
// chacha.Block / chacha.Apply, and the incremental poly1305); only the
// libsodium-specific per-message framing and the rolling nonce/rekey state
// machine live here.
//
// secretstream is a streaming API, not a fixed file container: it defines a
// 24-byte header and a sequence of messages, but not how a file lays them out.
// The common convention (and what the CLI assumes) is fixed-size messages, so
// the caller drives Pull one stored message at a time and is told the chunk
// size out of band.
//
// Decrypt only: foxtrot does not produce secretstream files.
//
// This is the Go port of the foxtrot reference (Rust) secretstream module.
package secretstream

import (
	"encoding/binary"
	"errors"

	"github.com/alleato-llc/foxtrot/go/chacha"
	"github.com/alleato-llc/foxtrot/go/internal/wipe"
	"github.com/alleato-llc/foxtrot/go/poly1305"
)

// HeaderLen is the secretstream header length (a 24-byte init nonce).
const HeaderLen = 24

// ALen is the per-message overhead: a 1-byte encrypted tag plus the 16-byte
// Poly1305 tag.
const ALen = 17

// Message tags.
const (
	// TagMessage is a normal message tag.
	TagMessage byte = 0x00
	// TagPush marks a logical boundary; no special handling on decrypt.
	TagPush byte = 0x01
	// TagRekey ratchets the key after this message.
	TagRekey byte = 0x02
	// TagFinal marks the last message of the stream.
	TagFinal byte = 0x03
)

// ErrMalformedStream is returned for a bad header length or a too-short message.
var ErrMalformedStream = errors.New("secretstream: malformed stream")

// ErrAuth is returned when a message fails authentication (wrong key, wrong
// chunk size, or tampering).
var ErrAuth = errors.New("secretstream: message authentication failed")

// ctEq reports whether a and b are equal, in constant time (length-checked).
func ctEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Pull is the pull (decrypt) half of a secretstream. It holds the rolling
// subkey and nonce; call Wipe when done to zero the subkey.
type Pull struct {
	subkey [32]byte
	// 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce.
	nonce [12]byte
}

// NewPull initializes a Pull from the 32-byte key and the 24-byte stream header.
// The subkey is HChaCha20(key, header[0:16]), the counter starts at 1, and the
// inonce is header[16:24]. It returns ErrMalformedStream if the header length is
// wrong.
func NewPull(key *[32]byte, header []byte) (*Pull, error) {
	if len(header) != HeaderLen {
		return nil, ErrMalformedStream
	}
	var n16 [16]byte
	copy(n16[:], header[0:16])
	p := &Pull{subkey: chacha.HChaCha20(key, &n16)}
	p.nonce[0] = 1 // counter = 1, little-endian
	copy(p.nonce[4:12], header[16:24])
	return p, nil
}

// Pull verifies and decrypts one stored message (encTag || ciphertext || mac)
// with the given associated data, returning (plaintext, tag). The MAC is
// verified before any plaintext is produced. It advances the rolling state,
// rekeying after a TagRekey message or a counter wrap, exactly as libsodium
// does.
func (p *Pull) Pull(message, ad []byte) (plaintext []byte, tag byte, err error) {
	if len(message) < ALen {
		return nil, 0, ErrMalformedStream
	}
	mlen := len(message) - ALen
	encTag := message[0]
	ciphertext := message[1 : 1+mlen]
	mac := message[1+mlen:]

	// One-time Poly1305 key: first 32 bytes of keystream block 0.
	block0 := chacha.Block(&p.subkey, 0, &p.nonce, chacha.Rounds20)
	var otk [32]byte
	copy(otk[:], block0[0:32])
	poly := poly1305.New(&otk)
	wipe.Bytes(otk[:])

	var zeros [16]byte
	// aad || pad16: AD is padded UP to a 16-byte boundary (standard).
	poly.Update(ad)
	poly.Update(zeros[:(16-len(ad)%16)%16])

	// The 64-byte tag block: decrypt the tag byte (keystream block at counter
	// 1), then authenticate the block with the ciphertext tag byte restored,
	// matching the push side.
	var block [64]byte
	block[0] = encTag
	chacha.Apply(&p.subkey, 1, &p.nonce, chacha.Rounds20, block[:])
	tag = block[0]
	block[0] = encTag
	poly.Update(block[:])

	// ciphertext, then libsodium's secretstream padding. Note the asymmetry,
	// verified against libsodium: the AD above is padded UP to a 16-byte
	// boundary, but here the ciphertext pad is mlen mod 16 (the remainder), NOT
	// (16 - mlen mod 16). The length field is 64 + mlen (the tag block plus the
	// message).
	poly.Update(ciphertext)
	poly.Update(zeros[:mlen%16])

	// len(aad) || len(64 + mlen), each 8-byte little-endian.
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(ad)))
	poly.Update(lenBuf[:])
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(64+mlen))
	poly.Update(lenBuf[:])

	expected := poly.Finalize()
	if !ctEq(expected[:], mac) {
		return nil, 0, ErrAuth
	}

	// Verified: decrypt the body (keystream from counter 2).
	plaintext = make([]byte, mlen)
	copy(plaintext, ciphertext)
	chacha.Apply(&p.subkey, 2, &p.nonce, chacha.Rounds20, plaintext)

	// Roll the state: inonce ^= mac[0:8]; counter += 1 (little-endian).
	for i := 0; i < 8; i++ {
		p.nonce[4+i] ^= expected[i]
	}
	counter := binary.LittleEndian.Uint32(p.nonce[0:4]) + 1
	binary.LittleEndian.PutUint32(p.nonce[0:4], counter)

	// Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if
	// the counter wrapped to zero.
	if tag&TagRekey != 0 || counter == 0 {
		p.rekey()
	}

	return plaintext, tag, nil
}

// rekey ratchets the key: derive a new subkey and inonce from a keystream block
// over subkey || inonce, then reset the counter to 1.
func (p *Pull) rekey() {
	var buf [40]byte
	copy(buf[0:32], p.subkey[:])
	copy(buf[32:40], p.nonce[4:12])
	chacha.Apply(&p.subkey, 0, &p.nonce, chacha.Rounds20, buf[:])
	copy(p.subkey[:], buf[0:32])
	copy(p.nonce[4:12], buf[32:40])
	binary.LittleEndian.PutUint32(p.nonce[0:4], 1)
	wipe.Bytes(buf[:])
}

// Wipe zeroes the rolling subkey. Call it when the stream is done.
func (p *Pull) Wipe() {
	wipe.Bytes(p.subkey[:])
}
