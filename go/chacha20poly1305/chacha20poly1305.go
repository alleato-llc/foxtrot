// Package chacha20poly1305 is the from-scratch ChaCha-Poly1305 AEAD family (RFC
// 8439 section 2.8, plus the reduced-round and XChaCha20 variants), built from the
// chacha and poly1305 packages.
//
// All variants share one construction: the cipher mints a fresh one-time Poly1305
// key per message (keystream block 0), encrypts from block 1, and authenticates
// the associated data and ciphertext together. The Variant only changes how the
// keystream is produced; Poly1305 itself is unaffected. ChaCha20Poly1305 is the
// standard (RFC 8439) and XChaCha20Poly1305 is the IETF-draft extended-nonce
// construction, both verified against published vectors; the ChaCha8/12 variants
// are nonstandard with no official vectors.
//
// The *InPlace functions are allocation-free. New / NewVariant return a value
// implementing the standard library crypto/cipher.AEAD interface, appending the
// tag to the ciphertext. This is the Go port of the foxtrot reference (Rust).
package chacha20poly1305

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/alleato-llc/foxtrot/go/chacha"
	"github.com/alleato-llc/foxtrot/go/internal/wipe"
	"github.com/alleato-llc/foxtrot/go/poly1305"
)

const (
	KeySize = 32
	TagSize = 16
)

// Variant selects a member of the ChaCha-Poly1305 family.
type Variant int

const (
	// ChaCha8Poly1305 uses 8-round ChaCha (12-byte nonce). Nonstandard.
	ChaCha8Poly1305 Variant = iota
	// ChaCha12Poly1305 uses 12-round ChaCha (12-byte nonce). Nonstandard.
	ChaCha12Poly1305
	// ChaCha20Poly1305 is the standard, RFC 8439 (12-byte nonce).
	ChaCha20Poly1305
	// XChaCha20Poly1305 is the extended-nonce variant (24-byte nonce).
	XChaCha20Poly1305
)

// NonceSize returns the nonce length the variant expects (12, or 24 for XChaCha20).
func (v Variant) NonceSize() int {
	if v == XChaCha20Poly1305 {
		return 24
	}
	return 12
}

func (v Variant) rounds() chacha.Rounds {
	switch v {
	case ChaCha8Poly1305:
		return chacha.Rounds8
	case ChaCha12Poly1305:
		return chacha.Rounds12
	default:
		return chacha.Rounds20
	}
}

// ErrOpen is returned when authentication fails (wrong key, AAD, or tampering).
var ErrOpen = errors.New("chacha20poly1305: message authentication failed")

// ErrNonceSize is returned when the nonce length does not match the variant.
var ErrNonceSize = errors.New("chacha20poly1305: incorrect nonce length for variant")

// resolve maps a variant and caller nonce to the inner (key, 12-byte nonce,
// rounds) actually fed to ChaCha. For XChaCha20 it runs the HChaCha20 derivation.
func resolve(v Variant, key *[32]byte, nonce []byte) (innerKey [32]byte, innerNonce [12]byte, rounds chacha.Rounds, err error) {
	if len(nonce) != v.NonceSize() {
		return innerKey, innerNonce, 0, ErrNonceSize
	}
	if v == XChaCha20Poly1305 {
		var n16 [16]byte
		copy(n16[:], nonce[0:16])
		innerKey = chacha.HChaCha20(key, &n16)
		copy(innerNonce[4:], nonce[16:24])
		return innerKey, innerNonce, chacha.Rounds20, nil
	}
	innerKey = *key
	copy(innerNonce[:], nonce)
	return innerKey, innerNonce, v.rounds(), nil
}

// polyKey derives the one-time Poly1305 key (keystream block 0).
func polyKey(key *[32]byte, nonce *[12]byte, rounds chacha.Rounds) [32]byte {
	blk := chacha.Block(key, 0, nonce, rounds)
	var k [32]byte
	copy(k[:], blk[:32])
	return k
}

// computeTag authenticates aad and ciphertext the RFC way: aad || pad16 ||
// ciphertext || pad16 || len(aad) || len(ciphertext), fed incrementally so
// nothing is assembled in memory.
func computeTag(otk *[32]byte, aad, ciphertext []byte) [16]byte {
	var zeros [16]byte
	p := poly1305.New(otk)
	p.Update(aad)
	p.Update(zeros[:(16-len(aad)%16)%16])
	p.Update(ciphertext)
	p.Update(zeros[:(16-len(ciphertext)%16)%16])
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ciphertext)))
	p.Update(lens[:])
	return p.Finalize()
}

// SealInPlace encrypts and authenticates in place: buf holds the plaintext on
// entry and the ciphertext on return; the tag is returned. Allocation-free.
// Errors only if the nonce length is wrong for the variant.
func SealInPlace(v Variant, key *[32]byte, nonce, aad, buf []byte) ([16]byte, error) {
	k, n, rounds, err := resolve(v, key, nonce)
	if err != nil {
		return [16]byte{}, err
	}
	otk := polyKey(&k, &n, rounds)
	chacha.Apply(&k, 1, &n, rounds, buf)
	tag := computeTag(&otk, aad, buf)
	// Defense in depth: zero the transient derived key material. k is the
	// XChaCha20 subkey or a local copy of the caller's key, never the caller's
	// buffer; otk is the one-time Poly1305 key from keystream block 0.
	wipe.Bytes(otk[:])
	wipe.Bytes(k[:])
	return tag, nil
}

// OpenInPlace verifies and decrypts in place: buf holds the ciphertext on entry
// and, on success, the plaintext on return. Returns ErrOpen (leaving buf
// unchanged) if the tag does not match. Allocation-free.
func OpenInPlace(v Variant, key *[32]byte, nonce, aad, buf, tag []byte) error {
	k, n, rounds, err := resolve(v, key, nonce)
	if err != nil {
		return err
	}
	otk := polyKey(&k, &n, rounds)
	expected := computeTag(&otk, aad, buf)
	// Defense in depth: zero the transient derived key material before
	// returning by any path. k is the XChaCha20 subkey or a local copy of the
	// caller's key, never the caller's buffer; otk is the one-time Poly1305 key.
	defer wipe.Bytes(otk[:])
	defer wipe.Bytes(k[:])
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		return ErrOpen
	}
	chacha.Apply(&k, 1, &n, rounds, buf)
	return nil
}

// Seal encrypts and authenticates, returning the ciphertext and tag.
func Seal(v Variant, key *[32]byte, nonce, aad, plaintext []byte) (ciphertext []byte, tag [16]byte, err error) {
	buf := append([]byte(nil), plaintext...)
	tag, err = SealInPlace(v, key, nonce, aad, buf)
	if err != nil {
		return nil, [16]byte{}, err
	}
	return buf, tag, nil
}

// Open verifies and decrypts, returning the plaintext or an error.
func Open(v Variant, key *[32]byte, nonce, aad, ciphertext, tag []byte) ([]byte, error) {
	buf := append([]byte(nil), ciphertext...)
	if err := OpenInPlace(v, key, nonce, aad, buf, tag); err != nil {
		return nil, err
	}
	return buf, nil
}

// aead adapts the package to the standard library crypto/cipher.AEAD interface,
// appending the tag to the ciphertext.
type aead struct {
	variant Variant
	key     [32]byte
}

// New returns a cipher.AEAD for the standard ChaCha20-Poly1305.
func New(key []byte) (cipher.AEAD, error) {
	return NewVariant(ChaCha20Poly1305, key)
}

// NewVariant returns a cipher.AEAD for the given variant.
func NewVariant(variant Variant, key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("chacha20poly1305: key must be %d bytes, got %d", KeySize, len(key))
	}
	a := &aead{variant: variant}
	copy(a.key[:], key)
	return a, nil
}

func (a *aead) NonceSize() int { return a.variant.NonceSize() }
func (a *aead) Overhead() int  { return TagSize }

func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	ct, tag, err := Seal(a.variant, &a.key, nonce, additionalData, plaintext)
	if err != nil {
		panic("chacha20poly1305: " + err.Error())
	}
	dst = append(dst, ct...)
	return append(dst, tag[:]...)
}

func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < TagSize {
		return nil, ErrOpen
	}
	ct := ciphertext[:len(ciphertext)-TagSize]
	tag := ciphertext[len(ciphertext)-TagSize:]
	pt, err := Open(a.variant, &a.key, nonce, additionalData, ct, tag)
	if err != nil {
		return nil, err
	}
	return append(dst, pt...), nil
}
