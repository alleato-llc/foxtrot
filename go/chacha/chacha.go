// Package chacha is a from-scratch ChaCha stream cipher (RFC 8439). It is a pure
// ARX design (add / rotate / xor) with no lookup tables. The round count is
// selectable via Rounds: Rounds20 is the standard ChaCha20 (verified against the
// RFC test vectors); Rounds12 and Rounds8 are reduced-round speed variants with
// smaller security margins and no official test vectors. HChaCha20 derives a
// subkey for the XChaCha20 extended-nonce construction.
//
// This is the Go port of the foxtrot reference (Rust) chacha module.
package chacha

import (
	"encoding/binary"
	"math/bits"
)

// The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian.
var constants = [4]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}

// Rounds is the ChaCha round count. The value is the round count; internally it
// is run as half that many column+diagonal double-rounds.
type Rounds int

const (
	// Rounds8 is ChaCha8 (4 double-rounds): reduced margin, nonstandard.
	Rounds8 Rounds = 8
	// Rounds12 is ChaCha12 (6 double-rounds): reduced margin, nonstandard.
	Rounds12 Rounds = 12
	// Rounds20 is the standard ChaCha20 (10 double-rounds), RFC 8439.
	Rounds20 Rounds = 20
)

func quarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

// permute applies rounds/2 column+diagonal double-rounds to the working state.
func permute(s *[16]uint32, rounds Rounds) {
	for i := 0; i < int(rounds)/2; i++ {
		// Column rounds.
		quarterRound(s, 0, 4, 8, 12)
		quarterRound(s, 1, 5, 9, 13)
		quarterRound(s, 2, 6, 10, 14)
		quarterRound(s, 3, 7, 11, 15)
		// Diagonal rounds.
		quarterRound(s, 0, 5, 10, 15)
		quarterRound(s, 1, 6, 11, 12)
		quarterRound(s, 2, 7, 8, 13)
		quarterRound(s, 3, 4, 9, 14)
	}
}

// Block produces one 64-byte keystream block for the key, 32-bit block counter,
// 96-bit nonce, and round count.
func Block(key *[32]byte, counter uint32, nonce *[12]byte, rounds Rounds) [64]byte {
	var state [16]uint32
	copy(state[0:4], constants[:])
	for i := range 8 {
		state[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	state[12] = counter
	for i := range 3 {
		state[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}

	working := state
	permute(&working, rounds)

	var out [64]byte
	for i := range 16 {
		binary.LittleEndian.PutUint32(out[i*4:], working[i]+state[i])
	}
	return out
}

// Apply XORs ChaCha keystream into data in place, starting at counter.
// Encryption and decryption are the same operation.
func Apply(key *[32]byte, counter uint32, nonce *[12]byte, rounds Rounds, data []byte) {
	var blk uint32
	for len(data) > 0 {
		ks := Block(key, counter+blk, nonce, rounds)
		n := min(len(data), 64)
		for j := range n {
			data[j] ^= ks[j]
		}
		data = data[n:]
		blk++
	}
}

// HChaCha20 derives a 256-bit subkey from the key and a 16-byte nonce, for the
// XChaCha20 extended-nonce construction. It runs the 20-round ChaCha permutation
// on constants||key||nonce and returns the eight words that do not contain the
// key (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds.
func HChaCha20(key *[32]byte, nonce *[16]byte) [32]byte {
	var state [16]uint32
	copy(state[0:4], constants[:])
	for i := range 8 {
		state[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	for i := range 4 {
		state[12+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}

	working := state
	permute(&working, Rounds20)

	var out [32]byte
	words := [8]uint32{
		working[0], working[1], working[2], working[3],
		working[12], working[13], working[14], working[15],
	}
	for i := range 8 {
		binary.LittleEndian.PutUint32(out[i*4:], words[i])
	}
	return out
}
