// From-scratch ChaCha stream cipher (RFC 8439). A pure ARX design (add / rotate /
// xor) with no lookup tables. The round count is selectable: Rounds::R20 is the
// standard ChaCha20 (verified against the RFC test vectors); Rounds::R12 and
// Rounds::R8 are reduced-round speed variants with smaller security margins and no
// official test vectors. HChaCha20 derives a subkey for the XChaCha20 extended-nonce
// construction.
//
// This is the C++ port of the foxtrot reference (Rust) chacha module.
#ifndef FOXTROT_CHACHA_HPP
#define FOXTROT_CHACHA_HPP

#include <array>
#include <cstdint>
#include <span>

namespace foxtrot::chacha {

// Rounds is the ChaCha round count. The value is the round count; internally it is
// run as half that many column+diagonal double-rounds.
enum class Rounds : int {
    R8 = 8,    // ChaCha8 (4 double-rounds): reduced margin, nonstandard.
    R12 = 12,  // ChaCha12 (6 double-rounds): reduced margin, nonstandard.
    R20 = 20,  // standard ChaCha20 (10 double-rounds), RFC 8439.
};

// block produces one 64-byte keystream block for the key, 32-bit block counter,
// 96-bit nonce, and round count.
std::array<std::uint8_t, 64> block(const std::array<std::uint8_t, 32>& key,
                                    std::uint32_t counter,
                                    const std::array<std::uint8_t, 12>& nonce,
                                    Rounds rounds);

// apply XORs ChaCha keystream into data in place, starting at counter. Encryption
// and decryption are the same operation.
void apply(const std::array<std::uint8_t, 32>& key, std::uint32_t counter,
           const std::array<std::uint8_t, 12>& nonce, Rounds rounds,
           std::span<std::uint8_t> data);

// hchacha20 derives a 256-bit subkey from the key and a 16-byte nonce, for the
// XChaCha20 extended-nonce construction. It runs the 20-round ChaCha permutation on
// constants||key||nonce and returns the eight words that do not contain the key
// (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds.
std::array<std::uint8_t, 32> hchacha20(const std::array<std::uint8_t, 32>& key,
                                       const std::array<std::uint8_t, 16>& nonce);

}  // namespace foxtrot::chacha

#endif  // FOXTROT_CHACHA_HPP
