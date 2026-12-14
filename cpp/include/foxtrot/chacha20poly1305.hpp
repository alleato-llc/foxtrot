// From-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
// reduced-round and XChaCha20 variants), built from the chacha and poly1305 modules.
//
// All variants share one construction: the cipher mints a fresh one-time Poly1305
// key per message (keystream block 0), encrypts from block 1, and authenticates the
// associated data and ciphertext together. The Variant only changes how the
// keystream is produced; Poly1305 itself is unaffected. ChaCha20Poly1305 is the
// standard (RFC 8439) and XChaCha20Poly1305 is the IETF-draft extended-nonce
// construction, both verified against published vectors; the ChaCha8/12 variants are
// nonstandard with no official vectors.
//
// The *_in_place functions are allocation-free. This is the C++ port of the foxtrot
// reference (Rust).
#ifndef FOXTROT_CHACHA20POLY1305_HPP
#define FOXTROT_CHACHA20POLY1305_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace foxtrot::aead {

inline constexpr std::size_t key_size = 32;
inline constexpr std::size_t tag_size = 16;

// The longest message one seal or open can take, in bytes: 2^38 - 64, the RFC 8439
// limit. The data is encrypted from keystream block 1 and the block counter is 32
// bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer message would wrap
// the counter to 0 and reuse keystream, including the block the one-time Poly1305
// key comes from. Unreachable on a 32-bit target.
inline constexpr std::uint64_t max_message_len = (std::uint64_t{1} << 38) - 64;

// Variant selects a member of the ChaCha-Poly1305 family. The integer order is part
// of the cross-port contract.
enum class Variant : int {
    ChaCha8Poly1305 = 0,   // 8-round ChaCha (12-byte nonce). Nonstandard.
    ChaCha12Poly1305 = 1,  // 12-round ChaCha (12-byte nonce). Nonstandard.
    ChaCha20Poly1305 = 2,  // the standard, RFC 8439 (12-byte nonce).
    XChaCha20Poly1305 = 3, // extended-nonce variant (24-byte nonce).
};

// Error reported by the AEAD operations.
enum class Error {
    Open,            // authentication failed (wrong key, AAD, or tampering).
    NonceSize,       // the nonce length does not match the variant.
    MalformedStream, // an FXS1 stream has a bad header or a truncated segment.
    MessageTooLong,  // the message exceeds max_message_len (the counter would wrap).
};

// nonce_size returns the nonce length the variant expects (12, or 24 for XChaCha20).
std::size_t nonce_size(Variant v);

// check_message_len refuses a message the 32-bit block counter cannot cover:
// Error::MessageTooLong if len exceeds max_message_len. Every seal and open runs it
// first, before deriving a key or touching the buffer.
std::expected<void, Error> check_message_len(std::size_t len);

// seal_in_place encrypts and authenticates in place: buf holds the plaintext on
// entry and the ciphertext on return; the tag is returned. Allocation-free. Fails
// if the nonce length is wrong for the variant, or with Error::MessageTooLong if buf
// is longer than max_message_len; buf is unchanged on error.
std::expected<std::array<std::uint8_t, tag_size>, Error> seal_in_place(
    Variant v, const std::array<std::uint8_t, key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
    std::span<std::uint8_t> buf);

// open_in_place verifies and decrypts in place: buf holds the ciphertext on entry
// and, on success, the plaintext on return. Returns Error::Open (leaving buf
// unchanged) if the tag does not match, and Error::MessageTooLong if buf is longer
// than max_message_len. Allocation-free.
std::expected<void, Error> open_in_place(
    Variant v, const std::array<std::uint8_t, key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
    std::span<std::uint8_t> buf, std::span<const std::uint8_t> tag);

// seal encrypts and authenticates, returning the ciphertext and tag.
std::expected<std::pair<std::vector<std::uint8_t>, std::array<std::uint8_t, tag_size>>,
              Error>
seal(Variant v, const std::array<std::uint8_t, key_size>& key,
     std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
     std::span<const std::uint8_t> plaintext);

// open verifies and decrypts, returning the plaintext or an error.
std::expected<std::vector<std::uint8_t>, Error> open(
    Variant v, const std::array<std::uint8_t, key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> tag);

}  // namespace foxtrot::aead

#endif  // FOXTROT_CHACHA20POLY1305_HPP
