// Decrypt ("pull") side of libsodium's crypto_secretstream_xchacha20poly1305.
//
// This is interop, not a foxtrot format: it lets `foxtrot decrypt` read files
// produced by libsodium's secretstream. It adds NO new cryptography. It reuses
// foxtrot's existing primitives (hchacha20, the ChaCha20 keystream via
// chacha::block / chacha::apply, and the incremental Poly1305); only the
// libsodium-specific per-message framing and the rolling nonce/rekey state machine
// live here.
//
// secretstream is a streaming API, not a fixed file container: it defines a 24-byte
// header and a sequence of messages, but not how a file lays them out. The common
// convention (and what the CLI assumes) is fixed-size messages, so the caller drives
// SecretStreamPull::pull one stored message at a time and is told the chunk size out
// of band.
//
// Decrypt only: foxtrot does not produce secretstream files.
#ifndef FOXTROT_SECRETSTREAM_HPP
#define FOXTROT_SECRETSTREAM_HPP

#include <array>
#include <cstdint>
#include <expected>
#include <span>
#include <utility>
#include <vector>

#include "foxtrot/chacha20poly1305.hpp"

namespace foxtrot::secretstream {

// secretstream header length (a 24-byte init nonce).
inline constexpr std::size_t header_len = 24;
// Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag.
inline constexpr std::size_t a_len = 17;

// Normal message tag.
inline constexpr std::uint8_t tag_message = 0x00;
// "Push" tag: marks a logical boundary; no special handling on decrypt.
inline constexpr std::uint8_t tag_push = 0x01;
// Rekey tag: the key is ratcheted after this message.
inline constexpr std::uint8_t tag_rekey = 0x02;
// Final tag: the last message of the stream.
inline constexpr std::uint8_t tag_final = 0x03;

// A successful pull: the recovered plaintext and the message tag (one of the
// tag_* constants above; tag_final marks the last message of the stream).
struct Pulled {
    std::vector<std::uint8_t> plaintext;
    std::uint8_t tag;
};

// The pull (decrypt) half of a secretstream. Holds the rolling subkey and nonce; the
// subkey is wiped on destruction. Reuses the AEAD Error enum (Open for an
// authentication failure, MalformedStream for a bad header or short message).
class SecretStreamPull {
public:
    // Initialize from the 32-byte key and the 24-byte stream header. The subkey is
    // HChaCha20(key, header[0..16]), the counter starts at 1, and the inonce is
    // header[16..24]. Fails with MalformedStream if the header length is wrong.
    static std::expected<SecretStreamPull, foxtrot::aead::Error> make(
        const std::array<std::uint8_t, 32>& key,
        std::span<const std::uint8_t> header);

    // Verify and decrypt one stored message (encTag || ciphertext || mac) with the
    // given associated data, returning the plaintext and tag. The tag is verified
    // before any plaintext is produced. Advances the rolling state, rekeying after a
    // tag_rekey message (or a counter wrap), exactly as libsodium does.
    std::expected<Pulled, foxtrot::aead::Error> pull(
        std::span<const std::uint8_t> message, std::span<const std::uint8_t> ad);

    ~SecretStreamPull();

    SecretStreamPull(SecretStreamPull&&) noexcept = default;
    SecretStreamPull& operator=(SecretStreamPull&&) noexcept = default;
    SecretStreamPull(const SecretStreamPull&) = delete;
    SecretStreamPull& operator=(const SecretStreamPull&) = delete;

private:
    SecretStreamPull() = default;

    void rekey();

    std::array<std::uint8_t, 32> subkey_{};
    // 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce.
    std::array<std::uint8_t, 12> nonce_{};
};

}  // namespace foxtrot::secretstream

#endif  // FOXTROT_SECRETSTREAM_HPP
