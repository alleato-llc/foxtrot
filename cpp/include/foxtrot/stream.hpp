// FXS1 chunked streaming AEAD.
//
// FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
// built on foxtrot's existing one-shot ChaCha-Poly1305 primitive (seal/open). It
// lets arbitrarily large inputs be encrypted and decrypted in constant memory, on
// pipes, with each chunk authenticated before its plaintext is released.
//
// A file is `header || segment_0 || segment_1 || ... || segment_last`. The 9-byte
// header is `"FXS1" || variant (1 byte) || chunkSize (uint32 BE)`. From the key and
// nonce a per-file subkey is derived with hchacha20, so per-chunk nonces are a pure
// counter with no reuse risk. Each segment is one ordinary seal() message over that
// subkey:
//
//   - The per-chunk round count is the variant's, except XChaCha20 maps to 20-round
//     ChaCha20 (its "X" is already spent on the subkey step).
//   - The 12-byte per-chunk nonce is `counter (11 bytes BE) || lastFlag (1 byte)`,
//     where lastFlag is 0x01 on the final segment and 0x00 otherwise.
//   - Segment 0 authenticates `header || userAad` as its AAD; later segments use
//     empty AAD.
//   - On disk a segment is `chunkCiphertext || 16-byte tag`.
//
// seal/open stay the per-chunk primitive (still pinned to the published RFC
// vectors); this layer only frames them. Truncation, reordering, duplication, and
// splicing all change a nonce or drop the lastFlag, so they fail a tag and are
// detected.
//
// Educational and unaudited. This is the C++ port of the foxtrot reference (Rust).
#ifndef FOXTROT_STREAM_HPP
#define FOXTROT_STREAM_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include "foxtrot/chacha20poly1305.hpp"

namespace foxtrot::stream {

// The FXS1 header magic: ASCII "FXS1".
inline constexpr std::array<std::uint8_t, 4> magic = {0x46, 0x58, 0x53, 0x31};

// The plaintext bytes per full chunk. The reference and all ports use 64 KiB.
inline constexpr std::uint32_t chunk_size = 65536;

// The FXS1 header length in bytes (magic || variant || chunkSize).
inline constexpr std::size_t header_len = 9;

// encode_header builds the 9-byte FXS1 header for a variant and chunk_size.
std::array<std::uint8_t, header_len> encode_header(aead::Variant v);

// Header is a parsed FXS1 header.
struct Header {
    aead::Variant variant;
    std::uint32_t chunk_size;  // read from the file; do not hardcode on the read path.
};

// decode_header validates a 9-byte FXS1 header (magic, variant, nonzero chunk size).
// Returns Error::MalformedStream on a bad magic, unknown variant, short input, or a
// zero chunk size.
std::expected<Header, aead::Error> decode_header(std::span<const std::uint8_t> bytes);

// StreamEncryptor buffers plaintext, emits each full non-last chunk from update(),
// and seals the final chunk in finalize(). Holds the per-file subkey, wiped on
// destruction.
class StreamEncryptor {
   public:
    // make creates an encryptor; the subkey is derived from key + nonce. Fails with
    // Error::NonceSize if the nonce length is wrong for the variant.
    static std::expected<StreamEncryptor, aead::Error> make(
        aead::Variant v, const std::array<std::uint8_t, aead::key_size>& key,
        std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad);

    StreamEncryptor(StreamEncryptor&&) noexcept = default;
    StreamEncryptor& operator=(StreamEncryptor&&) noexcept = default;
    StreamEncryptor(const StreamEncryptor&) = delete;
    StreamEncryptor& operator=(const StreamEncryptor&) = delete;
    ~StreamEncryptor();

    // header returns the 9-byte FXS1 header to write before any segment.
    const std::array<std::uint8_t, header_len>& header() const { return header_; }

    // update buffers data and returns any full non-last chunk segments (ct || tag).
    // The trailing bytes are held back so the final chunk is always sealed by
    // finalize().
    std::vector<std::uint8_t> update(std::span<const std::uint8_t> data);

    // finalize seals the buffered remainder (0..chunk_size bytes) as the LAST chunk
    // and returns its ct || tag. Always emits exactly one final segment. The
    // encryptor must not be used after this.
    std::vector<std::uint8_t> finalize();

   private:
    StreamEncryptor() = default;

    aead::Variant variant_{};
    std::array<std::uint8_t, aead::key_size> subkey_{};
    std::uint64_t counter_ = 0;
    std::vector<std::uint8_t> buf_;
    std::array<std::uint8_t, header_len> header_{};
    std::vector<std::uint8_t> user_aad_;
    bool finished_ = false;

    void seal_chunk(std::span<const std::uint8_t> plaintext, bool is_last,
                    std::vector<std::uint8_t>& out);
};

// StreamDecryptor verifies and decrypts one segment at a time. Built from the file's
// header. Holds the per-file subkey, wiped on destruction.
class StreamDecryptor {
   public:
    // make parses and validates the header, derives the subkey from key + nonce, and
    // starts at counter 0. If variant is provided it must equal the header's variant.
    // Errors: Error::MalformedStream (bad header or variant mismatch) or
    // Error::NonceSize.
    static std::expected<StreamDecryptor, aead::Error> make(
        std::optional<aead::Variant> variant,
        const std::array<std::uint8_t, aead::key_size>& key,
        std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> header,
        std::span<const std::uint8_t> aad);

    StreamDecryptor(StreamDecryptor&&) noexcept = default;
    StreamDecryptor& operator=(StreamDecryptor&&) noexcept = default;
    StreamDecryptor(const StreamDecryptor&) = delete;
    StreamDecryptor& operator=(const StreamDecryptor&) = delete;
    ~StreamDecryptor();

    // variant returns the variant read from the header.
    aead::Variant variant() const { return variant_; }

    // decrypt_chunk verifies and decrypts one segment (ct || tag on disk). is_last
    // marks the final segment, determined by the caller via I/O look-ahead. On
    // success the counter advances and the plaintext is returned; on a bad tag the
    // segment is rejected with Error::Open. A segment shorter than the 16-byte tag is
    // Error::MalformedStream.
    std::expected<std::vector<std::uint8_t>, aead::Error> decrypt_chunk(
        std::span<const std::uint8_t> segment, bool is_last);

   private:
    StreamDecryptor() = default;

    aead::Variant variant_{};
    std::array<std::uint8_t, aead::key_size> subkey_{};
    std::uint64_t counter_ = 0;
    std::array<std::uint8_t, header_len> header_{};
    std::vector<std::uint8_t> user_aad_;
};

}  // namespace foxtrot::stream

#endif  // FOXTROT_STREAM_HPP
