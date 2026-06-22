// From-scratch Poly1305 one-time MAC (RFC 8439), verified against the RFC test
// vectors. Arithmetic is modulo 2^130-5 in five 26-bit limbs (the standard reference
// representation).
//
// Poly1305 is a ONE-TIME MAC: each key must authenticate exactly one message. The
// Poly1305 type is incremental; mac is the one-shot wrapper. This is the C++ port of
// the foxtrot reference (Rust) poly1305 module.
#ifndef FOXTROT_POLY1305_HPP
#define FOXTROT_POLY1305_HPP

#include <array>
#include <cstdint>
#include <span>

namespace foxtrot::poly1305 {

// Poly1305 is incremental state. Feed bytes with update, read the tag with finalize.
class Poly1305 {
public:
    // Starts a MAC under the 32-byte one-time key (r in the low 16 bytes, s in the
    // high 16).
    explicit Poly1305(const std::array<std::uint8_t, 32>& key);

    // Feeds message bytes. Full 16-byte blocks are absorbed immediately; a remainder
    // is buffered until the next call or finalize.
    void update(std::span<const std::uint8_t> data);

    // Absorbs any buffered final block and returns the 16-byte tag.
    std::array<std::uint8_t, 16> finalize();

private:
    void block(std::span<const std::uint8_t> chunk);

    std::array<std::uint32_t, 5> r_{};  // clamped key r, as 26-bit limbs
    std::array<std::uint32_t, 4> s_{};  // r1..r4 each times 5
    std::array<std::uint32_t, 5> h_{};  // accumulator
    std::array<std::uint8_t, 16> pad_{};
    std::array<std::uint8_t, 16> buffer_{};
    std::size_t buffer_len_ = 0;
};

// mac computes the 16-byte Poly1305 tag of msg under the 32-byte one-time key.
std::array<std::uint8_t, 16> mac(const std::array<std::uint8_t, 32>& key,
                                 std::span<const std::uint8_t> msg);

}  // namespace foxtrot::poly1305

#endif  // FOXTROT_POLY1305_HPP
