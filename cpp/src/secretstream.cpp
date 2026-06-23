// Implementation of the secretstream pull (decrypt) state machine. See
// include/foxtrot/secretstream.hpp and SECRETSTREAM_SPEC.md. This mirrors the Rust
// reference (rust/src/secretstream.rs) byte for byte.
#include "foxtrot/secretstream.hpp"

#include <array>
#include <cstdint>

#include "foxtrot/chacha.hpp"
#include "foxtrot/poly1305.hpp"
#include "secure_wipe.hpp"

namespace foxtrot::secretstream {

using foxtrot::aead::Error;

namespace {

// Constant-time, length-checked equality.
bool ct_eq(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
    if (a.size() != b.size()) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

// Encode a u64 little-endian into out.
void le64(std::uint64_t v, std::array<std::uint8_t, 8>& out) {
    for (std::size_t i = 0; i < 8; ++i)
        out[i] = static_cast<std::uint8_t>((v >> (8 * i)) & 0xff);
}

}  // namespace

std::expected<SecretStreamPull, Error> SecretStreamPull::make(
    const std::array<std::uint8_t, 32>& key,
    std::span<const std::uint8_t> header) {
    if (header.size() != header_len) return std::unexpected(Error::MalformedStream);

    std::array<std::uint8_t, 16> n16{};
    std::copy(header.begin(), header.begin() + 16, n16.begin());

    SecretStreamPull self;
    self.subkey_ = chacha::hchacha20(key, n16);
    self.nonce_[0] = 1;  // counter = 1, little-endian
    std::copy(header.begin() + 16, header.begin() + 24, self.nonce_.begin() + 4);
    return self;
}

std::expected<Pulled, Error> SecretStreamPull::pull(
    std::span<const std::uint8_t> message, std::span<const std::uint8_t> ad) {
    if (message.size() < a_len) return std::unexpected(Error::MalformedStream);

    const std::size_t mlen = message.size() - a_len;
    const std::uint8_t enc_tag = message[0];
    std::span<const std::uint8_t> ciphertext = message.subspan(1, mlen);
    std::span<const std::uint8_t> mac = message.subspan(1 + mlen, 16);

    // One-time Poly1305 key: first 32 bytes of keystream block 0.
    auto block0 = chacha::block(subkey_, 0, nonce_, chacha::Rounds::R20);
    std::array<std::uint8_t, 32> otk{};
    std::copy(block0.begin(), block0.begin() + 32, otk.begin());
    poly1305::Poly1305 poly(otk);
    detail::secure_wipe(otk.data(), otk.size());

    const std::array<std::uint8_t, 16> zeros{};

    // aad || pad16: the AD is padded UP to a 16-byte boundary (standard).
    poly.update(ad);
    poly.update(std::span<const std::uint8_t>(zeros.data(),
                                              (16 - ad.size() % 16) % 16));

    // The 64-byte tag block: decrypt the tag byte (keystream block at counter 1),
    // then authenticate the block with the ciphertext tag byte restored, matching
    // the push side.
    std::array<std::uint8_t, 64> tag_block{};
    tag_block[0] = enc_tag;
    chacha::apply(subkey_, 1, nonce_, chacha::Rounds::R20, tag_block);
    const std::uint8_t tag = tag_block[0];
    tag_block[0] = enc_tag;
    poly.update(tag_block);

    // ciphertext, then libsodium's secretstream padding. Note the asymmetry,
    // verified against libsodium: the AD above is padded UP to a 16-byte boundary,
    // but here the ciphertext pad is `mlen mod 16` (the remainder), NOT
    // `(16 - mlen mod 16)`. The length field is 64 + mlen (the tag block plus the
    // message).
    poly.update(ciphertext);
    poly.update(std::span<const std::uint8_t>(zeros.data(), mlen % 16));

    // len(aad) || len(64 + mlen), each 8-byte little-endian.
    std::array<std::uint8_t, 8> ad_len_le{};
    std::array<std::uint8_t, 8> mac_block_len_le{};
    le64(static_cast<std::uint64_t>(ad.size()), ad_len_le);
    le64(static_cast<std::uint64_t>(64 + mlen), mac_block_len_le);
    poly.update(ad_len_le);
    poly.update(mac_block_len_le);

    auto expected = poly.finalize();
    if (!ct_eq(expected, mac)) return std::unexpected(Error::Open);

    // Verified: decrypt the body (keystream from counter 2).
    std::vector<std::uint8_t> plaintext(ciphertext.begin(), ciphertext.end());
    chacha::apply(subkey_, 2, nonce_, chacha::Rounds::R20, plaintext);

    // Roll the state: inonce ^= expected[0..8]; counter += 1 (little-endian).
    for (std::size_t i = 0; i < 8; ++i) nonce_[4 + i] ^= expected[i];
    std::uint32_t counter =
        static_cast<std::uint32_t>(nonce_[0]) |
        (static_cast<std::uint32_t>(nonce_[1]) << 8) |
        (static_cast<std::uint32_t>(nonce_[2]) << 16) |
        (static_cast<std::uint32_t>(nonce_[3]) << 24);
    counter += 1;
    nonce_[0] = static_cast<std::uint8_t>(counter & 0xff);
    nonce_[1] = static_cast<std::uint8_t>((counter >> 8) & 0xff);
    nonce_[2] = static_cast<std::uint8_t>((counter >> 16) & 0xff);
    nonce_[3] = static_cast<std::uint8_t>((counter >> 24) & 0xff);

    // Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if the
    // counter wrapped to zero.
    if ((tag & tag_rekey) != 0 || counter == 0) rekey();

    return Pulled{std::move(plaintext), tag};
}

void SecretStreamPull::rekey() {
    std::array<std::uint8_t, 40> buf{};
    std::copy(subkey_.begin(), subkey_.end(), buf.begin());
    std::copy(nonce_.begin() + 4, nonce_.end(), buf.begin() + 32);
    chacha::apply(subkey_, 0, nonce_, chacha::Rounds::R20, buf);
    std::copy(buf.begin(), buf.begin() + 32, subkey_.begin());
    std::copy(buf.begin() + 32, buf.begin() + 40, nonce_.begin() + 4);
    nonce_[0] = 1;
    nonce_[1] = 0;
    nonce_[2] = 0;
    nonce_[3] = 0;
    detail::secure_wipe(buf.data(), buf.size());
}

SecretStreamPull::~SecretStreamPull() {
    detail::secure_wipe(subkey_.data(), subkey_.size());
}

}  // namespace foxtrot::secretstream
