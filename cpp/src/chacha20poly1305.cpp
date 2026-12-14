#include "foxtrot/chacha20poly1305.hpp"

#include <algorithm>
#include <cstring>

#include "foxtrot/chacha.hpp"
#include "foxtrot/poly1305.hpp"
#include "secure_wipe.hpp"

namespace foxtrot::aead {

namespace {

chacha::Rounds variant_rounds(Variant v) {
    switch (v) {
        case Variant::ChaCha8Poly1305:
            return chacha::Rounds::R8;
        case Variant::ChaCha12Poly1305:
            return chacha::Rounds::R12;
        default:
            return chacha::Rounds::R20;
    }
}

struct Resolved {
    std::array<std::uint8_t, key_size> key{};
    std::array<std::uint8_t, 12> nonce{};
    chacha::Rounds rounds = chacha::Rounds::R20;
};

// resolve maps a variant and caller nonce to the inner (key, 12-byte nonce, rounds)
// actually fed to ChaCha. For XChaCha20 it runs the HChaCha20 derivation.
std::expected<Resolved, Error> resolve(Variant v,
                                       const std::array<std::uint8_t, key_size>& key,
                                       std::span<const std::uint8_t> nonce) {
    if (nonce.size() != nonce_size(v)) {
        return std::unexpected(Error::NonceSize);
    }
    Resolved r;
    if (v == Variant::XChaCha20Poly1305) {
        std::array<std::uint8_t, 16> n16{};
        std::copy(nonce.begin(), nonce.begin() + 16, n16.begin());
        r.key = chacha::hchacha20(key, n16);
        std::copy(nonce.begin() + 16, nonce.begin() + 24, r.nonce.begin() + 4);
        r.rounds = chacha::Rounds::R20;
        return r;
    }
    r.key = key;
    std::copy(nonce.begin(), nonce.end(), r.nonce.begin());
    r.rounds = variant_rounds(v);
    return r;
}

// poly_key derives the one-time Poly1305 key (keystream block 0).
std::array<std::uint8_t, 32> poly_key(const std::array<std::uint8_t, 32>& key,
                                      const std::array<std::uint8_t, 12>& nonce,
                                      chacha::Rounds rounds) {
    std::array<std::uint8_t, 64> blk = chacha::block(key, 0, nonce, rounds);
    std::array<std::uint8_t, 32> k{};
    std::copy(blk.begin(), blk.begin() + 32, k.begin());
    // blk holds keystream block 0 (the otk lives in its first 32 bytes); wipe the
    // whole block now that the one-time key is extracted.
    detail::secure_wipe(blk.data(), blk.size());
    return k;
}

void store_le64(std::uint8_t* p, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<std::uint8_t>(v >> (8 * i));
}

// compute_tag authenticates aad and ciphertext the RFC way: aad || pad16 ||
// ciphertext || pad16 || len(aad) || len(ciphertext), fed incrementally so nothing
// is assembled in memory.
std::array<std::uint8_t, 16> compute_tag(const std::array<std::uint8_t, 32>& otk,
                                         std::span<const std::uint8_t> aad,
                                         std::span<const std::uint8_t> ciphertext) {
    std::array<std::uint8_t, 16> zeros{};
    poly1305::Poly1305 p(otk);
    p.update(aad);
    p.update(std::span<const std::uint8_t>(zeros.data(), (16 - aad.size() % 16) % 16));
    p.update(ciphertext);
    p.update(std::span<const std::uint8_t>(zeros.data(),
                                           (16 - ciphertext.size() % 16) % 16));
    std::array<std::uint8_t, 16> lens{};
    store_le64(&lens[0], static_cast<std::uint64_t>(aad.size()));
    store_le64(&lens[8], static_cast<std::uint64_t>(ciphertext.size()));
    p.update(std::span<const std::uint8_t>(lens));
    return p.finalize();
}

// constant_time_equal compares two equal-length byte spans without early exit.
bool constant_time_equal(std::span<const std::uint8_t> a,
                         std::span<const std::uint8_t> b) {
    if (a.size() != b.size()) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

}  // namespace

std::size_t nonce_size(Variant v) {
    return v == Variant::XChaCha20Poly1305 ? 24 : 12;
}

std::expected<void, Error> check_message_len(std::size_t len) {
    // Compare in 64 bits: on a 32-bit target size_t can never exceed the limit.
    if (static_cast<std::uint64_t>(len) > max_message_len) {
        return std::unexpected(Error::MessageTooLong);
    }
    return {};
}

std::expected<std::array<std::uint8_t, tag_size>, Error> seal_in_place(
    Variant v, const std::array<std::uint8_t, key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
    std::span<std::uint8_t> buf) {
    if (auto ok = check_message_len(buf.size()); !ok) return std::unexpected(ok.error());
    auto r = resolve(v, key, nonce);
    if (!r) return std::unexpected(r.error());
    std::array<std::uint8_t, 32> otk = poly_key(r->key, r->nonce, r->rounds);
    chacha::apply(r->key, 1, r->nonce, r->rounds, buf);
    auto tag = compute_tag(otk, aad, std::span<const std::uint8_t>(buf));
    // Wipe transient derived secrets: the one-time Poly1305 key and the inner key
    // (an HChaCha20 subkey for XChaCha20, otherwise our local copy of the key).
    // The caller's key argument is left untouched.
    detail::secure_wipe(otk.data(), otk.size());
    detail::secure_wipe(r->key.data(), r->key.size());
    return tag;
}

std::expected<void, Error> open_in_place(
    Variant v, const std::array<std::uint8_t, key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
    std::span<std::uint8_t> buf, std::span<const std::uint8_t> tag) {
    if (auto ok = check_message_len(buf.size()); !ok) return std::unexpected(ok.error());
    auto r = resolve(v, key, nonce);
    if (!r) return std::unexpected(r.error());
    std::array<std::uint8_t, 32> otk = poly_key(r->key, r->nonce, r->rounds);
    std::array<std::uint8_t, 16> expected =
        compute_tag(otk, aad, std::span<const std::uint8_t>(buf));
    detail::secure_wipe(otk.data(), otk.size());
    if (!constant_time_equal(std::span<const std::uint8_t>(expected), tag)) {
        // Wipe transient derived key material before bailing out.
        detail::secure_wipe(r->key.data(), r->key.size());
        return std::unexpected(Error::Open);
    }
    chacha::apply(r->key, 1, r->nonce, r->rounds, buf);
    // Wipe the inner key (HChaCha20 subkey for XChaCha20, else our local key copy);
    // the caller's key argument is left untouched.
    detail::secure_wipe(r->key.data(), r->key.size());
    return {};
}

std::expected<std::pair<std::vector<std::uint8_t>, std::array<std::uint8_t, tag_size>>,
              Error>
seal(Variant v, const std::array<std::uint8_t, key_size>& key,
     std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
     std::span<const std::uint8_t> plaintext) {
    // Check before copying, so an oversized message is never duplicated.
    if (auto ok = check_message_len(plaintext.size()); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::uint8_t> buf(plaintext.begin(), plaintext.end());
    auto tag = seal_in_place(v, key, nonce, aad, std::span<std::uint8_t>(buf));
    if (!tag) return std::unexpected(tag.error());
    return std::make_pair(std::move(buf), *tag);
}

std::expected<std::vector<std::uint8_t>, Error> open(
    Variant v, const std::array<std::uint8_t, key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertext, std::span<const std::uint8_t> tag) {
    if (auto ok = check_message_len(ciphertext.size()); !ok) {
        return std::unexpected(ok.error());
    }
    std::vector<std::uint8_t> buf(ciphertext.begin(), ciphertext.end());
    auto res = open_in_place(v, key, nonce, aad, std::span<std::uint8_t>(buf), tag);
    if (!res) return std::unexpected(res.error());
    return buf;
}

}  // namespace foxtrot::aead
