// FXS1 chunked streaming AEAD: see include/foxtrot/stream.hpp. This frames the
// existing seal/open per chunk; the per-chunk crypto is unchanged from the RFC
// primitive.
#include "foxtrot/stream.hpp"

#include <utility>

#include "foxtrot/chacha.hpp"
#include "secure_wipe.hpp"

namespace foxtrot::stream {

namespace {

using aead::Error;
using aead::Variant;

// variant_byte encodes a Variant into the header's variant byte.
std::uint8_t variant_byte(Variant v) {
    switch (v) {
        case Variant::ChaCha8Poly1305:
            return 0;
        case Variant::ChaCha12Poly1305:
            return 1;
        case Variant::ChaCha20Poly1305:
            return 2;
        case Variant::XChaCha20Poly1305:
            return 3;
    }
    return 0;
}

// variant_from_byte decodes the header's variant byte; nullopt for an unknown value.
std::optional<Variant> variant_from_byte(std::uint8_t b) {
    switch (b) {
        case 0:
            return Variant::ChaCha8Poly1305;
        case 1:
            return Variant::ChaCha12Poly1305;
        case 2:
            return Variant::ChaCha20Poly1305;
        case 3:
            return Variant::XChaCha20Poly1305;
        default:
            return std::nullopt;
    }
}

// chunk_variant maps XChaCha20 to ChaCha20 (its extended nonce is already folded
// into the subkey); every other variant is unchanged.
Variant chunk_variant(Variant v) {
    return v == Variant::XChaCha20Poly1305 ? Variant::ChaCha20Poly1305 : v;
}

// derive_subkey computes subkey = hchacha20(key, H), where H is nonce[0..16] for
// XChaCha20 and nonce[0..12] || 0x00000000 otherwise. Fails on a wrong nonce length.
std::expected<std::array<std::uint8_t, aead::key_size>, Error> derive_subkey(
    Variant v, const std::array<std::uint8_t, aead::key_size>& key,
    std::span<const std::uint8_t> nonce) {
    if (nonce.size() != aead::nonce_size(v)) {
        return std::unexpected(Error::NonceSize);
    }
    std::array<std::uint8_t, 16> h{};
    if (v == Variant::XChaCha20Poly1305) {
        for (std::size_t i = 0; i < 16; ++i) h[i] = nonce[i];
    } else {
        for (std::size_t i = 0; i < 12; ++i) h[i] = nonce[i];
        // bytes 12..16 stay zero.
    }
    return chacha::hchacha20(key, h);
}

// chunk_nonce builds the 12-byte per-chunk nonce: counter (11 bytes BE) || lastFlag.
std::array<std::uint8_t, 12> chunk_nonce(std::uint64_t counter, bool is_last) {
    std::array<std::uint8_t, 12> n{};
    // 11-byte big-endian counter: the high three of the eleven stay zero (a uint64
    // cannot exceed them), the low eight hold the counter.
    for (int i = 0; i < 8; ++i) {
        n[3 + i] = static_cast<std::uint8_t>(counter >> (8 * (7 - i)));
    }
    n[11] = is_last ? 0x01 : 0x00;
    return n;
}

}  // namespace

std::array<std::uint8_t, header_len> encode_header(Variant v) {
    std::array<std::uint8_t, header_len> h{};
    h[0] = magic[0];
    h[1] = magic[1];
    h[2] = magic[2];
    h[3] = magic[3];
    h[4] = variant_byte(v);
    h[5] = static_cast<std::uint8_t>(chunk_size >> 24);
    h[6] = static_cast<std::uint8_t>(chunk_size >> 16);
    h[7] = static_cast<std::uint8_t>(chunk_size >> 8);
    h[8] = static_cast<std::uint8_t>(chunk_size);
    return h;
}

std::expected<Header, Error> decode_header(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < header_len || bytes[0] != magic[0] || bytes[1] != magic[1] ||
        bytes[2] != magic[2] || bytes[3] != magic[3]) {
        return std::unexpected(Error::MalformedStream);
    }
    auto v = variant_from_byte(bytes[4]);
    if (!v) return std::unexpected(Error::MalformedStream);
    std::uint32_t cs = (static_cast<std::uint32_t>(bytes[5]) << 24) |
                       (static_cast<std::uint32_t>(bytes[6]) << 16) |
                       (static_cast<std::uint32_t>(bytes[7]) << 8) |
                       static_cast<std::uint32_t>(bytes[8]);
    if (cs == 0) return std::unexpected(Error::MalformedStream);
    return Header{*v, cs};
}

// --- StreamEncryptor ---

std::expected<StreamEncryptor, Error> StreamEncryptor::make(
    Variant v, const std::array<std::uint8_t, aead::key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad) {
    auto subkey = derive_subkey(v, key, nonce);
    if (!subkey) return std::unexpected(subkey.error());
    StreamEncryptor enc;
    enc.variant_ = v;
    enc.subkey_ = *subkey;
    enc.counter_ = 0;
    enc.header_ = encode_header(v);
    enc.user_aad_.assign(aad.begin(), aad.end());
    enc.finished_ = false;
    return enc;
}

StreamEncryptor::~StreamEncryptor() {
    detail::secure_wipe(subkey_.data(), subkey_.size());
}

void StreamEncryptor::seal_chunk(std::span<const std::uint8_t> plaintext,
                                 bool is_last, std::vector<std::uint8_t>& out) {
    std::vector<std::uint8_t> aad;
    if (counter_ == 0) {
        aad.reserve(header_len + user_aad_.size());
        aad.insert(aad.end(), header_.begin(), header_.end());
        aad.insert(aad.end(), user_aad_.begin(), user_aad_.end());
    }
    auto nonce = chunk_nonce(counter_, is_last);
    // The subkey and 12-byte chunk nonce are always valid for the chunk variant.
    auto res = aead::seal(chunk_variant(variant_), subkey_, nonce, aad, plaintext);
    const auto& ct = res->first;
    const auto& tag = res->second;
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag.begin(), tag.end());
    ++counter_;
}

std::vector<std::uint8_t> StreamEncryptor::update(std::span<const std::uint8_t> data) {
    buf_.insert(buf_.end(), data.begin(), data.end());
    std::vector<std::uint8_t> out;
    const std::size_t cs = chunk_size;
    // Strictly greater than cs: keep at least one byte (or one full chunk) back so
    // finalize() always has the last segment to seal.
    while (buf_.size() > cs) {
        seal_chunk(std::span<const std::uint8_t>(buf_.data(), cs), false, out);
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(cs));
    }
    return out;
}

std::vector<std::uint8_t> StreamEncryptor::finalize() {
    finished_ = true;
    std::vector<std::uint8_t> out;
    seal_chunk(std::span<const std::uint8_t>(buf_.data(), buf_.size()), true, out);
    buf_.clear();
    return out;
}

// --- StreamDecryptor ---

std::expected<StreamDecryptor, Error> StreamDecryptor::make(
    std::optional<Variant> variant,
    const std::array<std::uint8_t, aead::key_size>& key,
    std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> header,
    std::span<const std::uint8_t> aad) {
    auto parsed = decode_header(header);
    if (!parsed) return std::unexpected(parsed.error());
    if (variant && *variant != parsed->variant) {
        return std::unexpected(Error::MalformedStream);
    }
    auto subkey = derive_subkey(parsed->variant, key, nonce);
    if (!subkey) return std::unexpected(subkey.error());
    StreamDecryptor dec;
    dec.variant_ = parsed->variant;
    dec.subkey_ = *subkey;
    dec.counter_ = 0;
    for (std::size_t i = 0; i < header_len; ++i) dec.header_[i] = header[i];
    dec.user_aad_.assign(aad.begin(), aad.end());
    return dec;
}

StreamDecryptor::~StreamDecryptor() {
    detail::secure_wipe(subkey_.data(), subkey_.size());
}

std::expected<std::vector<std::uint8_t>, Error> StreamDecryptor::decrypt_chunk(
    std::span<const std::uint8_t> segment, bool is_last) {
    if (segment.size() < aead::tag_size) {
        return std::unexpected(Error::MalformedStream);
    }
    std::span<const std::uint8_t> ct(segment.data(), segment.size() - aead::tag_size);
    std::span<const std::uint8_t> tag(segment.data() + segment.size() - aead::tag_size,
                                      aead::tag_size);
    std::vector<std::uint8_t> aad;
    if (counter_ == 0) {
        aad.reserve(header_len + user_aad_.size());
        aad.insert(aad.end(), header_.begin(), header_.end());
        aad.insert(aad.end(), user_aad_.begin(), user_aad_.end());
    }
    auto nonce = chunk_nonce(counter_, is_last);
    auto res = aead::open(chunk_variant(variant_), subkey_, nonce, aad, ct, tag);
    if (!res) return std::unexpected(res.error());
    ++counter_;
    return std::move(*res);
}

}  // namespace foxtrot::stream
