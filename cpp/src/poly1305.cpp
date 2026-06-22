#include "foxtrot/poly1305.hpp"

#include <algorithm>
#include <cstring>

namespace foxtrot::poly1305 {

namespace {

constexpr std::uint32_t kMask26 = 0x3ffffff;

std::uint32_t load_le32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

void store_le32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
}

std::uint64_t m(std::uint32_t a, std::uint32_t b) {
    return static_cast<std::uint64_t>(a) * static_cast<std::uint64_t>(b);
}

}  // namespace

Poly1305::Poly1305(const std::array<std::uint8_t, 32>& key) {
    std::uint32_t t0 = load_le32(&key[0]);
    std::uint32_t t1 = load_le32(&key[4]);
    std::uint32_t t2 = load_le32(&key[8]);
    std::uint32_t t3 = load_le32(&key[12]);
    std::uint32_t r0 = t0 & 0x3ffffff;
    std::uint32_t r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    std::uint32_t r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    std::uint32_t r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    std::uint32_t r4 = (t3 >> 8) & 0x00fffff;
    r_ = {r0, r1, r2, r3, r4};
    s_ = {r1 * 5, r2 * 5, r3 * 5, r4 * 5};
    std::copy(key.begin() + 16, key.end(), pad_.begin());
}

// block absorbs one block of 1..16 bytes. A full 16-byte block adds 2^128; a shorter
// (final) block puts the 1 bit just past its last byte.
void Poly1305::block(std::span<const std::uint8_t> chunk) {
    std::uint32_t r0 = r_[0], r1 = r_[1], r2 = r_[2], r3 = r_[3], r4 = r_[4];
    std::uint32_t s1 = s_[0], s2 = s_[1], s3 = s_[2], s4 = s_[3];
    std::uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];

    std::array<std::uint8_t, 17> blk{};
    std::copy(chunk.begin(), chunk.end(), blk.begin());
    blk[chunk.size()] = 1;
    std::uint32_t t0 = load_le32(&blk[0]);
    std::uint32_t t1 = load_le32(&blk[4]);
    std::uint32_t t2 = load_le32(&blk[8]);
    std::uint32_t t3 = load_le32(&blk[12]);
    std::uint32_t hibit = blk[16];

    h0 += t0 & kMask26;
    h1 += ((t0 >> 26) | (t1 << 6)) & kMask26;
    h2 += ((t1 >> 20) | (t2 << 12)) & kMask26;
    h3 += ((t2 >> 14) | (t3 << 18)) & kMask26;
    h4 += (t3 >> 8) | (hibit << 24);

    std::uint64_t d0 = m(h0, r0) + m(h1, s4) + m(h2, s3) + m(h3, s2) + m(h4, s1);
    std::uint64_t d1 = m(h0, r1) + m(h1, r0) + m(h2, s4) + m(h3, s3) + m(h4, s2);
    std::uint64_t d2 = m(h0, r2) + m(h1, r1) + m(h2, r0) + m(h3, s4) + m(h4, s3);
    std::uint64_t d3 = m(h0, r3) + m(h1, r2) + m(h2, r1) + m(h3, r0) + m(h4, s4);
    std::uint64_t d4 = m(h0, r4) + m(h1, r3) + m(h2, r2) + m(h3, r1) + m(h4, r0);

    std::uint32_t c = static_cast<std::uint32_t>(d0 >> 26);
    h0 = static_cast<std::uint32_t>(d0) & kMask26;
    d1 += c;
    c = static_cast<std::uint32_t>(d1 >> 26);
    h1 = static_cast<std::uint32_t>(d1) & kMask26;
    d2 += c;
    c = static_cast<std::uint32_t>(d2 >> 26);
    h2 = static_cast<std::uint32_t>(d2) & kMask26;
    d3 += c;
    c = static_cast<std::uint32_t>(d3 >> 26);
    h3 = static_cast<std::uint32_t>(d3) & kMask26;
    d4 += c;
    c = static_cast<std::uint32_t>(d4 >> 26);
    h4 = static_cast<std::uint32_t>(d4) & kMask26;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= kMask26;
    h1 += c;

    h_ = {h0, h1, h2, h3, h4};
}

void Poly1305::update(std::span<const std::uint8_t> data) {
    if (buffer_len_ > 0) {
        std::size_t take = std::min<std::size_t>(16 - buffer_len_, data.size());
        std::copy(data.begin(), data.begin() + take, buffer_.begin() + buffer_len_);
        buffer_len_ += take;
        data = data.subspan(take);
        if (buffer_len_ < 16) return;
        block(std::span<const std::uint8_t>(buffer_));
        buffer_len_ = 0;
    }
    while (data.size() >= 16) {
        block(data.subspan(0, 16));
        data = data.subspan(16);
    }
    if (!data.empty()) {
        std::copy(data.begin(), data.end(), buffer_.begin());
        buffer_len_ = data.size();
    }
}

std::array<std::uint8_t, 16> Poly1305::finalize() {
    if (buffer_len_ > 0) {
        block(std::span<const std::uint8_t>(buffer_.data(), buffer_len_));
    }
    std::uint32_t h0 = h_[0], h1 = h_[1], h2 = h_[2], h3 = h_[3], h4 = h_[4];

    std::uint32_t c = h1 >> 26;
    h1 &= kMask26;
    h2 += c;
    c = h2 >> 26;
    h2 &= kMask26;
    h3 += c;
    c = h3 >> 26;
    h3 &= kMask26;
    h4 += c;
    c = h4 >> 26;
    h4 &= kMask26;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= kMask26;
    h1 += c;

    // g = h - p (subtract 2^130-5); keep g if h >= p.
    std::uint32_t g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= kMask26;
    std::uint32_t g1 = h1 + c;
    c = g1 >> 26;
    g1 &= kMask26;
    std::uint32_t g2 = h2 + c;
    c = g2 >> 26;
    g2 &= kMask26;
    std::uint32_t g3 = h3 + c;
    c = g3 >> 26;
    g3 &= kMask26;
    std::uint32_t g4 = h4 + c - (1u << 26);  // uint32 subtraction wraps

    std::uint32_t mask = (g4 >> 31) - 1;  // all-ones if h >= p (use g), else 0
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    std::uint32_t nmask = ~mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    // Pack the 26-bit limbs into 32-bit words.
    h0 |= h1 << 26;
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    // tag = (h + s) mod 2^128.
    std::uint64_t f = static_cast<std::uint64_t>(h0) + load_le32(&pad_[0]);
    h0 = static_cast<std::uint32_t>(f);
    f = static_cast<std::uint64_t>(h1) + load_le32(&pad_[4]) + (f >> 32);
    h1 = static_cast<std::uint32_t>(f);
    f = static_cast<std::uint64_t>(h2) + load_le32(&pad_[8]) + (f >> 32);
    h2 = static_cast<std::uint32_t>(f);
    f = static_cast<std::uint64_t>(h3) + load_le32(&pad_[12]) + (f >> 32);
    h3 = static_cast<std::uint32_t>(f);

    std::array<std::uint8_t, 16> tag{};
    store_le32(&tag[0], h0);
    store_le32(&tag[4], h1);
    store_le32(&tag[8], h2);
    store_le32(&tag[12], h3);
    return tag;
}

std::array<std::uint8_t, 16> mac(const std::array<std::uint8_t, 32>& key,
                                 std::span<const std::uint8_t> msg) {
    Poly1305 p(key);
    p.update(msg);
    return p.finalize();
}

}  // namespace foxtrot::poly1305
