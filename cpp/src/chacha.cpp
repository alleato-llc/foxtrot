#include "foxtrot/chacha.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace foxtrot::chacha {

namespace {

// The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian.
constexpr std::array<std::uint32_t, 4> kConstants = {0x61707865, 0x3320646e,
                                                     0x79622d32, 0x6b206574};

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

void quarter_round(std::array<std::uint32_t, 16>& s, int a, int b, int c, int d) {
    s[a] += s[b];
    s[d] = std::rotl(s[d] ^ s[a], 16);
    s[c] += s[d];
    s[b] = std::rotl(s[b] ^ s[c], 12);
    s[a] += s[b];
    s[d] = std::rotl(s[d] ^ s[a], 8);
    s[c] += s[d];
    s[b] = std::rotl(s[b] ^ s[c], 7);
}

// permute applies rounds/2 column+diagonal double-rounds to the working state.
void permute(std::array<std::uint32_t, 16>& s, Rounds rounds) {
    int doubles = static_cast<int>(rounds) / 2;
    for (int i = 0; i < doubles; ++i) {
        quarter_round(s, 0, 4, 8, 12);
        quarter_round(s, 1, 5, 9, 13);
        quarter_round(s, 2, 6, 10, 14);
        quarter_round(s, 3, 7, 11, 15);
        quarter_round(s, 0, 5, 10, 15);
        quarter_round(s, 1, 6, 11, 12);
        quarter_round(s, 2, 7, 8, 13);
        quarter_round(s, 3, 4, 9, 14);
    }
}

}  // namespace

std::array<std::uint8_t, 64> block(const std::array<std::uint8_t, 32>& key,
                                   std::uint32_t counter,
                                   const std::array<std::uint8_t, 12>& nonce,
                                   Rounds rounds) {
    std::array<std::uint32_t, 16> state{};
    for (int i = 0; i < 4; ++i) state[i] = kConstants[i];
    for (int i = 0; i < 8; ++i) state[4 + i] = load_le32(&key[i * 4]);
    state[12] = counter;
    for (int i = 0; i < 3; ++i) state[13 + i] = load_le32(&nonce[i * 4]);

    std::array<std::uint32_t, 16> working = state;
    permute(working, rounds);

    std::array<std::uint8_t, 64> out{};
    for (int i = 0; i < 16; ++i) store_le32(&out[i * 4], working[i] + state[i]);
    return out;
}

void apply(const std::array<std::uint8_t, 32>& key, std::uint32_t counter,
           const std::array<std::uint8_t, 12>& nonce, Rounds rounds,
           std::span<std::uint8_t> data) {
    std::uint32_t blk = 0;
    std::size_t off = 0;
    while (off < data.size()) {
        std::array<std::uint8_t, 64> ks = block(key, counter + blk, nonce, rounds);
        std::size_t n = std::min<std::size_t>(data.size() - off, 64);
        for (std::size_t j = 0; j < n; ++j) data[off + j] ^= ks[j];
        off += n;
        ++blk;
    }
}

std::array<std::uint8_t, 32> hchacha20(const std::array<std::uint8_t, 32>& key,
                                       const std::array<std::uint8_t, 16>& nonce) {
    std::array<std::uint32_t, 16> state{};
    for (int i = 0; i < 4; ++i) state[i] = kConstants[i];
    for (int i = 0; i < 8; ++i) state[4 + i] = load_le32(&key[i * 4]);
    for (int i = 0; i < 4; ++i) state[12 + i] = load_le32(&nonce[i * 4]);

    std::array<std::uint32_t, 16> working = state;
    permute(working, Rounds::R20);

    std::array<std::uint32_t, 8> words = {working[0],  working[1],  working[2],
                                          working[3],  working[12], working[13],
                                          working[14], working[15]};
    std::array<std::uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) store_le32(&out[i * 4], words[i]);
    return out;
}

}  // namespace foxtrot::chacha
