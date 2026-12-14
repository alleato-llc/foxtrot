// Assert-based test runner for the foxtrot C++ port. Covers all required cases
// (1-13 in the shared spec) with the committed vectors, plus the four cross-port
// encrypt CLI fixtures and the signet tag fixture. Prints pass/fail counts and exits
// non-zero on any failure.
#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "foxtrot/chacha.hpp"
#include "foxtrot/chacha20poly1305.hpp"
#include "foxtrot/poly1305.hpp"
#include "foxtrot/secretstream.hpp"
#include "foxtrot/stream.hpp"

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& name) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "FAIL: " << name << "\n";
    }
}

std::vector<std::uint8_t> unhex(std::string_view s) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string compact;
    for (char c : s)
        if (c != ' ') compact.push_back(c);
    std::vector<std::uint8_t> out;
    for (std::size_t i = 0; i + 1 < compact.size(); i += 2)
        out.push_back(static_cast<std::uint8_t>((nib(compact[i]) << 4) |
                                                nib(compact[i + 1])));
    return out;
}

std::string to_hex(std::span<const std::uint8_t> b) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (std::uint8_t x : b) {
        s.push_back(d[x >> 4]);
        s.push_back(d[x & 0xf]);
    }
    return s;
}

std::vector<std::uint8_t> bytes(std::string_view s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

template <std::size_t N>
std::array<std::uint8_t, N> to_array(const std::vector<std::uint8_t>& v) {
    std::array<std::uint8_t, N> a{};
    std::copy(v.begin(), v.begin() + N, a.begin());
    return a;
}

bool equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (a[i] != b[i]) return false;
    return true;
}

using namespace foxtrot;

const std::string kSunscreen =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    "for the future, sunscreen would be it.";

// Case 1: ChaCha20 block, RFC 8439 section 2.3.2.
void test_chacha20_block() {
    auto key = to_array<32>(
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    auto nonce = to_array<12>(unhex("000000090000004a00000000"));
    auto want = unhex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    auto ks = chacha::block(key, 1, nonce, chacha::Rounds::R20);
    check(equal(ks, want), "case1 ChaCha20 block RFC 8439 2.3.2");
}

// Case 2: ChaCha20 encryption, RFC 8439 section 2.4.2, plus decrypt round-trip.
void test_chacha20_encryption() {
    auto key = to_array<32>(
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    auto nonce = to_array<12>(unhex("000000000000004a00000000"));
    auto pt = bytes(kSunscreen);
    auto want = unhex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42874d");
    auto buf = pt;
    chacha::apply(key, 1, nonce, chacha::Rounds::R20, buf);
    check(equal(buf, want), "case2 ChaCha20 encryption RFC 8439 2.4.2");
    chacha::apply(key, 1, nonce, chacha::Rounds::R20, buf);
    check(equal(buf, pt), "case2 ChaCha20 decrypt round-trip");
}

// Case 3: HChaCha20 subkey, draft-irtf-cfrg-xchacha-03 section 2.2.1.
void test_hchacha20() {
    auto key = to_array<32>(
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    auto nonce = to_array<16>(unhex("000000090000004a0000000031415927"));
    auto want =
        unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    auto sub = chacha::hchacha20(key, nonce);
    check(equal(sub, want), "case3 HChaCha20 subkey draft 2.2.1");
}

// Case 4: ChaCha8/12 block known-answer, reduced-round round-trip, distinctness.
void test_reduced_rounds() {
    auto key = to_array<32>(
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    auto nonce = to_array<12>(unhex("000000090000004a00000000"));
    auto want8 = unhex(
        "eead9dfbbc60443e9d6811bab8e60a3ac6001e0dfb985f65efcb0ea42454411c"
        "64747ef73d4766e0c20e19208e5cb11777d487263152e65dc5ff947fcab23b2b");
    auto want12 = unhex(
        "7f8b136677c73799e3e7777d16e6d8ccc787ce39694990c628e087029ce9190b"
        "da4be31ac3fe2102a9ad737cf82fa3b06e68b63371c65c827299040ade1ba8a0");
    auto ks8 = chacha::block(key, 1, nonce, chacha::Rounds::R8);
    auto ks12 = chacha::block(key, 1, nonce, chacha::Rounds::R12);
    check(equal(ks8, want8), "case4 ChaCha8 block known-answer");
    check(equal(ks12, want12), "case4 ChaCha12 block known-answer");

    std::array<std::uint8_t, 32> k2{};
    k2.fill(0x11);
    std::array<std::uint8_t, 12> n2{};
    n2.fill(0x22);
    std::vector<std::uint8_t> original(200);
    for (std::size_t i = 0; i < original.size(); ++i)
        original[i] = static_cast<std::uint8_t>(i);
    for (auto r : {chacha::Rounds::R8, chacha::Rounds::R12, chacha::Rounds::R20}) {
        auto buf = original;
        chacha::apply(k2, 1, n2, r, buf);
        check(!equal(buf, original), "case4 reduced-round ct != pt");
        chacha::apply(k2, 1, n2, r, buf);
        check(equal(buf, original), "case4 reduced-round round-trip");
    }
    auto b8 = chacha::block(k2, 0, n2, chacha::Rounds::R8);
    auto b12 = chacha::block(k2, 0, n2, chacha::Rounds::R12);
    auto b20 = chacha::block(k2, 0, n2, chacha::Rounds::R20);
    check(!equal(b8, b12) && !equal(b12, b20) && !equal(b8, b20),
          "case4 rounds 8/12/20 produce distinct keystream");
}

// Case 5: Poly1305 tag, RFC 8439 section 2.5.2.
void test_poly1305_tag() {
    auto key = to_array<32>(
        unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"));
    auto msg = bytes("Cryptographic Forum Research Group");
    auto want = unhex("a8061dc1305136c6c22b8baf0c0127a9");
    auto tag = poly1305::mac(key, msg);
    check(equal(tag, want), "case5 Poly1305 tag RFC 8439 2.5.2");
}

// Case 6: Poly1305 incremental == one-shot across several chunk sizes.
void test_poly1305_incremental() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x24);
    std::vector<std::uint8_t> msg(200);
    for (std::size_t i = 0; i < msg.size(); ++i)
        msg[i] = static_cast<std::uint8_t>(i);
    auto want = poly1305::mac(key, msg);
    bool ok = true;
    for (std::size_t step : {1u, 3u, 7u, 16u, 31u, 64u}) {
        poly1305::Poly1305 p(key);
        for (std::size_t i = 0; i < msg.size(); i += step) {
            std::size_t n = std::min(step, msg.size() - i);
            p.update(std::span<const std::uint8_t>(msg.data() + i, n));
        }
        if (!equal(p.finalize(), want)) ok = false;
    }
    check(ok, "case6 Poly1305 incremental matches one-shot");
}

// Case 7: ChaCha20-Poly1305 AEAD, RFC 8439 section 2.8.2.
void test_aead_rfc8439() {
    auto key = to_array<32>(
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"));
    auto nonce = unhex("070000004041424344454647");
    auto aad = unhex("50515253c0c1c2c3c4c5c6c7");
    auto pt = bytes(kSunscreen);
    auto want_ct = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116");
    auto want_tag = unhex("1ae10b594f09e26a7e902ecbd0600691");
    auto res = aead::seal(aead::Variant::ChaCha20Poly1305, key, nonce, aad, pt);
    check(res.has_value() && equal(res->first, want_ct), "case7 AEAD ciphertext");
    check(res.has_value() && equal(res->second, want_tag), "case7 AEAD tag");
    auto opened = aead::open(aead::Variant::ChaCha20Poly1305, key, nonce, aad,
                             res->first, res->second);
    check(opened.has_value() && equal(*opened, pt), "case7 AEAD open round-trip");
}

// Case 8: XChaCha20-Poly1305 AEAD draft vector + round-trip.
void test_aead_xchacha20() {
    auto key = to_array<32>(
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"));
    auto nonce = unhex("404142434445464748494a4b4c4d4e4f5051525354555657");
    auto aad = unhex("50515253c0c1c2c3c4c5c6c7");
    auto pt = bytes(kSunscreen);
    auto want_ct = unhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52e");
    auto want_tag = unhex("c0875924c1c7987947deafd8780acf49");
    auto res = aead::seal(aead::Variant::XChaCha20Poly1305, key, nonce, aad, pt);
    check(res.has_value() && equal(res->first, want_ct), "case8 XChaCha20 ciphertext");
    check(res.has_value() && equal(res->second, want_tag), "case8 XChaCha20 tag");
    auto opened = aead::open(aead::Variant::XChaCha20Poly1305, key, nonce, aad,
                             res->first, res->second);
    check(opened.has_value() && equal(*opened, pt), "case8 XChaCha20 round-trip");
}

// Case 9: ChaCha8/12-Poly1305 AEAD known-answer.
void test_aead_reduced_rounds() {
    auto key = to_array<32>(
        unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"));
    auto nonce = unhex("070000004041424344454647");
    auto aad = unhex("50515253c0c1c2c3c4c5c6c7");
    auto pt = bytes(kSunscreen);
    struct Case {
        aead::Variant v;
        std::string ct;
        std::string tag;
    };
    Case cases[] = {
        {aead::Variant::ChaCha8Poly1305,
         "92a6d1239f63d2f562bd5901d90df4fc53f63a1ec5201aa80648198a6436f717"
         "26d646a496ea4c0dfa2ccfc994770e46e304829d1ad76490db4c27235cc6ebbf"
         "25003fd30da6c4b76b7a90a947226c0122e9092fc556115ff72eac3f4970c239"
         "bceeb55d3f61d8520c109131d5a7a1510864",
         "cae943b1d1d6ecfd13efbe36c2e356e0"},
        {aead::Variant::ChaCha12Poly1305,
         "bbc935da158bf5a6b9df5259d03ff5fe6d812e72ad173a9649f4d4f3fe0c6fe9"
         "eb888ab6c2653641cb86516f30c5a51297625bd55c8e830d92b6a01ce8856ccb"
         "29206e79696ec74b132769ed276b721aaa6386864e7fc192ee2d681e364786a6"
         "db7c1d691ab8b0382b60a2378bd7d4d631d8",
         "ba2ded46daca2bd2bbdb67e4a3363e87"},
    };
    for (const auto& c : cases) {
        auto res = aead::seal(c.v, key, nonce, aad, pt);
        check(res.has_value() && equal(res->first, unhex(c.ct)),
              "case9 reduced-round AEAD ciphertext");
        check(res.has_value() && equal(res->second, unhex(c.tag)),
              "case9 reduced-round AEAD tag");
        auto opened = aead::open(c.v, key, nonce, aad, res->first, res->second);
        check(opened.has_value() && equal(*opened, pt),
              "case9 reduced-round AEAD round-trip");
    }
}

// Case 10: every variant round-trips, rejects flipped ciphertext, rejects wrong AAD.
void test_every_variant_tampering() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x33);
    auto aad = bytes("associated");
    auto pt = bytes("every variant must round-trip and reject tampering");
    for (auto v : {aead::Variant::ChaCha8Poly1305, aead::Variant::ChaCha12Poly1305,
                   aead::Variant::ChaCha20Poly1305,
                   aead::Variant::XChaCha20Poly1305}) {
        std::vector<std::uint8_t> nonce(aead::nonce_size(v), 0x44);
        auto res = aead::seal(v, key, nonce, aad, pt);
        check(res.has_value() && !equal(res->first, pt), "case10 ct != pt");
        auto opened = aead::open(v, key, nonce, aad, res->first, res->second);
        check(opened.has_value() && equal(*opened, pt), "case10 round-trip");
        auto bad = res->first;
        bad[0] ^= 1;
        auto r1 = aead::open(v, key, nonce, aad, bad, res->second);
        check(!r1.has_value(), "case10 rejects flipped ciphertext");
        auto r2 = aead::open(v, key, nonce, bytes("other"), res->first, res->second);
        check(!r2.has_value(), "case10 rejects wrong AAD");
    }
}

// Case 11: wrong nonce length rejected.
void test_wrong_nonce_size() {
    std::array<std::uint8_t, 32> key{};
    std::vector<std::uint8_t> pt = bytes("x");
    std::vector<std::uint8_t> n24(24, 0);
    auto r1 = aead::seal(aead::Variant::ChaCha20Poly1305, key, n24, {}, pt);
    check(!r1.has_value() && r1.error() == aead::Error::NonceSize,
          "case11 chacha20 with 24-byte nonce rejected");
    std::vector<std::uint8_t> n12(12, 0);
    auto r2 = aead::seal(aead::Variant::XChaCha20Poly1305, key, n12, {}, pt);
    check(!r2.has_value() && r2.error() == aead::Error::NonceSize,
          "case11 xchacha20 with 12-byte nonce rejected");
}

// Case 12: empty plaintext with empty AAD round-trips for every variant.
void test_empty() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x77);
    for (auto v : {aead::Variant::ChaCha8Poly1305, aead::Variant::ChaCha12Poly1305,
                   aead::Variant::ChaCha20Poly1305,
                   aead::Variant::XChaCha20Poly1305}) {
        std::vector<std::uint8_t> nonce(aead::nonce_size(v), 0x88);
        std::vector<std::uint8_t> empty;
        auto res = aead::seal(v, key, nonce, empty, empty);
        check(res.has_value() && res->first.empty(), "case12 empty ciphertext");
        auto opened = aead::open(v, key, nonce, empty, res->first, res->second);
        check(opened.has_value() && opened->empty(), "case12 empty round-trip");
        auto bad = res->second;
        bad[0] ^= 1;
        auto r = aead::open(v, key, nonce, empty, res->first, bad);
        check(!r.has_value(), "case12 flipped tag on empty rejected");
    }
}

// Case 13: in-place and allocating AEAD forms agree.
void test_in_place_agrees() {
    std::array<std::uint8_t, 32> key{};
    key.fill(0x55);
    auto aad = bytes("hdr");
    auto pt = bytes("compare in-place against allocating form");
    for (auto v : {aead::Variant::ChaCha8Poly1305, aead::Variant::ChaCha12Poly1305,
                   aead::Variant::ChaCha20Poly1305,
                   aead::Variant::XChaCha20Poly1305}) {
        std::vector<std::uint8_t> nonce(aead::nonce_size(v), 0x66);
        auto alloc = aead::seal(v, key, nonce, aad, pt);
        std::vector<std::uint8_t> buf = pt;
        auto tag = aead::seal_in_place(v, key, nonce, aad, buf);
        check(alloc.has_value() && tag.has_value() && equal(buf, alloc->first) &&
                  equal(*tag, alloc->second),
              "case13 seal_in_place matches seal");
        auto ip = aead::open_in_place(v, key, nonce, aad, buf, *tag);
        check(ip.has_value() && equal(buf, pt), "case13 open_in_place round-trip");
    }
}

// Cross-port CLI fixtures: the library must reproduce the committed ciphertext||tag.
void test_cross_port_fixtures() {
    auto key = to_array<32>(
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));
    auto n12 = unhex("000000000000000000000000");
    auto n24 = unhex("000000000000000000000000000000000000000000000000");
    auto aad = unhex("f0f1f2f3");
    auto pt = unhex("666f7874726f742063726f73732d706f727420766563746f72");

    struct Fix {
        aead::Variant v;
        std::vector<std::uint8_t> nonce;
        std::string out;
    };
    Fix fixes[] = {
        {aead::Variant::ChaCha8Poly1305, n12,
         "1075167bbaddcc7996db9cdd642705f6c2c403b81cb411f440954f321ee0bb5a"
         "7eedb07a1390c02235"},
        {aead::Variant::ChaCha12Poly1305, n12,
         "0a95e2d4f15406c0b82e7a214efcf32947fa2c9d4b7810277613138eaeadec62"
         "ce2f5adf369daf62e1"},
        {aead::Variant::ChaCha20Poly1305, n12,
         "7ed73a45df89d2f170133312dc6e3e488ac5d38384ce2f339e7701cc452b2185"
         "29c101ffda6136f1c7"},
        {aead::Variant::XChaCha20Poly1305, n24,
         "f369f4b39ee7913975fc104a9f3b4e854ec88de51ff33964b9db8440ad6e248b"
         "8d2494d24cae73be46"},
    };
    for (const auto& f : fixes) {
        auto res = aead::seal(f.v, key, f.nonce, aad, pt);
        std::vector<std::uint8_t> framed;
        if (res.has_value()) {
            framed = res->first;
            framed.insert(framed.end(), res->second.begin(), res->second.end());
        }
        check(res.has_value() && to_hex(framed) == f.out,
              "cross-port encrypt fixture " + f.out.substr(0, 8));
        auto opened = aead::open(f.v, key, f.nonce, aad, res->first, res->second);
        check(opened.has_value() && equal(*opened, pt),
              "cross-port decrypt recovers plaintext");
    }

    // signet tag fixture: Poly1305 of the plaintext under the same key.
    auto tag = poly1305::mac(key, pt);
    check(to_hex(tag) == "83cd6bfd223adbc282d0066c8cc53223",
          "signet tag fixture");
}

// --- FXS1 streaming tests ---

namespace strm = foxtrot::stream;

const std::array<std::uint8_t, 32> kStreamKey = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

std::vector<std::uint8_t> stream_nonce(aead::Variant v) {
    return std::vector<std::uint8_t>(
        v == aead::Variant::XChaCha20Poly1305 ? 24 : 12, 0);
}

// Encrypt end to end with a single update.
std::vector<std::uint8_t> encrypt_all(aead::Variant v,
                                      std::span<const std::uint8_t> aad,
                                      std::span<const std::uint8_t> pt) {
    auto enc = strm::StreamEncryptor::make(v, kStreamKey, stream_nonce(v), aad);
    auto header = enc->header();
    auto out = std::vector<std::uint8_t>(header.begin(), header.end());
    auto body = enc->update(pt);
    out.insert(out.end(), body.begin(), body.end());
    auto last = enc->finalize();
    out.insert(out.end(), last.begin(), last.end());
    return out;
}

// Decrypt a whole FXS1 file with the same one-segment look-ahead the CLI uses.
std::expected<std::vector<std::uint8_t>, aead::Error> decrypt_all(
    aead::Variant v, std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> file) {
    const std::size_t seg_len = strm::chunk_size + aead::tag_size;
    std::span<const std::uint8_t> header = file.subspan(0, strm::header_len);
    std::span<const std::uint8_t> body = file.subspan(strm::header_len);
    auto dec = strm::StreamDecryptor::make(v, kStreamKey, stream_nonce(v), header, aad);
    if (!dec) return std::unexpected(dec.error());
    std::vector<std::uint8_t> out;
    for (;;) {
        std::size_t take = std::min(body.size(), seg_len);
        std::span<const std::uint8_t> segment = body.subspan(0, take);
        std::span<const std::uint8_t> rest = body.subspan(take);
        bool is_last = rest.empty();
        auto pt = dec->decrypt_chunk(segment, is_last);
        if (!pt) return std::unexpected(pt.error());
        out.insert(out.end(), pt->begin(), pt->end());
        if (is_last) break;
        body = rest;
    }
    return out;
}

std::vector<std::uint8_t> pattern(std::size_t n) {
    std::vector<std::uint8_t> v(n);
    for (std::size_t i = 0; i < n; ++i) v[i] = static_cast<std::uint8_t>(i % 251);
    return v;
}

const aead::Variant kAllVariants[] = {
    aead::Variant::ChaCha8Poly1305, aead::Variant::ChaCha12Poly1305,
    aead::Variant::ChaCha20Poly1305, aead::Variant::XChaCha20Poly1305};

void test_stream_round_trips() {
    auto aad = unhex("f0f1f2f3");
    const std::size_t cs = strm::chunk_size;
    std::size_t sizes[] = {cs - 1, cs, cs + 1, 2 * cs, 3 * cs + 123};
    for (auto v : kAllVariants) {
        for (std::size_t n : sizes) {
            auto pt = pattern(n);
            auto file = encrypt_all(v, aad, pt);
            auto got = decrypt_all(v, aad, file);
            check(got.has_value() && equal(*got, pt),
                  "stream round-trip size " + std::to_string(n));
        }
    }
}

void test_stream_empty() {
    auto aad = unhex("f0f1f2f3");
    for (auto v : kAllVariants) {
        std::vector<std::uint8_t> empty;
        auto file = encrypt_all(v, aad, empty);
        check(file.size() == strm::header_len + aead::tag_size,
              "stream empty one final segment");
        auto got = decrypt_all(v, aad, file);
        check(got.has_value() && got->empty(), "stream empty round-trip");
    }
}

void test_stream_exact_multiple() {
    auto aad = unhex("f0f1f2f3");
    const std::size_t cs = strm::chunk_size;
    auto v = aead::Variant::ChaCha20Poly1305;
    auto pt = pattern(2 * cs);
    auto file = encrypt_all(v, aad, pt);
    // Exactly two segments, no extra empty trailing segment.
    check(file.size() == strm::header_len + 2 * (cs + aead::tag_size),
          "stream exact multiple no extra segment");
    auto got = decrypt_all(v, aad, file);
    check(got.has_value() && equal(*got, pt), "stream exact multiple round-trip");
}

void test_stream_truncation() {
    auto aad = unhex("f0f1f2f3");
    const std::size_t cs = strm::chunk_size;
    auto v = aead::Variant::ChaCha20Poly1305;
    auto pt = pattern(2 * cs + 7);
    auto file = encrypt_all(v, aad, pt);
    // Drop the final segment; the now-final full segment carries lastFlag=0, fail.
    std::size_t keep = strm::header_len + 2 * (cs + aead::tag_size);
    std::vector<std::uint8_t> truncated(file.begin(), file.begin() + keep);
    auto r1 = decrypt_all(v, aad, truncated);
    check(!r1.has_value() && r1.error() == aead::Error::Open,
          "stream truncation detected");
    // Drop one trailing tag byte: malformed or auth failure.
    std::vector<std::uint8_t> chopped(file.begin(), file.end() - 1);
    auto r2 = decrypt_all(v, aad, chopped);
    check(!r2.has_value(), "stream chopped tag detected");
}

void test_stream_tamper() {
    auto aad = unhex("f0f1f2f3");
    const std::size_t cs = strm::chunk_size;
    auto v = aead::Variant::ChaCha20Poly1305;
    auto pt = pattern(cs + 50);
    auto file = encrypt_all(v, aad, pt);

    auto t1 = file;
    t1[strm::header_len + 5] ^= 0x01;  // ciphertext byte
    check(!decrypt_all(v, aad, t1).has_value(), "stream tamper ciphertext");

    auto t2 = file;
    t2[4] ^= 0x01;  // header variant byte (in segment 0 AAD)
    check(!decrypt_all(v, aad, t2).has_value(), "stream tamper header");

    auto t3 = file;
    t3.back() ^= 0x01;  // final tag byte
    check(!decrypt_all(v, aad, t3).has_value(), "stream tamper tag");

    // Wrong user AAD fails.
    auto wrong_aad = unhex("ffffffff");
    check(!decrypt_all(v, wrong_aad, file).has_value(), "stream wrong aad");
}

void test_stream_update_independence() {
    auto aad = unhex("f0f1f2f3");
    const std::size_t cs = strm::chunk_size;
    auto v = aead::Variant::ChaCha20Poly1305;
    auto pt = pattern(3 * cs + 123);
    auto reference = encrypt_all(v, aad, pt);

    std::size_t steps[] = {1, 7, 1000, cs - 1, cs, cs + 1, 100000};
    for (std::size_t step : steps) {
        auto enc = strm::StreamEncryptor::make(v, kStreamKey, stream_nonce(v), aad);
        auto header = enc->header();
        std::vector<std::uint8_t> out(header.begin(), header.end());
        std::size_t off = 0;
        while (off < pt.size()) {
            std::size_t end = std::min(off + step, pt.size());
            auto body = enc->update(
                std::span<const std::uint8_t>(pt.data() + off, end - off));
            out.insert(out.end(), body.begin(), body.end());
            off = end;
        }
        auto last = enc->finalize();
        out.insert(out.end(), last.begin(), last.end());
        check(equal(out, reference),
              "stream update independence step " + std::to_string(step));
    }
}

void test_stream_header_validation() {
    auto bad_magic = unhex("5858585802000100" "00");
    check(!strm::decode_header(bad_magic).has_value(), "stream bad magic rejected");
    auto bad_variant = unhex("46585331" "ff" "00010000");
    check(!strm::decode_header(bad_variant).has_value(),
          "stream unknown variant rejected");
    auto short_hdr = unhex("4658533102");
    check(!strm::decode_header(short_hdr).has_value(), "stream short header rejected");
    auto ok = strm::encode_header(aead::Variant::XChaCha20Poly1305);
    auto parsed = strm::decode_header(ok);
    check(parsed.has_value() &&
              parsed->variant == aead::Variant::XChaCha20Poly1305 &&
              parsed->chunk_size == strm::chunk_size,
          "stream header round-trip");

    // A variant override disagreeing with the header is rejected.
    auto file = encrypt_all(aead::Variant::ChaCha20Poly1305, unhex("f0f1f2f3"),
                            bytes("x"));
    std::span<const std::uint8_t> hdr(file.data(), strm::header_len);
    auto mism = strm::StreamDecryptor::make(aead::Variant::ChaCha8Poly1305,
                                            kStreamKey, stream_nonce(aead::Variant::ChaCha8Poly1305),
                                            hdr, unhex("f0f1f2f3"));
    check(!mism.has_value() && mism.error() == aead::Error::MalformedStream,
          "stream variant mismatch rejected");
}

void test_stream_fixtures() {
    auto aad = unhex("f0f1f2f3");
    auto pt = unhex("666f7874726f742063726f73732d706f727420766563746f72");
    struct Fix {
        aead::Variant v;
        std::string out;
    };
    Fix fixes[] = {
        {aead::Variant::ChaCha8Poly1305,
         "465853310000010000a5a89a9115e9639dbb0ffb96a63ed5bf865079f10e76af"
         "7371c7a52442ca2363433ed3266a62442abe"},
        {aead::Variant::ChaCha12Poly1305,
         "465853310100010000cf97beb03cdd2958c7c4243c46b4e5f7b3215295d4cb47a"
         "b02503996c3e65de25b01235bffd5631050"},
        {aead::Variant::ChaCha20Poly1305,
         "465853310200010000231ba5c592d842d21d45a820475335c03b02e2026e86df4"
         "f620be7bd1d260fd70b991543b30845c5f3"},
        {aead::Variant::XChaCha20Poly1305,
         "465853310300010000231ba5c592d842d21d45a820475335c03b02e2026e86df4"
         "f6299cd618d08c1ff5a10f88a24e7947cdb"},
    };
    for (const auto& f : fixes) {
        auto file = encrypt_all(f.v, aad, pt);
        check(to_hex(file) == f.out, "FXS1 fixture " + f.out.substr(0, 10));
        auto got = decrypt_all(f.v, aad, file);
        check(got.has_value() && equal(*got, pt), "FXS1 fixture decrypt");
    }
}

// ---- secretstream (libsodium crypto_secretstream interop, decrypt only) ----

#ifndef FOXTROT_SECRETSTREAM_FIXTURES
#define FOXTROT_SECRETSTREAM_FIXTURES "../../tests/secretstream"
#endif

// read_file loads a fixture by name, returning its raw bytes.
std::vector<std::uint8_t> read_file(const std::string& name) {
    std::string path = std::string(FOXTROT_SECRETSTREAM_FIXTURES) + "/" + name;
    std::ifstream f(path, std::ios::binary);
    std::vector<std::uint8_t> out;
    if (!f) return out;
    char c;
    while (f.get(c)) out.push_back(static_cast<std::uint8_t>(c));
    return out;
}

// pull_stream drives a SecretStreamPull over the on-disk fixture using the given
// chunk size, mirroring the CLI: read the 24-byte header, then fixed chunk + a_len
// messages, stopping at FINAL. Returns the concatenated plaintext and tag sequence.
std::expected<std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>,
              aead::Error>
pull_stream(const std::array<std::uint8_t, 32>& key,
            const std::vector<std::uint8_t>& ss, std::size_t chunk) {
    using namespace foxtrot::secretstream;
    if (ss.size() < header_len) return std::unexpected(aead::Error::MalformedStream);
    auto pull = SecretStreamPull::make(
        key, std::span<const std::uint8_t>(ss.data(), header_len));
    if (!pull) return std::unexpected(pull.error());

    std::vector<std::uint8_t> plaintext;
    std::vector<std::uint8_t> tags;
    std::size_t off = header_len;
    const std::size_t seg = chunk + a_len;
    for (;;) {
        if (off >= ss.size()) return std::unexpected(aead::Error::MalformedStream);
        std::size_t n = std::min(seg, ss.size() - off);
        auto out = pull->pull(std::span<const std::uint8_t>(ss.data() + off, n),
                              std::span<const std::uint8_t>{});
        if (!out) return std::unexpected(out.error());
        plaintext.insert(plaintext.end(), out->plaintext.begin(),
                         out->plaintext.end());
        tags.push_back(out->tag);
        off += n;
        if (out->tag == tag_final) break;
    }
    return std::make_pair(plaintext, tags);
}

void test_secretstream() {
    using namespace foxtrot::secretstream;
    auto key = to_array<32>(
        unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"));

    struct Case {
        std::string name;
        std::size_t chunk;
        std::vector<std::uint8_t> tags;
    };
    Case cases[] = {
        {"single", 4096, {tag_final}},
        {"multi", 64, {tag_message, tag_message, tag_message, tag_final}},
        {"rekey", 64, {tag_message, tag_rekey, tag_message, tag_final}},
        {"empty", 4096, {tag_final}},
    };

    for (const auto& c : cases) {
        auto ss = read_file(c.name + ".ss");
        auto pt = read_file(c.name + ".pt");
        check(!ss.empty(), "secretstream fixture " + c.name + " readable");
        auto got = pull_stream(key, ss, c.chunk);
        check(got.has_value() && equal(got->first, pt),
              "secretstream decrypt " + c.name);
        check(got.has_value() && equal(got->second, c.tags),
              "secretstream tags " + c.name);
    }

    // A flipped byte in any message fails authentication.
    {
        auto ss = read_file("multi.ss");
        ss[header_len + 5] ^= 0x01;  // flip a byte inside the first message body
        auto got = pull_stream(key, ss, 64);
        check(!got.has_value() && got.error() == aead::Error::Open,
              "secretstream tamper rejected");
    }

    // A wrong chunk size misaligns the first message and fails authentication.
    {
        auto ss = read_file("multi.ss");
        auto got = pull_stream(key, ss, 4096);
        check(!got.has_value() && got.error() == aead::Error::Open,
              "secretstream wrong chunk rejected");
    }

    // A short header is a malformed-stream error.
    {
        std::vector<std::uint8_t> shorthdr(10, 0);
        auto pull = SecretStreamPull::make(
            key, std::span<const std::uint8_t>(shorthdr.data(), shorthdr.size()));
        check(!pull.has_value() && pull.error() == aead::Error::MalformedStream,
              "secretstream short header rejected");
    }
}

}  // namespace

// The RFC 8439 message length limit: 2^32 - 1 blocks of 64 bytes from block 1 (one
// more would wrap the counter). Checked at the boundary through the helper every
// seal/open runs first, so no 256 GiB buffer is needed.
void test_message_length_limit() {
    check(aead::max_message_len == std::uint64_t{0xffffffff} * 64,
          "max_message_len is (2^32 - 1) * 64");
    check(aead::check_message_len(0).has_value(), "empty message within the limit");
    if constexpr (sizeof(std::size_t) > 4) {
        constexpr auto max = static_cast<std::size_t>(aead::max_message_len);
        check(aead::check_message_len(max).has_value(), "max_message_len accepted");
        auto r = aead::check_message_len(max + 1);
        check(!r.has_value() && r.error() == aead::Error::MessageTooLong,
              "max_message_len + 1 rejected as MessageTooLong");
    }
}

int main() {
    test_chacha20_block();
    test_chacha20_encryption();
    test_hchacha20();
    test_reduced_rounds();
    test_poly1305_tag();
    test_poly1305_incremental();
    test_aead_rfc8439();
    test_aead_xchacha20();
    test_aead_reduced_rounds();
    test_every_variant_tampering();
    test_wrong_nonce_size();
    test_empty();
    test_in_place_agrees();
    test_cross_port_fixtures();
    test_stream_round_trips();
    test_stream_empty();
    test_stream_exact_multiple();
    test_stream_truncation();
    test_stream_tamper();
    test_stream_update_independence();
    test_stream_header_validation();
    test_stream_fixtures();
    test_secretstream();
    test_message_length_limit();

    std::cout << "passed: " << g_passed << ", failed: " << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
