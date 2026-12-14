// Command signet is a Poly1305 one-time MAC (RFC 8439) CLI over a file or stdin. It
// uses only the standard library plus the foxtrot poly1305 module.
//
// Poly1305 is a ONE-TIME MAC: a key must authenticate exactly one message. Reusing a
// key for a second message leaks the key and is a complete break. This tool exposes
// the raw primitive; for general use prefer the foxtrot AEAD, which derives a fresh
// one-time key per message.
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <sys/mman.h>

#include "foxtrot/poly1305.hpp"
#include "secure_wipe.hpp"

namespace {

constexpr const char* kVersion = "0.1.0";
constexpr std::size_t kTagSize = 16;

constexpr const char* kUsage =
    "signet - Poly1305 one-time MAC (RFC 8439)\n"
    "\n"
    "An educational implementation that has not been audited: do not use it to\n"
    "protect real data.\n"
    "\n"
    "USAGE:\n"
    "    signet --key <hex> [--in <path>] [--verify <hex>]\n"
    "\n"
    "Computes the 16-byte Poly1305 tag of a message under a 32-byte ONE-TIME key.\n"
    "\n"
    "WARNING: Poly1305 is a ONE-TIME MAC. A key must authenticate exactly one\n"
    "message; reusing a key for a second message leaks the key and is a complete\n"
    "break. If that is not exactly what you want, use the foxtrot AEAD instead, "
    "which\n"
    "derives a fresh one-time key per message for you.\n"
    "\n"
    "OPTIONS:\n"
    "    --key <hex>      32-byte one-time key, hex-encoded (64 hex chars) "
    "[required]\n"
    "    --in <path>      message file                                    [default: "
    "stdin]\n"
    "    --verify <hex>   expected tag (32 hex chars); compares in constant time "
    "and\n"
    "                     exits 0 on match, 1 on mismatch (prints nothing on "
    "stdout)\n"
    "    -h, --help       print this help and exit\n"
    "    --version        print the version and exit\n"
    "\n"
    "With no --verify, prints the tag as lowercase hex.";

struct CliError {
    std::string message;
};

[[noreturn]] void fail(const std::string& message) {
    throw CliError{message};
}

std::optional<std::uint8_t> hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
    return std::nullopt;
}

std::vector<std::uint8_t> unhex(std::string_view s, const std::string& what) {
    std::string compact;
    for (char c : s) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        compact.push_back(c);
    }
    if (compact.size() % 2 != 0) fail(what + ": odd-length hex string");
    std::vector<std::uint8_t> out;
    out.reserve(compact.size() / 2);
    for (std::size_t i = 0; i < compact.size(); i += 2) {
        auto hi = hex_nibble(compact[i]);
        auto lo = hex_nibble(compact[i + 1]);
        if (!hi || !lo) fail(what + ": invalid hex character");
        out.push_back(static_cast<std::uint8_t>((*hi << 4) | *lo));
    }
    return out;
}

std::vector<std::uint8_t> read_input(const std::string& path) {
    if (path.empty()) {
        std::vector<std::uint8_t> data;
        char buf[4096];
        while (std::cin.read(buf, sizeof(buf)) || std::cin.gcount() > 0) {
            data.insert(data.end(), buf, buf + std::cin.gcount());
            if (!std::cin) break;
        }
        return data;
    }
    std::ifstream f(path, std::ios::binary);
    if (!f) fail("reading " + path + ": cannot open file");
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(f)),
                                   std::istreambuf_iterator<char>());
    return data;
}

std::string to_hex(std::span<const std::uint8_t> bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0f]);
    }
    return out;
}

bool constant_time_equal(std::span<const std::uint8_t> a,
                         std::span<const std::uint8_t> b) {
    if (a.size() != b.size()) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

// run returns false only for a clean verification mismatch (exit 1, no error).
bool run(const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            std::cout << kUsage << "\n";
            return true;
        }
        if (a == "--version") {
            std::cout << "signet " << kVersion << "\n";
            return true;
        }
    }

    std::string key_hex, in_path, verify_hex;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& flag = args[i];
        auto value = [&]() -> std::string {
            if (i + 1 >= args.size()) fail(flag + " needs a value");
            return args[++i];
        };
        if (flag == "--key") {
            key_hex = value();
        } else if (flag == "--in") {
            in_path = value();
        } else if (flag == "--verify") {
            verify_hex = value();
        } else {
            fail("unknown option \"" + flag + "\"\n\n" + kUsage);
        }
    }

    if (key_hex.empty()) fail("--key is required");
    std::vector<std::uint8_t> key_b = unhex(key_hex, "key");
    if (key_b.size() != 32)
        fail("key must be 32 bytes, got " + std::to_string(key_b.size()));
    std::array<std::uint8_t, 32> key{};
    std::copy(key_b.begin(), key_b.end(), key.begin());
    // Wipe the intermediate decoded-hex bytes now that the key is in its own buffer.
    foxtrot::detail::secure_wipe(key_b.data(), key_b.size());

    // Lock the key buffer out of swap (best-effort) and wipe it on every exit path.
    // KeyGuard's destructor runs on both normal return and CliError unwind.
    struct KeyGuard {
        std::array<std::uint8_t, 32>& k;
        ~KeyGuard() {
            ::munlock(k.data(), k.size());
            foxtrot::detail::secure_wipe(k.data(), k.size());
        }
    } key_guard{key};
    ::mlock(key.data(), key.size());  // best-effort; ignore failure

    std::vector<std::uint8_t> message = read_input(in_path);
    std::array<std::uint8_t, 16> tag = foxtrot::poly1305::mac(key, message);

    if (verify_hex.empty()) {
        std::cout << to_hex(tag) << "\n";
        return true;
    }

    std::vector<std::uint8_t> expected = unhex(verify_hex, "verify");
    if (expected.size() != kTagSize)
        fail("expected tag must be " + std::to_string(kTagSize) + " bytes, got " +
             std::to_string(expected.size()));
    return constant_time_equal(std::span<const std::uint8_t>(tag), expected);
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    try {
        return run(args) ? 0 : 1;
    } catch (const CliError& e) {
        std::cerr << "signet: " << e.message << "\n";
        return 1;
    }
}
