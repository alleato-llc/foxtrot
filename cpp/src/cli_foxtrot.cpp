// Command foxtrot is a ChaCha-Poly1305 authenticated-encryption CLI over files or
// stdio. It supports the ChaCha8/12/20-Poly1305 and XChaCha20-Poly1305 variants via
// --variant, using only the standard library plus the foxtrot AEAD.
//
// The on-disk layout is the standard combined-AEAD framing: encrypt writes the
// ciphertext followed by the 16-byte tag, and decrypt expects the same. The other
// foxtrot CLIs use the identical layout and variants, so their outputs decrypt across
// all ports.
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <sys/mman.h>

#include "foxtrot/chacha20poly1305.hpp"
#include "secure_wipe.hpp"

namespace {

constexpr const char* kVersion = "0.1.0";

constexpr const char* kUsage =
    "foxtrot - ChaCha-Poly1305 authenticated encryption (RFC 8439 + variants)\n"
    "\n"
    "USAGE:\n"
    "    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] "
    "[--aad <hex>] [--in <path>] [--out <path>]\n"
    "\n"
    "ARGS:\n"
    "    encrypt    input is plaintext; output is ciphertext followed by the 16-byte "
    "tag\n"
    "    decrypt    input is ciphertext followed by the 16-byte tag; output is "
    "plaintext\n"
    "\n"
    "OPTIONS:\n"
    "    --key <hex>       32-byte key, hex-encoded (64 hex chars)         "
    "[required]\n"
    "    --nonce <hex>     nonce, hex-encoded; 12 bytes (24 hex chars), or\n"
    "                      24 bytes (48 hex chars) for xchacha20           "
    "[required]\n"
    "    --variant <name>  chacha8 | chacha12 | chacha20 | xchacha20       [default: "
    "chacha20]\n"
    "    --aad <hex>       associated data, hex-encoded                    [default: "
    "empty]\n"
    "    --in <path>       input file                                      [default: "
    "stdin]\n"
    "    --out <path>      output file                                     [default: "
    "stdout]\n"
    "    -h, --help        print this help and exit\n"
    "    --version         print the version and exit\n"
    "\n"
    "VARIANTS:\n"
    "    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)\n"
    "    xchacha20   24-byte nonce (safe to pick at random); standard, "
    "draft-verified\n"
    "    chacha12    reduced-round speed variant; nonstandard, no official vectors\n"
    "    chacha8     reduced-round speed variant; nonstandard, no official vectors\n"
    "\n"
    "A key and nonce must never be reused together for two different messages.";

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

void write_output(const std::string& path, std::span<const std::uint8_t> data) {
    if (path.empty()) {
        std::cout.write(reinterpret_cast<const char*>(data.data()),
                        static_cast<std::streamsize>(data.size()));
        if (!std::cout) fail("writing stdout failed");
        return;
    }
    std::ofstream f(path, std::ios::binary);
    if (!f) fail("writing " + path + ": cannot open file");
    f.write(reinterpret_cast<const char*>(data.data()),
            static_cast<std::streamsize>(data.size()));
    if (!f) fail("writing " + path + " failed");
}

foxtrot::aead::Variant parse_variant(const std::string& name) {
    using foxtrot::aead::Variant;
    if (name.empty() || name == "chacha20") return Variant::ChaCha20Poly1305;
    if (name == "chacha8") return Variant::ChaCha8Poly1305;
    if (name == "chacha12") return Variant::ChaCha12Poly1305;
    if (name == "xchacha20") return Variant::XChaCha20Poly1305;
    fail("unknown variant \"" + name +
         "\" (chacha8|chacha12|chacha20|xchacha20)");
}

std::string aead_error(foxtrot::aead::Error e, foxtrot::aead::Variant v) {
    if (e == foxtrot::aead::Error::NonceSize) {
        std::size_t n = foxtrot::aead::nonce_size(v);
        return "--nonce must be " + std::to_string(n) + " bytes (" +
               std::to_string(n * 2) + " hex chars) for this variant";
    }
    return "authentication failed";
}

int run(const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            std::cout << kUsage << "\n";
            return 0;
        }
        if (a == "--version") {
            std::cout << "foxtrot " << kVersion << "\n";
            return 0;
        }
    }

    if (args.empty()) fail(std::string("missing command\n\n") + kUsage);
    const std::string& cmd = args[0];
    bool encrypting;
    if (cmd == "encrypt") {
        encrypting = true;
    } else if (cmd == "decrypt") {
        encrypting = false;
    } else {
        fail("unknown command \"" + cmd + "\"\n\n" + kUsage);
    }

    std::string key_hex, nonce_hex, aad_hex, variant_name, in_path, out_path;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string& flag = args[i];
        auto value = [&]() -> std::string {
            if (i + 1 >= args.size()) fail(flag + " needs a value");
            return args[++i];
        };
        if (flag == "--key") {
            key_hex = value();
        } else if (flag == "--nonce") {
            nonce_hex = value();
        } else if (flag == "--aad") {
            aad_hex = value();
        } else if (flag == "--variant") {
            variant_name = value();
        } else if (flag == "--in") {
            in_path = value();
        } else if (flag == "--out") {
            out_path = value();
        } else {
            fail("unknown option \"" + flag + "\"\n\n" + kUsage);
        }
    }

    foxtrot::aead::Variant variant = parse_variant(variant_name);

    if (key_hex.empty()) fail("--key is required");
    if (nonce_hex.empty()) fail("--nonce is required");
    std::vector<std::uint8_t> key_b = unhex(key_hex, "key");
    if (key_b.size() != 32)
        fail("key must be 32 bytes, got " + std::to_string(key_b.size()));
    std::vector<std::uint8_t> nonce = unhex(nonce_hex, "nonce");
    std::vector<std::uint8_t> aad;
    if (!aad_hex.empty()) aad = unhex(aad_hex, "aad");

    std::array<std::uint8_t, 32> key{};
    std::copy(key_b.begin(), key_b.end(), key.begin());
    // Wipe the intermediate decoded-hex bytes now that the key is in its own buffer.
    foxtrot::detail::secure_wipe(key_b.data(), key_b.size());

    // Lock the key buffer out of swap (best-effort) and wipe it on every exit path.
    // KeyGuard's destructor runs whether run() returns normally or unwinds on a
    // thrown CliError, so the 32-byte key never lingers after the operation.
    struct KeyGuard {
        std::array<std::uint8_t, 32>& k;
        ~KeyGuard() {
            ::munlock(k.data(), k.size());
            foxtrot::detail::secure_wipe(k.data(), k.size());
        }
    } key_guard{key};
    ::mlock(key.data(), key.size());  // best-effort; ignore failure

    std::vector<std::uint8_t> input = read_input(in_path);
    std::vector<std::uint8_t> output;

    if (encrypting) {
        auto res = foxtrot::aead::seal(variant, key, nonce, aad, input);
        if (!res) fail(aead_error(res.error(), variant));
        output = std::move(res->first);
        output.insert(output.end(), res->second.begin(), res->second.end());
    } else {
        if (input.size() < foxtrot::aead::tag_size)
            fail("input is too short to contain a tag");
        std::span<const std::uint8_t> ct(input.data(),
                                         input.size() - foxtrot::aead::tag_size);
        std::span<const std::uint8_t> tag(
            input.data() + input.size() - foxtrot::aead::tag_size,
            foxtrot::aead::tag_size);
        auto res = foxtrot::aead::open(variant, key, nonce, aad, ct, tag);
        if (!res) fail(aead_error(res.error(), variant));
        output = std::move(*res);
    }

    write_output(out_path, output);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    try {
        return run(args);
    } catch (const CliError& e) {
        std::cerr << "foxtrot: " << e.message << "\n";
        return 1;
    }
}
