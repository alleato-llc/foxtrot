// Command foxtrot is a ChaCha-Poly1305 authenticated-encryption CLI over files or
// stdio, using the FXS1 chunked streaming format. It supports the ChaCha8/12/20-
// Poly1305 and XChaCha20-Poly1305 variants via --variant, using only the standard
// library plus the foxtrot AEAD.
//
// The on-disk layout is FXS1 (a 9-byte header then authenticated chunks); see the
// foxtrot::stream module. Both directions run in constant memory and work on pipes:
// encrypt writes the header then each chunk's ct || tag as it is sealed, and decrypt
// verifies each chunk before releasing its plaintext. The Go and TypeScript foxtrot
// CLIs use the identical format and variants, so their outputs decrypt across ports.
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <sys/mman.h>

#include "foxtrot/chacha20poly1305.hpp"
#include "foxtrot/secretstream.hpp"
#include "foxtrot/stream.hpp"
#include "secure_wipe.hpp"

namespace {

constexpr const char* kVersion = "0.1.0";

constexpr const char* kUsage =
    "foxtrot - ChaCha-Poly1305 authenticated encryption (FXS1 streaming format)\n"
    "\n"
    "An educational implementation that has not been audited: do not use it to\n"
    "protect real data.\n"
    "\n"
    "USAGE:\n"
    "    foxtrot <encrypt|decrypt> --key <hex> --nonce <hex> [--variant <name>] "
    "[--aad <hex>] [--in <path>] [--out <path>]\n"
    "\n"
    "ARGS:\n"
    "    encrypt    input is plaintext; output is an FXS1 stream (header + "
    "authenticated chunks)\n"
    "    decrypt    input is an FXS1 stream; output is the recovered plaintext\n"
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
    "    --format <name>   fxs1 (default) | secretstream                   [default: "
    "fxs1]\n"
    "    --chunk-size <n>  secretstream message size, bytes (decrypt only) [default: "
    "4096]\n"
    "    --in <path>       input file                                      [default: "
    "stdin]\n"
    "    --out <path>      output file                                     [default: "
    "stdout]\n"
    "    -h, --help        print this help and exit\n"
    "    --version         print the version and exit\n"
    "\n"
    "INTEROP:\n"
    "    --format secretstream  decrypt a libsodium crypto_secretstream file "
    "(decrypt\n"
    "                           only; needs --key and the --chunk-size used to "
    "encrypt;\n"
    "                           --nonce/--variant/--aad do not apply).\n"
    "\n"
    "VARIANTS:\n"
    "    chacha20    the standard ChaCha20-Poly1305 (RFC 8439)\n"
    "    xchacha20   24-byte nonce (safe to pick at random); standard, "
    "draft-verified\n"
    "    chacha12    reduced-round speed variant; nonstandard, no official vectors\n"
    "    chacha8     reduced-round speed variant; nonstandard, no official vectors\n"
    "\n"
    "The output is the FXS1 chunked streaming format: a 9-byte header followed by\n"
    "64 KiB plaintext chunks, each authenticated. Large files encrypt and decrypt in\n"
    "constant memory, on pipes, with each chunk verified before its plaintext is\n"
    "released. A key and nonce must never be reused together for two different "
    "messages.";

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
    using foxtrot::aead::Error;
    if (e == Error::NonceSize) {
        std::size_t n = foxtrot::aead::nonce_size(v);
        return "--nonce must be " + std::to_string(n) + " bytes (" +
               std::to_string(n * 2) + " hex chars) for this variant";
    }
    if (e == Error::MalformedStream) return "input is not a valid FXS1 stream";
    if (e == Error::MessageTooLong) return "a chunk is too long for one message";
    return "authentication failed";
}

// An input stream: a file or stdin.
class Reader {
   public:
    explicit Reader(const std::string& path) {
        if (path.empty()) {
            in_ = &std::cin;
        } else {
            file_.open(path, std::ios::binary);
            if (!file_) fail("reading " + path + ": cannot open file");
            in_ = &file_;
        }
    }

    // fill reads up to buf.size() bytes, returning the number read (fewer at EOF).
    std::size_t fill(std::span<std::uint8_t> buf) {
        in_->read(reinterpret_cast<char*>(buf.data()),
                  static_cast<std::streamsize>(buf.size()));
        std::streamsize got = in_->gcount();
        if (in_->bad()) fail("reading input failed");
        return static_cast<std::size_t>(got);
    }

   private:
    std::istream* in_ = nullptr;
    std::ifstream file_;
};

// An output stream: a file or stdout. Tracks the path so a partial file can be
// removed on auth failure during decrypt.
class Writer {
   public:
    explicit Writer(const std::string& path) : path_(path) {
        if (path.empty()) {
            out_ = &std::cout;
        } else {
            file_.open(path, std::ios::binary);
            if (!file_) fail("writing " + path + ": cannot open file");
            out_ = &file_;
        }
    }

    void write(std::span<const std::uint8_t> data) {
        out_->write(reinterpret_cast<const char*>(data.data()),
                    static_cast<std::streamsize>(data.size()));
        if (!*out_) fail(path_.empty() ? "writing stdout failed"
                                       : "writing " + path_ + " failed");
    }

    void flush() {
        out_->flush();
        if (!*out_) fail(path_.empty() ? "writing stdout failed"
                                       : "writing " + path_ + " failed");
    }

    // discard closes any output file and removes it (used after auth failure).
    void discard() {
        if (!path_.empty()) {
            file_.close();
            std::remove(path_.c_str());
        }
    }

   private:
    std::string path_;
    std::ostream* out_ = nullptr;
    std::ofstream file_;
};

// Encrypt: write the header, read chunk_size plaintext at a time, seal each chunk,
// and write ct || tag as it comes. Constant memory.
void do_encrypt(foxtrot::aead::Variant variant,
                const std::array<std::uint8_t, 32>& key,
                std::span<const std::uint8_t> nonce,
                std::span<const std::uint8_t> aad, const std::string& in_path,
                const std::string& out_path) {
    auto enc = foxtrot::stream::StreamEncryptor::make(variant, key, nonce, aad);
    if (!enc) fail(aead_error(enc.error(), variant));

    Reader reader(in_path);
    Writer writer(out_path);

    auto header = enc->header();
    writer.write(header);

    std::vector<std::uint8_t> buf(foxtrot::stream::chunk_size);
    for (;;) {
        std::size_t n = reader.fill(buf);
        if (n == 0) break;
        auto out = enc->update(std::span<const std::uint8_t>(buf.data(), n));
        if (!out.empty()) writer.write(out);
        if (n < buf.size()) break;
    }
    auto last = enc->finalize();
    writer.write(last);
    writer.flush();
}

// Decrypt: read the 9-byte header, build the decryptor, then read segments of
// chunk_size + tag_size bytes with one-segment look-ahead to mark the last. Verify
// each chunk before writing it. On auth failure, delete any --out file and fail.
// Constant memory.
void do_decrypt(foxtrot::aead::Variant variant,
                const std::array<std::uint8_t, 32>& key,
                std::span<const std::uint8_t> nonce,
                std::span<const std::uint8_t> aad, const std::string& in_path,
                const std::string& out_path) {
    using foxtrot::stream::chunk_size;
    using foxtrot::stream::header_len;

    Reader reader(in_path);

    std::array<std::uint8_t, header_len> header{};
    std::size_t got = reader.fill(header);
    if (got < header_len) fail("input is too short to contain an FXS1 header");

    auto dec = foxtrot::stream::StreamDecryptor::make(variant, key, nonce, header, aad);
    if (!dec) fail(aead_error(dec.error(), variant));

    Writer writer(out_path);
    const std::size_t seg_len = chunk_size + foxtrot::aead::tag_size;

    // One-segment look-ahead: hold a segment until we know whether more bytes follow.
    // A segment is the last iff the read after it yields nothing.
    std::vector<std::uint8_t> current(seg_len);
    std::size_t cur_len = reader.fill(current);

    for (;;) {
        std::vector<std::uint8_t> next(seg_len);
        std::size_t next_len = reader.fill(next);
        bool is_last = next_len == 0;

        auto pt = dec->decrypt_chunk(
            std::span<const std::uint8_t>(current.data(), cur_len), is_last);
        if (!pt) {
            // Verify-before-emit failed: nothing further is written. Remove a partial
            // --out file and fail.
            writer.discard();
            fail("authentication failed");
        }
        writer.write(*pt);

        if (is_last) break;
        current = std::move(next);
        cur_len = next_len;
    }

    writer.flush();
}

// Decrypt a libsodium secretstream file (interop). Read the 24-byte header, then read
// fixed chunk + a_len byte messages, verify-and-decrypt each, and stop at the FINAL
// tag. The chunk size must match the encrypter; a wrong size fails the first
// message's authentication. On auth failure (or truncation), delete any --out file
// and fail. The stream is truncated if it ends before a FINAL message.
void do_decrypt_secretstream(const std::array<std::uint8_t, 32>& key,
                             std::size_t chunk, const std::string& in_path,
                             const std::string& out_path) {
    using foxtrot::secretstream::a_len;
    using foxtrot::secretstream::header_len;
    using foxtrot::secretstream::SecretStreamPull;
    using foxtrot::secretstream::tag_final;

    Reader reader(in_path);

    std::array<std::uint8_t, header_len> header{};
    std::size_t got = reader.fill(header);
    if (got < header_len)
        fail("input is too short to contain a secretstream header");

    auto pull = SecretStreamPull::make(key, header);
    if (!pull) fail("input is not a valid secretstream");

    Writer writer(out_path);
    const std::size_t seg_len = chunk + a_len;
    std::vector<std::uint8_t> buf(seg_len);

    for (;;) {
        std::size_t n = reader.fill(buf);
        if (n == 0) {
            // Ran out of input before a FINAL message: truncated stream.
            writer.discard();
            fail("secretstream is truncated (no final message)");
        }
        auto out = pull->pull(std::span<const std::uint8_t>(buf.data(), n),
                              std::span<const std::uint8_t>{});
        if (!out) {
            // Verify-before-emit failed: nothing further is written. Remove a partial
            // --out file and fail.
            writer.discard();
            fail("authentication failed");
        }
        writer.write(out->plaintext);
        if (out->tag == tag_final) break;
    }
    writer.flush();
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
    std::string format_name, chunk_str;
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
        } else if (flag == "--format") {
            format_name = value();
        } else if (flag == "--chunk-size") {
            chunk_str = value();
        } else if (flag == "--in") {
            in_path = value();
        } else if (flag == "--out") {
            out_path = value();
        } else {
            fail("unknown option \"" + flag + "\"\n\n" + kUsage);
        }
    }

    // The libsodium secretstream interop path: decrypt only, key + chunk size, no
    // nonce/variant/aad. (See foxtrot::secretstream.)
    if (format_name == "secretstream") {
        if (encrypting)
            fail("--format secretstream is decrypt-only (foxtrot does not produce "
                 "secretstream files)");
        if (key_hex.empty()) fail("--key is required");
        std::vector<std::uint8_t> ss_key_b = unhex(key_hex, "key");
        if (ss_key_b.size() != 32)
            fail("key must be 32 bytes, got " + std::to_string(ss_key_b.size()));
        std::size_t chunk = 4096;
        if (!chunk_str.empty()) {
            try {
                std::size_t pos = 0;
                long long parsed = std::stoll(chunk_str, &pos);
                if (pos != chunk_str.size() || parsed <= 0)
                    fail("--chunk-size must be a positive integer");
                chunk = static_cast<std::size_t>(parsed);
            } catch (const std::exception&) {
                fail("--chunk-size must be a positive integer");
            }
        }
        std::array<std::uint8_t, 32> ss_key{};
        std::copy(ss_key_b.begin(), ss_key_b.end(), ss_key.begin());
        foxtrot::detail::secure_wipe(ss_key_b.data(), ss_key_b.size());
        struct KeyGuard {
            std::array<std::uint8_t, 32>& k;
            ~KeyGuard() {
                ::munlock(k.data(), k.size());
                foxtrot::detail::secure_wipe(k.data(), k.size());
            }
        } ss_key_guard{ss_key};
        ::mlock(ss_key.data(), ss_key.size());  // best-effort; ignore failure
        do_decrypt_secretstream(ss_key, chunk, in_path, out_path);
        return 0;
    }
    if (!format_name.empty() && format_name != "fxs1")
        fail("unknown --format \"" + format_name + "\" (fxs1|secretstream)");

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

    if (encrypting) {
        do_encrypt(variant, key, nonce, aad, in_path, out_path);
    } else {
        do_decrypt(variant, key, nonce, aad, in_path, out_path);
    }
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
