//! Decrypt ("pull") side of libsodium's `crypto_secretstream_xchacha20poly1305`.
//!
//! This is interop, not a foxtrot format: it lets `foxtrot decrypt` read files
//! produced by libsodium's secretstream. It adds NO new cryptography. It reuses
//! foxtrot's existing primitives (`chacha.hchacha20`, the ChaCha20 keystream via
//! `chacha.block`/`chacha.apply` at 20 rounds, and the incremental `Poly1305`);
//! only the libsodium-specific per-message framing and the rolling nonce/rekey
//! state machine live here.
//!
//! secretstream is a streaming API, not a fixed file container: it defines a
//! 24-byte header and a sequence of messages, but not how a file lays them out. The
//! common convention (and what the CLI assumes) is fixed-size messages, so the
//! caller drives `Pull.pull` one stored message at a time and is told the chunk
//! size out of band.
//!
//! Decrypt only: foxtrot does not produce secretstream files. This is the Zig port
//! of the foxtrot reference (Rust) secretstream module.

const std = @import("std");
const chacha = @import("chacha.zig");
const poly1305 = @import("poly1305.zig");

/// secretstream header length (a 24-byte init nonce).
pub const HEADER_LEN: usize = 24;
/// Per-message overhead: a 1-byte encrypted tag plus the 16-byte Poly1305 tag.
pub const A_LEN: usize = 17;

/// Normal message tag.
pub const TAG_MESSAGE: u8 = 0x00;
/// "Push" tag: marks a logical boundary; no special handling on decrypt.
pub const TAG_PUSH: u8 = 0x01;
/// Rekey tag: the key is ratcheted after this message.
pub const TAG_REKEY: u8 = 0x02;
/// Final tag: the last message of the stream.
pub const TAG_FINAL: u8 = 0x03;

/// Errors returned by the pull side.
pub const Error = error{
    /// A message or header is too short, or the stream is otherwise malformed.
    MalformedStream,
    /// Authentication failed (wrong key, wrong chunk size, or tampering).
    AuthFailed,
};

/// One verified-and-decrypted message: the recovered plaintext (caller-owned) and
/// the message's tag byte (`TAG_MESSAGE`/`TAG_PUSH`/`TAG_REKEY`/`TAG_FINAL`).
pub const Message = struct {
    plaintext: []u8,
    tag: u8,
};

/// The pull (decrypt) half of a secretstream. Holds the rolling subkey and nonce;
/// the subkey is wiped by `deinit`.
pub const Pull = struct {
    subkey: [32]u8,
    /// 12-byte ChaCha nonce: 4-byte little-endian counter then the 8-byte inonce.
    nonce: [12]u8,

    /// Initialize from the 32-byte key and the 24-byte stream header. The subkey is
    /// `HChaCha20(key, header[0..16])`, the counter starts at 1, and the inonce is
    /// `header[16..24]`. Errors if the header length is wrong.
    pub fn init(key: *const [32]u8, header: []const u8) Error!Pull {
        if (header.len != HEADER_LEN) return Error.MalformedStream;
        var n16: [16]u8 = undefined;
        @memcpy(&n16, header[0..16]);
        const subkey = chacha.hchacha20(key, &n16);
        var nonce: [12]u8 = .{0} ** 12;
        nonce[0] = 1; // counter = 1, little-endian
        @memcpy(nonce[4..12], header[16..24]);
        return .{ .subkey = subkey, .nonce = nonce };
    }

    /// Wipe the rolling subkey. Call when the puller is done.
    pub fn deinit(self: *Pull) void {
        std.crypto.secureZero(u8, &self.subkey);
    }

    /// Verify and decrypt one stored message (`encTag || ciphertext || mac`) with
    /// the given associated data, returning the plaintext (allocated with `a`, the
    /// caller frees) and the tag byte. The MAC is verified before any plaintext is
    /// produced. Advances the rolling state, rekeying after a `TAG_REKEY` message
    /// (or `TAG_FINAL`, which carries the REKEY bit) or a counter wrap, exactly as
    /// libsodium does.
    pub fn pull(self: *Pull, a: std.mem.Allocator, message: []const u8, ad: []const u8) (Error || std.mem.Allocator.Error)!Message {
        if (message.len < A_LEN) return Error.MalformedStream;
        const mlen = message.len - A_LEN;
        const enc_tag = message[0];
        const ciphertext = message[1 .. 1 + mlen];
        const mac = message[1 + mlen ..];

        // One-time Poly1305 key: first 32 bytes of keystream block 0.
        const block0 = chacha.block(&self.subkey, 0, &self.nonce, .r20);
        var otk: [32]u8 = undefined;
        @memcpy(&otk, block0[0..32]);
        var poly = poly1305.Poly1305.init(&otk);
        std.crypto.secureZero(u8, &otk);

        const zeros = [_]u8{0} ** 16;
        // aad || pad16: AD is padded UP to a 16-byte boundary (standard).
        poly.update(ad);
        poly.update(zeros[0 .. (16 - ad.len % 16) % 16]);

        // The 64-byte tag block: decrypt the tag byte (keystream block at counter
        // 1), then authenticate the block with the ciphertext tag byte restored,
        // matching the push side.
        var tagblock = [_]u8{0} ** 64;
        tagblock[0] = enc_tag;
        chacha.apply(&self.subkey, 1, &self.nonce, .r20, &tagblock);
        const tag = tagblock[0];
        tagblock[0] = enc_tag;
        poly.update(&tagblock);

        // ciphertext, then libsodium's secretstream padding. Note the asymmetry,
        // verified against libsodium: the AD above is padded UP to a 16-byte
        // boundary, but here the ciphertext pad is `mlen mod 16` (the REMAINDER),
        // NOT `(16 - mlen mod 16)`. They coincide only when `mlen % 16` is 0 or 8,
        // so a naive pad-up passes some tests and fails others (mlen=37 needs pad
        // 5, not 11). The length field is `64 + mlen` (the tag block plus message).
        poly.update(ciphertext);
        poly.update(zeros[0 .. mlen % 16]);

        // len(aad) || len(64 + mlen), each 8-byte little-endian.
        var lenbuf: [8]u8 = undefined;
        std.mem.writeInt(u64, &lenbuf, @as(u64, ad.len), .little);
        poly.update(&lenbuf);
        std.mem.writeInt(u64, &lenbuf, @as(u64, 64 + mlen), .little);
        poly.update(&lenbuf);

        const expected = poly.finalize();
        if (!std.crypto.timing_safe.eql([16]u8, expected, mac[0..16].*)) {
            return Error.AuthFailed;
        }

        // Verified: decrypt the body (keystream from counter 2).
        const plaintext = try a.alloc(u8, mlen);
        errdefer a.free(plaintext);
        @memcpy(plaintext, ciphertext);
        chacha.apply(&self.subkey, 2, &self.nonce, .r20, plaintext);

        // Roll the state: inonce ^= mac[0..8]; counter += 1 (little-endian).
        var j: usize = 0;
        while (j < 8) : (j += 1) {
            self.nonce[4 + j] ^= expected[j];
        }
        const counter = std.mem.readInt(u32, self.nonce[0..4], .little) +% 1;
        std.mem.writeInt(u32, self.nonce[0..4], counter, .little);

        // Rekey after a REKEY (or FINAL, which carries the REKEY bit) message, or if
        // the counter wrapped to zero.
        if (tag & TAG_REKEY != 0 or counter == 0) {
            self.rekey();
        }

        return .{ .plaintext = plaintext, .tag = tag };
    }

    /// Ratchet the key: derive a new subkey and inonce from a keystream block over
    /// `subkey || inonce`, then reset the counter to 1.
    fn rekey(self: *Pull) void {
        var buf = [_]u8{0} ** 40;
        @memcpy(buf[0..32], &self.subkey);
        @memcpy(buf[32..40], self.nonce[4..12]);
        chacha.apply(&self.subkey, 0, &self.nonce, .r20, &buf);
        @memcpy(&self.subkey, buf[0..32]);
        @memcpy(self.nonce[4..12], buf[32..40]);
        std.mem.writeInt(u32, self.nonce[0..4], 1, .little);
        std.crypto.secureZero(u8, &buf);
    }
};
