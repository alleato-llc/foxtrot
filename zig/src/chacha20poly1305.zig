//! From-scratch ChaCha-Poly1305 AEAD family (RFC 8439 section 2.8, plus the
//! reduced-round and XChaCha20 variants), built from the chacha and poly1305
//! modules.
//!
//! All variants share one construction: the cipher mints a fresh one-time
//! Poly1305 key per message (keystream block 0), encrypts from block 1, and
//! authenticates the associated data and ciphertext together. The Variant only
//! changes how the keystream is produced; Poly1305 itself is unaffected.
//! ChaCha20Poly1305 is the standard (RFC 8439) and XChaCha20Poly1305 is the
//! IETF-draft extended-nonce construction, both verified against published
//! vectors; the ChaCha8/12 variants are nonstandard with no official vectors.
//!
//! The *InPlace functions are allocation-free; seal/open allocate the output.
//! This is the Zig port of the foxtrot reference (Rust).

const std = @import("std");
const chacha = @import("chacha.zig");
const poly1305 = @import("poly1305.zig");

pub const key_size = 32;
pub const tag_size = 16;

/// The longest message one seal or open can take, in bytes: 2^38 - 64, the RFC
/// 8439 limit. The data is encrypted from keystream block 1 and the block counter
/// is 32 bits, so 2^32 - 1 blocks of 64 bytes is all there is; a longer message
/// would wrap the counter to 0 and reuse keystream, including the block the
/// one-time Poly1305 key comes from. Unreachable on a 32-bit target.
pub const max_message_len: u64 = (1 << 38) - 64;

/// Variant selects a member of the ChaCha-Poly1305 family. The order is part of
/// the cross-port contract: 0=ChaCha8, 1=ChaCha12, 2=ChaCha20, 3=XChaCha20.
pub const Variant = enum(u8) {
    /// 8-round ChaCha (12-byte nonce). Nonstandard.
    chacha8 = 0,
    /// 12-round ChaCha (12-byte nonce). Nonstandard.
    chacha12 = 1,
    /// Standard, RFC 8439 (12-byte nonce).
    chacha20 = 2,
    /// Extended-nonce variant (24-byte nonce).
    xchacha20 = 3,

    /// nonceLen returns the nonce length the variant expects (12, or 24 for
    /// XChaCha20).
    pub fn nonceLen(v: Variant) usize {
        return if (v == .xchacha20) 24 else 12;
    }

    fn rounds(v: Variant) chacha.Rounds {
        return switch (v) {
            .chacha8 => .r8,
            .chacha12 => .r12,
            else => .r20,
        };
    }
};

/// Errors returned by the AEAD.
pub const Error = error{
    /// Authentication failed (wrong key, AAD, or tampering).
    AuthFailed,
    /// The nonce length does not match the variant.
    BadNonceLength,
    /// The message is longer than `max_message_len`, so the 32-bit block counter
    /// would wrap and reuse keystream.
    MessageTooLong,
};

/// checkLen refuses a message the 32-bit block counter cannot cover. Every seal
/// and open runs it first, before deriving a key or touching the buffer. The
/// comparison is in 64 bits, so it is correct (and never true) on a 32-bit target.
pub fn checkLen(len: usize) Error!void {
    if (@as(u64, len) > max_message_len) return Error.MessageTooLong;
}

const Resolved = struct {
    key: [32]u8,
    nonce: [12]u8,
    rounds: chacha.Rounds,
};

/// resolve maps a variant and caller nonce to the inner (key, 12-byte nonce,
/// rounds) actually fed to ChaCha. For XChaCha20 it runs the HChaCha20 derivation.
fn resolve(v: Variant, key: *const [32]u8, nonce: []const u8) Error!Resolved {
    if (nonce.len != v.nonceLen()) return Error.BadNonceLength;
    var r = Resolved{ .key = undefined, .nonce = [_]u8{0} ** 12, .rounds = .r20 };
    if (v == .xchacha20) {
        var n16: [16]u8 = undefined;
        @memcpy(n16[0..16], nonce[0..16]);
        r.key = chacha.hchacha20(key, &n16);
        @memcpy(r.nonce[4..12], nonce[16..24]);
        r.rounds = .r20;
        return r;
    }
    r.key = key.*;
    @memcpy(r.nonce[0..12], nonce[0..12]);
    r.rounds = v.rounds();
    return r;
}

/// polyKey derives the one-time Poly1305 key (keystream block 0).
fn polyKey(key: *const [32]u8, nonce: *const [12]u8, rounds: chacha.Rounds) [32]u8 {
    const blk = chacha.block(key, 0, nonce, rounds);
    var k: [32]u8 = undefined;
    @memcpy(k[0..32], blk[0..32]);
    return k;
}

/// computeTag authenticates aad and ciphertext the RFC way: aad || pad16 ||
/// ciphertext || pad16 || len(aad) || len(ciphertext), fed incrementally so
/// nothing is assembled in memory.
fn computeTag(otk: *const [32]u8, aad: []const u8, ciphertext: []const u8) [16]u8 {
    const zeros = [_]u8{0} ** 16;
    var p = poly1305.Poly1305.init(otk);
    p.update(aad);
    p.update(zeros[0 .. (16 - aad.len % 16) % 16]);
    p.update(ciphertext);
    p.update(zeros[0 .. (16 - ciphertext.len % 16) % 16]);
    var lens: [16]u8 = undefined;
    std.mem.writeInt(u64, lens[0..8], @intCast(aad.len), .little);
    std.mem.writeInt(u64, lens[8..16], @intCast(ciphertext.len), .little);
    p.update(lens[0..]);
    return p.finalize();
}

/// sealInPlace encrypts and authenticates in place: buf holds the plaintext on
/// entry and the ciphertext on return; the tag is returned. Allocation-free.
/// Errors if the nonce length is wrong for the variant, or with MessageTooLong if
/// buf is longer than `max_message_len`; buf is unchanged on error.
pub fn sealInPlace(v: Variant, key: *const [32]u8, nonce: []const u8, aad: []const u8, buf: []u8) Error![16]u8 {
    try checkLen(buf.len);
    var r = try resolve(v, key, nonce);
    // Zero transient derived key material (defense in depth). For XChaCha20, r.key
    // is the HChaCha20 subkey, not a copy of the caller's key; wiping it does not
    // touch the caller-owned key. r.nonce holds the inner nonce.
    defer if (v == .xchacha20) {
        std.crypto.secureZero(u8, &r.key);
        std.crypto.secureZero(u8, &r.nonce);
    };
    var otk = polyKey(&r.key, &r.nonce, r.rounds);
    defer std.crypto.secureZero(u8, &otk);
    chacha.apply(&r.key, 1, &r.nonce, r.rounds, buf);
    return computeTag(&otk, aad, buf);
}

/// openInPlace verifies and decrypts in place: buf holds the ciphertext on entry
/// and, on success, the plaintext on return. Returns AuthFailed (leaving buf
/// unchanged) if the tag does not match, and MessageTooLong if buf is longer than
/// `max_message_len`. Allocation-free.
pub fn openInPlace(v: Variant, key: *const [32]u8, nonce: []const u8, aad: []const u8, buf: []u8, tag: []const u8) Error!void {
    try checkLen(buf.len);
    var r = try resolve(v, key, nonce);
    // Zero transient derived key material (defense in depth). For XChaCha20, r.key
    // is the HChaCha20 subkey, not a copy of the caller's key. r.nonce holds the
    // inner nonce.
    defer if (v == .xchacha20) {
        std.crypto.secureZero(u8, &r.key);
        std.crypto.secureZero(u8, &r.nonce);
    };
    var otk = polyKey(&r.key, &r.nonce, r.rounds);
    defer std.crypto.secureZero(u8, &otk);
    const expected = computeTag(&otk, aad, buf);
    if (tag.len != tag_size or !std.crypto.timing_safe.eql([16]u8, expected, tag[0..16].*)) {
        return Error.AuthFailed;
    }
    chacha.apply(&r.key, 1, &r.nonce, r.rounds, buf);
}

/// SealResult holds an allocated ciphertext plus the 16-byte tag. Free ciphertext
/// with the same allocator.
pub const SealResult = struct {
    ciphertext: []u8,
    tag: [16]u8,
};

/// seal encrypts and authenticates, returning an allocated ciphertext and the tag.
pub fn seal(allocator: std.mem.Allocator, v: Variant, key: *const [32]u8, nonce: []const u8, aad: []const u8, plaintext: []const u8) !SealResult {
    // Check before copying, so an oversized message is never duplicated.
    try checkLen(plaintext.len);
    const buf = try allocator.dupe(u8, plaintext);
    errdefer allocator.free(buf);
    const tag = try sealInPlace(v, key, nonce, aad, buf);
    return .{ .ciphertext = buf, .tag = tag };
}

/// open verifies and decrypts, returning an allocated plaintext or an error.
pub fn open(allocator: std.mem.Allocator, v: Variant, key: *const [32]u8, nonce: []const u8, aad: []const u8, ciphertext: []const u8, tag: []const u8) ![]u8 {
    try checkLen(ciphertext.len);
    const buf = try allocator.dupe(u8, ciphertext);
    errdefer allocator.free(buf);
    try openInPlace(v, key, nonce, aad, buf, tag);
    return buf;
}
