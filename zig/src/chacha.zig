//! From-scratch ChaCha stream cipher (RFC 8439). A pure ARX design (add / rotate
//! / xor) with no lookup tables. The round count is selectable: Rounds.r20 is the
//! standard ChaCha20 (verified against the RFC test vectors); Rounds.r12 and
//! Rounds.r8 are reduced-round speed variants with smaller security margins and no
//! official test vectors. HChaCha20 derives a subkey for the XChaCha20
//! extended-nonce construction.
//!
//! This is the Zig port of the foxtrot reference (Rust) chacha module.

const std = @import("std");

/// The four ChaCha constants: the ASCII of "expand 32-byte k", little-endian.
const constants = [4]u32{ 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };

/// Rounds is the ChaCha round count. The value is the round count; internally it
/// is run as half that many column+diagonal double-rounds.
pub const Rounds = enum(u32) {
    /// ChaCha8 (4 double-rounds): reduced margin, nonstandard.
    r8 = 8,
    /// ChaCha12 (6 double-rounds): reduced margin, nonstandard.
    r12 = 12,
    /// Standard ChaCha20 (10 double-rounds), RFC 8439.
    r20 = 20,
};

inline fn quarterRound(s: *[16]u32, a: usize, b: usize, c: usize, d: usize) void {
    s[a] +%= s[b];
    s[d] = std.math.rotl(u32, s[d] ^ s[a], 16);
    s[c] +%= s[d];
    s[b] = std.math.rotl(u32, s[b] ^ s[c], 12);
    s[a] +%= s[b];
    s[d] = std.math.rotl(u32, s[d] ^ s[a], 8);
    s[c] +%= s[d];
    s[b] = std.math.rotl(u32, s[b] ^ s[c], 7);
}

/// permute applies rounds/2 column+diagonal double-rounds to the working state.
fn permute(s: *[16]u32, rounds: Rounds) void {
    const double_rounds = @intFromEnum(rounds) / 2;
    var i: u32 = 0;
    while (i < double_rounds) : (i += 1) {
        // Column rounds.
        quarterRound(s, 0, 4, 8, 12);
        quarterRound(s, 1, 5, 9, 13);
        quarterRound(s, 2, 6, 10, 14);
        quarterRound(s, 3, 7, 11, 15);
        // Diagonal rounds.
        quarterRound(s, 0, 5, 10, 15);
        quarterRound(s, 1, 6, 11, 12);
        quarterRound(s, 2, 7, 8, 13);
        quarterRound(s, 3, 4, 9, 14);
    }
}

/// block produces one 64-byte keystream block for the key, 32-bit block counter,
/// 96-bit nonce, and round count.
pub fn block(key: *const [32]u8, counter: u32, nonce: *const [12]u8, rounds: Rounds) [64]u8 {
    var state: [16]u32 = undefined;
    state[0] = constants[0];
    state[1] = constants[1];
    state[2] = constants[2];
    state[3] = constants[3];
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        state[4 + i] = std.mem.readInt(u32, key[i * 4 ..][0..4], .little);
    }
    state[12] = counter;
    i = 0;
    while (i < 3) : (i += 1) {
        state[13 + i] = std.mem.readInt(u32, nonce[i * 4 ..][0..4], .little);
    }

    var working = state;
    permute(&working, rounds);

    var out: [64]u8 = undefined;
    i = 0;
    while (i < 16) : (i += 1) {
        std.mem.writeInt(u32, out[i * 4 ..][0..4], working[i] +% state[i], .little);
    }
    return out;
}

/// apply XORs ChaCha keystream into data in place, starting at counter.
/// Encryption and decryption are the same operation.
pub fn apply(key: *const [32]u8, counter: u32, nonce: *const [12]u8, rounds: Rounds, data: []u8) void {
    var blk: u32 = 0;
    var rest = data;
    while (rest.len > 0) {
        const ks = block(key, counter +% blk, nonce, rounds);
        const n = @min(rest.len, 64);
        var j: usize = 0;
        while (j < n) : (j += 1) {
            rest[j] ^= ks[j];
        }
        rest = rest[n..];
        blk +%= 1;
    }
}

/// hchacha20 derives a 256-bit subkey from the key and a 16-byte nonce, for the
/// XChaCha20 extended-nonce construction. It runs the 20-round ChaCha permutation
/// on constants||key||nonce and returns the eight words that do not contain the
/// key (0..4 and 12..16), WITHOUT the final feed-forward add. Always 20 rounds.
pub fn hchacha20(key: *const [32]u8, nonce: *const [16]u8) [32]u8 {
    var state: [16]u32 = undefined;
    state[0] = constants[0];
    state[1] = constants[1];
    state[2] = constants[2];
    state[3] = constants[3];
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        state[4 + i] = std.mem.readInt(u32, key[i * 4 ..][0..4], .little);
    }
    i = 0;
    while (i < 4) : (i += 1) {
        state[12 + i] = std.mem.readInt(u32, nonce[i * 4 ..][0..4], .little);
    }

    var working = state;
    permute(&working, .r20);

    const words = [8]u32{
        working[0],  working[1],  working[2],  working[3],
        working[12], working[13], working[14], working[15],
    };
    var out: [32]u8 = undefined;
    i = 0;
    while (i < 8) : (i += 1) {
        std.mem.writeInt(u32, out[i * 4 ..][0..4], words[i], .little);
    }
    return out;
}
