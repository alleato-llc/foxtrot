//! From-scratch Poly1305 one-time MAC (RFC 8439), verified against the RFC test
//! vectors. Arithmetic is modulo 2^130-5 in five 26-bit limbs (the standard
//! reference representation).
//!
//! Poly1305 is a ONE-TIME MAC: each key must authenticate exactly one message.
//! The Poly1305 type is incremental and fixed-size; mac is the one-shot wrapper.
//! This is the Zig port of the foxtrot reference (Rust) poly1305 module.

const std = @import("std");

const mask26: u32 = 0x3ffffff;

/// Poly1305 is incremental state. Feed bytes with update, read the tag with
/// finalize.
pub const Poly1305 = struct {
    r: [5]u32, // clamped key r, as 26-bit limbs
    s: [4]u32, // r1..r4 each times 5
    h: [5]u32, // accumulator
    pad: [16]u8, // key's high half s
    buffer: [16]u8,
    buffer_len: usize,

    /// init starts a MAC under the 32-byte one-time key (r in the low 16 bytes, s
    /// in the high 16).
    pub fn init(key: *const [32]u8) Poly1305 {
        const t0 = std.mem.readInt(u32, key[0..4], .little);
        const t1 = std.mem.readInt(u32, key[4..8], .little);
        const t2 = std.mem.readInt(u32, key[8..12], .little);
        const t3 = std.mem.readInt(u32, key[12..16], .little);
        const r0 = t0 & 0x3ffffff;
        const r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        const r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        const r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        const r4 = (t3 >> 8) & 0x00fffff;
        var p = Poly1305{
            .r = .{ r0, r1, r2, r3, r4 },
            .s = .{ r1 *% 5, r2 *% 5, r3 *% 5, r4 *% 5 },
            .h = .{ 0, 0, 0, 0, 0 },
            .pad = undefined,
            .buffer = undefined,
            .buffer_len = 0,
        };
        @memcpy(p.pad[0..16], key[16..32]);
        return p;
    }

    /// block absorbs one block of 1..16 bytes. A full 16-byte block adds 2^128; a
    /// shorter (final) block puts the 1 bit just past its last byte.
    fn block(p: *Poly1305, chunk: []const u8) void {
        const r0 = p.r[0];
        const r1 = p.r[1];
        const r2 = p.r[2];
        const r3 = p.r[3];
        const r4 = p.r[4];
        const s1 = p.s[0];
        const s2 = p.s[1];
        const s3 = p.s[2];
        const s4 = p.s[3];
        var h0 = p.h[0];
        var h1 = p.h[1];
        var h2 = p.h[2];
        var h3 = p.h[3];
        var h4 = p.h[4];

        var blk = [_]u8{0} ** 17;
        @memcpy(blk[0..chunk.len], chunk);
        blk[chunk.len] = 1;
        const t0 = std.mem.readInt(u32, blk[0..4], .little);
        const t1 = std.mem.readInt(u32, blk[4..8], .little);
        const t2 = std.mem.readInt(u32, blk[8..12], .little);
        const t3 = std.mem.readInt(u32, blk[12..16], .little);
        const hibit: u32 = blk[16];

        h0 +%= t0 & mask26;
        h1 +%= ((t0 >> 26) | (t1 << 6)) & mask26;
        h2 +%= ((t1 >> 20) | (t2 << 12)) & mask26;
        h3 +%= ((t2 >> 14) | (t3 << 18)) & mask26;
        h4 +%= (t3 >> 8) | (hibit << 24);

        const m = struct {
            fn mul(a: u32, b: u32) u64 {
                return @as(u64, a) * @as(u64, b);
            }
        }.mul;

        const d0 = m(h0, r0) + m(h1, s4) + m(h2, s3) + m(h3, s2) + m(h4, s1);
        var d1 = m(h0, r1) + m(h1, r0) + m(h2, s4) + m(h3, s3) + m(h4, s2);
        var d2 = m(h0, r2) + m(h1, r1) + m(h2, r0) + m(h3, s4) + m(h4, s3);
        var d3 = m(h0, r3) + m(h1, r2) + m(h2, r1) + m(h3, r0) + m(h4, s4);
        var d4 = m(h0, r4) + m(h1, r3) + m(h2, r2) + m(h3, r1) + m(h4, r0);

        var c: u32 = @intCast(d0 >> 26);
        h0 = @as(u32, @truncate(d0)) & mask26;
        d1 += c;
        c = @intCast(d1 >> 26);
        h1 = @as(u32, @truncate(d1)) & mask26;
        d2 += c;
        c = @intCast(d2 >> 26);
        h2 = @as(u32, @truncate(d2)) & mask26;
        d3 += c;
        c = @intCast(d3 >> 26);
        h3 = @as(u32, @truncate(d3)) & mask26;
        d4 += c;
        c = @intCast(d4 >> 26);
        h4 = @as(u32, @truncate(d4)) & mask26;
        h0 +%= c *% 5;
        c = h0 >> 26;
        h0 &= mask26;
        h1 +%= c;

        p.h = .{ h0, h1, h2, h3, h4 };
    }

    /// update feeds message bytes. Full 16-byte blocks are absorbed immediately; a
    /// remainder is buffered until the next call or finalize.
    pub fn update(p: *Poly1305, data: []const u8) void {
        var rest = data;
        if (p.buffer_len > 0) {
            const take = @min(16 - p.buffer_len, rest.len);
            @memcpy(p.buffer[p.buffer_len .. p.buffer_len + take], rest[0..take]);
            p.buffer_len += take;
            rest = rest[take..];
            if (p.buffer_len < 16) return;
            const full = p.buffer;
            p.block(full[0..]);
            p.buffer_len = 0;
        }
        while (rest.len >= 16) {
            p.block(rest[0..16]);
            rest = rest[16..];
        }
        if (rest.len > 0) {
            @memcpy(p.buffer[0..rest.len], rest);
            p.buffer_len = rest.len;
        }
    }

    /// finalize absorbs any buffered final block and returns the 16-byte tag.
    pub fn finalize(p: *Poly1305) [16]u8 {
        if (p.buffer_len > 0) {
            const buf = p.buffer;
            p.block(buf[0..p.buffer_len]);
        }
        var h0 = p.h[0];
        var h1 = p.h[1];
        var h2 = p.h[2];
        var h3 = p.h[3];
        var h4 = p.h[4];

        var c: u32 = h1 >> 26;
        h1 &= mask26;
        h2 +%= c;
        c = h2 >> 26;
        h2 &= mask26;
        h3 +%= c;
        c = h3 >> 26;
        h3 &= mask26;
        h4 +%= c;
        c = h4 >> 26;
        h4 &= mask26;
        h0 +%= c *% 5;
        c = h0 >> 26;
        h0 &= mask26;
        h1 +%= c;

        // g = h - p (subtract 2^130-5); keep g if h >= p.
        var g0 = h0 +% 5;
        c = g0 >> 26;
        g0 &= mask26;
        var g1 = h1 +% c;
        c = g1 >> 26;
        g1 &= mask26;
        var g2 = h2 +% c;
        c = g2 >> 26;
        g2 &= mask26;
        var g3 = h3 +% c;
        c = g3 >> 26;
        g3 &= mask26;
        var g4 = h4 +% c -% (1 << 26); // u32 subtraction wraps

        const mask = (g4 >> 31) -% 1; // all-ones if h >= p (use g), else 0 (keep h)
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        const nmask = ~mask;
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
        var f: u64 = @as(u64, h0) + @as(u64, std.mem.readInt(u32, p.pad[0..4], .little));
        h0 = @truncate(f);
        f = @as(u64, h1) + @as(u64, std.mem.readInt(u32, p.pad[4..8], .little)) + (f >> 32);
        h1 = @truncate(f);
        f = @as(u64, h2) + @as(u64, std.mem.readInt(u32, p.pad[8..12], .little)) + (f >> 32);
        h2 = @truncate(f);
        f = @as(u64, h3) + @as(u64, std.mem.readInt(u32, p.pad[12..16], .little)) + (f >> 32);
        h3 = @truncate(f);

        var tag: [16]u8 = undefined;
        std.mem.writeInt(u32, tag[0..4], h0, .little);
        std.mem.writeInt(u32, tag[4..8], h1, .little);
        std.mem.writeInt(u32, tag[8..12], h2, .little);
        std.mem.writeInt(u32, tag[12..16], h3, .little);
        return tag;
    }
};

/// mac computes the 16-byte Poly1305 tag of msg under the 32-byte one-time key.
pub fn mac(key: *const [32]u8, msg: []const u8) [16]u8 {
    var p = Poly1305.init(key);
    p.update(msg);
    return p.finalize();
}
