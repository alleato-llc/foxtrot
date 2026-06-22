//! FXS1 chunked streaming AEAD (Zig port).
//!
//! FXS1 is the STREAM construction (as used by age and libsodium's secretstream),
//! built on foxtrot's existing one-shot ChaCha-Poly1305 primitive. It lets
//! arbitrarily large inputs be encrypted and decrypted in constant memory, on
//! pipes, with each chunk authenticated before its plaintext is released.
//!
//! A file is `header || segment_0 || segment_1 || ... || segment_last`. The
//! 9-byte header is `"FXS1" || variant (1 byte) || chunkSize (u32 BE)`. From the
//! key and nonce a per-file subkey is derived with `chacha.hchacha20`, so per-chunk
//! nonces are a pure counter with no reuse risk. Each segment is one ordinary
//! `chacha20poly1305.seal` message over that subkey:
//!
//! - The per-chunk round count is the variant's, except XChaCha20 maps to 20-round
//!   ChaCha20 (its "X" is already spent on the subkey step).
//! - The 12-byte per-chunk nonce is `counter (11 bytes BE) || lastFlag (1 byte)`,
//!   where `lastFlag` is `0x01` on the final segment and `0x00` otherwise.
//! - Segment 0 authenticates `header || userAad` as its AAD; later segments use
//!   empty AAD.
//! - On disk a segment is `chunkCiphertext || 16-byte tag`.
//!
//! The one-shot seal/open remain the per-chunk primitive (and stay pinned to the
//! published RFC vectors); this layer only frames them. Truncation, reordering,
//! duplication, and splicing all change a nonce or drop the `lastFlag`, so they
//! fail a tag and are detected.
//!
//! Educational and unaudited.

const std = @import("std");
const chacha = @import("chacha.zig");
const aead = @import("chacha20poly1305.zig");

const Variant = aead.Variant;
const tag_size = aead.tag_size;

/// The FXS1 header magic: ASCII "FXS1".
pub const magic = [4]u8{ 0x46, 0x58, 0x53, 0x31 };

/// The plaintext bytes per full chunk. The reference and all ports use 64 KiB.
pub const chunk_size: u32 = 65536;

/// The FXS1 header length in bytes (`magic || variant || chunkSize`).
pub const header_len: usize = 9;

/// Streaming errors. Mirrors the AEAD's typed errors plus a malformed-stream
/// variant for bad header / unknown variant / truncated segment / a `--variant`
/// override that disagrees with the header.
pub const Error = error{
    /// Authentication failed (wrong key, AAD, or tampering).
    AuthFailed,
    /// The nonce length does not match the variant.
    BadNonceLength,
    /// The stream is not a valid FXS1 stream (bad magic, unknown variant byte,
    /// zero/short header, or a segment too short to hold a tag).
    MalformedStream,
};

/// The encode of `Variant` into the header's variant byte.
fn variantByte(v: Variant) u8 {
    return @intFromEnum(v);
}

/// The decode of the header's variant byte. Null for an unknown value.
fn variantFromByte(b: u8) ?Variant {
    return switch (b) {
        0 => .chacha8,
        1 => .chacha12,
        2 => .chacha20,
        3 => .xchacha20,
        else => null,
    };
}

/// Encode the FXS1 header for `v` and `chunk_size`.
pub fn encodeHeader(v: Variant) [header_len]u8 {
    var h: [header_len]u8 = undefined;
    @memcpy(h[0..4], &magic);
    h[4] = variantByte(v);
    std.mem.writeInt(u32, h[5..9], chunk_size, .big);
    return h;
}

/// A parsed FXS1 header.
pub const Header = struct {
    /// The AEAD variant the file was sealed with.
    variant: Variant,
    /// The plaintext bytes per full chunk, read from the file (do not hardcode).
    chunk_size: u32,
};

/// Decode and validate a 9-byte FXS1 header: check the magic, read the variant and
/// chunk size. Returns `MalformedStream` on a bad magic, unknown variant, short
/// input, or a zero chunk size.
pub fn decodeHeader(bytes: []const u8) Error!Header {
    if (bytes.len < header_len or !std.mem.eql(u8, bytes[0..4], &magic)) {
        return Error.MalformedStream;
    }
    const v = variantFromByte(bytes[4]) orelse return Error.MalformedStream;
    const cs = std.mem.readInt(u32, bytes[5..9], .big);
    if (cs == 0) return Error.MalformedStream;
    return .{ .variant = v, .chunk_size = cs };
}

/// Derive the per-file subkey: `subkey = hchacha20(key, H)`, where `H` is
/// `nonce[0..16]` for XChaCha20 and `nonce[0..12] || 0x00000000` otherwise. Errors
/// if the nonce length is wrong for the variant.
fn deriveSubkey(v: Variant, key: *const [32]u8, nonce: []const u8) Error![32]u8 {
    if (nonce.len != v.nonceLen()) return Error.BadNonceLength;
    var h: [16]u8 = [_]u8{0} ** 16;
    if (v == .xchacha20) {
        @memcpy(h[0..16], nonce[0..16]);
    } else {
        @memcpy(h[0..12], nonce[0..12]);
    }
    return chacha.hchacha20(key, &h);
}

/// The per-chunk primitive variant: XChaCha20 maps to ChaCha20 (its extended nonce
/// is already folded into the subkey), every other variant is unchanged.
fn chunkVariant(v: Variant) Variant {
    return if (v == .xchacha20) .chacha20 else v;
}

/// The 12-byte per-chunk nonce: `counter (11 bytes BE) || lastFlag (1 byte)`. The
/// counter is right-aligned in the 11 bytes (the high three stay zero, a u64 cannot
/// reach them).
fn chunkNonce(counter: u64, is_last: bool) [12]u8 {
    var n: [12]u8 = [_]u8{0} ** 12;
    std.mem.writeInt(u64, n[3..11], counter, .big);
    n[11] = if (is_last) 0x01 else 0x00;
    return n;
}

/// FXS1 streaming encryptor. Buffers plaintext, emits each full non-last chunk from
/// `update`, and seals the final chunk in `finalize`. Holds the per-file subkey;
/// zero it with `deinit` when done. All allocations use the allocator passed to
/// `init`.
pub const StreamEncryptor = struct {
    allocator: std.mem.Allocator,
    variant: Variant,
    subkey: [32]u8,
    counter: u64,
    buf: std.ArrayList(u8),
    header: [header_len]u8,
    user_aad: []u8,
    finished: bool,

    /// Create an encryptor; the returned header bytes are written first. Derives the
    /// subkey from `key` + `nonce`; errors if the nonce length is wrong for `v`.
    pub fn init(
        allocator: std.mem.Allocator,
        v: Variant,
        key: *const [32]u8,
        nonce: []const u8,
        user_aad: []const u8,
    ) !struct { encryptor: StreamEncryptor, header: [header_len]u8 } {
        const subkey = try deriveSubkey(v, key, nonce);
        const header = encodeHeader(v);
        const aad_copy = try allocator.dupe(u8, user_aad);
        return .{
            .encryptor = .{
                .allocator = allocator,
                .variant = v,
                .subkey = subkey,
                .counter = 0,
                .buf = .empty,
                .header = header,
                .user_aad = aad_copy,
                .finished = false,
            },
            .header = header,
        };
    }

    /// Release buffers and wipe the subkey. After this the encryptor is unusable.
    pub fn deinit(self: *StreamEncryptor) void {
        std.crypto.secureZero(u8, &self.subkey);
        self.buf.deinit(self.allocator);
        self.allocator.free(self.user_aad);
    }

    /// Seal one chunk of `plaintext` at the current counter and append `ct || tag`
    /// to `out`, advancing the counter. The caller owns the AAD selection through
    /// the counter.
    fn sealChunk(self: *StreamEncryptor, plaintext: []const u8, is_last: bool, out: *std.ArrayList(u8)) !void {
        const nonce = chunkNonce(self.counter, is_last);
        const v = chunkVariant(self.variant);

        // AAD for chunk 0 is header || userAad; empty afterwards.
        var aad_buf: ?[]u8 = null;
        defer if (aad_buf) |x| self.allocator.free(x);
        var aad: []const u8 = &.{};
        if (self.counter == 0) {
            const a = try self.allocator.alloc(u8, header_len + self.user_aad.len);
            @memcpy(a[0..header_len], &self.header);
            @memcpy(a[header_len..], self.user_aad);
            aad_buf = a;
            aad = a;
        }

        const res = try aead.seal(self.allocator, v, &self.subkey, &nonce, aad, plaintext);
        defer self.allocator.free(res.ciphertext);
        try out.appendSlice(self.allocator, res.ciphertext);
        try out.appendSlice(self.allocator, &res.tag);
        self.counter += 1;
    }

    /// Buffer `data` and emit any full non-last chunks. While MORE than one full
    /// chunk is buffered, a `chunk_size`-byte chunk is sealed as non-last and its
    /// `ct || tag` appended to the returned slice. The trailing bytes are held back
    /// so the final chunk is always sealed by `finalize`. The caller owns and frees
    /// the returned slice.
    pub fn update(self: *StreamEncryptor, data: []const u8) ![]u8 {
        std.debug.assert(!self.finished);
        try self.buf.appendSlice(self.allocator, data);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        const cs: usize = chunk_size;
        // Strictly greater than `cs`: keep at least one byte (or one full chunk)
        // back so `finalize` always has the last segment to seal.
        while (self.buf.items.len > cs) {
            try self.sealChunk(self.buf.items[0..cs], false, &out);
            // Drop the consumed chunk from the front of the buffer.
            const remaining = self.buf.items.len - cs;
            std.mem.copyForwards(u8, self.buf.items[0..remaining], self.buf.items[cs..]);
            self.buf.shrinkRetainingCapacity(remaining);
        }
        return out.toOwnedSlice(self.allocator);
    }

    /// Seal the buffered remainder (`0..=chunk_size` bytes) as the LAST chunk and
    /// return its `ct || tag`. Always emits exactly one final segment, even for an
    /// empty input. The caller owns and frees the returned slice. The encryptor must
    /// not be `update`d or `finalize`d again after this (call `deinit` to free it).
    pub fn finalize(self: *StreamEncryptor) ![]u8 {
        std.debug.assert(!self.finished);
        self.finished = true;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        try self.sealChunk(self.buf.items, true, &out);
        self.buf.clearRetainingCapacity();
        return out.toOwnedSlice(self.allocator);
    }
};

/// FXS1 streaming decryptor. Built from the file's header; verifies and decrypts one
/// segment at a time. Holds the per-file subkey; zero it with `deinit`.
pub const StreamDecryptor = struct {
    allocator: std.mem.Allocator,
    variant: Variant,
    subkey: [32]u8,
    counter: u64,
    header: [header_len]u8,
    user_aad: []u8,

    /// Parse and validate `header`, derive the subkey from `key` + `nonce`, and start
    /// at counter 0. If `v` is non-null it must equal the header's variant. Errors:
    /// `MalformedStream` (bad header or variant mismatch) or `BadNonceLength`.
    pub fn init(
        allocator: std.mem.Allocator,
        v: ?Variant,
        key: *const [32]u8,
        nonce: []const u8,
        header: []const u8,
        user_aad: []const u8,
    ) !StreamDecryptor {
        const parsed = try decodeHeader(header);
        if (v) |want| {
            if (want != parsed.variant) return Error.MalformedStream;
        }
        const subkey = try deriveSubkey(parsed.variant, key, nonce);
        var hdr: [header_len]u8 = undefined;
        @memcpy(&hdr, header[0..header_len]);
        const aad_copy = try allocator.dupe(u8, user_aad);
        return .{
            .allocator = allocator,
            .variant = parsed.variant,
            .subkey = subkey,
            .counter = 0,
            .header = hdr,
            .user_aad = aad_copy,
        };
    }

    /// Release buffers and wipe the subkey.
    pub fn deinit(self: *StreamDecryptor) void {
        std.crypto.secureZero(u8, &self.subkey);
        self.allocator.free(self.user_aad);
    }

    /// The variant read from the header.
    pub fn variantUsed(self: *const StreamDecryptor) Variant {
        return self.variant;
    }

    /// Verify and decrypt one segment (`ct || tag` on disk). `is_last` marks the
    /// final segment, determined by the caller via I/O look-ahead. On success the
    /// counter advances and the allocated plaintext is returned (caller frees it); on
    /// a bad tag the segment is rejected with `AuthFailed`. A segment shorter than the
    /// 16-byte tag is `MalformedStream`.
    pub fn decryptChunk(self: *StreamDecryptor, segment: []const u8, is_last: bool) ![]u8 {
        if (segment.len < tag_size) return Error.MalformedStream;
        const ct = segment[0 .. segment.len - tag_size];
        const tag = segment[segment.len - tag_size ..];

        var aad_buf: ?[]u8 = null;
        defer if (aad_buf) |x| self.allocator.free(x);
        var aad: []const u8 = &.{};
        if (self.counter == 0) {
            const a = try self.allocator.alloc(u8, header_len + self.user_aad.len);
            @memcpy(a[0..header_len], &self.header);
            @memcpy(a[header_len..], self.user_aad);
            aad_buf = a;
            aad = a;
        }

        const nonce = chunkNonce(self.counter, is_last);
        const v = chunkVariant(self.variant);
        const pt = try aead.open(self.allocator, v, &self.subkey, &nonce, aad, ct, tag);
        self.counter += 1;
        return pt;
    }
};
