//! foxtrot: a from-scratch ChaCha-Poly1305 AEAD family (Zig port).
//!
//! Educational and unaudited; for real data prefer an audited library. The AEAD
//! output framing and the four variants are byte-for-byte cross-compatible with
//! the Rust reference and the Go and TypeScript ports.

pub const chacha = @import("chacha.zig");
pub const poly1305 = @import("poly1305.zig");
pub const chacha20poly1305 = @import("chacha20poly1305.zig");
pub const stream = @import("stream.zig");
pub const secretstream = @import("secretstream.zig");

pub const Variant = chacha20poly1305.Variant;
pub const Error = chacha20poly1305.Error;
pub const SealResult = chacha20poly1305.SealResult;

pub const seal = chacha20poly1305.seal;
pub const open = chacha20poly1305.open;
pub const sealInPlace = chacha20poly1305.sealInPlace;
pub const openInPlace = chacha20poly1305.openInPlace;
pub const key_size = chacha20poly1305.key_size;
pub const tag_size = chacha20poly1305.tag_size;
pub const max_message_len = chacha20poly1305.max_message_len;

test {
    @import("std").testing.refAllDecls(@This());
}
