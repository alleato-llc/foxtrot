//! The from-scratch primitives only (ChaCha + Poly1305), with no allocator and no
//! OS dependency. This is the root module for the bare-metal `zig build
//! freestanding` target, mirroring the Rust port's `no_std` cipher crate: the
//! primitives are portable to a freestanding target, the allocating AEAD wrappers
//! are not needed there (the *InPlace forms in chacha20poly1305 are
//! allocation-free).

pub const chacha = @import("chacha.zig");
pub const poly1305 = @import("poly1305.zig");

comptime {
    _ = chacha;
    _ = poly1305;
}
