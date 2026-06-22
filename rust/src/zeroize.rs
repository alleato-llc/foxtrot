//! A tiny, dependency-free, compiler-resistant zeroing helper for wiping
//! transient secret bytes (derived keys) once they are no longer needed.
//!
//! A plain `buf.fill(0)` is a "dead store" the optimizer may elide. To stop
//! that, [`wipe`] writes each byte through [`core::ptr::write_volatile`] (a
//! volatile write may not be removed or reordered away) and then issues a
//! [`compiler_fence`](core::sync::atomic::compiler_fence) so the writes are not
//! sunk past later code. This is best-effort defense in depth: it does not stop
//! the value from having been copied into registers or spilled to the stack
//! earlier, and there is no `mlock` here (that would need a dependency), so the
//! bytes may still have reached swap.
//!
//! This module owns the crate's only `unsafe`: the crate is otherwise
//! `#![forbid(unsafe_code)]`, and `write_volatile` is the one sound, stable,
//! dependency-free way to express an un-elidable store, so the `unsafe` is
//! scoped here behind a localized `#[allow(unsafe_code)]`.

use core::sync::atomic::{compiler_fence, Ordering};

/// Overwrite `buf` with zero bytes in a way the optimizer must not remove.
///
/// Each byte is written volatilely, then a `SeqCst` compiler fence prevents the
/// writes from being reordered or dropped relative to later code.
#[allow(unsafe_code)]
pub(crate) fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` comes from a `&mut [u8]`, so it is a valid, aligned,
        // non-null pointer to a single initialized `u8` we exclusively own for
        // the duration of this write. `u8` has no invalid bit patterns and no
        // drop glue. We only need the write itself to be un-elidable, which is
        // exactly what `write_volatile` guarantees.
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    // Keep the volatile stores from being reordered past subsequent code (e.g.
    // a deallocation or function return).
    compiler_fence(Ordering::SeqCst);
}
