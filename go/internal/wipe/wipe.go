// Package wipe provides a best-effort, optimizer-resistant zeroing of secret
// byte buffers. Go's GC is non-moving, so an in-place wipe of a slice is
// effective for the buffer it is given; the runtime.KeepAlive keeps the compiler
// from treating the final stores as dead and eliding them.
//
// This is defense in depth, not a guarantee: secrets may already have been
// copied elsewhere (other slices, registers, stack spills) that this cannot
// reach.
package wipe

import "runtime"

// Bytes zeroes b in place.
func Bytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
