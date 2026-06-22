/* Internal secret-memory helpers shared by the library and the CLIs. Not a public
 * header (not under include/foxtrot/): it is an implementation detail.
 *
 * foxtrot_wipe is a compiler-resistant zeroization of a buffer. A plain memset can be
 * elided by the optimizer as a dead store once the buffer is no longer read; writing
 * through a volatile pointer forces the stores to happen. This is freestanding-safe:
 * it pulls in only <stddef.h>/<stdint.h>, so the primitives in chacha20poly1305.c can
 * use it under -ffreestanding. mlock/explicit_bzero are hosted-only and live in the
 * CLI sources, not here. */
#ifndef FOXTROT_SECMEM_H
#define FOXTROT_SECMEM_H

#include <stddef.h>
#include <stdint.h>

static inline void foxtrot_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

#endif /* FOXTROT_SECMEM_H */
