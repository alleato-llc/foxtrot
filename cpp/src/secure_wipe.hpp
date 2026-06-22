// Internal helper for secret-memory hygiene. Not part of the public API; do not
// include from include/foxtrot/.
#ifndef FOXTROT_SRC_SECURE_WIPE_HPP
#define FOXTROT_SRC_SECURE_WIPE_HPP

#include <cstddef>
#include <cstdint>

namespace foxtrot::detail {

// secure_wipe zeroes len bytes at ptr through a volatile pointer so the compiler
// cannot elide the writes as a dead store. Best-effort: it does not defeat copies
// the compiler or runtime may have made elsewhere (registers, spilled stack, etc.).
void secure_wipe(void* ptr, std::size_t len) noexcept;

}  // namespace foxtrot::detail

#endif  // FOXTROT_SRC_SECURE_WIPE_HPP
