#include "secure_wipe.hpp"

namespace foxtrot::detail {

void secure_wipe(void* ptr, std::size_t len) noexcept {
    // Write zeros through a volatile pointer: each store is observable, so the
    // optimizer must not drop them even though the buffer is never read again.
    volatile std::uint8_t* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

}  // namespace foxtrot::detail
