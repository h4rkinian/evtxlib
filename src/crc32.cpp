// SPDX-License-Identifier: MIT
#include "evtx/crc32.hpp"
#include <array>

namespace evtx {
namespace {

/// Slicing-by-8 tables. kTables[0] is the classic byte-at-a-time table;
/// kTables[k][i] is the CRC contribution of byte i followed by k zero bytes.
/// With them, eight input bytes are folded in by eight independent lookups
/// instead of a chain of eight dependent ones -- same polynomial, same result,
/// several times faster, and plain C++, so it runs on any CPU.
///
/// This matters more than it looks: opening a file checks every chunk's CRC,
/// over the whole file, on one thread, before any parallel work can start.
constexpr std::array<std::array<std::uint32_t, 256>, 8> make_tables() {
    std::array<std::array<std::uint32_t, 256>, 8> t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
        std::uint32_t c = i;
        for (int k = 0; k < 8; ++k)
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        t[0][i] = c;
    }
    for (std::size_t k = 1; k < 8; ++k)
        for (std::uint32_t i = 0; i < 256; ++i)
            t[k][i] = (t[k - 1][i] >> 8) ^ t[0][t[k - 1][i] & 0xFFu];
    return t;
}

constexpr auto kTables = make_tables();

/// Little-endian load that does not depend on the host's byte order or on
/// alignment; compilers turn it into a single load on x86 and ARM.
inline std::uint32_t load_le32(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

} // namespace

std::uint32_t crc32_update(std::uint32_t state, std::span<const std::uint8_t> data) noexcept {
    const std::uint8_t* p = data.data();
    std::size_t n = data.size();
    while (n >= 8) {
        const std::uint32_t lo = load_le32(p) ^ state;
        const std::uint32_t hi = load_le32(p + 4);
        state = kTables[7][lo & 0xFFu] ^ kTables[6][(lo >> 8) & 0xFFu] ^
                kTables[5][(lo >> 16) & 0xFFu] ^ kTables[4][lo >> 24] ^
                kTables[3][hi & 0xFFu] ^ kTables[2][(hi >> 8) & 0xFFu] ^
                kTables[1][(hi >> 16) & 0xFFu] ^ kTables[0][hi >> 24];
        p += 8;
        n -= 8;
    }
    for (; n != 0; --n, ++p)
        state = kTables[0][(state ^ *p) & 0xFFu] ^ (state >> 8);
    return state;
}

} // namespace evtx
