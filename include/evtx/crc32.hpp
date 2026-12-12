// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <cstddef>
#include <span>

namespace evtx {

// CRC-32 as used throughout the EVTX format: reflected, polynomial 0xEDB88320,
// initial value 0xFFFFFFFF, final XOR 0xFFFFFFFF. This is the RFC 1952 / zlib
// CRC-32. The format documentation describes it as "initial value 0" because
// libevtx's helper applies the inversion internally.
//
// Split into begin/update/final so a checksum can span non-contiguous ranges,
// which the chunk header checksum requires.

inline constexpr std::uint32_t crc32_begin() noexcept { return 0xFFFFFFFFu; }
inline constexpr std::uint32_t crc32_final(std::uint32_t state) noexcept { return state ^ 0xFFFFFFFFu; }

std::uint32_t crc32_update(std::uint32_t state, std::span<const std::uint8_t> data) noexcept;

inline std::uint32_t crc32(std::span<const std::uint8_t> data) noexcept {
    return crc32_final(crc32_update(crc32_begin(), data));
}

} // namespace evtx
