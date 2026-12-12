// SPDX-License-Identifier: MIT
#include "evtx/unicode.hpp"
#include <bit>
#include <cstring>

namespace evtx {
namespace {
constexpr std::uint32_t kReplacement = 0xFFFD;

/// True when every UTF-16LE unit is below 0x80: low byte without its top bit,
/// high byte zero. Checks four units per step.
bool all_ascii(const std::uint8_t* p, std::size_t units) noexcept {
    // Per unit: the low byte's top bit and the whole high byte must be clear.
    constexpr std::uint64_t kNonAscii =
        std::endian::native == std::endian::little ? 0xFF80FF80FF80FF80ull : 0x80FF80FF80FF80FFull;
    std::size_t i = 0;
    for (; i + 4 <= units; i += 4) {
        std::uint64_t block;
        std::memcpy(&block, p + i * 2, sizeof block);
        if (block & kNonAscii) return false;
    }
    for (; i < units; ++i)
        if (p[i * 2] >= 0x80 || p[i * 2 + 1] != 0) return false;
    return true;
}
} // namespace

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) cp = kReplacement;

    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::string utf16le_to_utf8(std::span<const std::uint8_t> bytes) {
    std::string out;
    utf16le_to_utf8_into(out, bytes);
    return out;
}

void utf16le_to_utf8_into(std::string& out, std::span<const std::uint8_t> bytes) {
    const std::size_t units = bytes.size() / 2;

    // Fast path for text that is entirely ASCII -- most of what event logs
    // hold. Each unit is then one byte, the low byte, which is exactly what
    // the general loop below would append for it.
    if (bytes.size() % 2 == 0 && all_ascii(bytes.data(), units)) {
        out.resize(units);
        for (std::size_t i = 0; i < units; ++i) out[i] = static_cast<char>(bytes[i * 2]);
        return;
    }

    out.clear();
    out.reserve(bytes.size());
    for (std::size_t i = 0; i < units; ++i) {
        std::uint16_t unit = static_cast<std::uint16_t>(bytes[i * 2] | (bytes[i * 2 + 1] << 8));

        if (unit >= 0xD800 && unit <= 0xDBFF) {
            // High surrogate: needs a low surrogate to follow.
            if (i + 1 < units) {
                const std::uint16_t low =
                    static_cast<std::uint16_t>(bytes[(i + 1) * 2] | (bytes[(i + 1) * 2 + 1] << 8));
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    const std::uint32_t cp =
                        0x10000u + ((static_cast<std::uint32_t>(unit) - 0xD800u) << 10) +
                        (static_cast<std::uint32_t>(low) - 0xDC00u);
                    append_utf8(out, cp);
                    ++i;
                    continue;
                }
            }
            append_utf8(out, kReplacement);
            continue;
        }
        if (unit >= 0xDC00 && unit <= 0xDFFF) {  // lone low surrogate
            append_utf8(out, kReplacement);
            continue;
        }
        append_utf8(out, unit);
    }

    if (bytes.size() % 2 != 0) append_utf8(out, kReplacement);  // odd trailing byte
}

std::string utf16le_to_utf8_z(std::span<const std::uint8_t> bytes) {
    std::string out;
    utf16le_to_utf8_z_into(out, bytes);
    return out;
}

void utf16le_to_utf8_z_into(std::string& out, std::span<const std::uint8_t> bytes) {
    const std::size_t units = bytes.size() / 2;
    for (std::size_t i = 0; i < units; ++i) {
        if (bytes[i * 2] == 0 && bytes[i * 2 + 1] == 0) {
            utf16le_to_utf8_into(out, bytes.subspan(0, i * 2));
            return;
        }
    }
    utf16le_to_utf8_into(out, bytes);
}

std::string utf16le_to_utf8(std::span<const std::uint8_t> bytes, std::size_t char_count) {
    const std::size_t want = char_count * 2;
    return utf16le_to_utf8(bytes.subspan(0, want < bytes.size() ? want : bytes.size()));
}

std::span<const std::uint8_t> drop_utf16_terminator(std::span<const std::uint8_t> bytes) {
    if (bytes.size() >= 2 && bytes[bytes.size() - 2] == 0 && bytes[bytes.size() - 1] == 0)
        return bytes.subspan(0, bytes.size() - 2);
    return bytes;
}

} // namespace evtx
