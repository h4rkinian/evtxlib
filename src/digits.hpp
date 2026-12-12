// SPDX-License-Identifier: MIT
// Digit writers for hot formatting paths, in place of snprintf: the same text
// as the printf conversions noted on each, without parsing a format string.
#pragma once
#include <cstdint>

namespace evtx::detail {

/// `v` as exactly `digits` lower-case hex digits, keeping the low ones:
/// printf's "%0<digits>x" for a value that fits.
inline char* put_hex_fixed(char* d, std::uint64_t v, int digits) noexcept {
    static constexpr char kDigits[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; --i) {
        d[i] = kDigits[v & 0xFu];
        v >>= 4;
    }
    return d + digits;
}

/// `v` in decimal, zero-padded to at least `width` digits and never cut
/// short: printf's "%0<width>u".
inline char* put_dec_padded(char* d, std::uint64_t v, int width) noexcept {
    char reversed[20];
    int n = 0;
    do {
        reversed[n++] = static_cast<char>('0' + v % 10);
        v /= 10;
    } while (v != 0);
    for (int i = n; i < width; ++i) *d++ = '0';
    while (n > 0) *d++ = reversed[--n];
    return d;
}

} // namespace evtx::detail
