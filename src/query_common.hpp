// SPDX-License-Identifier: MIT
// What the two query languages share: numbers (exact to 64 bits either sign,
// hex included, approximate with a fraction), timestamps, text compared
// without regard to case, the clock, and the text of a node.
#pragma once
#include "evtx/dom.hpp"
#include "evtx/filter.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace evtx::detail {

inline char lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

/// Lower case by code point for the letters of the scripts event text in
/// European languages uses -- ASCII, Latin-1 (À-Þ), Latin Extended-A (Ā-ž),
/// Greek, Cyrillic -- so "CAFÉ" matches "café", as in PowerShell's matching.
/// Everything else is left alone. Every pair mapped has the same UTF-8 length.
inline std::uint32_t fold_code_point(std::uint32_t c) noexcept {
    if (c < 0x80) return (c >= 'A' && c <= 'Z') ? c + 32 : c;
    if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return c + 32;
    if (c >= 0x100 && c <= 0x17F) {
        if (c == 0x130 || c == 0x131 || c == 0x138 || c == 0x149 || c == 0x17F) return c;  // İ ı ĸ ŉ ſ
        if (c == 0x178) return 0xFF;                                                       // Ÿ
        const bool odd_upper = (c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E);
        return odd_upper ? (c % 2 == 1 ? c + 1 : c) : (c % 2 == 0 ? c + 1 : c);
    }
    if (c >= 0x391 && c <= 0x3AB && c != 0x3A2) return c + 32;  // Α-Ϋ
    if (c == 0x386) return 0x3AC;                               // Ά
    if (c >= 0x388 && c <= 0x38A) return c + 37;                // Έ Ή Ί
    if (c == 0x38C) return 0x3CC;                               // Ό
    if (c == 0x38E || c == 0x38F) return c + 63;                // Ύ Ώ
    if (c >= 0x410 && c <= 0x42F) return c + 32;                // А-Я
    if (c >= 0x400 && c <= 0x40F) return c + 80;                // Ѐ-Џ
    return c;
}

inline bool is_ascii(std::string_view s) noexcept {
    for (const char c : s)
        if (static_cast<unsigned char>(c) >= 0x80) return false;
    return true;
}

/// `s` with fold_code_point applied to each character; bytes that are not
/// well-formed UTF-8 are kept as they are. With `ascii` false, A-Z are left
/// alone too -- for a regular expression, where `\D` is not `\d`.
inline std::string fold(std::string_view s, bool ascii = true) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size();) {
        const auto b = static_cast<unsigned char>(s[i]);
        if (b < 0x80) {
            out += ascii ? lower(static_cast<char>(b)) : static_cast<char>(b);
            ++i;
            continue;
        }
        const auto cont = [&](std::size_t k) {
            return i + k < s.size() && (static_cast<unsigned char>(s[i + k]) & 0xC0) == 0x80;
        };
        std::uint32_t cp = 0;
        std::size_t n = 0;
        if ((b & 0xE0) == 0xC0 && cont(1)) {
            cp = ((b & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            n = 2;
        } else if ((b & 0xF0) == 0xE0 && cont(1) && cont(2)) {
            n = 3;  // nothing folded lives here; copied as it is
        } else if ((b & 0xF8) == 0xF0 && cont(1) && cont(2) && cont(3)) {
            n = 4;
        } else {
            out += static_cast<char>(b);
            ++i;
            continue;
        }
        const std::uint32_t folded = n == 2 ? fold_code_point(cp) : cp;
        if (n != 2 || folded == cp) {
            out.append(s.substr(i, n));
        } else {
            out += static_cast<char>(0xC0 | (folded >> 6));
            out += static_cast<char>(0x80 | (folded & 0x3F));
        }
        i += n;
    }
    return out;
}

inline bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (lower(a[i]) != lower(b[i])) return false;
    return true;
}

inline bool iequals(std::string_view a, std::string_view b) {
    if (is_ascii(a) && is_ascii(b)) return ascii_iequals(a, b);
    return fold(a) == fold(b);
}

inline bool istarts(std::string_view s, std::string_view prefix) {
    if (is_ascii(s) && is_ascii(prefix))
        return s.size() >= prefix.size() && ascii_iequals(s.substr(0, prefix.size()), prefix);
    const std::string fs = fold(s), fp = fold(prefix);
    return fs.size() >= fp.size() && fs.compare(0, fp.size(), fp) == 0;
}

inline bool iends(std::string_view s, std::string_view suffix) {
    if (is_ascii(s) && is_ascii(suffix))
        return s.size() >= suffix.size() && ascii_iequals(s.substr(s.size() - suffix.size()), suffix);
    const std::string fs = fold(s), fx = fold(suffix);
    return fs.size() >= fx.size() && fs.compare(fs.size() - fx.size(), fx.size(), fx) == 0;
}

inline bool icontains(std::string_view hay, std::string_view needle) {
    if (needle.empty()) return true;
    if (is_ascii(hay) && is_ascii(needle)) {
        if (needle.size() > hay.size()) return false;
        for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i)
            if (lower(hay[i]) == lower(needle[0]) && ascii_iequals(hay.substr(i, needle.size()), needle)) return true;
        return false;
    }
    return fold(hay).find(fold(needle)) != std::string::npos;
}

inline int icompare(std::string_view a, std::string_view b) {
    if (is_ascii(a) && is_ascii(b)) {
        const std::size_t n = std::min(a.size(), b.size());
        for (std::size_t i = 0; i < n; ++i) {
            const char x = lower(a[i]), y = lower(b[i]);
            if (x != y) return static_cast<unsigned char>(x) < static_cast<unsigned char>(y) ? -1 : 1;
        }
        return a.size() == b.size() ? 0 : (a.size() < b.size() ? -1 : 1);
    }
    const std::string fa = fold(a), fb = fold(b);
    const int c = fa.compare(fb);
    return c < 0 ? -1 : (c > 0 ? 1 : 0);
}

/// A number as queries compare them: exact for integers of up to 64 bits of
/// either sign -- keyword masks need all 64 -- approximate otherwise.
struct number {
    bool exact = true;
    bool negative = false;
    std::uint64_t magnitude = 0;
    double approx = 0;

    static number of(std::uint64_t v) { return {true, false, v, static_cast<double>(v)}; }
    static number of_signed(std::int64_t v) {
        const bool neg = v < 0;
        const std::uint64_t mag = neg ? (~static_cast<std::uint64_t>(v) + 1) : static_cast<std::uint64_t>(v);
        return {true, neg && mag != 0, mag, static_cast<double>(v)};
    }
    static number of_double(double v) { return {false, v < 0, 0, v}; }
};

/// "7001", "-5", "07001", "7001.0", "0x80000000000000", "1e3". Nothing for
/// anything else, empty text included.
inline std::optional<number> parse_number(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    if (s.empty()) return std::nullopt;
    bool negative = false;
    if (s.front() == '-' || s.front() == '+') {
        negative = s.front() == '-';
        s.remove_prefix(1);
        if (s.empty()) return std::nullopt;
    }
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        std::uint64_t v = 0;
        for (const char c : s.substr(2)) {
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return std::nullopt;
            if (v > (std::numeric_limits<std::uint64_t>::max() >> 4)) return std::nullopt;
            v = (v << 4) | static_cast<std::uint64_t>(d);
        }
        return number{true, negative && v != 0, v, negative ? -static_cast<double>(v) : static_cast<double>(v)};
    }
    // Decimal: digits, then optionally a fraction and an exponent.
    std::size_t i = 0;
    std::uint64_t v = 0;
    bool overflow = false, digits = false;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        digits = true;
        const auto d = static_cast<std::uint64_t>(s[i] - '0');
        if (v > (std::numeric_limits<std::uint64_t>::max() - d) / 10) overflow = true;
        else v = v * 10 + d;
        ++i;
    }
    if (i == s.size() && digits && !overflow)
        return number{true, negative && v != 0, v, negative ? -static_cast<double>(v) : static_cast<double>(v)};
    // Anything else must read as a whole double.
    std::string text(s);
    for (const char c : text)
        if (!((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-')) return std::nullopt;
    char* end = nullptr;
    const double d = std::strtod(text.c_str(), &end);
    if (end != text.c_str() + text.size() || !std::isfinite(d)) return std::nullopt;
    const double signed_d = negative ? -d : d;
    // A whole number written with a fraction (7001.0) is still exact.
    if (d == std::floor(d) && d >= 0 && d < 18446744073709551616.0) {
        const auto whole = static_cast<std::uint64_t>(d);
        return number{true, negative && whole != 0, whole, signed_d};
    }
    return number::of_double(signed_d);
}

/// -1, 0 or 1.
inline int compare(const number& a, const number& b) noexcept {
    if (a.exact && b.exact) {
        if (a.negative != b.negative) return a.negative ? -1 : 1;
        if (a.magnitude == b.magnitude) return 0;
        const bool less = a.magnitude < b.magnitude;
        return (less != a.negative) ? -1 : 1;
    }
    return a.approx < b.approx ? -1 : (a.approx > b.approx ? 1 : 0);
}

inline std::optional<std::uint64_t> as_unsigned(const number& n) noexcept {
    if (!n.exact || n.negative) return std::nullopt;
    return n.magnitude;
}

/// A timestamp as Windows takes one in a query, measured: "2026-12-01T00:00:00"
/// followed by "Z", by a fraction of any length and "Z", or by nothing -- and
/// read as UTC either way. A fraction without "Z", a lower-case t or z, a
/// space for T, no seconds, an offset, or a date alone is not a time to
/// Windows. As FILETIME.
inline std::optional<std::uint64_t> parse_strict_time(std::string_view s) {
    if (s.size() < 19 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':')
        return std::nullopt;
    for (const std::size_t i : {0u, 1u, 2u, 3u, 5u, 6u, 8u, 9u, 11u, 12u, 14u, 15u, 17u, 18u})
        if (s[i] < '0' || s[i] > '9') return std::nullopt;
    const std::string_view rest = s.substr(19);
    if (!rest.empty() && rest != "Z") {
        if (rest.size() < 3 || rest.front() != '.' || rest.back() != 'Z') return std::nullopt;
        for (const char c : rest.substr(1, rest.size() - 2))
            if (c < '0' || c > '9') return std::nullopt;
    }
    return parse_time(s);
}

/// The current time as FILETIME.
inline std::uint64_t now_filetime() {
    using namespace std::chrono;
    const auto since_unix = duration_cast<duration<std::int64_t, std::ratio<1, 10'000'000>>>(
        system_clock::now().time_since_epoch()).count();
    return static_cast<std::uint64_t>(since_unix + 116'444'736'000'000'000LL);
}

/// A node's text as XPath reads it: its own text and all its descendants'.
inline void append_text(const dom_node& node, std::string& out) {
    if (node.has_text && !node.text.is_null()) out += node.text.to_string();
    for (const dom_node& c : node.children) append_text(c, out);
}

inline std::string text_of(const dom_node& node) {
    if (node.children.empty()) return node.has_text && !node.text.is_null() ? node.text.to_string() : std::string{};
    std::string out;
    append_text(node, out);
    return out;
}

} // namespace evtx::detail
