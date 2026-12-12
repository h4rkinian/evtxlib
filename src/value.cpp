// SPDX-License-Identifier: MIT
#include "evtx/value.hpp"
#include "evtx/record.hpp"
#include "evtx/unicode.hpp"

#include "digits.hpp"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace evtx {
namespace {

template <class T>
T load(std::span<const std::uint8_t> b, std::size_t off = 0) {
    T v{};
    if (off + sizeof(T) <= b.size()) std::memcpy(&v, b.data() + off, sizeof(T));
    return v;
}

/// Fixed element width for array decoding; 0 means variable-length.
std::size_t element_width(value_type t) {
    switch (t) {
        case value_type::int8_type:
        case value_type::uint8_type:       return 1;
        case value_type::int16_type:
        case value_type::uint16_type:      return 2;
        case value_type::int32_type:
        case value_type::uint32_type:
        case value_type::real32_type:
        case value_type::bool_type:
        case value_type::hex_int32_type:   return 4;
        case value_type::int64_type:
        case value_type::uint64_type:
        case value_type::real64_type:
        case value_type::filetime_type:
        case value_type::hex_int64_type:   return 8;
        case value_type::guid_type:
        case value_type::systemtime_type:  return 16;
        default:                           return 0;
    }
}

} // namespace

std::string value::format_hex(std::uint64_t v, int bytes) {
    // Unpadded, matching Windows: 0xdf and 0x101, not 0x000000df / 0x00000101.
    // A value of four bytes or fewer keeps only its low 32 bits. to_chars
    // writes lower-case digits, as "%x" does.
    if (bytes <= 4) v = static_cast<std::uint32_t>(v);
    char buf[2 + 16] = {'0', 'x'};
    const char* end = std::to_chars(buf + 2, buf + sizeof(buf), v, 16).ptr;
    return std::string(buf, static_cast<std::size_t>(end - buf));
}

std::string value::format_real(double v) {
    // Windows renders non-finite values with these exact tokens.
    if (std::isnan(v)) return std::signbit(v) ? "-1.#IND" : "1.#IND";
    if (std::isinf(v)) return std::signbit(v) ? "-1.#INF" : "1.#INF";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%g", v);
    return buf;
}

namespace {

/// {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}, lower case, 38 characters, into
/// `out`; empty when there are fewer than 16 bytes.
void guid_into(std::string& out, std::span<const std::uint8_t> b) {
    if (b.size() < 16) {
        out.clear();
        return;
    }
    out.resize(38);
    char* d = out.data();
    *d++ = '{';
    d = detail::put_hex_fixed(d, load<std::uint32_t>(b, 0), 8);
    *d++ = '-';
    d = detail::put_hex_fixed(d, load<std::uint16_t>(b, 4), 4);
    *d++ = '-';
    d = detail::put_hex_fixed(d, load<std::uint16_t>(b, 6), 4);
    *d++ = '-';
    d = detail::put_hex_fixed(d, b[8], 2);
    d = detail::put_hex_fixed(d, b[9], 2);
    *d++ = '-';
    for (std::size_t i = 10; i < 16; ++i) d = detail::put_hex_fixed(d, b[i], 2);
    *d = '}';
}

/// "S-1-5-18" into `out`; empty when the bytes are too short for the SID
/// they declare.
void sid_into(std::string& out, std::span<const std::uint8_t> b) {
    out.clear();
    // revision u8 | sub-authority count u8 | identifier authority 6 bytes
    // big-endian | sub-authorities u32 little-endian
    if (b.size() < 8) return;

    const std::uint8_t revision = b[0];
    const std::uint8_t count    = b[1];
    if (b.size() < 8u + 4u * count) return;

    std::uint64_t authority = 0;
    for (int i = 0; i < 6; ++i) authority = (authority << 8) | b[2 + i];

    // Built in place: decimal parts as to_string wrote them, an authority
    // past 32 bits in lower-case hex as "0x%llx" did.
    out.reserve(16 + 11u * count);
    char num[24];
    const auto append_number = [&](std::uint64_t n, int base) {
        out.append(num, std::to_chars(num, num + sizeof(num), n, base).ptr);
    };
    out += "S-";
    append_number(revision, 10);
    out += '-';
    if (authority > 0xFFFFFFFFull) {
        out += "0x";
        append_number(authority, 16);
    } else {
        append_number(authority, 10);
    }

    for (std::uint8_t i = 0; i < count; ++i) {
        out += '-';
        append_number(load<std::uint32_t>(b, 8u + 4u * i), 10);
    }
}

} // namespace

std::string value::format_guid(std::span<const std::uint8_t> b) {
    std::string out;
    guid_into(out, b);
    return out;
}

std::string value::format_sid(std::span<const std::uint8_t> b) {
    std::string out;
    sid_into(out, b);
    return out;
}

std::string value::format_systemtime(std::span<const std::uint8_t> b) {
    if (b.size() < 16) return {};
    // year, month, day-of-week, day, hour, minute, second, millisecond
    const auto year  = load<std::uint16_t>(b, 0);
    const auto month = load<std::uint16_t>(b, 2);
    const auto day   = load<std::uint16_t>(b, 6);
    const auto hour  = load<std::uint16_t>(b, 8);
    const auto min   = load<std::uint16_t>(b, 10);
    const auto sec   = load<std::uint16_t>(b, 12);
    const auto ms    = load<std::uint16_t>(b, 14);
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  year, month, day, hour, min, sec, ms);
    return buf;
}

std::string value::format_binary(std::span<const std::uint8_t> b) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(b.size() * 2);
    for (std::uint8_t c : b) { out.push_back(kHex[c >> 4]); out.push_back(kHex[c & 0x0F]); }
    return out;
}

value value::decode_base(value_type t, std::span<const std::uint8_t> b) {
    switch (t) {
        case value_type::null_type:
            return value(t, std::monostate{});

        case value_type::string_type:
            return value(t, utf16le_to_utf8_z(b));

        case value_type::ansi_string: {
            // Codepage-dependent. Treated as Latin-1 so every byte round-trips
            // to valid UTF-8; the active codepage is not recorded in the file.
            std::string s;
            s.reserve(b.size());
            for (std::uint8_t c : b) { if (c == 0) break; append_utf8(s, c); }
            return value(t, std::move(s));
        }

        case value_type::int8_type:   return value(t, static_cast<std::int64_t>(load<std::int8_t>(b)));
        case value_type::uint8_type:  return value(t, static_cast<std::uint64_t>(load<std::uint8_t>(b)));
        case value_type::int16_type:  return value(t, static_cast<std::int64_t>(load<std::int16_t>(b)));
        case value_type::uint16_type: return value(t, static_cast<std::uint64_t>(load<std::uint16_t>(b)));
        case value_type::int32_type:  return value(t, static_cast<std::int64_t>(load<std::int32_t>(b)));
        case value_type::uint32_type: return value(t, static_cast<std::uint64_t>(load<std::uint32_t>(b)));
        case value_type::int64_type:  return value(t, static_cast<std::int64_t>(load<std::int64_t>(b)));
        case value_type::uint64_type: return value(t, static_cast<std::uint64_t>(load<std::uint64_t>(b)));

        case value_type::real32_type: return value(t, static_cast<double>(load<float>(b)));
        case value_type::real64_type: return value(t, load<double>(b));

        case value_type::bool_type:
            // 32-bit, but 1-byte booleans do occur in the wild.
            return value(t, b.size() >= 4 ? load<std::uint32_t>(b) != 0 : load<std::uint8_t>(b) != 0);

        case value_type::binary_type:
            return value(t, binary(b.begin(), b.end()));

        case value_type::guid_type:       return value(t, format_guid(b));
        case value_type::systemtime_type: return value(t, format_systemtime(b));
        case value_type::sid_type:        return value(t, format_sid(b));

        case value_type::filetime_type:
            return value(t, filetime_to_iso8601(load<std::uint64_t>(b)));

        case value_type::hex_int32_type: return value(t, format_hex(load<std::uint32_t>(b), 4));
        case value_type::hex_int64_type: return value(t, format_hex(load<std::uint64_t>(b), 8));

        case value_type::size_type:
            // 32- or 64-bit, decided by the data size, rendered as hex.
            return value(t, b.size() >= 8 ? format_hex(load<std::uint64_t>(b), 8)
                                          : format_hex(load<std::uint32_t>(b), 4));

        case value_type::bin_xml_type:
        case value_type::evt_xml:
        case value_type::evt_handle:
        default:
            // Carried through as raw bytes. BinXml is intercepted upstream by
            // the parser, which has the chunk context needed to walk it.
            return value(t, binary(b.begin(), b.end()));
    }
}

value value::decode_array(value_type base, std::span<const std::uint8_t> b) {
    array items;

    if (base == value_type::string_type) {
        // NUL-terminated UTF-16 elements packed back to back.
        std::size_t start = 0;
        const std::size_t units = b.size() / 2;
        for (std::size_t i = 0; i < units; ++i) {
            if (b[i * 2] == 0 && b[i * 2 + 1] == 0) {
                items.push_back(value(base, utf16le_to_utf8(b.subspan(start * 2, (i - start) * 2))));
                start = i + 1;
            }
        }
        if (start < units)
            items.push_back(value(base, utf16le_to_utf8(b.subspan(start * 2, (units - start) * 2))));
        return value(base, std::move(items));
    }

    if (base == value_type::ansi_string) {
        std::size_t start = 0;
        for (std::size_t i = 0; i < b.size(); ++i) {
            if (b[i] == 0) { items.push_back(decode_base(base, b.subspan(start, i - start))); start = i + 1; }
        }
        if (start < b.size()) items.push_back(decode_base(base, b.subspan(start)));
        return value(base, std::move(items));
    }

    if (base == value_type::sid_type) {
        // Variable-length elements: step by each SID's own declared size.
        std::size_t off = 0;
        while (off + 8 <= b.size()) {
            const std::size_t len = 8u + 4u * b[off + 1];
            if (off + len > b.size()) break;
            items.push_back(decode_base(base, b.subspan(off, len)));
            off += len;
        }
        return value(base, std::move(items));
    }

    const std::size_t width = element_width(base);
    if (width == 0) {
        // Not a valid array element type (Binary and BinXml are excluded by
        // the format). Keep the payload rather than dropping it.
        return decode_base(base, b);
    }
    for (std::size_t off = 0; off + width <= b.size(); off += width)
        items.push_back(decode_base(base, b.subspan(off, width)));
    return value(base, std::move(items));
}

value value::decode(std::uint8_t raw_type, std::span<const std::uint8_t> b) {
    const value_type base = base_type(raw_type);
    if (evtx::is_array(raw_type) && !b.empty()) return decode_array(base, b);
    return decode_base(base, b);
}

value value::deferred(std::uint8_t raw_type, std::span<const std::uint8_t> bytes) {
    value v;
    v.type_ = base_type(raw_type);  // the type decode() gives it
    v.pending_ = true;
    v.raw_type_ = raw_type;
    v.raw_ = bytes;
    return v;
}

bool value::can_defer(std::uint8_t raw_type) noexcept {
    if (evtx::is_array(raw_type)) return false;
    switch (base_type(raw_type)) {
        case value_type::string_type:
        case value_type::guid_type:
        case value_type::sid_type:
        case value_type::filetime_type:
            return true;
        default:
            return false;
    }
}

void value::decode_pending() const {
    value decoded = decode(raw_type_, raw_);
    data_ = std::move(decoded.data_);
    pending_ = false;
}

std::string_view value::deferred_text(std::string& scratch) const {
    // The same conversions decode_base() applies to these types, writing
    // into `scratch` instead of a string of their own.
    if (pending_) {
        switch (type_) {
            case value_type::string_type:   utf16le_to_utf8_z_into(scratch, raw_); return scratch;
            case value_type::guid_type:     guid_into(scratch, raw_); return scratch;
            case value_type::sid_type:      sid_into(scratch, raw_); return scratch;
            case value_type::filetime_type: filetime_to_iso8601_into(scratch, load<std::uint64_t>(raw_)); return scratch;
            default: break;
        }
    }
    scratch = to_string();
    return scratch;
}

std::string value::to_string() const {
    materialize();
    struct renderer {
        value_type t;
        std::string operator()(std::monostate) const { return {}; }
        std::string operator()(bool v) const { return v ? "true" : "false"; }
        std::string operator()(std::int64_t v) const { return std::to_string(v); }
        std::string operator()(std::uint64_t v) const { return std::to_string(v); }
        std::string operator()(double v) const { return value::format_real(v); }
        std::string operator()(const std::string& v) const { return v; }
        std::string operator()(const binary& v) const { return value::format_binary(v); }
        std::string operator()(const array& v) const {
            std::string out;
            for (std::size_t i = 0; i < v.size(); ++i) {
                if (i) out += ", ";
                out += v[i].to_string();
            }
            return out;
        }
    };
    return std::visit(renderer{type_}, data_);
}

} // namespace evtx
