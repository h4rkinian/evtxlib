// SPDX-License-Identifier: MIT
#include "evtx/error.hpp"
#include "evtx/format.hpp"
#include "evtx/record.hpp"
#include "evtx/cursor.hpp"
#include "digits.hpp"
#include <chrono>
#include <cstdio>

namespace evtx {

const char* to_string(errc e) noexcept {
    switch (e) {
        case errc::ok:                  return "ok";
        case errc::io_error:            return "io error";
        case errc::too_small:           return "file too small";
        case errc::bad_file_signature:  return "bad file signature";
        case errc::bad_chunk_signature: return "bad chunk signature";
        case errc::bad_record_signature:return "bad record signature";
        case errc::truncated:           return "truncated";
        case errc::out_of_bounds:       return "out of bounds";
        case errc::bad_header_size:     return "bad header size";
        case errc::chunk_count_mismatch:return "chunk count mismatch";
        case errc::bad_record_size:     return "bad record size";
        case errc::unsupported_version: return "unsupported version";
        case errc::bad_token:           return "bad binxml token";
        case errc::bad_value_type:      return "bad value type";
        case errc::template_not_found:  return "template not found";
        case errc::string_not_found:    return "string not found";
        case errc::recursion_limit:     return "recursion limit";
        case errc::template_mismatch: return "template does not fit the record";
    }
    return "unknown error";
}

const char* to_string(record_origin o) noexcept {
    switch (o) {
        case record_origin::sequential: return "sequential";
        case record_origin::slack:      return "slack";
        case record_origin::carved:     return "carved";
        case record_origin::reconstructed: return "reconstructed";
    }
    return "unknown";
}

const char* to_string(bxml_token t) noexcept {
    switch (t) {
        case bxml_token::end_of_file:           return "EOF";
        case bxml_token::open_start_element:    return "OpenStartElement";
        case bxml_token::close_start_element:   return "CloseStartElement";
        case bxml_token::close_empty_element:   return "CloseEmptyElement";
        case bxml_token::end_element:           return "EndElement";
        case bxml_token::value:                 return "Value";
        case bxml_token::attribute:             return "Attribute";
        case bxml_token::cdata_section:         return "CDATASection";
        case bxml_token::char_reference:        return "CharRef";
        case bxml_token::entity_reference:      return "EntityRef";
        case bxml_token::pi_target:             return "PITarget";
        case bxml_token::pi_data:               return "PIData";
        case bxml_token::template_instance:     return "TemplateInstance";
        case bxml_token::normal_substitution:   return "NormalSubstitution";
        case bxml_token::optional_substitution: return "OptionalSubstitution";
        case bxml_token::fragment_header:       return "FragmentHeader";
    }
    return "Unknown";
}

const char* to_string(value_type t) noexcept {
    switch (t) {
        case value_type::null_type:       return "NullType";
        case value_type::string_type:     return "StringType";
        case value_type::ansi_string:     return "AnsiStringType";
        case value_type::int8_type:       return "Int8Type";
        case value_type::uint8_type:      return "UInt8Type";
        case value_type::int16_type:      return "Int16Type";
        case value_type::uint16_type:     return "UInt16Type";
        case value_type::int32_type:      return "Int32Type";
        case value_type::uint32_type:     return "UInt32Type";
        case value_type::int64_type:      return "Int64Type";
        case value_type::uint64_type:     return "UInt64Type";
        case value_type::real32_type:     return "Real32Type";
        case value_type::real64_type:     return "Real64Type";
        case value_type::bool_type:       return "BoolType";
        case value_type::binary_type:     return "BinaryType";
        case value_type::guid_type:       return "GuidType";
        case value_type::size_type:       return "SizeTType";
        case value_type::filetime_type:   return "FileTimeType";
        case value_type::systemtime_type: return "SysTimeType";
        case value_type::sid_type:        return "SidType";
        case value_type::hex_int32_type:  return "HexInt32Type";
        case value_type::hex_int64_type:  return "HexInt64Type";
        case value_type::evt_handle:      return "EvtHandle";
        case value_type::bin_xml_type:    return "BinXmlType";
        case value_type::evt_xml:         return "EvtXml";
    }
    return "UnknownType";
}

std::string cursor::hex(std::uint64_t v) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string filetime_to_iso8601(std::uint64_t filetime) {
    std::string out;
    filetime_to_iso8601_into(out, filetime);
    return out;
}

void filetime_to_iso8601_into(std::string& out, std::uint64_t filetime) {
    // FILETIME 0 is a real instant -- 1601-01-01T00:00:00Z, the epoch itself --
    // and Windows renders it that way rather than as an empty value. Callers
    // that want to treat 0 as "unset" must test for it themselves.

    constexpr std::uint64_t kTicksPerSecond = 10'000'000ULL;
    // Seconds between 1601-01-01 and the Unix epoch.
    constexpr std::int64_t kEpochDeltaSeconds = 11'644'473'600LL;

    const std::int64_t total = static_cast<std::int64_t>(filetime / kTicksPerSecond) - kEpochDeltaSeconds;
    const std::uint32_t fraction = static_cast<std::uint32_t>(filetime % kTicksPerSecond);

    using namespace std::chrono;
    const sys_seconds tp{seconds{total}};
    const auto day = floor<days>(tp);
    const year_month_day ymd{day};
    const hh_mm_ss hms{tp - day};

    // "%04d-%02u-%02uT%02lld:%02lld:%02lld.%07uZ", written directly. A
    // FILETIME is unsigned, so the year is 1601 or later and never negative;
    // every other field fits its width exactly.
    char buf[40];
    char* d = buf;
    d = detail::put_dec_padded(d, static_cast<std::uint64_t>(static_cast<int>(ymd.year())), 4);
    *d++ = '-';
    d = detail::put_dec_padded(d, static_cast<unsigned>(ymd.month()), 2);
    *d++ = '-';
    d = detail::put_dec_padded(d, static_cast<unsigned>(ymd.day()), 2);
    *d++ = 'T';
    d = detail::put_dec_padded(d, static_cast<std::uint64_t>(hms.hours().count()), 2);
    *d++ = ':';
    d = detail::put_dec_padded(d, static_cast<std::uint64_t>(hms.minutes().count()), 2);
    *d++ = ':';
    d = detail::put_dec_padded(d, static_cast<std::uint64_t>(hms.seconds().count()), 2);
    *d++ = '.';
    d = detail::put_dec_padded(d, fraction, 7);
    *d++ = 'Z';
    out.assign(buf, d);
}

} // namespace evtx
