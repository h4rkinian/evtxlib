// SPDX-License-Identifier: MIT
//
// Internal: a template instance read without its chunk -- the instance header,
// an inline definition when there is one, and the substitution array. Enough
// to find where a record's content ends, to infer chunk starts and to list raw
// values; names and template bodies are never touched. Shared by carve.cpp and
// integrity.cpp.
#pragma once
#include "evtx/format.hpp"

#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

namespace evtx::detail {

inline constexpr std::size_t   kTemplateHeaderSize = 24;  // next offset, GUID, data size
inline constexpr std::uint8_t  kFragmentHeader[4]  = {0x0f, 0x01, 0x01, 0x00};
inline constexpr std::uint32_t kMaxInstanceValues  = 4096;

template <class T>
T load(std::span<const std::uint8_t> d, std::size_t off) {
    T v{};
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

struct value_slot {
    std::size_t pos = 0;
    std::uint16_t size = 0;
    std::uint8_t type = 0;
};

struct instance {
    std::uint32_t id = 0;
    std::uint32_t definition = 0;     ///< chunk-relative offset field
    bool inline_definition = false;
    std::size_t definition_at = 0;    ///< absolute position of the inline definition
    std::vector<value_slot> values;
    std::size_t end = 0;              ///< just past the last value
};

/// The template instance at `pos`, within [pos, end): after a fragment header,
/// or directly -- a nested value can start either way (every live record in
/// the samples uses the header; stale PowerShell records left in
/// TaskScheduler_Operational.evtx do not). An inline definition is recognised
/// by its GUID, whose first four bytes repeat the instance's template id.
inline std::optional<instance> parse_instance(std::span<const std::uint8_t> d, std::size_t pos,
                                              std::size_t end) {
    if (end > d.size() || pos > end || end - pos < 10) return std::nullopt;
    if (end - pos >= 4 + 10 && std::memcmp(d.data() + pos, kFragmentHeader, sizeof(kFragmentHeader)) == 0)
        pos += 4;
    if ((d[pos] & kTokenMask) != static_cast<std::uint8_t>(bxml_token::template_instance)) return std::nullopt;

    instance in{};
    in.id = load<std::uint32_t>(d, pos + 2);
    in.definition = load<std::uint32_t>(d, pos + 6);
    pos += 10;

    if (end - pos >= kTemplateHeaderSize && load<std::uint32_t>(d, pos + 4) == in.id) {
        const auto size = load<std::uint32_t>(d, pos + 20);
        if (size > 0 && end - pos - kTemplateHeaderSize >= size) {
            in.inline_definition = true;
            in.definition_at = pos;
            pos += kTemplateHeaderSize + size;
        }
    }

    if (end - pos < 4) return std::nullopt;
    const auto count = load<std::uint32_t>(d, pos);
    pos += 4;
    if (count > kMaxInstanceValues || (end - pos) / 4 < count) return std::nullopt;

    const std::size_t descriptors = pos;
    pos += std::size_t{count} * 4;
    in.values.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        value_slot v{};
        v.size = load<std::uint16_t>(d, descriptors + std::size_t{i} * 4);
        v.type = d[descriptors + std::size_t{i} * 4 + 2];
        v.pos = pos;
        if (end - pos < v.size) return std::nullopt;
        pos += v.size;
        in.values.push_back(v);
    }
    in.end = pos;
    return in;
}

} // namespace evtx::detail
