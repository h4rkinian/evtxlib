// SPDX-License-Identifier: MIT
#include "evtx/filter.hpp"
#include "evtx/system.hpp"
#include "query_common.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace evtx {
namespace {

// Case-insensitive for accented letters too (query_common.hpp), so the quick
// filters and the query languages agree on what "any case" means.
bool iequals(std::string_view a, std::string_view b) { return detail::iequals(a, b); }
bool icontains(std::string_view hay, std::string_view needle) { return detail::icontains(hay, needle); }

std::string_view trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

template <class T>
bool to_number(std::string_view s, T& out) {
    s = trim(s);
    const auto res = std::from_chars(s.data(), s.data() + s.size(), out);
    return res.ec == std::errc{} && res.ptr == s.data() + s.size();
}

/// Days since 1970-01-01 of a civil date (H. Hinnant's algorithm).
std::int64_t days_from_civil(std::int64_t y, unsigned m, unsigned d) {
    y -= m <= 2;
    const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
    const auto yoe = static_cast<unsigned>(y - era * 400);
    const unsigned mp = m > 2 ? m - 3 : m + 9;  // March-based month
    const unsigned doy = (153 * mp + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

/// System/TimeCreated/@SystemTime as FILETIME.
std::optional<std::uint64_t> time_created(const dom_node& root) {
    const dom_node* event = root.child("Event");
    const dom_node* system = event != nullptr ? event->child("System") : nullptr;
    const dom_node* created = system != nullptr ? system->child("TimeCreated") : nullptr;
    const value* v = created != nullptr ? created->attribute("SystemTime") : nullptr;
    if (v == nullptr) return std::nullopt;
    if (const auto* raw = std::get_if<std::uint64_t>(&v->data());
        raw != nullptr && v->type() == value_type::filetime_type)
        return *raw;
    return parse_time(v->to_string());
}

} // namespace

std::optional<std::uint64_t> parse_time(std::string_view text) {
    text = trim(text);
    // YYYY-MM-DD
    if (text.size() < 10 || text[4] != '-' || text[7] != '-') return std::nullopt;
    int year = 0;
    unsigned month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!to_number(text.substr(0, 4), year) || !to_number(text.substr(5, 2), month) ||
        !to_number(text.substr(8, 2), day))
        return std::nullopt;
    std::uint64_t fraction = 0;  // 100 ns units
    std::string_view rest = text.substr(10);
    if (!rest.empty()) {
        if (rest[0] != 'T' && rest[0] != 't' && rest[0] != ' ') return std::nullopt;
        rest.remove_prefix(1);
        if (!rest.empty() && (rest.back() == 'Z' || rest.back() == 'z')) rest.remove_suffix(1);
        // HH:MM[:SS[.fffffff]]
        if (rest.size() < 5 || rest[2] != ':' || !to_number(rest.substr(0, 2), hour) ||
            !to_number(rest.substr(3, 2), minute))
            return std::nullopt;
        rest.remove_prefix(5);
        if (!rest.empty()) {
            if (rest.size() < 3 || rest[0] != ':' || !to_number(rest.substr(1, 2), second)) return std::nullopt;
            rest.remove_prefix(3);
            if (!rest.empty()) {
                if (rest[0] != '.' || rest.size() < 2) return std::nullopt;
                rest.remove_prefix(1);
                std::uint64_t scale = 1'000'000;
                for (char c : rest) {
                    if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
                    fraction += static_cast<std::uint64_t>(c - '0') * scale;
                    scale /= 10;  // digits past the 7th fall below 100 ns
                }
            }
        }
    }
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 || year < 1601)
        return std::nullopt;

    const std::int64_t days = days_from_civil(year, month, day);
    const std::int64_t unix_seconds = days * 86400 + hour * 3600 + minute * 60 + second;
    const std::int64_t since_1601 = unix_seconds + 11'644'473'600LL;
    if (since_1601 < 0) return std::nullopt;
    return static_cast<std::uint64_t>(since_1601) * 10'000'000ULL + fraction;
}

std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> parse_ranges(std::string_view text) {
    std::vector<std::pair<std::uint64_t, std::uint64_t>> out;
    while (!text.empty()) {
        const auto comma = text.find(',');
        const std::string_view item = trim(text.substr(0, comma));
        text = comma == std::string_view::npos ? std::string_view{} : text.substr(comma + 1);
        if (item.empty()) continue;
        std::uint64_t lo = 0, hi = 0;
        if (const auto dash = item.find('-'); dash != std::string_view::npos) {
            if (!to_number(item.substr(0, dash), lo) || !to_number(item.substr(dash + 1), hi) || hi < lo)
                return std::nullopt;
        } else {
            if (!to_number(item, lo)) return std::nullopt;
            hi = lo;
        }
        out.emplace_back(lo, hi);
    }
    if (out.empty()) return std::nullopt;
    return out;
}

std::optional<std::vector<std::uint8_t>> parse_levels(std::string_view text) {
    struct level_name {
        std::string_view name;
        std::uint8_t level;
    };
    static constexpr level_name names[] = {
        {"critical", 1}, {"error", 2}, {"warning", 3}, {"information", 4}, {"info", 4}, {"verbose", 5}};
    std::vector<std::uint8_t> out;
    while (!text.empty()) {
        const auto comma = text.find(',');
        const std::string_view item = trim(text.substr(0, comma));
        text = comma == std::string_view::npos ? std::string_view{} : text.substr(comma + 1);
        if (item.empty()) continue;
        unsigned n = 0;
        if (to_number(item, n) && n <= 255) {
            out.push_back(static_cast<std::uint8_t>(n));
            continue;
        }
        bool known = false;
        for (const auto& [name, level] : names)
            if (iequals(item, name)) {
                out.push_back(level);
                // Event Viewer shows level 0 (LogAlways) as information.
                if (level == 4) out.push_back(0);
                known = true;
                break;
            }
        if (!known) return std::nullopt;
    }
    if (out.empty()) return std::nullopt;
    return out;
}

std::optional<event_filter::data_condition> parse_data_condition(std::string_view text) {
    const auto at = text.find_first_of("=~");
    if (at == std::string_view::npos || at == 0) return std::nullopt;
    event_filter::data_condition c;
    c.name = std::string(trim(text.substr(0, at)));
    c.equals = text[at] == '=';
    c.text = std::string(text.substr(at + 1));
    if (c.name.empty()) return std::nullopt;
    return c;
}

bool event_filter::empty() const noexcept {
    return event_ids.empty() && providers.empty() && channels.empty() && levels.empty() && !since && !until &&
           record_ids.empty() && data.empty() && computers.empty() && user_ids.empty() && tasks.empty() &&
           opcodes.empty() && !keywords && text.empty() && exclude_event_ids.empty() && exclude_providers.empty() &&
           where.empty() && windows_queries.empty() && !custom;
}

bool event_filter::needs_message() const noexcept {
    return std::any_of(where.begin(), where.end(), [](const filter_expression& e) { return e.uses_message(); });
}

namespace {

bool any_text_contains(const dom_node& n, std::string_view needle) {
    for (const auto& [name, v] : n.attributes)
        if (!v.is_null() && icontains(v.to_string(), needle)) return true;
    if (n.has_text && !n.text.is_null() && icontains(n.text.to_string(), needle)) return true;
    for (const dom_node& c : n.children)
        if (any_text_contains(c, needle)) return true;
    return false;
}

template <class T, class U>
bool in_ranges(const std::vector<std::pair<T, T>>& ranges, U v) {
    return std::any_of(ranges.begin(), ranges.end(), [v](const auto& r) { return v >= r.first && v <= r.second; });
}

} // namespace

bool event_filter::matches(const dom_node& root) const { return matches(root, filter_context{}); }

bool event_filter::matches(const dom_node& root, const filter_context& ctx) const {
    if (empty()) return true;
    const dom_node* event = root.child("Event");
    if (event == nullptr) return false;
    const system_properties sys = read_system_properties(root);

    if (!computers.empty() &&
        std::none_of(computers.begin(), computers.end(), [&](const std::string& c) { return iequals(c, sys.computer); }))
        return false;
    if (!user_ids.empty() &&
        std::none_of(user_ids.begin(), user_ids.end(), [&](const std::string& u) { return iequals(u, sys.user_id); }))
        return false;
    if (!tasks.empty() && !in_ranges(tasks, std::uint32_t{sys.task})) return false;
    if (!opcodes.empty() && !in_ranges(opcodes, std::uint32_t{sys.opcode})) return false;
    if (keywords && (sys.keywords & *keywords) == 0) return false;
    if (!exclude_event_ids.empty() && in_ranges(exclude_event_ids, sys.event_id & 0xFFFF)) return false;
    if (std::any_of(exclude_providers.begin(), exclude_providers.end(), [&](const std::string& p) {
            return iequals(p, sys.provider_name) || (!sys.event_source_name.empty() && iequals(p, sys.event_source_name));
        }))
        return false;
    for (const std::string& t : text)
        if (!any_text_contains(*event, t)) return false;

    if (!event_ids.empty()) {
        const std::uint32_t id = sys.event_id & 0xFFFF;
        if (std::none_of(event_ids.begin(), event_ids.end(),
                         [id](const auto& r) { return id >= r.first && id <= r.second; }))
            return false;
    }
    if (!providers.empty() &&
        std::none_of(providers.begin(), providers.end(), [&](const std::string& p) {
            return iequals(p, sys.provider_name) || (!sys.event_source_name.empty() && iequals(p, sys.event_source_name));
        }))
        return false;
    if (!channels.empty() &&
        std::none_of(channels.begin(), channels.end(), [&](const std::string& c) { return iequals(c, sys.channel); }))
        return false;
    if (!levels.empty() && std::find(levels.begin(), levels.end(), sys.level) == levels.end()) return false;
    if (!record_ids.empty() &&
        std::none_of(record_ids.begin(), record_ids.end(),
                     [&](const auto& r) { return sys.record_id >= r.first && sys.record_id <= r.second; }))
        return false;
    if (since || until) {
        const auto t = time_created(root);
        if (!t) return false;
        if (since && *t < *since) return false;
        if (until && *t >= *until) return false;
    }
    for (const data_condition& c : data) {
        const value* v = data_field(root, c.name);
        if (v == nullptr) return false;
        const std::string value_text = v->to_string();
        if (c.equals ? value_text != c.text : !icontains(value_text, c.text)) return false;
    }
    // The expensive ones last.
    for (const filter_expression& e : where)
        if (!e.matches(root, ctx)) return false;
    for (const auto& q : windows_queries)
        if (!q(root)) return false;
    if (custom && !custom(root, ctx)) return false;
    return true;
}

} // namespace evtx
