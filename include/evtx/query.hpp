// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace evtx {

struct record;

/// What a filter can see besides the decoded event.
struct filter_context {
    /// The record the event came from, when the caller has it.
    const record* rec = nullptr;
    /// The event's message as Event Viewer shows it, when the caller can
    /// render it. Called only by filters that mention `Message`.
    std::function<std::optional<std::string>()> message;
};

/// A filter or query that does not parse. what() says what and where.
class query_error : public std::invalid_argument {
public:
    query_error(const std::string& what, std::size_t position)
        : std::invalid_argument(what), position_(position) {}
    /// Offset into the text where the problem was found.
    std::size_t position() const noexcept { return position_; }

private:
    std::size_t position_;
};

/// A filter in evtxlib's expression language -- any field, many operators,
/// and/or/not with parentheses. docs/FILTERS.md has the whole of it; for
/// example:
///
///     EventID in (4624, 4625) and TargetUserName ~ admin and not IpAddress = "-"
///     Level <= 3 and TimeCreated > now-24h
///     Image $= "\powershell.exe" or CommandLine matches "-enc(odedcommand)? "
///     Message ~ "access denied"
///
/// Text comparisons ignore case (`==` does not); numbers compare as numbers,
/// hex included; times as times. A field with several values matches when
/// any of them does, and the negative forms (`!=`, `!~`, `not in`) hold when
/// none does. Parsing happens once, here; matching is safe from many threads.
class filter_expression {
public:
    /// Throws query_error.
    explicit filter_expression(std::string_view text);

    bool matches(const dom_node& root, const filter_context& ctx = {}) const;

    /// Whether the expression looks at the rendered message, which costs a
    /// message lookup per event.
    bool uses_message() const noexcept { return uses_message_; }
    const std::string& text() const noexcept { return text_; }

    struct node;

private:
    std::shared_ptr<const node> root_;
    std::string text_;
    bool uses_message_ = false;
};

/// A query in the XPath subset Windows' event log understands -- what Event
/// Viewer's "Filter Current Log" builds and Get-WinEvent -FilterXPath takes:
///
///     *[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 86400000]]]
///     *[EventData[Data[@Name='TargetUserName']='admin']]
///
/// Matched against Windows itself (tests/validate_queries.py): element and
/// attribute names are case-sensitive, values are not; numbers compare as
/// numbers, hex strings included; `<` and the like compare numbers and
/// timestamps in the forms Windows takes (`2026-12-01T00:00:00Z`, with or
/// without a fraction, or without `Z`; all UTC), to the millisecond, and
/// nothing else; `band()` and `timediff()` work as in Windows. What Windows refuses -- `not()`,
/// `contains()`, `//`, `position()`, `band()` inside a comparison -- is
/// refused here too, so a query that works here works in Event Viewer.
/// timediff() counts from when the query was made.
class xpath_query {
public:
    /// Throws query_error.
    explicit xpath_query(std::string_view text);

    bool matches(const dom_node& root) const;
    const std::string& text() const noexcept { return text_; }

    struct node;

private:
    std::shared_ptr<const node> root_;
    std::string text_;
    std::uint64_t now_ = 0;  // FILETIME, for timediff()
};

/// An Event Viewer query: the XML its custom views and "Filter Current Log"
/// produce, and Get-WinEvent -FilterXml takes:
///
///     <QueryList>
///       <Query Id="0" Path="Security">
///         <Select Path="Security">*[System[(EventID=4624)]]</Select>
///         <Suppress Path="Security">*[EventData[Data[@Name='TargetUserName']='SYSTEM']]</Suppress>
///       </Query>
///     </QueryList>
///
/// An event matches when a Select that applies to it does and no Suppress
/// that applies to it does. A Select or Suppress applies to the events of the
/// channel its Path names, or to every event when its Path is a file
/// ("file://...") or missing.
class query_list {
public:
    /// Throws query_error.
    explicit query_list(std::string_view xml);

    bool matches(const dom_node& root) const;

private:
    struct entry {
        std::string path;  // empty: every event
        bool suppress = false;
        xpath_query query;
    };
    std::vector<entry> entries_;
};

/// `text` as a query_list when it is XML, as a single xpath_query otherwise.
/// Either way, a predicate. Throws query_error.
std::function<bool(const dom_node&)> parse_windows_query(std::string_view text);

} // namespace evtx
