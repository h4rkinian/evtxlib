// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/query.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace evtx {

/// Which events to keep. Every criterion that is set must hold; within one
/// criterion any listed value may match. An empty filter keeps everything.
///
/// The fields cover the common cases directly. Beyond them: `where` takes
/// evtxlib's expression language (any field, any operator, and/or/not),
/// `windows_queries` takes Windows' own XPath or Event Viewer's query XML,
/// and `custom` takes a function of your own. docs/FILTERS.md has all of it.
struct event_filter {
    /// Inclusive ranges of event IDs (the low 16 bits, as Event Viewer shows).
    std::vector<std::pair<std::uint32_t, std::uint32_t>> event_ids;
    /// Provider names, compared case-insensitively.
    std::vector<std::string> providers;
    /// Channel names, compared case-insensitively.
    std::vector<std::string> channels;
    /// Levels: 1 critical, 2 error, 3 warning, 4 information, 5 verbose, and 0
    /// (LogAlways), which Event Viewer shows as information.
    std::vector<std::uint8_t> levels;
    /// FILETIME bounds on System/TimeCreated: since inclusive, until exclusive.
    std::optional<std::uint64_t> since;
    std::optional<std::uint64_t> until;
    /// Inclusive ranges of EventRecordID -- the number Event Viewer shows,
    /// which in an exported log is not the record header's number.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> record_ids;

    /// Conditions on data fields, by name (`<Data Name="X">` or an element of
    /// a UserData wrapper). `equals`: the value's text equals `text` exactly;
    /// otherwise it contains `text`, case-insensitively.
    struct data_condition {
        std::string name;
        std::string text;
        bool equals = true;
    };
    std::vector<data_condition> data;

    /// Computer names, case-insensitively.
    std::vector<std::string> computers;
    /// Security/@UserID SIDs ("S-1-5-18"), case-insensitively.
    std::vector<std::string> user_ids;
    /// Inclusive ranges of task and opcode numbers.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> tasks;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> opcodes;
    /// Keyword bits: an event matches when it has any of them, as Event
    /// Viewer's keyword choice works.
    std::optional<std::uint64_t> keywords;
    /// Text found anywhere in the event -- any value of any field, System
    /// ones included -- case-insensitively. Each one must be found.
    std::vector<std::string> text;
    /// Events to leave out, whatever else matches.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> exclude_event_ids;
    std::vector<std::string> exclude_providers;

    /// Expressions in evtxlib's filter language; each must hold.
    std::vector<filter_expression> where;
    /// Windows queries -- XPath as Event Viewer builds it, or its query XML
    /// (parse_windows_query); each must match.
    std::vector<std::function<bool(const dom_node&)>> windows_queries;
    /// Your own test, run on each event after everything above has passed.
    std::function<bool(const dom_node& root, const filter_context& ctx)> custom;

    bool empty() const noexcept;
    /// Whether a `where` expression looks at the rendered message, which the
    /// caller must then supply through filter_context::message.
    bool needs_message() const noexcept;
    bool matches(const dom_node& root) const;
    bool matches(const dom_node& root, const filter_context& ctx) const;
};

/// "2026-12-10", "2026-12-10T21:05", "2026-12-10 21:05:30", "...:30.5Z":
/// UTC, as FILETIME. Nothing for anything else.
std::optional<std::uint64_t> parse_time(std::string_view text);

/// "4624,4625,4634-4647" into ranges. Nothing on a malformed list.
std::optional<std::vector<std::pair<std::uint64_t, std::uint64_t>>> parse_ranges(std::string_view text);

/// "error,warning" or "2,3" into levels. Nothing on an unknown name.
std::optional<std::vector<std::uint8_t>> parse_levels(std::string_view text);

/// "Name=text" (equals) or "Name~text" (contains, case-insensitively).
std::optional<event_filter::data_condition> parse_data_condition(std::string_view text);

} // namespace evtx
