// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace evtx {

/// The System section of a record, as typed fields.
///
/// This is for code that wants EventID, provider and SID without going through
/// a renderer and re-parsing text. Values are copied rather than borrowed, so
/// a `system_properties` outlives the DOM it was read from -- the strings are
/// short and read once per record, which costs nothing next to parsing.
///
/// Fields absent from the record keep their default. `optional` marks the ones
/// whose absence is meaningful rather than simply zero: a missing `Qualifiers`
/// is a modern event, a `Qualifiers` of 0 is a classic one.
struct system_properties {
    std::string   provider_name;
    std::string   provider_guid;        ///< "{...}", empty for classic providers
    std::string   event_source_name;    ///< classic providers only

    std::uint32_t event_id = 0;
    std::optional<std::uint32_t> qualifiers;  ///< present => classic event
    std::uint8_t  version = 0;
    std::uint8_t  level = 0;
    std::uint8_t  opcode = 0;
    std::uint16_t task = 0;
    std::uint64_t keywords = 0;

    /// Event time as the record states it, ISO-8601 with 100 ns resolution.
    /// For a numeric timestamp use `record::written_time`, which is the time
    /// the record was written to the log rather than the time of the event;
    /// the two are normally identical.
    std::string   time_created;
    std::uint64_t record_id = 0;

    std::string   channel;
    std::string   computer;
    std::string   user_id;              ///< Security/@UserID, an SID

    std::optional<std::uint32_t> process_id;
    std::optional<std::uint32_t> thread_id;

    std::string   activity_id;
    std::string   related_activity_id;
};

/// Read the System section. Missing fields are left at their defaults rather
/// than reported as an error: a partially decoded record still has usable
/// identity, which is the point of reading it this way.
system_properties read_system_properties(const dom_node& root);

/// The record's data container: `EventData`, or the single wrapper element
/// inside `UserData` for a provider with a custom manifest schema. Null when
/// the record carries neither.
const dom_node* data_container(const dom_node& root);

/// Value of a named field, by the `Name` attribute of a `<Data>` element or by
/// element name inside a `UserData` wrapper. Null when absent.
const value* data_field(const dom_node& root, std::string_view name);

/// Every data value in template order, which is message-insert order: index i
/// is `%(i+1)`. Includes unnamed values.
std::vector<const value*> data_values(const dom_node& root);

} // namespace evtx
