// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/record.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace evtx {

/// One event per row, for spreadsheets and tools that want a table.
///
/// Fixed columns: TimeCreated, EventRecordID, EventID, Version, Level, Task,
/// Opcode, Keywords, Provider, Channel, Computer, UserID, ProcessID, ThreadID,
/// ActivityID, Origin (how the record was found) and FileOffset. Then one
/// column per name in `data_fields`, then Message when `message` is set, then
/// Data: the event's EventData or UserData as one compact JSON object, so no
/// field is lost whatever the event.
///
/// RFC 4180 quoting: a field holding the delimiter, a quote, CR or LF is
/// quoted, quotes doubled. Rows end in CRLF, as the RFC and Excel expect.
struct csv_options {
    std::vector<std::string> data_fields;
    bool message = false;
    char delimiter = ',';
};

void write_csv_header(std::string& out, const csv_options& opts = {});

/// A row for a decoded record. `message` fills the Message column.
void write_csv_row(std::string& out, const dom_node& root, const record& r, const csv_options& opts = {},
                   std::string_view message = {});

/// Append one field, quoted if it needs to be.
void write_csv_field(std::string& out, std::string_view field, char delimiter = ',');

} // namespace evtx
