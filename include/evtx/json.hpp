// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/record.hpp"
#include <string>

namespace evtx {

struct json_options {
    /// Indent the output. Off by default so each record is one JSON Lines row.
    bool pretty = false;
    int  indent = 2;

    /// Turn `<Data Name="X">v</Data>` into `"X": v` inside EventData and
    /// UserData. This is what log pipelines expect; without it the data is
    /// technically faithful but awkward to query.
    bool flatten_named_data = true;

    /// Prefix each record with an `_evtx` object carrying the record
    /// identifier, timestamp, origin and file offset. Off by default so the
    /// output matches the common `{"Event": ...}` shape.
    bool include_metadata = false;
};

/// Append `node`'s children as a JSON object. A document root produced by
/// binxml_parser::parse yields `{"Event": {...}}`.
void write_json(std::string& out, const dom_node& root, const json_options& opts = {});

/// As above, with an `_evtx` metadata object when `opts.include_metadata`.
void write_json(std::string& out, const dom_node& root, const record& r,
                const json_options& opts = {});

/// As above, additionally placing `rendered_message` in the `_evtx` object as
/// "message" when it is not empty, and `decode_error` as "decode_error" when
/// it is not empty -- the reason a leniently decoded record is incomplete, so
/// a consumer can tell a partial record from a whole one. Requires
/// `opts.include_metadata`.
void write_json(std::string& out, const dom_node& root, const record& r,
                const json_options& opts, std::string_view rendered_message,
                std::string_view decode_error = {});

std::string to_json(const dom_node& root, const json_options& opts = {});

/// Escape a UTF-8 string into a JSON string literal, including the quotes.
void write_json_string(std::string& out, std::string_view s);

} // namespace evtx
