// SPDX-License-Identifier: MIT
#include "evtx/csv.hpp"
#include "evtx/json.hpp"
#include "evtx/system.hpp"
#include "evtx/value.hpp"

namespace evtx {
namespace {

constexpr const char* kColumns[] = {"TimeCreated", "EventRecordID", "EventID",   "Version",    "Level",
                                    "Task",        "Opcode",        "Keywords",  "Provider",   "Channel",
                                    "Computer",    "UserID",        "ProcessID", "ThreadID",   "ActivityID",
                                    "Origin",      "FileOffset"};

void end_row(std::string& out) {
    out += "\r\n";
}

} // namespace

void write_csv_field(std::string& out, std::string_view field, char delimiter) {
    const bool quote = field.find_first_of(std::string{delimiter, '"', '\r', '\n'}) != std::string_view::npos;
    if (!quote) {
        out += field;
        return;
    }
    out.push_back('"');
    for (char c : field) {
        if (c == '"') out.push_back('"');
        out.push_back(c);
    }
    out.push_back('"');
}

void write_csv_header(std::string& out, const csv_options& opts) {
    bool first = true;
    const auto column = [&](std::string_view name) {
        if (!first) out.push_back(opts.delimiter);
        first = false;
        write_csv_field(out, name, opts.delimiter);
    };
    for (const char* c : kColumns) column(c);
    for (const std::string& f : opts.data_fields) column(f);
    if (opts.message) column("Message");
    column("Data");
    end_row(out);
}

void write_csv_row(std::string& out, const dom_node& root, const record& r, const csv_options& opts,
                   std::string_view message) {
    const system_properties sys = read_system_properties(root);
    bool first = true;
    const auto field = [&](std::string_view text) {
        if (!first) out.push_back(opts.delimiter);
        first = false;
        write_csv_field(out, text, opts.delimiter);
    };
    const auto number = [&](auto n) { field(std::to_string(n)); };
    const auto optional_number = [&](const auto& n) { field(n ? std::to_string(*n) : std::string{}); };

    field(sys.time_created);
    number(sys.record_id);
    number(sys.event_id);
    number(static_cast<unsigned>(sys.version));
    number(static_cast<unsigned>(sys.level));
    number(sys.task);
    number(static_cast<unsigned>(sys.opcode));
    field(value::format_hex(sys.keywords, 8));
    field(sys.provider_name);
    field(sys.channel);
    field(sys.computer);
    field(sys.user_id);
    optional_number(sys.process_id);
    optional_number(sys.thread_id);
    field(sys.activity_id);
    field(to_string(r.origin));
    number(r.file_offset);

    for (const std::string& name : opts.data_fields) {
        const value* v = data_field(root, name);
        field(v != nullptr ? v->to_string() : std::string{});
    }
    if (opts.message) field(message);

    std::string data;
    if (const dom_node* container = data_container(root); container != nullptr) {
        json_options jo;
        jo.pretty = false;
        write_json(data, *container, jo);
    }
    field(data);
    end_row(out);
}

} // namespace evtx
