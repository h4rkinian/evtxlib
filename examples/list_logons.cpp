// SPDX-License-Identifier: MIT
// A triage-shaped consumer of the public API: filter by provider and event id,
// read the System fields as typed values, and pull a named EventData field --
// all without rendering to JSON or XML first.
//
//   list_logons <file.evtx> [EventID] [field]
#include <evtx/binxml.hpp>
#include <evtx/file.hpp>
#include <evtx/system.hpp>

#include <cstdio>
#include <cstdlib>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::puts("usage: list_logons <file.evtx> [EventID] [EventData field]");
        return 2;
    }
    const std::uint32_t wanted_id = argc > 2 ? static_cast<std::uint32_t>(std::strtoul(argv[2], nullptr, 10)) : 0;
    const char* wanted_field = argc > 3 ? argv[3] : nullptr;

    evtx::file f(argv[1]);
    evtx::binxml_parser parser;

    std::printf("%-8s %-28s %-34s %-10s %s\n",
                "EventID", "TimeCreated", "Provider", "UserID",
                wanted_field != nullptr ? wanted_field : "Computer");

    std::size_t matched = 0;
    for (std::size_t i = 0; i < f.chunks().size(); ++i) {
        parser.set_chunk(f.chunk_bytes(i), f.chunks()[i].file_offset);

        f.for_each_record_in_chunk(i, [&](const evtx::record& r) {
            const evtx::dom_node doc = parser.parse_lenient(r);
            const evtx::system_properties sys = evtx::read_system_properties(doc);

            if (wanted_id != 0 && sys.event_id != wanted_id) return;

            std::string extra = sys.computer;
            if (wanted_field != nullptr) {
                const evtx::value* v = evtx::data_field(doc, wanted_field);
                if (v == nullptr) return;  // only rows that carry the field
                extra = v->to_string();
            }

            ++matched;
            std::printf("%-8u %-28s %-34.34s %-10s %s\n",
                        sys.event_id,
                        sys.time_created.c_str(),
                        sys.provider_name.c_str(),
                        sys.user_id.empty() ? "-" : sys.user_id.c_str(),
                        extra.c_str());
        });
    }

    std::fprintf(stderr, "%zu records matched\n", matched);
    return 0;
}
