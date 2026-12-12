// SPDX-License-Identifier: MIT
// Fuzz the PE resource reader: headers, sections, RVA mapping, the resource
// directory tree with named entries, message tables, and FormatMessage's
// processing of whatever text they hold.
#include "evtx/error.hpp"
#include "evtx/pe.hpp"

#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> bytes(data, size);
    try {
        const evtx::pe_resources pe(bytes);
        const std::uint16_t languages[] = {0x0416, 0x0409};
        for (const auto& name : pe.names(evtx::resource_key::number(evtx::kResourceMessageTable))) {
            if (const auto e = pe.find(evtx::resource_key::number(evtx::kResourceMessageTable), name, languages)) {
                evtx::for_each_message(e->data, [](std::uint32_t, std::string_view text) {
                    (void)evtx::format_ignore_inserts(text);
                });
                (void)evtx::message_table_text(e->data, 1);
            }
        }
        (void)pe.find(evtx::resource_key::named(u"WEVT_TEMPLATE"), evtx::resource_key::number(1));
        (void)pe.find(evtx::resource_key::named(u"MUI"), evtx::resource_key::number(1));
    } catch (const evtx::parse_error&) {
    }
    // The text processing on its own, on the raw bytes as text.
    (void)evtx::format_ignore_inserts(std::string_view(reinterpret_cast<const char*>(data), size));
    return 0;
}
