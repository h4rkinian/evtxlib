// SPDX-License-Identifier: MIT
// Fuzz the legacy .evt reader: the ring walk with records split across the
// end of the file, the EOF record, padding, the recovery scan, and rendering.
// The header signature is forced so every input reaches the record code.
#include "evtx/evt.hpp"
#include "evtx/xml.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 0x30) return 0;
    std::vector<std::uint8_t> file(data, data + size);
    const std::uint32_t head[2] = {0x30, 0x654C664C};
    std::memcpy(file.data(), head, sizeof(head));
    evtx::evt_file f;
    try {
        f.adopt(file);
    } catch (const evtx::parse_error&) {
        return 0;
    }
    std::string xml;
    f.for_each_record(
        [&](const evtx::evt_record& r) {
            xml.clear();
            evtx::write_xml(xml, evtx::to_dom(r, "fuzz.evt"));
        },
        true);
    return 0;
}
