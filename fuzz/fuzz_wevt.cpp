// SPDX-License-Identifier: MIT
// Fuzz the WEVT_TEMPLATE (Windows Event manifest) parser.
//
// This surface matters as much as the EVTX one: the resource comes out of a
// third-party provider binary, every field in it is an offset or a count the
// parser follows, and nothing about it is signed or checksummed. The CRIM
// signature is forced so the fuzzer does not spend its budget rediscovering
// a 4-byte magic value.
#include "evtx/wevt.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 16) return 0;

    std::vector<std::uint8_t> manifest(data, data + size);
    std::memcpy(manifest.data(), evtx::kCrimSignature, sizeof(evtx::kCrimSignature));

    const std::vector<evtx::wevt_provider> providers = evtx::parse_wevt_template(manifest);

    // Exercise the lookups too: event matching, the version fallback, and map
    // resolution all walk parsed data.
    for (const evtx::wevt_provider& p : providers) {
        for (const evtx::wevt_event& e : p.events) {
            (void)p.find(e.identifier, e.version);
            (void)p.find(e.identifier, static_cast<std::uint8_t>(e.version + 1));
            for (const evtx::wevt_template_item& item : e.items) {
                if (const evtx::wevt_value_map* m = p.map_at(item.map_offset); m != nullptr) {
                    for (const auto& [value, message_id] : m->entries) {
                        (void)message_id;
                        (void)m->find(value);
                    }
                }
            }
        }
        (void)p.find(0, 0);
        (void)p.map_at(0);
    }

    return 0;
}
