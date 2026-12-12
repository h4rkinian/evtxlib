// SPDX-License-Identifier: MIT
// Fuzz the registry hive reader: cells, key nodes, every subkey list form
// (lf, lh, li, ri), value keys with inline, single-cell and big-data storage.
// The base block signature is forced; the whole tree is walked, bounded.
#include "evtx/error.hpp"
#include "evtx/registry.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

namespace {

void walk(const evtx::registry_hive::key& k, int depth, std::size_t& budget) {
    if (depth > 16 || budget == 0) return;
    --budget;
    (void)k.name();
    (void)k.last_written();
    for (const std::string& n : k.value_names())
        if (const auto v = k.value(n)) {
            (void)v->as_string();
            (void)v->as_strings();
            (void)v->as_dword();
        }
    for (const auto& child : k.subkeys()) walk(child, depth + 1, budget);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 4096 + 32) return 0;
    std::vector<std::uint8_t> hive(data, data + size);
    std::memcpy(hive.data(), "regf", 4);
    std::memcpy(hive.data() + 4096, "hbin", 4);
    try {
        evtx::registry_hive h;
        h.adopt(hive);
        std::size_t budget = 20000;
        walk(h.root(), 0, budget);
        (void)h.root().find("Microsoft\\Windows\\CurrentVersion");
    } catch (const evtx::parse_error&) {
    }
    return 0;
}
