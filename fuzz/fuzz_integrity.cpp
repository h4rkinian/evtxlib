// SPDX-License-Identifier: MIT
// Fuzz the integrity check: record-number continuity, hidden-record search in
// record tails, slack comparison (decoding superseded records in their chunk
// and detached), event examination and time analysis on hostile files.
#include "evtx/file.hpp"
#include "evtx/integrity.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < evtx::kFileHeaderSize) return 0;
    std::vector<std::uint8_t> image(data, data + size);
    std::memcpy(image.data(), evtx::kFileSignature, sizeof(evtx::kFileSignature));
    evtx::file f;
    try {
        evtx::open_options o;
        o.tolerate_bad_checksums = true;
        f.adopt(image, o);
    } catch (const evtx::parse_error&) {
        return 0;
    }
    const evtx::integrity_report r = evtx::check_integrity(f);
    (void)r.count(evtx::finding_level::alert);
    return 0;
}
