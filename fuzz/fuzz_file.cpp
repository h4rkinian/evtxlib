// SPDX-License-Identifier: MIT
// Fuzz the whole pipeline: container parsing, CRC validation, record walking,
// slack carving, chunk scanning, binary XML and JSON rendering.
//
// The file signature is forced for the same reason as in fuzz_chunk.
#include "evtx/binxml.hpp"
#include "evtx/file.hpp"
#include "evtx/json.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace {

void run(std::span<const std::uint8_t> image, const evtx::open_options& opts) {
    evtx::file f;
    try {
        f.adopt(image, opts);
    } catch (const evtx::parse_error&) {
        return;
    } catch (const evtx::io_error&) {
        return;
    }

    evtx::binxml_parser parser;
    std::string json, error;

    for (std::size_t i = 0; i < f.chunks().size(); ++i) {
        parser.set_chunk(f.chunk_bytes(i), f.chunks()[i].file_offset);
        f.for_each_record_in_chunk(i, [&](const evtx::record& r) {
            error.clear();
            const evtx::dom_node doc = parser.parse_lenient(r, &error);
            json.clear();
            evtx::write_json(json, doc, r);
        });
    }

    // Touch the reporting surface too.
    (void)f.defects().size();
    (void)f.unallocated_chunks();
    (void)f.header().checksum_valid();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < evtx::kFileHeaderSize) return 0;

    std::vector<std::uint8_t> image(data, data + size);
    std::memcpy(image.data(), evtx::kFileSignature, sizeof(evtx::kFileSignature));

    evtx::open_options plain;
    run(image, plain);

    evtx::open_options aggressive;
    aggressive.recover_slack_records = true;
    aggressive.tolerate_bad_checksums = true;
    run(image, aggressive);

    evtx::open_options scanning;
    scanning.scan_for_chunks = true;
    scanning.recover_slack_records = true;
    run(image, scanning);

    return 0;
}
