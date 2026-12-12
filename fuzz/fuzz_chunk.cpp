// SPDX-License-Identifier: MIT
// Fuzz the binary XML layer directly.
//
// The input is treated as the body of a 64 KiB chunk. The chunk signature is
// forced so the fuzzer does not waste its budget rediscovering an 8-byte magic
// value, which puts every mutation straight into the token parser, the
// chunk-relative name and template lookups, the substitution arrays and the
// value decoders -- the whole surface that reads attacker-controlled offsets.
#include "evtx/binxml.hpp"
#include "evtx/file.hpp"
#include "evtx/json.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 32) return 0;

    std::vector<std::uint8_t> chunk(evtx::kChunkSize, 0);
    std::memcpy(chunk.data(), data, std::min(size, evtx::kChunkSize));
    std::memcpy(chunk.data(), evtx::kChunkSignature, sizeof(evtx::kChunkSignature));

    // A record whose payload begins just past the chunk header. The first
    // input byte decides where in the chunk the payload starts, so the fuzzer
    // can reach template definitions placed anywhere.
    evtx::record r{};
    r.chunk_offset = 0;
    r.chunk_index = 0;
    r.payload_offset = evtx::kChunkDataOffset +
                       (static_cast<std::size_t>(data[0]) * 8u) % (evtx::kChunkSize - evtx::kChunkDataOffset);
    r.size = static_cast<std::uint32_t>(evtx::kChunkSize - r.payload_offset);
    r.payload = std::span<const std::uint8_t>(chunk).subspan(r.payload_offset);

    evtx::binxml_parser parser;
    parser.set_chunk(chunk, 0);

    try {
        const evtx::dom_node doc = parser.parse(r);
        std::string json;
        evtx::write_json(json, doc, r);
    } catch (const evtx::parse_error&) {
        // Malformed input must surface as this and nothing else.
    }

    std::string error;
    const evtx::dom_node doc = parser.parse_lenient(r, &error);
    std::string json;
    evtx::write_json(json, doc, r);

    evtx::json_options pretty;
    pretty.pretty = true;
    pretty.include_metadata = true;
    pretty.flatten_named_data = false;
    json.clear();
    evtx::write_json(json, doc, r, pretty);

    return 0;
}
