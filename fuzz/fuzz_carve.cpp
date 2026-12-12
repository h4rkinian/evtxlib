// SPDX-License-Identifier: MIT
// Fuzz carving: chunk and orphan discovery in arbitrary data, chunk-start
// inference, reference windows, detached decoding with borrowed templates,
// the page rule, and rendering whatever comes out -- the paths that run on
// memory images and disk regions nobody controls.
#include "evtx/binxml.hpp"
#include "evtx/carve.hpp"
#include "evtx/json.hpp"

#include <cstdint>
#include <string>

namespace {

void run(std::span<const std::uint8_t> data, std::size_t page_size, const evtx::template_library* borrowed) {
    evtx::carve_options opts;
    opts.page_size = page_size;
    opts.templates = borrowed;
    const evtx::carver c(data, opts);
    evtx::binxml_parser parser;
    std::string json, error;
    c.for_each_record([&](const evtx::carved_record& r) {
        error.clear();
        const evtx::dom_node doc = c.decode(r, parser, &error);
        json.clear();
        evtx::write_json(json, doc, r.rec);
    });
    (void)c.stats();
    (void)c.defects().size();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> bytes(data, size);
    run(bytes, 4096, nullptr);
    run(bytes, 0, nullptr);
    // The same data as a template source for itself.
    evtx::template_library lib;
    lib.add_image(bytes);
    run(bytes, 4096, &lib);
    return 0;
}
