// SPDX-License-Identifier: MIT
// Files built byte by byte: parsing, decoding, rendering, iteration, filters,
// integrity checks and carving, end to end.
#include "builder.hpp"
#include "framework.hpp"

#include "evtx/binxml.hpp"
#include "evtx/carve.hpp"
#include "evtx/events.hpp"
#include "evtx/file.hpp"
#include "evtx/filter.hpp"
#include "evtx/integrity.hpp"
#include "evtx/json.hpp"
#include "evtx/system.hpp"
#include "evtx/xml.hpp"

#include <map>
#include <string>

namespace {

std::string xml_of(evtx::file& f, std::uint64_t record_id) {
    std::string out;
    for (const evtx::event& e : evtx::events(f))
        if (e.rec->identifier == record_id) evtx::write_xml(out, e.root);
    return out;
}

std::map<std::uint64_t, std::string> all_xml(evtx::file& f) {
    std::map<std::uint64_t, std::string> out;
    for (const evtx::event& e : evtx::events(f)) evtx::write_xml(out[e.rec->identifier], e.root);
    return out;
}

void fix_chunk(unit::bytes& file, std::size_t chunk_at) {
    std::uint32_t free = 0;
    std::memcpy(&free, file.data() + chunk_at + 48, 4);
    unit::set32(file, chunk_at + 52, evtx::crc32(std::span<const std::uint8_t>(file.data() + chunk_at + 512, free - 512)));
    std::uint32_t st = evtx::crc32_begin();
    st = evtx::crc32_update(st, std::span<const std::uint8_t>(file.data() + chunk_at, 120));
    st = evtx::crc32_update(st, std::span<const std::uint8_t>(file.data() + chunk_at + 128, 384));
    unit::set32(file, chunk_at + 124, evtx::crc32_final(st));
}

const std::string kFirstRecordXml =
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Unit-Test-Provider'/><EventID>4242</EventID>"
    "<TimeCreated SystemTime='2025-01-01T00:00:01.0000000Z'/><EventRecordID>1</EventRecordID>"
    "<Channel>Application</Channel><Computer>TESTBOX</Computer></System>"
    "<EventData><Data Name='A'>value 1</Data><Data Name='B'>3</Data></EventData></Event>";

} // namespace

TEST(built_file_parses_and_walks) {
    const unit::bytes data = unit::simple_file(120, 50);
    evtx::file f;
    f.adopt(data);
    CHECK_EQ(f.chunks().size(), std::size_t{3});
    CHECK(f.header().checksum_valid());
    for (const auto& c : f.chunks()) {
        CHECK(c.header_checksum_valid());
        CHECK(c.records_checksum_valid());
    }
    std::uint64_t expect = 1;
    const std::size_t n = f.for_each_record([&](const evtx::record& r) {
        CHECK_EQ(r.identifier, expect);
        CHECK(r.size_trailer_matches);
        ++expect;
    });
    CHECK_EQ(n, std::size_t{120});
}

TEST(decoded_record_renders_windows_xml) {
    const unit::bytes data = unit::simple_file(3);
    evtx::file f;
    f.adopt(data);
    CHECK_EQ(xml_of(f, 1), kFirstRecordXml);
    // Record 2 refers back to the template and names record 1 defined.
    const std::string second = xml_of(f, 2);
    CHECK(second.find("<Data Name='A'>value 2</Data><Data Name='B'>6</Data>") != std::string::npos);
}

TEST(json_folds_named_data) {
    const unit::bytes data = unit::simple_file(1);
    evtx::file f;
    f.adopt(data);
    for (const evtx::event& e : evtx::events(f)) {
        const std::string json = evtx::to_json(e.root);
        CHECK(json.find("\"EventData\":{\"A\":\"value 1\",\"B\":3}") != std::string::npos);
        CHECK(json.find("\"EventRecordID\":1") != std::string::npos);
    }
}

TEST(iterators_and_system_properties) {
    const unit::bytes data = unit::simple_file(75, 20);
    evtx::file f;
    f.adopt(data);
    std::size_t n = 0;
    for (const evtx::record& r : f.records()) CHECK_EQ(r.identifier, ++n);
    CHECK_EQ(n, std::size_t{75});
    n = 0;
    for (const evtx::event& e : evtx::events(f)) {
        ++n;
        CHECK(e.error.empty());
        const evtx::system_properties s = evtx::read_system_properties(e.root);
        CHECK_EQ(s.record_id, e.rec->identifier);
        CHECK_EQ(s.event_id, std::uint32_t{4242});
        CHECK_EQ(s.provider_name, std::string("Unit-Test-Provider"));
        CHECK_EQ(s.computer, std::string("TESTBOX"));
    }
    CHECK_EQ(n, std::size_t{75});
}

TEST(filters_select_events) {
    const unit::bytes data = unit::simple_file(10);
    evtx::file f;
    f.adopt(data);
    evtx::event_filter by_data;
    by_data.data.push_back({"A", "value 7", true});
    evtx::event_filter by_id;
    by_id.event_ids.push_back({4242, 4242});
    evtx::event_filter wrong_id;
    wrong_id.event_ids.push_back({1, 100});
    evtx::event_filter by_time;
    by_time.since = evtx::parse_time("2025-01-01T00:00:03Z");
    by_time.until = evtx::parse_time("2025-01-01T00:00:05Z");
    std::size_t data_hits = 0, id_hits = 0, wrong_hits = 0, time_hits = 0;
    for (const evtx::event& e : evtx::events(f)) {
        data_hits += by_data.matches(e.root);
        id_hits += by_id.matches(e.root);
        wrong_hits += wrong_id.matches(e.root);
        time_hits += by_time.matches(e.root);
    }
    CHECK_EQ(data_hits, std::size_t{1});
    CHECK_EQ(id_hits, std::size_t{10});
    CHECK_EQ(wrong_hits, std::size_t{0});
    CHECK_EQ(time_hits, std::size_t{2});  // seconds 3 and 4; until is exclusive
}

TEST(integrity_clean_file_has_no_alerts) {
    const unit::bytes data = unit::simple_file(120, 50);
    evtx::file f;
    f.adopt(data);
    const evtx::integrity_report r = evtx::check_integrity(f);
    CHECK_EQ(r.count(evtx::finding_level::alert), std::size_t{0});
    CHECK_EQ(r.records, std::size_t{120});
    CHECK_EQ(r.missing_records, std::uint64_t{0});
}

TEST(integrity_finds_a_record_hidden_by_merging) {
    unit::bytes data = unit::simple_file(40, 40);
    evtx::record r10{}, r11{};
    {
        evtx::file f;
        f.adopt(data);
        f.for_each_record([&](const evtx::record& r) {
            if (r.identifier == 10) r10 = r;
            if (r.identifier == 11) r11 = r;
        });
    }
    // The DanderSpritz eventlogedit technique: record 10 swallows record 11.
    const auto merged = r10.size + r11.size;
    unit::set32(data, static_cast<std::size_t>(r10.file_offset) + 4, merged);
    unit::set32(data, static_cast<std::size_t>(r10.file_offset) + merged - 4, merged);
    fix_chunk(data, 4096);
    evtx::file f;
    f.adopt(data);
    CHECK(f.chunks()[0].records_checksum_valid());  // the edit hides from the CRC
    const evtx::integrity_report r = evtx::check_integrity(f);
    bool gap = false, hidden = false;
    for (const evtx::finding& x : r.findings) {
        if (x.check == "record_id_gap" && x.record_id == 11) gap = true;
        if (x.check == "hidden_record" && x.record_id == 11) hidden = true;
    }
    CHECK(gap);
    CHECK(hidden);
}

TEST(skipped_chunk_does_not_shift_the_others) {
    // Regression: a blank chunk before others once made every later chunk be
    // read against the wrong chunk's bytes.
    unit::bytes data = unit::simple_file(90, 30);
    const auto expected = [&] {
        evtx::file f;
        f.adopt(data);
        return all_xml(f);
    }();
    std::fill(data.begin() + 4096, data.begin() + 4096 + 65536, 0);  // blank chunk 0
    evtx::file f;
    f.adopt(data);
    const auto got = all_xml(f);
    CHECK_EQ(got.size(), std::size_t{60});
    for (const auto& [id, xml] : got) CHECK_EQ(xml, expected.at(id));
}

TEST(carver_finds_chunks_and_orphans) {
    const unit::bytes data = unit::simple_file(60, 30);
    const auto expected = [&] {
        evtx::file f;
        f.adopt(data);
        return all_xml(f);
    }();
    // Chunk 0 at an odd offset between junk; chunk 1 with its header wiped,
    // so its records are orphans that must be decoded in place.
    unit::bytes image(1001, 0xA5);
    image.insert(image.end(), data.begin() + 4096, data.begin() + 4096 + 65536);
    image.insert(image.end(), 333, 0x5A);
    const std::size_t wiped_at = image.size();
    image.insert(image.end(), data.begin() + 4096 + 65536, data.begin() + 4096 + 2 * 65536);
    std::fill(image.begin() + wiped_at, image.begin() + wiped_at + 512, 0);

    evtx::carve_options opts;
    opts.page_size = 0;  // one contiguous piece
    const evtx::carver c(image, opts);
    CHECK_EQ(c.chunks().size(), std::size_t{1});
    evtx::binxml_parser parser;
    std::map<std::uint64_t, std::string> got;
    c.for_each_record([&](const evtx::carved_record& r) {
        std::string error;
        const evtx::dom_node root = c.decode(r, parser, &error);
        CHECK(error.empty());
        evtx::write_xml(got[r.rec.identifier], root);
    });
    CHECK_EQ(got.size(), std::size_t{60});
    for (const auto& [id, xml] : got) CHECK_EQ(xml, expected.at(id));
    CHECK_EQ(c.stats().in_place, std::size_t{30});
}

TEST(detached_decoding_with_borrowed_templates) {
    const unit::bytes data = unit::simple_file(5);
    evtx::file f;
    f.adopt(data);
    evtx::template_library lib;
    CHECK_EQ(lib.add_chunk(f.chunk_bytes(0), f.chunks()[0].file_offset), std::size_t{1});
    const evtx::template_resolver resolve = [&lib](std::uint32_t id, const evtx::guid_bytes* g) {
        return lib.find(id, g);
    };
    for (const evtx::record& r : f.records()) {
        evtx::binxml_parser parser;
        std::string error;
        const evtx::dom_node root = parser.parse_detached(r, resolve, &error);
        CHECK(error.empty());
        std::string xml;
        evtx::write_xml(xml, root);
        if (r.identifier == 1) CHECK_EQ(xml, kFirstRecordXml);
        CHECK(xml.find("<EventRecordID>" + std::to_string(r.identifier) + "</EventRecordID>") != std::string::npos);
    }
}

TEST(a_template_that_is_not_the_records_is_refused) {
    unit::bytes data = unit::simple_file(3);
    // Record 3 names its template by id; change that id.
    evtx::record r3{};
    {
        evtx::file f;
        f.adopt(data);
        f.for_each_record([&](const evtx::record& r) { if (r.identifier == 3) r3 = r; });
    }
    const std::size_t id_at = static_cast<std::size_t>(r3.file_offset) + 24 + 4 + 2;
    data[id_at] ^= 0xFF;
    fix_chunk(data, 4096);
    evtx::file f;
    f.adopt(data);
    for (const evtx::event& e : evtx::events(f)) {
        if (e.rec->identifier != 3) continue;
        CHECK(!e.error.empty());
        CHECK(e.root.children.empty());  // nothing from a template that is not its own
    }
}
