// SPDX-License-Identifier: MIT
// Writing .evtx files: a copy, whole or filtered, reads back as exactly the
// events chosen, in a file whose structure and checksums check out.
#include "builder.hpp"
#include "framework.hpp"

#include "evtx/error.hpp"
#include "evtx/events.hpp"
#include "evtx/file.hpp"
#include "evtx/filter.hpp"
#include "evtx/writer.hpp"
#include "evtx/xml.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace {

/// A file in the temp directory, gone before and after the test.
struct temp_file {
    std::filesystem::path path;
    explicit temp_file(const char* name) : path(std::filesystem::temp_directory_path() / name) {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
    ~temp_file() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

std::vector<std::uint8_t> read_all(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/// Every event's XML, keyed by its EventRecordID.
std::map<std::uint64_t, std::string> by_event_record_id(evtx::file& f) {
    std::map<std::uint64_t, std::string> out;
    for (const evtx::event& e : evtx::events(f)) {
        const evtx::dom_node* event = e.root.child("Event");
        const evtx::dom_node* system = event != nullptr ? event->child("System") : nullptr;
        const evtx::dom_node* id = system != nullptr ? system->child("EventRecordID") : nullptr;
        evtx::write_xml(out[id != nullptr ? std::stoull(id->text.to_string()) : 0], e.root);
    }
    return out;
}

/// Header and chunk checksums all valid, nothing reported wrong, records
/// numbered 1, 2, 3, ... -- as Windows numbers its exports.
void check_structure(evtx::file& f) {
    CHECK(f.header().checksum_valid());
    CHECK_EQ(f.defects().size(), std::size_t{0});
    for (const auto& c : f.chunks()) {
        CHECK(c.header_checksum_valid());
        CHECK(c.records_checksum_valid());
    }
    std::uint64_t expect = 1;
    f.for_each_record([&](const evtx::record& r) {
        CHECK_EQ(r.identifier, expect);
        CHECK(r.size_trailer_matches);
        CHECK_EQ(r.size % 8, std::uint32_t{0});
        ++expect;
    });
    CHECK_EQ(f.header().next_record_identifier, expect);
}

} // namespace

TEST(writer_copies_a_whole_log) {
    const unit::bytes data = unit::simple_file(120, 50);
    evtx::file source;
    source.adopt(data);
    temp_file out("evtxlib-unit-whole.evtx");

    const evtx::write_result r = evtx::write_filtered(source, evtx::event_filter{}, out.path);
    CHECK_EQ(r.written, std::size_t{120});
    CHECK_EQ(r.failed, std::size_t{0});

    evtx::file copy(out.path);
    check_structure(copy);
    CHECK(by_event_record_id(copy) == by_event_record_id(source));
}

TEST(writer_keeps_exactly_what_the_filter_selects) {
    const unit::bytes data = unit::simple_file(300, 40);
    evtx::file source;
    source.adopt(data);
    evtx::event_filter keep;
    keep.record_ids = {{10, 20}, {250, 260}};
    temp_file out("evtxlib-unit-filtered.evtx");

    const evtx::write_result r = evtx::write_filtered(source, keep, out.path);
    CHECK_EQ(r.written, std::size_t{22});
    CHECK_EQ(r.filtered, std::size_t{278});

    std::map<std::uint64_t, std::string> expected = by_event_record_id(source);
    std::erase_if(expected, [](const auto& kv) {
        return !((kv.first >= 10 && kv.first <= 20) || (kv.first >= 250 && kv.first <= 260));
    });
    evtx::file copy(out.path);
    check_structure(copy);
    CHECK(by_event_record_id(copy) == expected);
}

TEST(writer_starts_a_new_chunk_when_one_fills) {
    // Records from 30 source chunks: more than one chunk's worth, so each new
    // chunk has to define the template and names again.
    const unit::bytes data = unit::simple_file(1500, 50);
    evtx::file source;
    source.adopt(data);
    temp_file out("evtxlib-unit-chunks.evtx");

    CHECK_EQ(evtx::write_filtered(source, evtx::event_filter{}, out.path).written, std::size_t{1500});
    evtx::file copy(out.path);
    CHECK(copy.chunks().size() > 1);
    CHECK(copy.chunks().size() < source.chunks().size());  // one template per chunk, not one per source chunk
    check_structure(copy);
    CHECK(by_event_record_id(copy) == by_event_record_id(source));
}

TEST(writer_writes_an_empty_log_as_windows_does) {
    const unit::bytes data = unit::simple_file(10);
    evtx::file source;
    source.adopt(data);
    evtx::event_filter keep;
    keep.event_ids = {{1, 1}};  // no event has id 1
    temp_file out("evtxlib-unit-empty.evtx");

    CHECK_EQ(evtx::write_filtered(source, keep, out.path).written, std::size_t{0});
    // One empty chunk after the header, as an empty log exported by Windows.
    CHECK_EQ(std::filesystem::file_size(out.path), std::uintmax_t{4096 + 65536});
    evtx::file copy(out.path);
    check_structure(copy);
    CHECK_EQ(copy.chunks().size(), std::size_t{1});
    CHECK_EQ(copy.for_each_record([](const evtx::record&) {}), std::size_t{0});
}

TEST(writer_never_replaces_a_file) {
    temp_file out("evtxlib-unit-existing.evtx");
    { std::ofstream(out.path) << "x"; }
    bool refused = false;
    try {
        evtx::evtx_writer w(out.path);
    } catch (const evtx::io_error&) {
        refused = true;
    }
    CHECK(refused);
    CHECK_EQ(std::filesystem::file_size(out.path), std::uintmax_t{1});
}

TEST(writer_removes_a_file_it_did_not_finish) {
    temp_file out("evtxlib-unit-unfinished.evtx");
    { evtx::evtx_writer w(out.path); }
    CHECK(!std::filesystem::exists(out.path));
}

TEST(writer_in_memory_makes_the_same_bytes_as_on_disk) {
    const unit::bytes data = unit::simple_file(1500, 50);
    evtx::file source;
    source.adopt(data);
    evtx::event_filter keep;
    keep.record_ids = {{10, 20}, {250, 1400}};
    temp_file on_disk("evtxlib-unit-memory.evtx");
    CHECK_EQ(evtx::write_filtered(source, keep, on_disk.path).written, std::size_t{1162});

    evtx::evtx_writer out;  // in memory: no file anywhere
    const evtx::write_result r = evtx::write_filtered(source, keep, out);
    CHECK_EQ(r.written, std::size_t{1162});
    CHECK_EQ(r.filtered, std::size_t{338});
    const std::vector<std::uint8_t> log = out.take();
    CHECK(log == read_all(on_disk.path));

    // It reads back, from memory, as exactly the events chosen.
    evtx::file copy;
    copy.adopt(log);
    check_structure(copy);
    CHECK(copy.chunks().size() > 1);
    std::map<std::uint64_t, std::string> expected = by_event_record_id(source);
    std::erase_if(expected, [](const auto& kv) {
        return !((kv.first >= 10 && kv.first <= 20) || (kv.first >= 250 && kv.first <= 1400));
    });
    CHECK(by_event_record_id(copy) == expected);
}

TEST(writer_in_memory_hands_the_log_over_once) {
    evtx::evtx_writer out;
    const std::vector<std::uint8_t> log = out.take();  // finished first: an empty log
    CHECK_EQ(log.size(), std::size_t{4096 + 65536});
    evtx::file copy;
    copy.adopt(log);
    check_structure(copy);
    CHECK(out.take().empty());  // nothing kept
    bool after_finish = false;
    try {
        out.add(std::span<const std::uint8_t>{}, evtx::record{});
    } catch (const std::logic_error&) {
        after_finish = true;
    }
    CHECK(after_finish);

    temp_file on_disk("evtxlib-unit-take.evtx");
    evtx::evtx_writer to_file(on_disk.path);
    bool refused = false;
    try {
        (void)to_file.take();
    } catch (const std::logic_error&) {
        refused = true;
    }
    CHECK(refused);
}

TEST(writer_merges_logs_into_one_in_memory) {
    const unit::bytes a = unit::simple_file(100, 50);
    const unit::bytes b = unit::simple_file(80, 40);
    evtx::file first, second;
    first.adopt(a);
    second.adopt(b);
    evtx::event_filter odd;
    odd.custom = [](const evtx::dom_node&, const evtx::filter_context& ctx) { return ctx.rec->identifier % 2 == 1; };

    evtx::evtx_writer out;
    CHECK_EQ(evtx::write_filtered(first, odd, out).written, std::size_t{50});
    CHECK_EQ(evtx::write_filtered(second, evtx::event_filter{}, out).written, std::size_t{80});
    CHECK_EQ(out.records(), std::size_t{130});
    const std::vector<std::uint8_t> log = out.take();
    evtx::file copy;
    copy.adopt(log);
    check_structure(copy);
    CHECK_EQ(copy.for_each_record([](const evtx::record&) {}), std::size_t{130});
}
