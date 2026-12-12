// SPDX-License-Identifier: MIT
// evtxinfo -- validate an EVTX container and report its structure.
#include "evtx/carve.hpp"
#include "evtx/crc32.hpp"
#include "evtx/evt.hpp"
#include "evtx/file.hpp"
#include "evtx/integrity.hpp"
#include "evtx/json.hpp"
#include "evtx/mapped_file.hpp"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

void usage() {
    std::puts("usage: evtxinfo [options] <file> ...   (.evtx or legacy .evt; with -C, any data)\n"
              "  -r, --recover     carve chunk free space for deleted records\n"
              "  -s, --scan        locate chunks by signature scan\n"
              "  -v, --verbose     list every chunk\n"
              "  -d, --defects     list all defects (default: first 20)\n"
              "  -R, --records     list every record (id, time, origin)\n"
              "  -C, --carve       treat the input as raw data (memory image, disk\n"
              "                    region, any file) and report what can be recovered\n"
              "      --contiguous  with -C: the data is one piece, not memory pages\n"
              "  -I, --integrity   check for corruption and tampering: missing, hidden,\n"
              "                    renumbered and altered records, cleared logs, clock\n"
              "                    changes. Exit status 3 when there is an alert\n"
              "      --json        with -I: one JSON object per finding");
}

struct options {
    bool recover = false, scan = false, verbose = false, all_defects = false, list_records = false;
    bool carve = false, contiguous = false, integrity = false, json = false;
};

int report_evt(const std::string& path, const options& o) {
    evtx::evt_file f;
    try {
        f.open(path);
    } catch (const std::exception& e) {
        std::printf("%s: FAILED: %s\n", path.c_str(), e.what());
        return 1;
    }
    const auto& h = f.header();
    std::size_t live = 0, recovered = 0, split = 0;
    std::uint32_t first = 0, last = 0;
    f.for_each_record(
        [&](const evtx::evt_record& r) {
            if (r.origin != evtx::record_origin::sequential) {
                ++recovered;
                return;
            }
            if (live++ == 0) first = r.record_number;
            last = r.record_number;
            split += r.split;
        },
        o.recover);
    std::printf("=== %s (legacy .evt) ===\n", path.c_str());
    std::printf("  version              : %u.%u\n", h.major_version, h.minor_version);
    std::printf("  flags                : 0x%08x%s%s%s%s\n", h.flags, h.is_dirty() ? " DIRTY" : "",
                h.is_wrapped() ? " WRAPPED" : "", h.is_full() ? " FULL" : "", h.archive_set() ? " ARCHIVE" : "");
    std::printf("  ring                 : start %u, end %u, max size %u\n", h.start_offset, h.end_offset, h.max_size);
    std::printf("  record numbers       : oldest %u, next %u (header)\n", h.oldest_record_number,
                h.current_record_number);
    std::printf("  records              : %zu (%u..%u), %zu split across the end of the file\n", live, first, last,
                split);
    if (o.recover) std::printf("  recovered            : %zu overwritten records still whole\n", recovered);
    std::printf("  defects              : %zu\n", f.defects().size());
    for (const auto& d : f.defects())
        std::printf("    @%-10llu %s\n", static_cast<unsigned long long>(d.offset), d.detail.c_str());
    return 0;
}

int report_integrity(const std::string& path, const options& o) {
    evtx::file f;
    try {
        f.open(path);
    } catch (const std::exception& e) {
        std::printf("%s: FAILED: %s\n", path.c_str(), e.what());
        return 1;
    }
    const evtx::integrity_report r = evtx::check_integrity(f);

    if (o.json) {
        for (const evtx::finding& x : r.findings) {
            std::string line = "{\"file\":";
            evtx::write_json_string(line, path);
            line += ",\"level\":\"" + std::string(evtx::to_string(x.level)) + "\",\"check\":\"" + x.check +
                    "\",\"offset\":" + std::to_string(x.file_offset) + ",\"chunk\":" +
                    (x.chunk_index == evtx::kNoChunk ? std::string("null") : std::to_string(x.chunk_index)) +
                    ",\"record_id\":" + (x.record_id == 0 ? std::string("null") : std::to_string(x.record_id)) +
                    ",\"detail\":";
            evtx::write_json_string(line, x.detail);
            line += "}";
            std::puts(line.c_str());
        }
    } else {
        std::printf("=== %s: integrity ===\n", path.c_str());
        std::printf("  records              : %zu (%llu..%llu), %llu missing from the sequence\n", r.records,
                    static_cast<unsigned long long>(r.first_record_id),
                    static_cast<unsigned long long>(r.last_record_id),
                    static_cast<unsigned long long>(r.missing_records));
        std::printf("  free-space copies    : %zu (%zu identical to the live record, %zu older than the log, "
                    "%zu of another log, %zu undecodable)\n",
                    r.slack_records, r.slack_stale_copies, r.slack_older, r.slack_foreign, r.slack_unreadable);
        std::printf("  findings             : %zu alert(s), %zu warning(s), %zu info\n",
                    r.count(evtx::finding_level::alert), r.count(evtx::finding_level::warning),
                    r.count(evtx::finding_level::info));
        for (const evtx::finding& x : r.findings) {
            std::string where = "@" + std::to_string(x.file_offset);
            if (x.record_id != 0) where += " record " + std::to_string(x.record_id);
            std::printf("  [%-7s] %-24s %-26s %s\n", evtx::to_string(x.level), x.check.c_str(), where.c_str(),
                        x.detail.c_str());
        }
    }
    return r.count(evtx::finding_level::alert) != 0 ? 3 : 0;
}

int report_carve(const std::string& path, const options& o) {
    evtx::mapped_file data;
    try {
        data.open(path);
    } catch (const std::exception& e) {
        std::printf("%s: FAILED: %s\n", path.c_str(), e.what());
        return 1;
    }
    evtx::carve_options co;
    if (o.contiguous) co.page_size = 0;
    const evtx::carver cv(data.bytes(), co);
    const evtx::carve_stats s = cv.stats();

    std::size_t in_chunks = 0;
    cv.for_each_record([&](const evtx::carved_record& r) {
        if (r.source == evtx::carve_source::chunk) ++in_chunks;
    });
    std::size_t bad_header = 0;
    for (const auto& c : cv.chunks())
        if (!c.header.header_checksum_valid()) ++bad_header;

    std::printf("=== %s (carved) ===\n", path.c_str());
    std::printf("  size                 : %zu bytes\n", data.size());
    std::printf("  chunks found         : %zu (%zu with records CRC intact, %zu with header CRC mismatch)\n",
                s.chunks, s.chunks_with_intact_records, bad_header);
    std::printf("  records in chunks    : %zu\n", in_chunks);
    std::printf("  slack records        : %zu\n", s.slack);
    std::printf("  orphan records       : %zu (%zu decoded in place)\n", s.orphans, s.in_place);
    std::printf("  reconstructed        : %zu (slack and orphans, with borrowed templates)\n", s.reconstructed);
    std::printf("  unresolved           : %zu (raw values only)\n", s.unresolved);
    std::printf("  templates found      : %zu\n", s.templates);
    if (o.verbose) {
        for (const auto& c : cv.chunks())
            std::printf("  chunk @%-12llu records %llu..%llu  header CRC %s  records CRC %s  intact run %zu\n",
                        static_cast<unsigned long long>(c.header.file_offset),
                        static_cast<unsigned long long>(c.header.first_event_record_identifier),
                        static_cast<unsigned long long>(c.header.last_event_record_identifier),
                        c.header.header_checksum_valid() ? "OK" : "MISMATCH",
                        c.records_intact ? "OK" : "MISMATCH", c.intact_records);
    }
    return 0;
}

int report(const std::string& path, const options& o) {
    evtx::open_options oo;
    oo.recover_slack_records = o.recover;
    oo.scan_for_chunks       = o.scan;

    evtx::file f;
    try {
        f.open(path, oo);
    } catch (const std::exception& e) {
        std::printf("%s: FAILED: %s\n", path.c_str(), e.what());
        return 1;
    }

    const auto& h = f.header();
    std::printf("=== %s ===\n", path.c_str());
    std::printf("  size                 : %zu bytes\n", f.size());
    std::printf("  version              : %u.%u\n", h.major_version, h.minor_version);
    std::printf("  chunks (declared)    : %u\n", h.number_of_chunks);
    std::printf("  chunks (found)       : %zu\n", f.chunks().size());
    std::printf("  first/last chunk     : %llu / %llu\n",
                (unsigned long long)h.first_chunk_number, (unsigned long long)h.last_chunk_number);
    std::printf("  next record id       : %llu\n", (unsigned long long)h.next_record_identifier);
    std::printf("  flags                : 0x%08x%s%s\n", h.flags,
                h.is_dirty() ? " DIRTY" : "", h.is_full() ? " FULL" : "");
    std::printf("  header CRC32         : stored 0x%08x computed 0x%08x  %s\n",
                h.stored_checksum, h.computed_checksum, h.checksum_valid() ? "OK" : "MISMATCH");

    std::size_t bad_hdr = 0, bad_rec = 0, empty = 0;
    for (const auto& c : f.chunks()) {
        if (!c.header_checksum_valid())  ++bad_hdr;
        if (!c.records_checksum_valid()) ++bad_rec;
        if (c.is_empty())                ++empty;
    }
    std::printf("  chunk CRC32          : %zu header mismatch, %zu records mismatch\n", bad_hdr, bad_rec);
    std::printf("  chunks never written : %zu allocated-empty, %zu unallocated\n",
                empty, f.unallocated_chunks());

    if (o.verbose) {
        std::puts("  --- chunks ---");
        for (const auto& c : f.chunks()) {
            std::printf("  [%4u] off=0x%08llx recnum=%llu..%llu recid=%llu..%llu free=0x%04x hdr=%s rec=%s\n",
                        c.index, (unsigned long long)c.file_offset,
                        (unsigned long long)c.first_event_record_number,
                        (unsigned long long)c.last_event_record_number,
                        (unsigned long long)c.first_event_record_identifier,
                        (unsigned long long)c.last_event_record_identifier,
                        c.free_space_offset,
                        c.header_checksum_valid() ? "OK" : "BAD",
                        c.records_checksum_valid() ? "OK" : "BAD");
        }
    }

    std::size_t sequential = 0, slack = 0, trailer_bad = 0;
    std::uint64_t min_id = UINT64_MAX, max_id = 0, min_t = UINT64_MAX, max_t = 0;
    std::size_t payload_bytes = 0;

    const std::size_t n = f.for_each_record([&](const evtx::record& r) {
        if (r.origin == evtx::record_origin::sequential) ++sequential; else ++slack;
        if (!r.size_trailer_matches) ++trailer_bad;
        if (r.identifier   < min_id) min_id = r.identifier;
        if (r.identifier   > max_id) max_id = r.identifier;
        if (r.written_time != 0 && r.written_time < min_t) min_t = r.written_time;
        if (r.written_time > max_t) max_t = r.written_time;
        payload_bytes += r.payload.size();

        if (o.list_records)
            std::printf("    rec %-10llu %s  %-10s off=0x%08llx size=%u\n",
                        (unsigned long long)r.identifier,
                        evtx::filetime_to_iso8601(r.written_time).c_str(),
                        evtx::to_string(r.origin),
                        (unsigned long long)r.file_offset, r.size);
    });

    std::printf("  records              : %zu total (%zu sequential, %zu recovered)\n", n, sequential, slack);
    if (n > 0) {
        std::printf("  record id range      : %llu .. %llu\n",
                    (unsigned long long)min_id, (unsigned long long)max_id);
        std::printf("  time range           : %s .. %s\n",
                    evtx::filetime_to_iso8601(min_t == UINT64_MAX ? 0 : min_t).c_str(),
                    evtx::filetime_to_iso8601(max_t).c_str());
        std::printf("  binxml payload       : %zu bytes (avg %zu/record)\n", payload_bytes, payload_bytes / n);
    }
    if (trailer_bad) std::printf("  size trailer mismatch: %zu records\n", trailer_bad);

    const auto& defects = f.defects();
    if (!defects.empty()) {
        const std::size_t show = o.all_defects ? defects.size() : (defects.size() < 20 ? defects.size() : 20);
        std::printf("  defects              : %zu\n", defects.size());
        for (std::size_t i = 0; i < show; ++i) {
            const auto& d = defects[i];
            std::printf("    [chunk %4u @0x%08llx] %s: %s\n", d.chunk_index,
                        (unsigned long long)d.offset, evtx::to_string(d.code), d.detail.c_str());
        }
        if (show < defects.size()) std::printf("    ... %zu more (use -d)\n", defects.size() - show);
    }
    std::puts("");
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    options o;
    std::vector<std::string> paths;

    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if      (!std::strcmp(a, "-r") || !std::strcmp(a, "--recover")) o.recover = true;
        else if (!std::strcmp(a, "-s") || !std::strcmp(a, "--scan"))    o.scan = true;
        else if (!std::strcmp(a, "-v") || !std::strcmp(a, "--verbose")) o.verbose = true;
        else if (!std::strcmp(a, "-d") || !std::strcmp(a, "--defects")) o.all_defects = true;
        else if (!std::strcmp(a, "-R") || !std::strcmp(a, "--records")) o.list_records = true;
        else if (!std::strcmp(a, "-C") || !std::strcmp(a, "--carve"))   o.carve = true;
        else if (!std::strcmp(a, "--contiguous"))                       o.contiguous = true;
        else if (!std::strcmp(a, "-I") || !std::strcmp(a, "--integrity")) o.integrity = true;
        else if (!std::strcmp(a, "--json"))                             o.json = true;
        else if (!std::strcmp(a, "-h") || !std::strcmp(a, "--help"))    { usage(); return 0; }
        else if (a[0] == '-')                                           { usage(); return 2; }
        else paths.emplace_back(a);
    }

    if (paths.empty()) { usage(); return 2; }

    int rc = 0;
    for (const auto& p : paths) {
        evtx::mapped_file probe;
        bool evt = false;
        try {
            probe.open(p);
            evt = evtx::looks_like_evt(probe.bytes());
        } catch (const std::exception&) {
        }
        probe.close();
        rc |= o.integrity ? report_integrity(p, o)
              : o.carve   ? report_carve(p, o)
              : evt       ? report_evt(p, o)
                          : report(p, o);
    }
    return rc;
}
