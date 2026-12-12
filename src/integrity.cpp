// SPDX-License-Identifier: MIT
#include "evtx/integrity.hpp"
#include "evtx/binxml.hpp"
#include "evtx/carve.hpp"
#include "evtx/system.hpp"
#include "evtx/xml.hpp"
#include "instance.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <optional>
#include <unordered_map>
#include <utility>

namespace evtx {
namespace {

std::string hex(std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%08llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string span_text(std::uint64_t ticks) {
    const std::uint64_t seconds = ticks / 10'000'000;
    char buf[64];
    if (seconds >= 86400)
        std::snprintf(buf, sizeof(buf), "%llu d %llu h", static_cast<unsigned long long>(seconds / 86400),
                      static_cast<unsigned long long>(seconds % 86400 / 3600));
    else if (seconds >= 3600)
        std::snprintf(buf, sizeof(buf), "%llu h %llu min", static_cast<unsigned long long>(seconds / 3600),
                      static_cast<unsigned long long>(seconds % 3600 / 60));
    else
        std::snprintf(buf, sizeof(buf), "%llu min %llu s", static_cast<unsigned long long>(seconds / 60),
                      static_cast<unsigned long long>(seconds % 60));
    return buf;
}

/// Caps each check at a number of findings and counts the rest.
class collector {
public:
    collector(integrity_report& report, std::size_t cap) : report_(report), cap_(cap) {}

    void add(finding_level level, const char* check, std::uint64_t offset, std::uint32_t chunk,
             std::uint64_t record_id, std::string detail) {
        auto& [count, worst] = counts_[check];
        if (count == 0 || level > worst) worst = level;
        if (++count > cap_) return;
        report_.findings.push_back(finding{level, check, offset, chunk, record_id, std::move(detail)});
    }

    void finish() {
        for (const auto& [check, entry] : counts_)
            if (entry.first > cap_)
                report_.findings.push_back(finding{entry.second, check, 0, kNoChunk, 0,
                                                   std::to_string(entry.first - cap_) + " more like the above"});
    }

private:
    integrity_report& report_;
    std::size_t cap_;
    std::map<std::string, std::pair<std::size_t, finding_level>> counts_;
};

// ---------------------------------------------------------------------------
// Events that bear on the integrity of a log.
// ---------------------------------------------------------------------------

struct watched_event {
    const char* provider;
    std::uint32_t event_id;
    finding_level level;
    const char* check;
    const char* what;
    const char* fields[5];
};

constexpr watched_event kWatched[] = {
    {"Microsoft-Windows-Eventlog", 104, finding_level::alert, "log_cleared", "a log was cleared",
     {"Channel", "SubjectUserName", "SubjectDomainName", "BackupPath", nullptr}},
    {"Microsoft-Windows-Eventlog", 1102, finding_level::alert, "log_cleared", "the security log was cleared",
     {"SubjectUserName", "SubjectDomainName", "SubjectUserSid", "SubjectLogonId", nullptr}},
    {"Microsoft-Windows-Eventlog", 1100, finding_level::warning, "logging_stopped",
     "the event logging service shut down", {nullptr}},
    {"Microsoft-Windows-Eventlog", 1101, finding_level::warning, "events_dropped",
     "audit events were dropped by the transport", {nullptr}},
    {"Microsoft-Windows-Eventlog", 1104, finding_level::info, "log_full", "the security log is full", {nullptr}},
    {"Microsoft-Windows-Eventlog", 1105, finding_level::info, "log_archived", "the log was archived automatically",
     {"Channel", "BackupPath", nullptr}},
    {"Microsoft-Windows-Security-Auditing", 4719, finding_level::warning, "audit_policy_changed",
     "the system audit policy was changed",
     {"SubjectUserName", "SubjectDomainName", "SubcategoryGuid", "AuditPolicyChanges", nullptr}},
    {"Microsoft-Windows-Security-Auditing", 4616, finding_level::info, "time_changed", "the system time was changed",
     {"PreviousTime", "NewTime", "SubjectUserName", "ProcessName", nullptr}},
    {"Microsoft-Windows-Kernel-General", 1, finding_level::info, "time_changed", "the system time was changed",
     {"OldTime", "NewTime", "Reason", "ProcessName", nullptr}},
    {"EventLog", 6008, finding_level::info, "unexpected_shutdown", "the previous system shutdown was unexpected",
     {nullptr}},
};

std::optional<std::uint64_t> filetime_of(const value* v) {
    if (v == nullptr || base_type(static_cast<std::uint8_t>(v->type())) != value_type::filetime_type)
        return std::nullopt;
    if (const auto* raw = std::get_if<std::uint64_t>(&v->data())) return *raw;
    return std::nullopt;
}

/// Text of a value for a one-line summary: no direction marks (6008 dates
/// carry U+200E), and nothing very long.
std::string brief(const value& v) {
    std::string s = v.to_string();
    for (const char* mark : {"\xE2\x80\x8E", "\xE2\x80\x8F"}) {
        for (std::size_t at; (at = s.find(mark)) != std::string::npos;) s.erase(at, 3);
    }
    if (s.size() > 120) s = s.substr(0, 117) + "...";
    return s;
}

std::string describe_event(const watched_event& w, const dom_node& doc, const system_properties& sys) {
    std::string detail = std::string(w.what) + " (" + sys.time_created + ")";
    bool any = false;
    for (const char* name : w.fields) {
        if (name == nullptr) break;
        if (const value* v = data_field(doc, name); v != nullptr && !v->is_null()) {
            detail += any ? ", " : ": ";
            detail += std::string(name) + "=" + brief(*v);
            any = true;
        }
    }
    if (w.fields[0] == nullptr) {
        // Classic events: unnamed inserts.
        std::string joined;
        for (const value* v : data_values(doc)) {
            if (v == nullptr || v->is_null() || v->to_string().empty()) continue;
            if (!joined.empty()) joined += " ";
            joined += brief(*v);
        }
        if (!joined.empty()) detail += ": " + joined;
    }
    if (std::string_view(w.check) == "time_changed") {
        const auto before = filetime_of(data_field(doc, "OldTime") ? data_field(doc, "OldTime")
                                                                   : data_field(doc, "PreviousTime"));
        const auto after = filetime_of(data_field(doc, "NewTime"));
        if (before && after && *before != *after)
            detail += *after > *before ? "; clock moved forward " + span_text(*after - *before)
                                       : "; clock moved BACK " + span_text(*before - *after);
    }
    return detail;
}

// ---------------------------------------------------------------------------
// Decoding a record that may be superseded: in its chunk with strict types,
// else detached with templates from elsewhere in the file.
// ---------------------------------------------------------------------------

struct decoded {
    bool ok = false;
    std::string xml;
    system_properties sys;
    /// (path, text) for every element text and attribute, for diffing.
    std::vector<std::pair<std::string, std::string>> flat;
};

void flatten(const dom_node& n, const std::string& path, std::vector<std::pair<std::string, std::string>>& out) {
    for (const auto& [name, v] : n.attributes) out.emplace_back(path + "/@" + std::string(name), v.to_string());
    if (n.has_text) out.emplace_back(path, n.text.to_string());
    std::map<std::string_view, int> seen;
    for (const dom_node& c : n.children) {
        std::string segment(c.name);
        if (const value* key = c.attribute("Name"); key != nullptr) segment += "[" + key->to_string() + "]";
        else if (int k = seen[c.name]++; k > 0) segment += "[" + std::to_string(k + 1) + "]";
        flatten(c, path + "/" + segment, out);
    }
}

decoded fill(const dom_node& doc) {
    decoded d;
    d.ok = true;
    d.xml = to_xml(doc);
    d.sys = read_system_properties(doc);
    flatten(doc, "", d.flat);
    return d;
}

decoded decode_record(file& f, const record& r, const template_resolver& resolve) {
    binxml_parser parser;
    std::string error;
    parser.set_chunk(f.chunk_bytes(r.chunk_index), f.chunks()[r.chunk_index].file_offset);
    parser.set_strict_types(r.origin != record_origin::sequential);
    {
        const dom_node doc = parser.parse_lenient(r, &error);
        if (error.empty() && doc.child("Event") != nullptr) return fill(doc);
    }
    if (r.payload.empty()) return {};
    error.clear();
    const dom_node doc = parser.parse_detached(r, resolve, &error);
    if (error.empty() && doc.child("Event") != nullptr) return fill(doc);
    return {};
}

std::string summary(const decoded& d) {
    if (!d.ok) return "content undecodable";
    return d.sys.provider_name + " event " + std::to_string(d.sys.event_id) + " of " + d.sys.time_created;
}

std::string differences(const decoded& was, const decoded& now) {
    std::map<std::string, std::string> before(was.flat.begin(), was.flat.end());
    std::map<std::string, std::string> after(now.flat.begin(), now.flat.end());
    std::string out;
    std::size_t shown = 0, total = 0;
    const auto note = [&](const std::string& path, const std::string* a, const std::string* b) {
        ++total;
        if (shown++ >= 4) return;
        const auto cut = [](const std::string* s) {
            if (s == nullptr) return std::string("(absent)");
            return "'" + (s->size() > 60 ? s->substr(0, 57) + "..." : *s) + "'";
        };
        if (!out.empty()) out += "; ";
        out += path + ": " + cut(a) + " -> " + cut(b);
    };
    for (const auto& [path, text] : before) {
        const auto it = after.find(path);
        if (it == after.end()) note(path, &text, nullptr);
        else if (it->second != text) note(path, &text, &it->second);
    }
    for (const auto& [path, text] : after)
        if (before.find(path) == before.end()) note(path, nullptr, &text);
    if (total > 4) out += "; and " + std::to_string(total - 4) + " more";
    return out;
}

} // namespace

const char* to_string(finding_level level) noexcept {
    switch (level) {
        case finding_level::info:    return "info";
        case finding_level::warning: return "warning";
        case finding_level::alert:   return "alert";
    }
    return "unknown";
}

std::size_t integrity_report::count(finding_level level) const noexcept {
    return static_cast<std::size_t>(
        std::count_if(findings.begin(), findings.end(), [level](const finding& f) { return f.level == level; }));
}

integrity_report check_integrity(file& f, const integrity_options& opts) {
    integrity_report report;
    collector out(report, opts.max_per_check);

    template_library library;
    for (std::size_t i = 0; i < f.chunks().size(); ++i) library.add_chunk(f.chunk_bytes(i), f.chunks()[i].file_offset);
    const template_resolver resolve = [&library](std::uint32_t id, const guid_bytes* g) { return library.find(id, g); };

    // ---- file header -------------------------------------------------------
    const file_header& h = f.header();
    if (!h.checksum_valid())
        out.add(finding_level::alert, "file_header_crc", 0, kNoChunk, 0,
                "file header CRC32 mismatch: stored " + hex(h.stored_checksum) + ", computed " +
                    hex(h.computed_checksum));
    if (h.is_dirty())
        out.add(finding_level::info, "file_dirty", 0, kNoChunk, 0,
                "the log was not closed cleanly, as expected of a copy taken from a running system");

    // ---- chunks and their records -------------------------------------------
    struct run {
        std::uint64_t first, last;
        std::uint32_t chunk;
        std::uint64_t offset;
    };
    std::vector<run> runs;
    std::vector<record> live;
    std::vector<record> hidden;

    for (std::size_t i = 0; i < f.chunks().size(); ++i) {
        const chunk_header& ch = f.chunks()[i];
        const auto bytes = f.chunk_bytes(i);
        const auto ci = static_cast<std::uint32_t>(i);

        if (!ch.header_checksum_valid())
            out.add(finding_level::alert, "chunk_header_crc", ch.file_offset, ci, 0,
                    "chunk header CRC32 mismatch: the header was changed without updating its checksum, or is "
                    "damaged");
        if (!ch.records_checksum_valid())
            out.add(finding_level::alert, "chunk_records_crc", ch.file_offset, ci, 0,
                    "chunk records CRC32 mismatch: record data was changed without updating the checksum, or is "
                    "damaged");

        std::vector<record> recs;
        try {
            walk_chunk_records(bytes, ch, [&](const record& r) { recs.push_back(r); });
        } catch (const parse_error& e) {
            out.add(finding_level::warning, "chunk_walk", e.offset(), ci, 0, e.what());
        }
        if (recs.empty()) continue;

        for (std::size_t k = 0; k < recs.size(); ++k) {
            const record& r = recs[k];
            if (!r.size_trailer_matches)
                out.add(finding_level::alert, "record_size_trailer", r.file_offset, ci, r.identifier,
                        "the record's trailing copy of its size disagrees with its header");
            if (k > 0) {
                const record& p = recs[k - 1];
                if (r.identifier > p.identifier + 1) {
                    report.missing_records += r.identifier - p.identifier - 1;
                    out.add(finding_level::alert, "record_id_gap", r.file_offset, ci, p.identifier + 1,
                            "records " + std::to_string(p.identifier + 1) + ".." + std::to_string(r.identifier - 1) +
                                " are missing between two adjacent records of one chunk");
                } else if (r.identifier <= p.identifier) {
                    out.add(finding_level::alert, "record_id_order", r.file_offset, ci, r.identifier,
                            "record " + std::to_string(r.identifier) + " follows record " +
                                std::to_string(p.identifier));
                }
            }

            // What lies after the record's content. Every record in the
            // samples ends its content with EOF and fewer than 8 bytes of
            // padding; a deleted record merged into the one before it leaves
            // the deleted record, whole, in that gap.
            const auto payload = r.payload;
            const auto in = detail::parse_instance(payload, 0, payload.size());
            if (!in || in->end >= payload.size() || payload[in->end] != 0x00) continue;
            const std::size_t content_end = in->end + 1;
            const std::size_t spare = payload.size() - content_end;
            if (spare < 8) continue;

            // Scan the unused end in chunk coordinates. A record swallowed by
            // enlarging the one before it ends exactly where the enlarged
            // record ends, and its own trailing-size slot is now the enlarged
            // record's trailer -- so there it is accepted whatever that slot
            // says; elsewhere its trailer has to agree as usual.
            const auto rec_at = static_cast<std::size_t>(r.file_offset - ch.file_offset);
            const std::size_t outer_end = rec_at + r.size;
            bool found = false;
            for (std::size_t pos = rec_at + record_offsets::payload + content_end; pos + kRecordMinSize <= outer_end;
                 ++pos) {
                if (detail::load<std::uint32_t>(bytes, pos) != kRecordSignature) continue;
                const auto size = detail::load<std::uint32_t>(bytes, pos + record_offsets::size);
                if (size < kRecordMinSize || size > outer_end - pos) continue;
                const auto written = detail::load<std::uint64_t>(bytes, pos + record_offsets::written_time);
                if (!plausible_record_time(written)) continue;
                const auto trailer = detail::load<std::uint32_t>(bytes, pos + size - kRecordTrailerSize);
                if (trailer != size && pos + size != outer_end) continue;

                found = true;
                record inner{};
                inner.identifier = detail::load<std::uint64_t>(bytes, pos + record_offsets::identifier);
                inner.written_time = written;
                inner.size = size;
                inner.file_offset = ch.file_offset + pos;
                inner.chunk_index = ci;
                inner.chunk_offset = ch.file_offset;
                inner.payload_offset = pos + record_offsets::payload;
                inner.payload = bytes.subspan(inner.payload_offset, size - record_offsets::payload - kRecordTrailerSize);
                inner.size_trailer_matches = trailer == size;
                inner.origin = record_origin::slack;
                hidden.push_back(inner);
                out.add(finding_level::alert, "hidden_record", inner.file_offset, ci, inner.identifier,
                        "record " + std::to_string(inner.identifier) + " lies inside the unused end of record " +
                            std::to_string(r.identifier) +
                            ": a deleted record, hidden by enlarging the record before it");
                pos += size - 1;
            }
            if (!found)
                out.add(finding_level::warning, "record_trailing_bytes", r.file_offset, ci, r.identifier,
                        std::to_string(spare) + " bytes follow the end of the record's content (normally fewer "
                                                "than 8)");
        }

        if (ch.first_event_record_identifier != recs.front().identifier ||
            ch.last_event_record_identifier != recs.back().identifier)
            out.add(finding_level::warning, "chunk_record_range", ch.file_offset, ci, 0,
                    "chunk header lists records " + std::to_string(ch.first_event_record_identifier) + ".." +
                        std::to_string(ch.last_event_record_identifier) + ", the chunk holds " +
                        std::to_string(recs.front().identifier) + ".." + std::to_string(recs.back().identifier));
        const auto last_at = static_cast<std::uint32_t>(recs.back().file_offset - ch.file_offset);
        if (ch.last_event_record_data_offset != last_at)
            out.add(finding_level::warning, "chunk_last_record_offset", ch.file_offset, ci, 0,
                    "chunk header places the last record at " + std::to_string(ch.last_event_record_data_offset) +
                        ", it is at " + std::to_string(last_at));
        if (ch.free_space_offset != last_at + recs.back().size)
            out.add(finding_level::warning, "chunk_free_space", ch.file_offset, ci, 0,
                    "chunk header puts free space at " + std::to_string(ch.free_space_offset) +
                        ", the last record ends at " + std::to_string(last_at + recs.back().size));

        runs.push_back(run{recs.front().identifier, recs.back().identifier, ci, ch.file_offset});
        live.insert(live.end(), recs.begin(), recs.end());
    }

    // ---- across chunks --------------------------------------------------------
    std::sort(runs.begin(), runs.end(), [](const run& a, const run& b) { return a.first < b.first; });
    for (std::size_t k = 1; k < runs.size(); ++k) {
        const run& a = runs[k - 1];
        const run& b = runs[k];
        if (b.first > a.last + 1) {
            report.missing_records += b.first - a.last - 1;
            out.add(finding_level::alert, "record_id_gap", b.offset, b.chunk, a.last + 1,
                    "records " + std::to_string(a.last + 1) + ".." + std::to_string(b.first - 1) +
                        " are missing between chunks");
        } else if (b.first <= a.last) {
            out.add(finding_level::alert, "record_id_order", b.offset, b.chunk, b.first,
                    "chunk starting at record " + std::to_string(b.first) + " overlaps one ending at " +
                        std::to_string(a.last));
        }
    }
    report.records = live.size();
    if (!runs.empty()) {
        report.first_record_id = runs.front().first;
        report.last_record_id = runs.back().last;
        if (h.next_record_identifier != report.last_record_id + 1)
            out.add(h.is_dirty() ? finding_level::info : finding_level::warning, "next_record_id", 0, kNoChunk, 0,
                    "file header gives the next record number as " + std::to_string(h.next_record_identifier) +
                        ", the last record is " + std::to_string(report.last_record_id));
    }

    // ---- events ---------------------------------------------------------------------
    struct clock_change {
        std::uint64_t record;
        std::string text;
    };
    std::vector<clock_change> clock_changes;
    std::string log_channel;  // the channel most live records name
    if (opts.examine_events) {
        std::map<std::string, std::size_t> channels;
        binxml_parser parser;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> numbering;  // record number, EventRecordID
        numbering.reserve(live.size());
        for (const record& r : live) {
            parser.set_chunk(f.chunk_bytes(r.chunk_index), f.chunks()[r.chunk_index].file_offset);
            std::string error;
            const dom_node doc = parser.parse_lenient(r, &error);
            if (doc.child("Event") == nullptr) continue;
            const system_properties sys = read_system_properties(doc);
            numbering.emplace_back(r.identifier, sys.record_id);
            ++channels[sys.channel];
            for (const watched_event& w : kWatched) {
                if (sys.event_id != w.event_id || sys.provider_name != w.provider) continue;
                std::string text = describe_event(w, doc, sys);
                if (std::string_view(w.check) == "time_changed") clock_changes.push_back({r.identifier, text});
                out.add(w.level, w.check, r.file_offset, r.chunk_index, r.identifier, std::move(text));
            }
        }

        std::size_t most = 0;
        for (const auto& [name, n] : channels)
            if (n > most) {
                most = n;
                log_channel = name;
            }

        // EventRecordID runs in step with the record numbers: equal in a live
        // log, at a constant distance in an exported one. A change in that
        // distance means records were renumbered or EventRecordIDs rewritten.
        std::sort(numbering.begin(), numbering.end());
        for (std::size_t k = 1; k < numbering.size(); ++k) {
            const auto& [n0, e0] = numbering[k - 1];
            const auto& [n1, e1] = numbering[k];
            if (e1 - e0 == n1 - n0) continue;
            out.add(finding_level::warning, "event_record_id_shift", 0, kNoChunk, n1,
                    "from record " + std::to_string(n0) + " to " + std::to_string(n1) + " EventRecordID goes from " +
                        std::to_string(e0) + " to " + std::to_string(e1) +
                        ": records were renumbered, or events are missing that the numbering hides");
        }
    }

    // ---- write order ------------------------------------------------------------
    // Windows writes records in arrival order, stamped with the system time.
    // Two shapes break that. A single record stamped ahead of both neighbours
    // is an oddity of that record (on the sample machine, every one of 17 is
    // EventLog 6013, "system uptime", written at boot). A drop that persists
    // means the clock went back: a recorded clock change nearby explains it;
    // without one it is what a manually set-back clock, or reordered records,
    // look like.
    std::vector<const record*> by_number;
    by_number.reserve(live.size());
    for (const record& r : live) by_number.push_back(&r);
    std::sort(by_number.begin(), by_number.end(),
              [](const record* a, const record* b) { return a->identifier < b->identifier; });
    for (std::size_t k = 1; k < by_number.size(); ++k) {
        const record* prev = by_number[k - 1];
        const record* cur = by_number[k];
        if (prev->written_time <= cur->written_time + opts.time_tolerance) continue;

        if (k >= 2 && by_number[k - 2]->written_time <= cur->written_time + opts.time_tolerance) {
            const std::uint64_t around = std::max(by_number[k - 2]->written_time, cur->written_time);
            const decoded spike = decode_record(f, *prev, resolve);
            // Only the known case is benign; any other record stamped ahead of
            // its neighbours is what a forged timestamp looks like.
            const bool uptime = spike.ok && spike.sys.provider_name == "EventLog" && spike.sys.event_id == 6013;
            out.add(uptime ? finding_level::info : finding_level::warning, "time_spike", prev->file_offset,
                    prev->chunk_index, prev->identifier,
                    "stamped " + span_text(prev->written_time - around) + " ahead of the records either side: " +
                        summary(spike) + " written " + filetime_to_iso8601(prev->written_time));
            continue;
        }

        const clock_change* nearby = nullptr;
        for (const clock_change& c : clock_changes)
            if (c.record + 64 >= cur->identifier && c.record <= cur->identifier + 64) {
                nearby = &c;
                break;
            }
        const decoded before = decode_record(f, *prev, resolve);
        const decoded after = decode_record(f, *cur, resolve);
        const std::string text = "written " + span_text(prev->written_time - cur->written_time) +
                                 " before the record numbered just below it (" + summary(before) + ", then " +
                                 summary(after) + ")";
        // At boot the event log service writes its own start-up events first
        // and then the events raised before it was running, which keep their
        // earlier times.
        const bool service_start = before.ok && before.sys.provider_name == "EventLog" &&
                                   (before.sys.event_id == 6005 || before.sys.event_id == 6009 ||
                                    before.sys.event_id == 6013);
        if (service_start)
            out.add(finding_level::info, "time_regression", cur->file_offset, cur->chunk_index, cur->identifier,
                    text + ": events raised during boot, before the event log service started, are written "
                           "after its start-up events");
        else if (nearby != nullptr)
            out.add(finding_level::info, "time_regression", cur->file_offset, cur->chunk_index, cur->identifier,
                    text + "; a clock change is recorded nearby, in record " + std::to_string(nearby->record));
        else
            out.add(finding_level::warning, "time_regression", cur->file_offset, cur->chunk_index, cur->identifier,
                    text + ", with no clock change recorded nearby: the clock was set back, or records were "
                           "reordered");
    }

    // ---- hidden records: say what they were -------------------------------------
    for (const record& r : hidden) {
        const decoded d = decode_record(f, r, resolve);
        for (finding& fd : report.findings)
            if (fd.check == "hidden_record" && fd.file_offset == r.file_offset)
                fd.detail += " -- " + summary(d);
    }

    // ---- superseded copies in free space ------------------------------------------
    if (opts.examine_slack) {
        std::map<std::string, std::size_t> foreign;
        std::unordered_map<std::uint64_t, const record*> by_id;
        for (const record& r : live) by_id.emplace(r.identifier, &r);

        for (std::size_t i = 0; i < f.chunks().size(); ++i) {
            const chunk_header& ch = f.chunks()[i];
            std::vector<record> slack;
            try {
                carve_chunk_slack(f.chunk_bytes(i), ch, [&](const record& r) { slack.push_back(r); });
            } catch (const parse_error&) {
            }
            for (const record& s : slack) {
                ++report.slack_records;
                // A copy that cannot be decoded supports no claim about the log.
                const decoded was = decode_record(f, s, resolve);
                if (!was.ok) {
                    ++report.slack_unreadable;
                    continue;
                }
                // Nor does a record of another log: the file's space was
                // reused (TaskScheduler_Operational.evtx in the samples holds
                // PowerShell records).
                if (!log_channel.empty() && was.sys.channel != log_channel) {
                    ++report.slack_foreign;
                    ++foreign[was.sys.channel];
                    continue;
                }
                if (const auto it = by_id.find(s.identifier); it != by_id.end()) {
                    const decoded now = decode_record(f, *it->second, resolve);
                    if (!now.ok || was.xml == now.xml) {
                        ++report.slack_stale_copies;
                        continue;
                    }
                    out.add(finding_level::alert, "slack_modified", s.file_offset, static_cast<std::uint32_t>(i),
                            s.identifier,
                            "an earlier version of record " + std::to_string(s.identifier) +
                                " survives in free space and differs from the record in the log: " +
                                differences(was, now));
                } else if (!runs.empty() && s.identifier >= report.first_record_id &&
                           s.identifier <= report.last_record_id) {
                    out.add(finding_level::alert, "slack_deleted", s.file_offset, static_cast<std::uint32_t>(i),
                            s.identifier,
                            "record " + std::to_string(s.identifier) +
                                " is missing from the log, but a copy survives in free space: " + summary(was));
                } else if (!runs.empty() && s.identifier > report.last_record_id) {
                    out.add(finding_level::warning, "slack_newer", s.file_offset, static_cast<std::uint32_t>(i),
                            s.identifier,
                            "record " + std::to_string(s.identifier) +
                                ", newer than the newest record in the log, survives in free space: the most "
                                "recent records may have been removed -- " +
                                summary(was));
                } else {
                    ++report.slack_older;
                }
            }
        }
        for (const auto& [channel, n] : foreign)
            out.add(finding_level::info, "slack_foreign", 0, kNoChunk, 0,
                    std::to_string(n) + " record(s) of " + (channel.empty() ? std::string("another log") : channel) +
                        " survive in free space: the file's space once held another log");
    }

    out.finish();
    std::stable_sort(report.findings.begin(), report.findings.end(),
                     [](const finding& a, const finding& b) { return a.level > b.level; });
    return report;
}

} // namespace evtx
