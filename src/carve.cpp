// SPDX-License-Identifier: MIT
#include "evtx/carve.hpp"
#include "instance.hpp"

#include <algorithm>
#include <cstring>
#include <string>

namespace evtx {
namespace {

using detail::instance;
using detail::kFragmentHeader;
using detail::kTemplateHeaderSize;
using detail::load;
using detail::parse_instance;
using detail::value_slot;

constexpr int kMaxNesting = 8;

bool chunk_signature_at(std::span<const std::uint8_t> d, std::size_t pos) {
    return pos <= d.size() && d.size() - pos >= sizeof(kChunkSignature) &&
           std::memcmp(d.data() + pos, kChunkSignature, sizeof(kChunkSignature)) == 0;
}

/// Next occurrence of `byte` at or after `pos`, or `d.size()`.
std::size_t find_byte(std::span<const std::uint8_t> d, std::size_t pos, std::uint8_t byte) {
    if (pos >= d.size()) return d.size();
    const void* hit = std::memchr(d.data() + pos, byte, d.size() - pos);
    return hit == nullptr ? d.size()
                          : static_cast<std::size_t>(static_cast<const std::uint8_t*>(hit) - d.data());
}

/// Chunk starts implied by the inline template definitions in a record, the
/// outer one and any in nested values: an inline definition sits exactly at
/// the chunk offset its instance names.
void inline_bases(std::span<const std::uint8_t> d, std::size_t pos, std::size_t end, std::size_t record_pos,
                  std::size_t record_end, int depth, std::vector<std::size_t>& out) {
    if (depth > kMaxNesting) return;
    const auto in = parse_instance(d, pos, end);
    if (!in) return;
    if (in->inline_definition && in->definition >= kChunkDataOffset && in->definition <= in->definition_at) {
        const std::size_t base = in->definition_at - in->definition;
        if (record_pos >= base + kChunkDataOffset && record_end <= base + kChunkSize) out.push_back(base);
    }
    for (const value_slot& v : in->values)
        if (base_type(v.type) == value_type::bin_xml_type)
            inline_bases(d, v.pos, v.pos + v.size, record_pos, record_end, depth + 1, out);
}

void add_raw_values(std::span<const std::uint8_t> d, std::size_t pos, std::size_t end, const std::string& prefix,
                    dom_node& out, int depth) {
    if (depth > kMaxNesting) return;
    const auto in = parse_instance(d, pos, end);
    if (!in) return;
    for (std::size_t i = 0; i < in->values.size(); ++i) {
        const value_slot& v = in->values[i];
        const std::string index = prefix + std::to_string(i);
        if (base_type(v.type) == value_type::bin_xml_type) {
            add_raw_values(d, v.pos, v.pos + v.size, index + ".", out, depth + 1);
            continue;
        }
        if (base_type(v.type) == value_type::null_type || v.size == 0) continue;

        dom_node node{};
        node.name = "Value";
        node.attributes.emplace_back("Index", value(value_type::string_type, index));
        std::string type = to_string(base_type(v.type));
        if (is_array(v.type)) type += "[]";
        node.attributes.emplace_back("Type", value(value_type::string_type, std::move(type)));
        try {
            node.text = value::decode(v.type, d.subspan(v.pos, v.size));
            node.has_text = true;
        } catch (const parse_error&) {
            // Leave the value out rather than the record.
            continue;
        }
        out.children.push_back(std::move(node));
    }
}

dom_node unreconstructed_tree(std::span<const std::uint8_t> d, const record& r, const std::string& reason) {
    dom_node root{};
    root.name = "#document";
    dom_node rec{};
    rec.name = "UnreconstructedRecord";
    if (!reason.empty()) rec.attributes.emplace_back("Reason", value(value_type::string_type, reason));
    const auto begin = static_cast<std::size_t>(r.file_offset) + record_offsets::payload;
    const auto end   = static_cast<std::size_t>(r.file_offset) + r.size - kRecordTrailerSize;
    add_raw_values(d, begin, end, "", rec, 0);
    root.children.push_back(std::move(rec));
    return root;
}

/// The decode produced an event. Deliberately not a comparison of the
/// EventRecordID with the record header's identifier: in an exported log the
/// header identifiers are renumbered from 1 while EventRecordID keeps the
/// original value (System, Application and PowerShell samples: 0 of 73,644
/// equal), so that check rejects sound records.
bool has_event(const dom_node& doc) {
    return doc.child("Event") != nullptr;
}

/// Whether [begin, end) spans a page boundary.
bool crosses_page(std::size_t begin, std::size_t end, std::size_t page_size) {
    return page_size != 0 && begin / page_size != (end - 1) / page_size;
}

/// The record at `pos` either stays within one page or is followed directly
/// by the record with the next identifier -- which a foreign page following a
/// record's first page will not supply.
bool pages_vouched_for(std::span<const std::uint8_t> d, std::size_t pos, const record& r, std::size_t page_size) {
    if (!crosses_page(pos, pos + r.size, page_size)) return true;
    record next{};
    return probe_record(d, pos + r.size, 0, next) && next.identifier == r.identifier + 1;
}

/// Records chained from a chunk start: the record at start+512, the one right
/// after it, and so on, each passing probe_record with an identifier one more
/// than the last. Every record in a chunk's list satisfies this; bytes that
/// merely look like records rarely do for long, and a run of them confirms
/// that the stretch from the chunk's first record onward is one piece.
std::vector<std::size_t> record_chain(std::span<const std::uint8_t> d, std::size_t base) {
    std::vector<std::size_t> chain;
    std::size_t pos = base + kChunkDataOffset;
    std::uint64_t expect = 0;
    record r{};
    while (pos < base + kChunkSize && probe_record(d, pos, 0, r) && pos + r.size <= base + kChunkSize) {
        if (!chain.empty() && r.identifier != expect) break;
        chain.push_back(pos);
        expect = r.identifier + 1;
        pos += r.size;
    }
    return chain;
}

/// Whether `rec`, placed in a chunk that starts at `base`, decodes from bytes
/// known to belong to that chunk: references may reach back to `genuine_from`
/// and no further than the record's own end. On failure `why` says what went
/// wrong.
bool decodes_at(std::span<const std::uint8_t> d, std::size_t base, std::size_t genuine_from, record rec,
                binxml_parser& parser, std::string& why) {
    const auto pos = static_cast<std::size_t>(rec.file_offset);
    if (base >= d.size() || pos < base + kChunkDataOffset || pos + rec.size > base + kChunkSize) {
        why = "record does not fit a chunk at " + std::to_string(base);
        return false;
    }

    const auto view = d.subspan(base, std::min<std::size_t>(d.size() - base, kChunkSize));
    rec.payload_offset = pos + record_offsets::payload - base;
    rec.chunk_offset = base;

    parser.set_chunk(view, base);
    parser.set_reference_window(genuine_from - base, pos + rec.size - base);
    parser.set_strict_types(true);
    why.clear();
    const dom_node doc = parser.parse_lenient(rec, &why);
    parser.clear_reference_window();
    parser.set_strict_types(false);
    if (!why.empty()) return false;
    if (!has_event(doc)) {
        why = "no Event element";
        return false;
    }
    return true;
}

} // namespace

const char* to_string(carve_source s) noexcept {
    switch (s) {
        case carve_source::chunk:                return "chunk";
        case carve_source::chunk_slack:          return "chunk_slack";
        case carve_source::orphan:               return "orphan";
        case carve_source::reconstructed:        return "reconstructed";
        case carve_source::unresolved:           return "unresolved";
    }
    return "unknown";
}

// ---------------------------------------------------------------------------
// template_library
// ---------------------------------------------------------------------------

bool template_library::add(const guid_bytes& guid, const template_source& where) {
    std::uint32_t id = 0;
    std::memcpy(&id, guid.data(), sizeof(id));
    auto& list = by_id_[id];
    for (const entry& e : list)
        if (e.guid == guid) return false;
    list.push_back(entry{guid, where});
    ++size_;
    return true;
}

std::size_t template_library::add_chunk(std::span<const std::uint8_t> chunk, std::uint64_t chunk_base,
                                        std::size_t limit) {
    limit = std::min(limit, chunk.size());
    if (limit < kChunkHeaderSize) return 0;
    // Hand out only the part known to be genuine: a definition's body, and the
    // names it refers to, can then never be read from beyond it.
    const auto genuine = chunk.first(limit);

    std::size_t added = 0;
    std::size_t visited = 0;
    for (std::size_t b = 0; b < kChunkTemplateTableCount; ++b) {
        auto offset = load<std::uint32_t>(chunk, chunk_offsets::template_offsets + b * 4);
        // Each bucket chains definitions through their "next" field. Cap the
        // walk: a damaged table can hold a cycle.
        while (offset != 0 && visited++ < 4096) {
            if (offset < kChunkHeaderSize || offset > limit ||
                limit - offset < kTemplateHeaderSize + sizeof(kFragmentHeader))
                break;
            const auto size = load<std::uint32_t>(chunk, offset + 20);
            if (size < sizeof(kFragmentHeader) || limit - offset - kTemplateHeaderSize < size) break;
            // Every template body starts with a fragment header (7,194 of 7,194).
            if (std::memcmp(chunk.data() + offset + kTemplateHeaderSize, kFragmentHeader,
                            sizeof(kFragmentHeader)) != 0)
                break;

            guid_bytes guid{};
            std::memcpy(guid.data(), chunk.data() + offset + 4, guid.size());
            if (add(guid, template_source{genuine, chunk_base, offset})) ++added;
            offset = load<std::uint32_t>(chunk, offset);
        }
    }
    return added;
}

std::size_t template_library::add_image(std::span<const std::uint8_t> data) {
    carve_options o;
    o.orphan_records = false;
    const carver c(data, o);
    return merge(c.templates());
}

std::size_t template_library::merge(const template_library& other) {
    std::size_t added = 0;
    for (const auto& [id, list] : other.by_id_)
        for (const entry& e : list)
            if (add(e.guid, e.where)) ++added;
    return added;
}

std::span<const template_library::entry> template_library::entries(std::uint32_t template_id) const {
    const auto it = by_id_.find(template_id);
    if (it == by_id_.end()) return {};
    return it->second;
}

std::optional<template_source> template_library::find(std::uint32_t template_id, const guid_bytes* guid) const {
    const auto list = entries(template_id);
    if (guid != nullptr) {
        for (const entry& e : list)
            if (e.guid == *guid) return e.where;
        return std::nullopt;
    }
    if (list.size() == 1) return list.front().where;
    return std::nullopt;  // unknown, or ambiguous without the full GUID
}

// ---------------------------------------------------------------------------
// carver
// ---------------------------------------------------------------------------

carver::carver(std::span<const std::uint8_t> data, const carve_options& opts) : data_(data), opts_(opts) {
    find_chunks();
    find_slack();
    if (opts_.orphan_records) find_orphans();
    if (!opts_.decode_orphans) return;
    binxml_parser parser;
    // In-place decoding first: the templates it proves join the library that
    // slack and the remaining orphans then borrow from.
    if (!orphans_.empty()) resolve_in_place(parser);
    resolve_slack(parser);
    if (!orphans_.empty()) reconstruct(parser);
}

void carver::find_slack() {
    slack_.resize(chunks_.size());
    if (!opts_.recover_chunk_slack) return;
    for (std::size_t i = 0; i < chunks_.size(); ++i) {
        const carved_chunk& c = chunks_[i];
        // Only chunks whose records CRC holds claim their free space; for the
        // others it is left to the orphan scan.
        if (!c.records_intact) continue;
        const auto view = data_.subspan(static_cast<std::size_t>(c.header.file_offset), c.available);
        try {
            carve_chunk_slack(view, c.header, [&](const record& r) {
                carved_record s{};
                s.rec = r;
                s.source = carve_source::chunk_slack;
                s.chunk = view;
                s.chunk_base = c.header.file_offset;
                // The records CRC stops at the free-space offset; slack beyond
                // it has to vouch for itself like an orphan.
                if (!pages_vouched_for(data_, static_cast<std::size_t>(r.file_offset), r, opts_.page_size)) {
                    s.source = carve_source::unresolved;
                    s.unresolved_reason = "slack record crossing a page boundary, with no record with the next "
                                          "identifier after it to show that its pages belong together";
                }
                slack_[i].push_back(std::move(s));
            });
        } catch (const parse_error&) {
        }
    }
}

void carver::resolve_slack(binxml_parser& parser) {
    const template_resolver resolve = [this](std::uint32_t id, const guid_bytes* g) { return find_template(id, g); };
    for (auto& list : slack_) {
        for (carved_record& s : list) {
            if (s.source != carve_source::chunk_slack) continue;

            // A slack record is a superseded copy: the template it names may
            // since have been overwritten by a later record. The template-id
            // check and strict types catch that; then it is reconstructed with
            // the template from wherever else it survives.
            std::string error;
            parser.set_chunk(s.chunk, s.chunk_base);
            parser.set_strict_types(true);
            const dom_node doc = parser.parse_lenient(s.rec, &error);
            parser.set_strict_types(false);
            if (error.empty() && has_event(doc)) continue;

            std::string detached_error;
            const dom_node alt = parser.parse_detached(s.rec, resolve, &detached_error);
            if (detached_error.empty() && has_event(alt)) {
                s.source = carve_source::reconstructed;
                s.rec.origin = record_origin::reconstructed;
                continue;
            }
            if (doc.children.empty()) {
                s.source = carve_source::unresolved;
                s.unresolved_reason = "in its chunk: " + error + "; detached: " + detached_error;
            }
            // Otherwise it stays chunk slack: decode() reproduces the partial
            // tree, with its error.
        }
    }
}

void carver::find_chunks() {
    std::size_t pos = 0;
    while ((pos = find_byte(data_, pos, kChunkSignature[0])) < data_.size()) {
        if (!chunk_signature_at(data_, pos) || data_.size() - pos < kChunkHeaderSize) {
            ++pos;
            continue;
        }

        const auto view = data_.subspan(pos, std::min<std::size_t>(data_.size() - pos, kChunkSize));
        const auto index = static_cast<std::uint32_t>(chunks_.size());
        std::vector<defect> local;
        const defect_sink collect = [&local](errc c, std::uint64_t o, std::uint32_t i, std::string d) {
            local.push_back(defect{c, o, i, std::move(d)});
        };
        const auto header = read_chunk_header(view, pos, index, collect);
        if (!header) {
            ++pos;
            continue;
        }

        // The run of well-formed records from the start of the list. In a
        // memory image the chunk's next page is usually somewhere else, and
        // the first record to cross into it has a trailing size that disagrees.
        // Identifiers run consecutively through a chunk, so a record that ends
        // exactly at a page boundary followed by a foreign page that happens
        // to start with a record is caught too.
        std::size_t intact = 0;
        std::size_t intact_end = kChunkDataOffset;
        std::size_t last_start = kChunkDataOffset;
        std::uint64_t expect = 0;
        bool stopped = false;
        try {
            walk_chunk_records(view, *header, [&](const record& r) {
                if (stopped) return;
                if (!r.size_trailer_matches || (intact != 0 && r.identifier != expect)) {
                    stopped = true;
                    return;
                }
                ++intact;
                expect = r.identifier + 1;
                last_start = static_cast<std::size_t>(r.file_offset - pos);
                intact_end = last_start + r.size;
            });
        } catch (const parse_error&) {
        }
        // Every record of the run but the last is vouched for by its successor.
        // Without the records CRC the last one is vouched for by nothing if it
        // runs into another page; leave it to the orphan scan, which reports it.
        if (intact != 0 && !header->records_checksum_valid() &&
            crosses_page(pos + last_start, pos + intact_end, opts_.page_size)) {
            --intact;
            intact_end = last_start;
        }

        if (!header->header_checksum_valid() && (opts_.require_valid_chunk_crc || intact == 0)) {
            defects_.push_back(defect{errc::bad_chunk_signature, pos, index,
                                      "chunk signature without a valid header or any intact record"});
            ++pos;
            continue;
        }

        carved_chunk c{};
        c.header = *header;
        c.available = view.size();
        c.intact_end = intact_end;
        c.intact_records = intact;
        c.records_intact = header->records_checksum_valid();

        // A chunk whose records CRC holds accounts for all of its bytes.
        // Otherwise it accounts only for its run of good records, and what
        // follows is left to the orphan scan.
        const std::size_t claim = c.records_intact ? view.size() : intact_end;
        for (defect& d : local) defects_.push_back(std::move(d));
        chunks_.push_back(c);
        claimed_.emplace_back(pos, pos + claim);
        pos += claim;
    }

    // Templates: fully intact chunks first, so that for a GUID present in
    // several chunks an intact copy is the one kept.
    for (int pass = 0; pass < 2; ++pass) {
        for (const carved_chunk& c : chunks_) {
            const bool intact = c.header.header_checksum_valid() && c.records_intact;
            if ((pass == 0) != intact) continue;
            const auto view = data_.subspan(static_cast<std::size_t>(c.header.file_offset), c.available);
            own_.add_chunk(view, c.header.file_offset, c.records_intact ? c.available : c.intact_end);
        }
    }
}

const std::pair<std::size_t, std::size_t>* carver::claim_at(std::size_t pos) const {
    // claimed_ is in ascending order and non-overlapping.
    const auto it = std::upper_bound(claimed_.begin(), claimed_.end(), pos,
                                     [](std::size_t p, const auto& range) { return p < range.first; });
    if (it == claimed_.begin()) return nullptr;
    const auto& range = *std::prev(it);
    return (pos >= range.first && pos < range.second) ? &range : nullptr;
}

void carver::find_orphans() {
    std::size_t pos = 0;
    while ((pos = find_byte(data_, pos, 0x2a)) < data_.size()) {  // first signature byte
        if (const auto* claim = claim_at(pos)) {
            pos = claim->second;
            continue;
        }

        record r{};
        if (!probe_record(data_, pos, 0, r)) {
            ++pos;
            continue;
        }

        // A record must not run into a claimed range either.
        const auto next = std::upper_bound(claimed_.begin(), claimed_.end(), pos,
                                           [](std::size_t p, const auto& range) { return p < range.first; });
        if (next != claimed_.end() && pos + r.size > next->first) {
            ++pos;
            continue;
        }

        r.origin = record_origin::carved;
        r.chunk_index = kNoChunk;

        carved_record o{};
        o.rec = r;
        o.source = carve_source::unresolved;
        const bool vouched = pages_vouched_for(data_, pos, r, opts_.page_size);
        if (!vouched)
            o.unresolved_reason = "crosses a page boundary, and no record with the next identifier follows "
                                  "to show that its pages belong together";
        orphans_.push_back(o);
        unproven_.push_back(!vouched);

        // A record's payload can itself contain the signature bytes; step over
        // the whole record rather than re-finding a fake one inside it.
        pos += r.size;
    }
}

void carver::resolve_in_place(binxml_parser& parser) {
    std::vector<std::size_t> bases;  // inferred so far, most recent last
    std::unordered_map<std::size_t, std::vector<std::size_t>> chains;  // chunk start -> chained records
    const auto chained = [&](std::size_t base, std::size_t pos) {
        auto [it, inserted] = chains.try_emplace(base);
        if (inserted) it->second = record_chain(data_, base);
        return std::binary_search(it->second.begin(), it->second.end(), pos);
    };
    std::vector<template_library::entry> seen;
    parser.set_template_observer([&seen](const guid_bytes& g, const template_source& w) {
        seen.push_back(template_library::entry{g, w});
    });

    for (std::size_t i = 0; i < orphans_.size(); ++i) {
        carved_record& o = orphans_[i];
        if (unproven_[i]) continue;
        const auto pos = static_cast<std::size_t>(o.rec.file_offset);
        const std::size_t end = pos + o.rec.size;
        const auto within = [&](std::size_t base) {
            return pos >= base + kChunkDataOffset && end <= base + kChunkSize;
        };

        // 1. Exact starts implied by the record's own inline templates.
        std::vector<std::size_t> candidates;
        inline_bases(data_, pos + record_offsets::payload, end - kRecordTrailerSize, pos, end, 0, candidates);

        // 2. A found chunk whose 64 KiB the record lies in -- past the damaged
        //    record that cut its intact run short, say.
        auto it = std::upper_bound(chunks_.begin(), chunks_.end(), pos, [](std::size_t p, const carved_chunk& c) {
            return p < c.header.file_offset;
        });
        while (it != chunks_.begin()) {
            --it;
            const auto base = static_cast<std::size_t>(it->header.file_offset);
            if (base + kChunkSize <= pos) break;
            if (within(base)) candidates.push_back(base);
        }

        // 3. Starts inferred for nearby records: records sharing a chunk share
        //    its start. Most recent first.
        std::size_t tried = 0;
        for (auto b = bases.rbegin(); b != bases.rend() && tried < 8; ++b, ++tried)
            if (within(*b)) candidates.push_back(*b);

        // 4. The record as the first in its chunk.
        if (pos >= kChunkDataOffset) candidates.push_back(pos - kChunkDataOffset);

        std::vector<std::size_t> unique;
        for (std::size_t c : candidates)
            if (std::find(unique.begin(), unique.end(), c) == unique.end()) unique.push_back(c);

        std::string first_failure;
        bool decoded = false;
        for (std::size_t base : unique) {
            seen.clear();
            std::string why;
            // References may reach back over the records chained to the
            // record from the chunk's first slot; without such a chain, only
            // into the record itself. A wrong start, or a chunk whose other
            // pages are elsewhere, then fails instead of resolving a name from
            // whatever page happens to sit at that distance.
            const std::size_t genuine_from = chained(base, pos) ? base + kChunkDataOffset : pos;
            if (!decodes_at(data_, base, genuine_from, o.rec, parser, why)) {
                if (first_failure.empty())
                    first_failure = "chunk start " + std::to_string(base) + ": " + why;
                continue;
            }
            decoded = true;

            o.source = carve_source::orphan;
            o.chunk_base = base;
            o.chunk = data_.subspan(base, std::min<std::size_t>(data_.size() - base, kChunkSize));
            o.rec.payload_offset = pos + record_offsets::payload - base;
            o.rec.chunk_offset = base;
            // Templates that decoded a record correctly are good donors --
            // up to the record's end, the limit of what the decode proved.
            for (auto e : seen) {
                e.where.chunk = e.where.chunk.first(std::min(e.where.chunk.size(), end - base));
                own_.add(e.guid, e.where);
            }
            if (std::find(bases.begin(), bases.end(), base) == bases.end()) bases.push_back(base);
            break;
        }
        if (!decoded)
            o.unresolved_reason = unique.empty() ? "in place: no candidate chunk start"
                                                 : "in place: " + first_failure;
    }
    parser.set_template_observer({});
}

std::optional<template_source> carver::find_template(std::uint32_t id, const guid_bytes* guid) const {
    if (guid != nullptr) {
        if (auto s = own_.find(id, guid)) return s;
        return opts_.templates != nullptr ? opts_.templates->find(id, guid) : std::nullopt;
    }
    // By id alone, only when both libraries together know a single GUID for it.
    const guid_bytes* only = nullptr;
    const template_source* where = nullptr;
    const auto consider = [&](std::span<const template_library::entry> list) {
        for (const auto& e : list) {
            if (only == nullptr) {
                only = &e.guid;
                where = &e.where;
            } else if (e.guid != *only) {
                return false;
            }
        }
        return true;
    };
    if (!consider(own_.entries(id))) return std::nullopt;
    if (opts_.templates != nullptr && !consider(opts_.templates->entries(id))) return std::nullopt;
    if (where == nullptr) return std::nullopt;
    return *where;
}

void carver::reconstruct(binxml_parser& parser) {
    const template_resolver resolve = [this](std::uint32_t id, const guid_bytes* g) { return find_template(id, g); };
    for (std::size_t i = 0; i < orphans_.size(); ++i) {
        carved_record& o = orphans_[i];
        if (o.source != carve_source::unresolved || unproven_[i]) continue;
        std::string error;
        const dom_node doc = parser.parse_detached(o.rec, resolve, &error);
        if (error.empty() && !has_event(doc)) error = "no Event element";
        if (!error.empty()) {
            if (!o.unresolved_reason.empty()) o.unresolved_reason += "; ";
            o.unresolved_reason += "detached: " + error;
            continue;
        }
        o.unresolved_reason.clear();
        o.source = carve_source::reconstructed;
        o.rec.origin = record_origin::reconstructed;
    }
}

carve_stats carver::stats() const {
    carve_stats s{};
    s.chunks = chunks_.size();
    for (const carved_chunk& c : chunks_)
        if (c.records_intact) ++s.chunks_with_intact_records;
    const auto tally = [&s](const carved_record& r) {
        switch (r.source) {
            case carve_source::orphan:        ++s.in_place; break;
            case carve_source::reconstructed: ++s.reconstructed; break;
            case carve_source::unresolved:    ++s.unresolved; break;
            default: break;
        }
    };
    for (const auto& list : slack_) {
        s.slack += list.size();
        for (const carved_record& r : list) tally(r);
    }
    s.orphans = orphans_.size();
    for (const carved_record& o : orphans_) tally(o);
    s.templates = own_.size();
    return s;
}

std::size_t carver::for_each_record(const std::function<void(const carved_record&)>& visit) const {
    std::size_t count = 0;

    for (std::size_t i = 0; i < chunks_.size(); ++i) {
        const carved_chunk& c = chunks_[i];
        const auto view = data_.subspan(static_cast<std::size_t>(c.header.file_offset), c.available);

        // Only the intact run: past it the bytes are not this chunk's.
        std::size_t walked = 0;
        try {
            walk_chunk_records(view, c.header, [&](const record& r) {
                if (walked >= c.intact_records) return;
                ++walked;
                carved_record out{};
                out.rec = r;
                out.source = carve_source::chunk;
                out.chunk = view;
                out.chunk_base = c.header.file_offset;
                visit(out);
                ++count;
            });
        } catch (const parse_error&) {
        }
        for (const carved_record& s : slack_[i]) {
            visit(s);
            ++count;
        }
    }

    for (const carved_record& o : orphans_) {
        visit(o);
        ++count;
    }
    return count;
}

dom_node carver::decode(const carved_record& r, binxml_parser& parser, std::string* error) const {
    switch (r.source) {
        case carve_source::reconstructed: {
            const template_resolver resolve = [this](std::uint32_t id, const guid_bytes* g) {
                return find_template(id, g);
            };
            return parser.parse_detached(r.rec, resolve, error);
        }
        case carve_source::unresolved:
            return unreconstructed_tree(data_, r.rec, r.unresolved_reason);
        default: {
            parser.set_chunk(r.chunk, r.chunk_base);
            // Slack and orphans: a template overwritten since is caught by
            // the template-id check and by its substitution types.
            parser.set_strict_types(r.source != carve_source::chunk);
            std::string why;
            dom_node doc = parser.parse_lenient(r.rec, &why);
            parser.set_strict_types(false);
            if (error != nullptr) *error = why;
            // Nothing decoded at all: still report what the record holds.
            if (doc.children.empty() && !why.empty()) return unreconstructed_tree(data_, r.rec, why);
            return doc;
        }
    }
}

} // namespace evtx
