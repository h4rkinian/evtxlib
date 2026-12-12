// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/binxml.hpp"
#include "evtx/dom.hpp"
#include "evtx/file.hpp"
#include "evtx/record.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace evtx {

/// Template definitions gathered from chunks, for decoding records whose own
/// chunk is gone.
///
/// Keyed by GUID. A template instance names its template by a 32-bit id, the
/// GUID's first four bytes (true of every instance in the sample logs), so a
/// lookup by id alone is honoured only when exactly one GUID in the library
/// has that id.
///
/// What a template carries matters: the event's provider name, its channel
/// and the computer name are literal text in the template, not values in the
/// record. Within one machine's logs each GUID maps to exactly one template
/// skeleton (40 GUIDs, 40 skeletons across 3,007 definitions in the samples).
/// Templates taken from another machine's logs will put that machine's
/// computer name on reconstructed records.
class template_library {
public:
    struct entry {
        guid_bytes guid{};
        template_source where;
    };

    /// Add every template listed in a chunk header's template table -- which
    /// lists all of them, nested ones included (7,194 of 7,194 in the samples).
    /// Definitions must lie wholly below `limit`, the end of the part of the
    /// chunk known to be intact. Returns how many were new.
    std::size_t add_chunk(std::span<const std::uint8_t> chunk, std::uint64_t chunk_base,
                          std::size_t limit = kChunkSize);

    /// Add the templates of every chunk found in `data`, an EVTX file or any
    /// image holding chunks. `data` must outlive the library.
    std::size_t add_image(std::span<const std::uint8_t> data);

    /// Add one definition. The first definition seen for a GUID is kept.
    bool add(const guid_bytes& guid, const template_source& where);

    /// Add everything in `other` not already present.
    std::size_t merge(const template_library& other);

    /// All definitions whose GUID starts with `template_id`.
    std::span<const entry> entries(std::uint32_t template_id) const;

    /// The definition to use for a template instance: by GUID when it is
    /// known, otherwise by id when the id is unambiguous.
    std::optional<template_source> find(std::uint32_t template_id, const guid_bytes* guid) const;

    std::size_t size() const noexcept { return size_; }

private:
    std::unordered_map<std::uint32_t, std::vector<entry>> by_id_;
    std::size_t size_ = 0;
};

/// Recover event records from arbitrary data: a memory image, unallocated
/// disk space, a pagefile, a VSS diff area.
///
/// Three layers, each validated rather than trusted:
///
///  1. Chunks, found by their "ElfChnk\0" signature. A chunk is
///     self-contained, so its records decode exactly as in a file. When the
///     chunk's records CRC fails -- in a memory image the next page of the
///     chunk is usually somewhere else entirely -- only the run of records
///     before the first damaged one is taken from it.
///
///  2. Orphans: records outside every chunk found, located by signature, size,
///     trailing size and a plausible timestamp. Binary XML refers to names and
///     templates by offset from the start of the chunk, so an orphan decodes
///     only once that start is known. It often can be: the first record to use
///     a template in a chunk carries it inline, and the inline definition's
///     offset field equals its own position, which gives the chunk start
///     arithmetically. Records near a known start are tried against it too.
///     The decode may only follow references into bytes known to belong to
///     that chunk: the record itself, plus -- when the records from the
///     chunk's first slot up to this one chain together with consecutive
///     identifiers -- everything from that first slot on. A wrong start, or a
///     chunk whose other pages are elsewhere, fails rather than resolving a
///     name from whatever happens to sit at that distance.
///
///  3. Reconstruction: an orphan that decodes in place against no candidate
///     start is decoded detached (binxml_parser::parse_detached), with
///     template definitions from the chunks found, then from `templates`.
///
/// Every decode of anything but a chunk's own record list runs with strict
/// substitution types (binxml_parser::set_strict_types), so a template that
/// does not belong to the record is rejected rather than applied. Records that
/// pass none of the layers are still reported, with their raw substitution
/// values.
struct carve_options {
    /// Accept a found chunk only if its header CRC32 matches. Off by default:
    /// a chunk whose header was partly overwritten usually still holds intact
    /// records. A chunk with a bad header CRC is kept only if at least one
    /// well-formed record walks out of it, so a stray "ElfChnk" string is not
    /// taken for a chunk.
    bool require_valid_chunk_crc = false;

    /// Carve the free space of found chunks whose records CRC is intact.
    bool recover_chunk_slack = true;

    /// Look for records outside every chunk found.
    bool orphan_records = true;

    /// Try to decode orphans in place, and orphans and slack whose own chunk
    /// does not decode them detached, with borrowed templates.
    bool decode_orphans = true;

    /// Templates from elsewhere, consulted after those of the chunks found in
    /// the data itself -- the live logs of the machine an image came from, say.
    /// Must outlive the carver.
    const template_library* templates = nullptr;

    /// Page size of the source, with pages at multiples of it from the start
    /// of the data. In memory the pages of a chunk are scattered, and a record
    /// can be followed by a foreign page in which a same-sized record of a
    /// similar chunk ends at the same place -- the trailing size copy then
    /// matches, and two records splice into one. So a record that crosses a
    /// page boundary is trusted only if the record right after it has the
    /// next identifier, or if the chunk's records CRC holds; one that does not
    /// is reported unresolved rather than decoded. Seen in practice: bursts of
    /// identical `disk` events produced 26 spliced records in a page-shuffled
    /// System.evtx before this rule. 0 treats the data as contiguous.
    std::size_t page_size = 4096;
};

enum class carve_source : std::uint8_t {
    chunk,          ///< in the record list of a chunk found by its signature
    chunk_slack,    ///< in the free space of a found chunk, decoded in that chunk
    orphan,         ///< outside any chunk; decoded in place against an inferred chunk start
    reconstructed,  ///< an orphan, or slack whose template was overwritten; decoded with borrowed templates
    unresolved,     ///< only header fields and raw values could be recovered
};

const char* to_string(carve_source s) noexcept;

struct carved_chunk {
    chunk_header header;          ///< `file_offset` is the position in the scanned data
    std::size_t available = 0;    ///< bytes present: 65536, or fewer at the end of the data
    std::size_t intact_end = 0;   ///< end of the run of well-formed records, chunk-relative
    std::size_t intact_records = 0;
    bool records_intact = false;  ///< the records CRC32 matches
};

struct carved_record {
    /// Header fields. `file_offset` is the record's position in the scanned
    /// data. `origin` is `sequential` or `slack` inside a chunk, `carved` for
    /// an orphan, `reconstructed` for one decoded with borrowed templates.
    record rec;
    carve_source source = carve_source::chunk;

    /// The chunk to decode against, for `chunk`, `chunk_slack` and `orphan`.
    std::span<const std::uint8_t> chunk;
    std::uint64_t chunk_base = 0;

    /// Why an unresolved record could not be decoded.
    std::string unresolved_reason;
};

struct carve_stats {
    std::size_t chunks = 0;
    std::size_t chunks_with_intact_records = 0;
    std::size_t slack = 0;          ///< records in the free space of intact chunks
    std::size_t orphans = 0;        ///< records outside every chunk
    std::size_t in_place = 0;       ///< orphans decoded against an inferred chunk start
    std::size_t reconstructed = 0;  ///< slack and orphans decoded with borrowed templates
    std::size_t unresolved = 0;     ///< slack and orphans left as raw values
    std::size_t templates = 0;      ///< definitions gathered from the data itself
};

class carver {
public:
    /// Scan `data` for chunks, and for orphaned records when enabled. `data`
    /// must outlive the carver: everything handed out borrows from it.
    explicit carver(std::span<const std::uint8_t> data, const carve_options& opts = {});

    const std::vector<carved_chunk>& chunks() const noexcept { return chunks_; }
    const std::vector<defect>& defects() const noexcept { return defects_; }
    const template_library& templates() const noexcept { return own_; }
    carve_stats stats() const;

    /// Every record found: each chunk's records (and its slack, when enabled)
    /// in chunk order, then the orphans in data order. Returns the count.
    std::size_t for_each_record(const std::function<void(const carved_record&)>& visit) const;

    /// Decode a record found by this carver, whatever its source. Lenient:
    /// a partial tree plus `error` on failure. An unresolved record -- or one
    /// whose decode fails outright -- yields an <UnreconstructedRecord
    /// Reason="..."> holding its raw substitution values, in order, each with
    /// its index ("19.2" is value 2 of nested value 19) and type.
    dom_node decode(const carved_record& r, binxml_parser& parser, std::string* error = nullptr) const;

private:
    void find_chunks();
    void find_slack();
    void resolve_slack(binxml_parser& parser);
    void find_orphans();
    void resolve_in_place(binxml_parser& parser);
    void reconstruct(binxml_parser& parser);
    std::optional<template_source> find_template(std::uint32_t id, const guid_bytes* guid) const;
    const std::pair<std::size_t, std::size_t>* claim_at(std::size_t pos) const;

    std::span<const std::uint8_t> data_;
    carve_options opts_;
    std::vector<carved_chunk> chunks_;
    std::vector<std::vector<carved_record>> slack_;  ///< per chunk
    std::vector<carved_record> orphans_;
    std::vector<bool> unproven_;  ///< per orphan: crosses a page with nothing to vouch for it
    std::vector<defect> defects_;
    template_library own_;
    /// [begin, end) of the part of each accepted chunk its records account
    /// for, in data order, so the orphan scan skips it.
    std::vector<std::pair<std::size_t, std::size_t>> claimed_;
};

} // namespace evtx
