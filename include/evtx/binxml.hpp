// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/format.hpp"
#include "evtx/record.hpp"
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace evtx {

class cursor;

struct binxml_limits {
    /// Nesting depth ceiling. Guards against a cyclic template reference or a
    /// crafted file driving unbounded recursion.
    int max_depth = 64;
    /// Element ceiling per record.
    std::size_t max_nodes = 8192;
    /// Substitution-array ceiling per template instance.
    std::uint32_t max_values = 4096;
};

using guid_bytes = std::array<std::uint8_t, 16>;

/// Where a template definition lives: the chunk holding it, from the chunk's
/// first byte, and the definition's offset within that chunk.
struct template_source {
    std::span<const std::uint8_t> chunk;
    std::uint64_t chunk_base = 0;          ///< position of `chunk`, for error offsets
    std::uint32_t definition_offset = 0;
};

/// Supplies a template definition for a record whose own chunk is gone.
/// `template_id` is the 32-bit identifier in the template instance -- the
/// first four bytes of the template GUID. `guid` is the whole GUID when the
/// record happened to carry the definition inline, null otherwise.
using template_resolver =
    std::function<std::optional<template_source>(std::uint32_t template_id, const guid_bytes* guid)>;

/// Told about each template definition the parser loads from a chunk.
using template_observer = std::function<void(const guid_bytes& guid, const template_source& where)>;

/// Decodes record payloads into a DOM.
///
/// Name and template offsets in binary XML are relative to the start of the
/// containing 64 KiB chunk, and a template definition is typically shared by
/// many records in that chunk. The parser therefore caches names and template
/// definitions per chunk; feed it records chunk by chunk and the caches pay
/// for themselves. Switching chunks clears them.
class binxml_parser {
public:
    explicit binxml_parser(binxml_limits limits = {}) : limits_(limits) {}

    /// Point the parser at a chunk. Clears the caches if this is a different
    /// chunk than the current one.
    void set_chunk(std::span<const std::uint8_t> chunk, std::uint64_t chunk_file_offset);

    /// Decode one record of the current chunk. Throws parse_error on
    /// malformed input; the returned tree borrows names from this parser.
    dom_node parse(const record& r);

    /// Decode as much of a record as possible. Never throws on malformed
    /// content: when decoding stops early the partially built tree is
    /// returned, including the chain of elements that was open at the point of
    /// failure, and `error` (when given) receives the reason. This is the mode
    /// to use on carved records, where the tail of a record is routinely
    /// overwritten but its leading fields are still intact and useful.
    dom_node parse_lenient(const record& r, std::string* error = nullptr);

    /// Decode a record whose chunk is gone -- carved from a memory image, say,
    /// where the pages of a chunk are scattered. Only `r.payload` is read.
    ///
    /// Name and template references are chunk offsets, meaningless without
    /// the chunk, so: template definitions come from `resolve`, looked up by
    /// GUID; a name must be stored inline, which its 16-bit hash confirms; and
    /// a borrowed template has to fit the record, with strict types (see
    /// set_strict_types). Lenient like parse_lenient: a partial tree plus
    /// `error` on failure, never a throw.
    ///
    /// The provider, channel and computer names of a reconstructed record
    /// come from the borrowed template, not from the record.
    ///
    /// Leaves the parser without a current chunk: call set_chunk() again
    /// before the next parse(). The tree borrows names from the parser and
    /// stays valid until then.
    dom_node parse_detached(const record& r, const template_resolver& resolve,
                            std::string* error = nullptr);

    /// Report every template definition loaded from a chunk from now on.
    void set_template_observer(template_observer observer) { observer_ = std::move(observer); }

    /// Confine name and template references to the chunk-relative range
    /// [lo, hi); a reference outside it fails the record. For records whose
    /// chunk is only partly known to be genuine -- a carved record is decoded
    /// against an inferred chunk start, and only the bytes proven to belong to
    /// that chunk may be trusted. Narrowing can only turn a decode into a
    /// failure, never change its result. Not applied by parse_detached().
    void set_reference_window(std::size_t lo, std::size_t hi) noexcept { window_lo_ = lo; window_hi_ = hi; }
    void clear_reference_window() noexcept { window_lo_ = 0; window_hi_ = kNoWindow; }

    /// Require every substitution a template uses to exist, with the value
    /// type the template declares for it, as parse_detached() always does.
    /// The one disagreement sound data shows is accepted: a pointer declared
    /// SizeT and written as a hex integer (88 of 1,357,211 substitutions in
    /// the sample logs, outer and nested templates, all SizeT -> HexInt64).
    /// Every name read is also held to its stored hash (and must not be
    /// empty), which catches a name the chunk has since overwritten. So this
    /// costs nothing on sound data, and on recovered data it rejects a
    /// template or name that does not belong to the record. Off by default.
    void set_strict_types(bool on) noexcept { strict_types_ = on; }

    /// Keep UTF-16 strings, GUIDs, SIDs and FILETIMEs in the tree as their
    /// raw bytes, turned into text only when something reads them (see
    /// value::deferred). A value nobody reads -- in an event a filter drops,
    /// or when only counting -- is then never formatted, and the JSON and XML
    /// writers format straight into their output. Reading a value gives
    /// exactly what it would have been. Off by default, because the tree then
    /// borrows the chunk's bytes: use or render it while the chunk is still in
    /// memory, and from one thread at a time. Applies to records decoded the
    /// normal way; with a reference window, or for a detached record, values
    /// are decoded as usual.
    void set_deferred_values(bool on) noexcept { defer_values_ = on; }

    std::size_t cached_names() const noexcept { return names_.size(); }
    std::size_t cached_templates() const noexcept { return templates_.size(); }

private:
    /// A template body decoded once into elements, attributes, literal text
    /// and substitution slots (binxml.cpp). Each record using the template is
    /// then built from it instead of re-reading the body's tokens.
    struct prepared_template;

    struct template_def {
        std::span<const std::uint8_t> chunk;  ///< where the body lives
        std::uint64_t chunk_base = 0;
        std::size_t body_offset = 0;          ///< relative to `chunk`
        std::size_t body_size   = 0;
        std::uint32_t id = 0;                 ///< first four bytes of the GUID
        std::string guid;
        /// The body prepared for instantiation, built the first time a record
        /// uses this definition in the normal mode; null when the body has a
        /// shape that is left to the token walker.
        mutable std::shared_ptr<const prepared_template> prepared;
        mutable bool prepare_tried = false;
    };

    struct substitution {
        std::uint8_t raw_type = 0;
        std::span<const std::uint8_t> where;  ///< the range the value lies in
        std::uint64_t where_base = 0;
        std::size_t offset = 0;               ///< relative to `where`
        std::size_t size = 0;
        value decoded{};
        /// `decoded` has been moved into the tree. A template that uses the
        /// same value again decodes it afresh from [offset, offset + size).
        bool consumed = false;
    };

    struct subst_list {
        std::vector<substitution> items;
        /// Values from a detached record, being filled into a template from
        /// another chunk: a missing value or a type disagreement means the
        /// template does not belong to this record.
        bool strict = false;
    };

    /// `suppressed` counts optional substitutions at this level that resolved
    /// to NULL. It is a per-level local rather than parser state because the
    /// suppression applies only to the element directly containing the
    /// substitution -- Windows drops an empty <Binary/> but keeps the
    /// <EventData> around it. Pass nullptr where it does not apply.
    void parse_nodes(cursor& c, subst_list* subs, dom_node& parent, int depth,
                     std::size_t* suppressed = nullptr);
    void parse_element(cursor& c, subst_list* subs, dom_node& parent, int depth);
    bool parse_attribute(cursor& c, subst_list* subs, dom_node& node, int depth);
    void parse_template_instance(cursor& c, dom_node& parent, int depth);
    const template_def& load_template(std::span<const std::uint8_t> chunk, std::uint64_t chunk_base,
                                      std::uint32_t definition_offset, const cursor& context);
    const template_def& detached_template(cursor& c, std::uint32_t template_id);
    bool is_detached(const cursor& c) const noexcept;
    void check_window(const cursor& c, std::size_t offset, std::size_t length) const;
    void apply_substitution(cursor& c, subst_list* subs, dom_node& target,
                            bool optional, int depth, bool as_attribute,
                            std::string_view attribute_name, std::size_t* suppressed);

    std::string_view resolve_name(cursor& c, std::uint32_t name_offset);
    std::string_view resolve_detached_name(cursor& c);
    value read_text_value(cursor& c, std::uint8_t value_type_byte);
    void add_text(dom_node& node, value v);

    /// The value-dependent halves of apply_substitution and parse_element,
    /// shared by the token walker and prepared templates so both apply the
    /// same rules: suppression, nested binary XML, arrays, folding.
    void apply_value(const cursor& c, subst_list* subs, dom_node& target, bool optional, int depth,
                     bool as_attribute, std::string_view attribute_name, std::size_t* suppressed,
                     std::uint16_t index, std::uint8_t declared_type);
    void finish_element(dom_node&& node, dom_node& parent, bool had_content_tokens,
                        std::size_t suppressed_here);

    /// Decode a record with prepared templates. False -- leaving the caller
    /// to decode it the original way, which reproduces any error and partial
    /// result exactly -- on any parse error, and in the modes prepared
    /// templates do not serve: a reference window or a detached record.
    bool try_prepared(const record& r, dom_node& out);
    const prepared_template* prepared_for(const template_def& def);
    bool prepared_active_ = false;
    bool defer_values_ = false;

    std::span<const std::uint8_t> chunk_{};
    std::uint64_t chunk_base_ = 0;
    bool have_chunk_ = false;

    // Keyed by address rather than chunk offset, so names and templates from
    // a borrowed chunk can never collide with the current chunk's.
    std::unordered_map<const std::uint8_t*, std::string> names_;
    std::unordered_map<const std::uint8_t*, template_def> templates_;

    static constexpr std::size_t kNoWindow = static_cast<std::size_t>(-1);
    std::size_t window_lo_ = 0;
    std::size_t window_hi_ = kNoWindow;
    bool strict_types_ = false;

    std::span<const std::uint8_t> detached_{};  ///< payload of the detached record being decoded
    const template_resolver* resolver_ = nullptr;
    template_observer observer_;

    binxml_limits limits_{};
    std::size_t nodes_ = 0;
    bool lenient_ = false;
};

} // namespace evtx
