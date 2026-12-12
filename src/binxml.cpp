// SPDX-License-Identifier: MIT
#include "evtx/binxml.hpp"
#include "evtx/cursor.hpp"
#include "evtx/unicode.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace evtx {
namespace {

/// Size of a Name structure: u32 unknown, u16 hash, u16 char count, then the
/// UTF-16 string including its terminator.
constexpr std::size_t name_struct_size(std::uint16_t char_count) {
    return 8u + (static_cast<std::size_t>(char_count) + 1u) * 2u;
}

/// The bytes a template definition reserves ahead of its body: version (1),
/// template id (4), definition offset (4), next offset (4), GUID (16) and
/// data size (4).
constexpr std::size_t kTemplatePrologue = 33;

/// A template definition's own header: next offset (4), GUID (16), size (4).
constexpr std::size_t kTemplateHeaderSize = 24;

/// The 16-bit hash stored with every name: h = h * 65599 + code unit over the
/// UTF-16 text, low 16 bits kept. Verified against all 29,607 names in the
/// sample logs.
std::uint16_t name_hash(std::span<const std::uint8_t> utf16) {
    std::uint32_t h = 0;
    for (std::size_t i = 0; i + 1 < utf16.size(); i += 2)
        h = h * 65599u + static_cast<std::uint32_t>(utf16[i] | (utf16[i + 1] << 8));
    return static_cast<std::uint16_t>(h);
}

/// Whether a value of type `actual` may fill a substitution declared as
/// `declared`. Exact, except that a pointer -- declared SizeT -- is written as
/// a hex integer of the machine's width: 88 of 1,357,211 substitutions in the
/// sample logs, every one SizeT -> HexInt64, and no other disagreement at all.
bool types_compatible(std::uint8_t declared, std::uint8_t actual) {
    if (declared == actual) return true;
    if (is_array(declared) != is_array(actual)) return false;
    const value_type d = base_type(declared);
    const value_type a = base_type(actual);
    return d == value_type::size_type && (a == value_type::hex_int64_type || a == value_type::hex_int32_type);
}

std::string hex32(std::uint32_t v) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out = "0x";
    for (int shift = 28; shift >= 0; shift -= 4) out.push_back(digits[(v >> shift) & 0xF]);
    return out;
}

const char* entity_text(std::string_view name) {
    if (name == "lt")   return "<";
    if (name == "gt")   return ">";
    if (name == "amp")  return "&";
    if (name == "quot") return "\"";
    if (name == "apos") return "'";
    return nullptr;
}

} // namespace

// ----------------------------------------------------- prepared templates
//
// A template body is read once per chunk into the structure below, and each
// record using the template is built from it: no tokens read again, no names
// looked up again, no literal text converted again, child lists sized up
// front. The rules that depend on a record's values are not repeated here --
// they stay in apply_value, add_text and finish_element, which the token
// walker uses too. A body with a shape outside the common ones (an attribute
// value in several parts or built from references, a template instance inside
// a body, a token out of place) is not prepared and keeps the token walker.

struct binxml_parser::prepared_template {
    struct slot {
        std::uint16_t index = 0;
        std::uint8_t declared_type = 0;
        bool optional = false;
    };
    struct attribute {
        std::string_view name;
        bool substituted = false;
        value literal;  ///< the value when not substituted (null: no value token)
        slot sub;
    };
    struct item;
    struct element {
        std::string_view name;
        std::vector<attribute> attributes;
        bool self_closing = false;
        std::vector<item> content;       ///< when not self-closing
        std::size_t child_elements = 0;  ///< elements among `content`
    };
    struct item {
        enum class kind : std::uint8_t { element, text, substitution };
        kind what = kind::text;
        std::size_t element_index = 0;  ///< into `elements`
        value text;
        slot sub;
    };

    std::vector<element> elements;
    std::vector<item> body;

    /// Null when the body has a shape left to the token walker, or fails to
    /// read -- the walker meets the same bytes and reports them itself.
    static std::shared_ptr<const prepared_template> build(binxml_parser& p, const template_def& def);

    void instantiate_items(binxml_parser& p, const std::vector<item>& items, subst_list* subs,
                           dom_node& parent, int depth, std::size_t* suppressed, const cursor& context) const;
    void instantiate_element(binxml_parser& p, const element& e, subst_list* subs, dom_node& parent,
                             int depth, const cursor& context) const;

private:
    bool read_items(binxml_parser& p, cursor& c, std::vector<item>& out, int nesting);
    bool read_element(binxml_parser& p, cursor& c, std::size_t& index, int nesting);
};

void binxml_parser::set_chunk(std::span<const std::uint8_t> chunk, std::uint64_t chunk_file_offset) {
    if (have_chunk_ && chunk.data() == chunk_.data() && chunk.size() == chunk_.size())
        return;  // same chunk, keep the caches
    chunk_ = chunk;
    chunk_base_ = chunk_file_offset;
    have_chunk_ = true;
    names_.clear();
    templates_.clear();
}

dom_node binxml_parser::parse(const record& r) {
    if (!have_chunk_)
        throw parse_error(errc::out_of_bounds, r.file_offset, "set_chunk() must be called first");
    if (dom_node root; try_prepared(r, root)) return root;

    cursor c(chunk_, chunk_base_);
    c.seek(r.payload_offset);

    nodes_ = 0;
    lenient_ = false;
    dom_node root{};
    root.name = "#document";
    parse_nodes(c, nullptr, root, 0);
    return root;
}

dom_node binxml_parser::parse_lenient(const record& r, std::string* error) {
    if (!have_chunk_)
        throw parse_error(errc::out_of_bounds, r.file_offset, "set_chunk() must be called first");
    if (dom_node root; try_prepared(r, root)) return root;

    cursor c(chunk_, chunk_base_);
    c.seek(r.payload_offset);

    nodes_ = 0;
    lenient_ = true;
    dom_node root{};
    root.name = "#document";
    try {
        parse_nodes(c, nullptr, root, 0);
    } catch (const parse_error& e) {
        if (error != nullptr) *error = e.what();
        if (e.code() == errc::template_mismatch) root.children.clear();
    }
    lenient_ = false;
    return root;
}

dom_node binxml_parser::parse_detached(const record& r, const template_resolver& resolve,
                                       std::string* error) {
    dom_node root{};
    root.name = "#document";
    if (r.payload.empty()) {
        if (error != nullptr) *error = "record has no payload";
        return root;
    }

    // Borrowed chunks come and go between calls, so cached entries keyed by
    // their addresses cannot be trusted across calls. Start clean; the next
    // set_chunk() will refill for its own chunk.
    names_.clear();
    templates_.clear();
    have_chunk_ = false;

    detached_ = r.payload;
    resolver_ = &resolve;
    nodes_ = 0;
    lenient_ = true;

    cursor c(r.payload, r.file_offset + record_offsets::payload);
    try {
        parse_nodes(c, nullptr, root, 0);
        // A record ends with the EOF token and at most 7 bytes of padding to
        // its 8-byte alignment -- true of all 83,168 records in the samples.
        if (c.remaining() >= 8)
            c.fail(errc::bad_token, std::to_string(c.remaining()) + " bytes left after the end of the record");
    } catch (const parse_error& e) {
        if (error != nullptr) *error = e.what();
        if (e.code() == errc::template_mismatch) root.children.clear();
    }

    // The caches stay: the returned tree borrows its names from them. They
    // are cleared by the next parse_detached() or set_chunk().
    lenient_ = false;
    detached_ = {};
    resolver_ = nullptr;
    return root;
}

bool binxml_parser::is_detached(const cursor& c) const noexcept {
    return detached_.data() != nullptr && c.all().data() == detached_.data();
}

void binxml_parser::check_window(const cursor& c, std::size_t offset, std::size_t length) const {
    if (window_lo_ == 0 && window_hi_ == kNoWindow) return;
    if (detached_.data() != nullptr) return;  // detached decoding has its own rules
    if (offset < window_lo_ || offset > window_hi_ || window_hi_ - offset < length)
        c.fail(errc::out_of_bounds, "reference to chunk offset " + std::to_string(offset) +
                                        " lies outside the part of the chunk known to be genuine");
}

std::string_view binxml_parser::resolve_detached_name(cursor& c) {
    // Without the chunk, an offset says nothing. The only readable name is one
    // stored inline, right here -- and since that cannot be confirmed by its
    // offset, it is confirmed by its hash.
    const std::size_t at = c.position();
    if (c.has(8)) {
        const auto header = c.at(at, 8);
        const auto hash  = static_cast<std::uint16_t>(header[4] | (header[5] << 8));
        const auto count = static_cast<std::uint16_t>(header[6] | (header[7] << 8));
        if (c.has(name_struct_size(count))) {
            const auto text = c.at(at + 8, static_cast<std::size_t>(count) * 2);
            const auto nul  = c.at(at + 8 + static_cast<std::size_t>(count) * 2, 2);
            if (name_hash(text) == hash && nul[0] == 0 && nul[1] == 0) {
                c.skip(name_struct_size(count));
                auto [it, inserted] = names_.emplace(c.all().data() + at, utf16le_to_utf8(text));
                return it->second;
            }
        }
    }
    c.fail(errc::string_not_found, "name is stored outside the record, in its missing chunk");
}

std::string_view binxml_parser::resolve_name(cursor& c, std::uint32_t name_offset) {
    if (is_detached(c)) return resolve_detached_name(c);

    if (name_offset > c.size())
        c.fail(errc::string_not_found, "name offset " + std::to_string(name_offset) + " outside chunk");
    const std::uint8_t* key = c.all().data() + name_offset;
    if (window_lo_ != 0 || window_hi_ != kNoWindow) {
        // The whole structure, not just its start, has to be inside the window.
        check_window(c, name_offset, 8);
        const auto count_bytes = c.at(name_offset + 6, 2);
        check_window(c, name_offset,
                     name_struct_size(static_cast<std::uint16_t>(count_bytes[0] | (count_bytes[1] << 8))));
    }

    if (const auto it = names_.find(key); it != names_.end()) {
        // A cached name can still be the inline copy sitting at the cursor --
        // a second record in the chunk reaches the same offset. Skip it either
        // way so the stream stays aligned.
        if (name_offset == c.position()) {
            const auto header = c.at(name_offset + 6, 2);
            const auto count = static_cast<std::uint16_t>(header[0] | (header[1] << 8));
            c.skip(name_struct_size(count));
        }
        return it->second;
    }

    const auto header = c.at(name_offset, 8);
    const auto char_count = static_cast<std::uint16_t>(header[6] | (header[7] << 8));

    const auto text = c.at(name_offset + 8, static_cast<std::size_t>(char_count) * 2);
    if (strict_types_) {
        // A superseded or carved record can point at a name the chunk has
        // since overwritten. The template it uses may still be intact, so the
        // template-id check passes -- but the bytes at the name's offset are
        // now something else. A zero-filled stretch even reads as an empty
        // name with a matching hash of 0, hence the length test.
        const auto stored = static_cast<std::uint16_t>(header[4] | (header[5] << 8));
        if (char_count == 0 || name_hash(text) != stored)
            c.fail(errc::template_mismatch, "the name at chunk offset " + std::to_string(name_offset) +
                                                " fails its hash check: the bytes there are not a name");
    }
    auto [it, inserted] = names_.emplace(key, utf16le_to_utf8(text));

    // The name is stored inline at this position the first time it is used;
    // later references point back here from elsewhere in the chunk.
    if (name_offset == c.position()) c.skip(name_struct_size(char_count));

    return it->second;
}

void binxml_parser::add_text(dom_node& node, value v) {
    if (!node.has_text) {
        node.text = std::move(v);
        node.has_text = true;
        return;
    }
    // Mixed or split content: fold into a single string.
    node.text = value(value_type::string_type, node.text.to_string() + v.to_string());
}

value binxml_parser::read_text_value(cursor& c, std::uint8_t value_type_byte) {
    const value_type t = base_type(value_type_byte);
    if (t == value_type::string_type) {
        const auto char_count = c.u16();
        const auto text = c.bytes(static_cast<std::size_t>(char_count) * 2);
        return value(t, utf16le_to_utf8_z(text));
    }
    // Inline non-string value text is unusual. The length is not carried
    // separately, so fall back to the fixed width of the type.
    const auto char_count = c.u16();
    return value::decode(value_type_byte, c.bytes(static_cast<std::size_t>(char_count) * 2));
}

const binxml_parser::template_def&
binxml_parser::load_template(std::span<const std::uint8_t> chunk, std::uint64_t chunk_base,
                             std::uint32_t definition_offset, const cursor& context) {
    if (definition_offset > chunk.size())
        context.fail(errc::template_not_found,
                     "template definition offset " + std::to_string(definition_offset) + " outside chunk");
    const std::uint8_t* key = chunk.data() + definition_offset;
    check_window(context, definition_offset, kTemplateHeaderSize);
    if (const auto it = templates_.find(key); it != templates_.end()) {
        // Checked on a cache hit too: an earlier record may have loaded it
        // under a wider window.
        check_window(context, definition_offset, it->second.body_offset + it->second.body_size - definition_offset);
        return it->second;
    }

    cursor d(chunk, chunk_base);
    d.seek(definition_offset);

    d.u32();                              // next template definition offset
    const auto guid = d.bytes(16);
    const auto body_size = d.u32();

    template_def def{};
    def.chunk       = chunk;
    def.chunk_base  = chunk_base;
    def.body_offset = d.position();
    def.body_size   = body_size;
    std::memcpy(&def.id, guid.data(), sizeof(def.id));
    def.guid        = value::format_guid(guid);

    if (body_size == 0 || def.body_offset + body_size > chunk.size())
        context.fail(errc::template_not_found,
                     "template at " + std::to_string(definition_offset) + " declares body size " +
                     std::to_string(body_size) + ", which does not fit the chunk");
    check_window(context, definition_offset, kTemplateHeaderSize + std::size_t{body_size});

    if (observer_) {
        guid_bytes g{};
        std::copy(guid.begin(), guid.end(), g.begin());
        observer_(g, template_source{chunk, chunk_base, definition_offset});
    }

    return templates_.emplace(key, std::move(def)).first->second;
}

const binxml_parser::template_def& binxml_parser::detached_template(cursor& c, std::uint32_t template_id) {
    // An inline definition cannot be recognised by its offset without the
    // chunk. It is recognised by its GUID instead, whose first four bytes
    // repeat the instance's template id (true of all 83,168 instances in the
    // samples). It is skipped rather than used: its body may refer to names
    // stored elsewhere in the lost chunk.
    guid_bytes guid{};
    bool inlined = false;
    if (c.has(kTemplateHeaderSize)) {
        const auto head = c.at(c.position(), kTemplateHeaderSize);
        std::uint32_t lead = 0, size = 0;
        std::memcpy(&lead, head.data() + 4, sizeof(lead));
        std::memcpy(&size, head.data() + 20, sizeof(size));
        if (lead == template_id && size > 0 && c.has(kTemplateHeaderSize + std::size_t{size})) {
            std::copy(head.begin() + 4, head.begin() + 20, guid.begin());
            inlined = true;
            c.skip(kTemplateHeaderSize + std::size_t{size});
        }
    }

    std::optional<template_source> source;
    if (resolver_ != nullptr && *resolver_) source = (*resolver_)(template_id, inlined ? &guid : nullptr);
    if (!source)
        c.fail(errc::template_not_found, "no template definition available for id " + hex32(template_id));
    return load_template(source->chunk, source->chunk_base, source->definition_offset, c);
}

void binxml_parser::parse_template_instance(cursor& c, dom_node& parent, int depth) {
    c.u8();            // 0x0c
    c.u8();            // version
    const auto template_id = c.u32();  // the first four bytes of the template GUID
    const auto definition_offset = c.u32();

    const bool detached = is_detached(c);
    const template_def* def = nullptr;
    if (detached) {
        def = &detached_template(c, template_id);
    } else {
        // When the definition lives inline it starts exactly here; otherwise it
        // is earlier in the chunk and shared with other records.
        const bool inlined = (definition_offset == c.position());
        if (!inlined && definition_offset + kTemplatePrologue > c.size())
            c.fail(errc::template_not_found,
                   "template definition offset " + std::to_string(definition_offset) + " outside chunk");
        def = &load_template(c.all(), c.file_offset() - c.position(), definition_offset, c);
        if (inlined) c.seek(def->body_offset + def->body_size);
    }
    // The instance names its template by the first four bytes of the GUID;
    // the definition found at the offset must carry that GUID (true of all
    // 166,336 instances, nested ones included, in the sample logs). When it
    // does not, the offset now holds some other template -- a slack record's
    // definition overwritten by a later record, typically -- and decoding with
    // it would put another event's provider and fields on this one.
    if (def->id != template_id)
        c.fail(errc::template_mismatch, "the template at offset " + std::to_string(definition_offset) +
                                            " is " + def->guid + ", not template " + hex32(template_id));
    const std::span<const std::uint8_t> body_chunk = def->chunk;
    const std::uint64_t body_base   = def->chunk_base;
    const std::size_t   body_offset = def->body_offset;

    // Instance data: a count, then one 4-byte descriptor per value, then the
    // value payloads packed in order.
    const auto value_count = c.u32();
    if (value_count > limits_.max_values)
        c.fail(errc::bad_value_type,
               "template instance declares " + std::to_string(value_count) + " values");

    subst_list subs;
    subs.strict = detached || strict_types_;
    // Only in the normal mode, where the bytes are the current chunk's.
    const bool defer = defer_values_ && prepared_active_ && !detached;
    subs.items.resize(value_count);
    for (std::uint32_t i = 0; i < value_count; ++i) {
        subs.items[i].size     = c.u16();
        subs.items[i].raw_type = c.u8();
        c.u8();  // unused
    }
    const std::uint64_t where_base = c.file_offset() - c.position();
    for (std::uint32_t i = 0; i < value_count; ++i) {
        substitution& item = subs.items[i];
        item.where = c.all();
        item.where_base = where_base;
        item.offset = c.position();
        const auto raw = c.bytes(item.size);
        // BinXml values are walked later, in their own context; everything
        // else is decoded now -- or, when asked for and the record is being
        // decoded the normal way, deferred until something reads it.
        if (base_type(item.raw_type) != value_type::bin_xml_type)
            item.decoded = defer && value::can_defer(item.raw_type) ? value::deferred(item.raw_type, raw)
                                                                     : value::decode(item.raw_type, raw);
    }

    // Walk the template body, filling substitutions as they are reached. The
    // body may live in another chunk than the values (a detached record).
    cursor body(body_chunk, body_base);
    body.seek(body_offset);
    if (prepared_active_ && !detached) {
        if (const prepared_template* t = prepared_for(*def); t != nullptr) {
            t->instantiate_items(*this, t->body, &subs, parent, depth + 1, nullptr, body);
            return;
        }
    }
    parse_nodes(body, &subs, parent, depth + 1);
}

void binxml_parser::apply_substitution(cursor& c, subst_list* subs, dom_node& target,
                                       bool optional, int depth, bool as_attribute,
                                       std::string_view attribute_name, std::size_t* suppressed) {
    c.u8();  // token
    const auto index = c.u16();
    const auto declared_type = c.u8();
    apply_value(c, subs, target, optional, depth, as_attribute, attribute_name, suppressed, index, declared_type);
}

void binxml_parser::apply_value(const cursor& c, subst_list* subs, dom_node& target, bool optional, int depth,
                                bool as_attribute, std::string_view attribute_name, std::size_t* suppressed,
                                std::uint16_t index, std::uint8_t declared_type) {
    if (subs == nullptr || index >= subs->items.size()) {
        if (subs != nullptr && subs->strict)
            c.fail(errc::template_mismatch,
                   "template does not fit: it uses substitution " + std::to_string(index) +
                   ", the record has " + std::to_string(subs->items.size()));
        // No value to substitute. A normal substitution still produces an
        // empty element or attribute; an optional one suppresses it.
        if (!optional) {
            if (as_attribute) target.attributes.emplace_back(attribute_name, value{});
            else add_text(target, value{});
        } else if (suppressed != nullptr) {
            ++*suppressed;
        }
        return;
    }

    substitution& s = subs->items[index];

    if (subs->strict && base_type(s.raw_type) != value_type::null_type && !types_compatible(declared_type, s.raw_type))
        c.fail(errc::template_mismatch,
               "template does not fit: substitution " + std::to_string(index) + " is declared as type " +
               std::to_string(declared_type) + ", the record holds type " + std::to_string(s.raw_type));

    if (optional && (base_type(s.raw_type) == value_type::null_type || s.size == 0)) {
        // An optional substitution with no value suppresses the element that
        // contains it -- Windows omits <Binary/> rather than emitting it empty.
        if (suppressed != nullptr) ++*suppressed;
        return;
    }

    if (base_type(s.raw_type) == value_type::bin_xml_type) {
        // The value is itself a binary XML fragment, read in the context of
        // the range it came from.
        if (depth + 1 >= limits_.max_depth)
            c.fail(errc::recursion_limit, "nested binary XML exceeds depth limit");
        if (s.size == 0) return;
        cursor nested(s.where, s.where_base);
        nested.seek(s.offset);
        parse_nodes(nested, nullptr, target, depth + 1);
        return;
    }

    // Move the value into the tree rather than copying it: a string value is
    // then allocated once, not twice. A template almost never uses a value
    // twice; when it does, the later use decodes the same bytes again, which
    // yields exactly what a copy would have.
    value v = s.consumed ? value::decode(s.raw_type, s.where.subspan(s.offset, s.size))
                         : std::move(s.decoded);
    s.consumed = true;
    if (as_attribute) target.attributes.emplace_back(attribute_name, std::move(v));
    else add_text(target, std::move(v));
}

bool binxml_parser::parse_attribute(cursor& c, subst_list* subs, dom_node& node, int depth) {
    const auto token_byte = c.u8();            // 0x06 or 0x46
    const auto name_offset = c.u32();
    const std::string_view name = resolve_name(c, name_offset);

    // The attribute's value is a single content token.
    bool stored = false;
    while (!c.eof()) {
        const auto next = c.peek<std::uint8_t>();
        const bxml_token t = token_of(next);

        if (t == bxml_token::value) {
            c.u8();
            const auto vt = c.u8();
            value v = read_text_value(c, vt);
            if (!stored) { node.attributes.emplace_back(name, std::move(v)); stored = true; }
            else {
                auto& slot = node.attributes.back().second;
                slot = value(value_type::string_type, slot.to_string() + v.to_string());
            }
            if (token_has_more(next)) continue;
            break;
        }
        if (t == bxml_token::normal_substitution || t == bxml_token::optional_substitution) {
            apply_substitution(c, subs, node, t == bxml_token::optional_substitution,
                               depth, true, name, nullptr);
            stored = true;
            break;
        }
        if (t == bxml_token::char_reference) {
            c.u8();
            const auto cp = c.u16();
            std::string s;
            append_utf8(s, cp);
            if (!stored) { node.attributes.emplace_back(name, value(value_type::string_type, s)); stored = true; }
            if (token_has_more(next)) continue;
            break;
        }
        if (t == bxml_token::entity_reference) {
            c.u8();
            const auto entity_offset = c.u32();
            const std::string_view entity = resolve_name(c, entity_offset);
            const char* text = entity_text(entity);
            const std::string s = text ? text : ("&" + std::string(entity) + ";");
            if (!stored) { node.attributes.emplace_back(name, value(value_type::string_type, s)); stored = true; }
            if (token_has_more(next)) continue;
            break;
        }
        break;  // not attribute data; the caller handles it
    }

    if (!stored) node.attributes.emplace_back(name, value{});
    return token_has_more(token_byte);
}

void binxml_parser::parse_element(cursor& c, subst_list* subs, dom_node& parent, int depth) {
    if (depth >= limits_.max_depth)
        c.fail(errc::recursion_limit, "element nesting exceeds depth limit");
    if (++nodes_ > limits_.max_nodes)
        c.fail(errc::recursion_limit, "record exceeds the element limit");

    const auto token_byte = c.u8();     // 0x01 or 0x41
    const bool has_attributes = token_has_more(token_byte);

    c.u16();                            // dependency identifier
    c.u32();                            // data size
    const auto name_offset = c.u32();

    dom_node node{};
    node.name = resolve_name(c, name_offset);

    if (has_attributes) {
        c.u32();                        // attribute list size
        bool more = true;
        while (more && !c.eof()) {
            if (token_of(c.peek<std::uint8_t>()) != bxml_token::attribute) break;
            more = parse_attribute(c, subs, node, depth);
        }
    }

    std::size_t suppressed_here = 0;
    bool had_content_tokens = false;

    const auto close = c.u8();
    switch (token_of(close)) {
        case bxml_token::close_empty_element:
            // An element that is empty in the template stays empty in the
            // output: <Correlation/> is real content, not a suppressed value.
            // Remember which close token was used -- the XML renderer needs it
            // to tell <Correlation/> from <EventData></EventData>.
            node.self_closing = true;
            break;
        case bxml_token::close_start_element:
            had_content_tokens = true;
            if (lenient_) {
                // Hand the partially filled element to its parent before
                // unwinding, so each ancestor keeps the work done so far and
                // the caller gets the whole open element chain, not just the
                // siblings that happened to finish.
                try {
                    parse_nodes(c, subs, node, depth + 1, &suppressed_here);
                } catch (const parse_error&) {
                    parent.children.push_back(std::move(node));
                    throw;
                }
            } else {
                parse_nodes(c, subs, node, depth + 1, &suppressed_here);
            }
            break;
        default:
            c.fail(errc::bad_token,
                   "expected CloseStartElement or CloseEmptyElement after <" + std::string(node.name) +
                   ">, got 0x" + std::to_string(close));
    }

    finish_element(std::move(node), parent, had_content_tokens, suppressed_here);
}

void binxml_parser::finish_element(dom_node&& node, dom_node& parent, bool had_content_tokens,
                                   std::size_t suppressed_here) {
    // Drop an element whose own content was nothing but suppressed optional
    // substitutions. Deliberately not propagated to ancestors: Windows omits
    // an empty <Binary/> but still renders the <EventData></EventData> that
    // held it.
    if (had_content_tokens && suppressed_here > 0 &&
        node.children.empty() && !node.has_text && node.attributes.empty()) {
        --nodes_;
        return;
    }

    // An array-valued substitution repeats the element that contains it, once
    // per array element. Windows renders two applications as
    // <Application>A</Application><Application>B</Application>, never as one
    // element holding a list, and a zero-length array still yields a single
    // empty element.
    if (node.children.empty() && node.has_text) {
        if (const value::array* items = node.text.as_array(); items != nullptr) {
            if (items->empty()) {
                node.text = value{};
                parent.children.push_back(std::move(node));
                return;
            }
            for (const value& item : *items) {
                dom_node repeated{};
                repeated.name = node.name;
                repeated.attributes = node.attributes;
                repeated.text = item;
                repeated.has_text = true;
                repeated.self_closing = false;  // it carries a value
                parent.children.push_back(std::move(repeated));
            }
            nodes_ += items->size() - 1;
            return;
        }
    }

    parent.children.push_back(std::move(node));
}

void binxml_parser::parse_nodes(cursor& c, subst_list* subs, dom_node& parent, int depth,
                                std::size_t* suppressed) {
    if (depth >= limits_.max_depth)
        c.fail(errc::recursion_limit, "nesting exceeds depth limit");

    while (!c.eof()) {
        const auto next = c.peek<std::uint8_t>();

        switch (token_of(next)) {
            case bxml_token::end_of_file:
                c.u8();
                return;

            case bxml_token::end_element:
                c.u8();
                return;

            case bxml_token::fragment_header:
                c.skip(4);  // token, major, minor, flags
                break;

            case bxml_token::open_start_element:
                parse_element(c, subs, parent, depth);
                break;

            case bxml_token::template_instance:
                parse_template_instance(c, parent, depth);
                break;

            case bxml_token::close_start_element:
            case bxml_token::close_empty_element:
                // Already consumed by parse_element; tolerate a stray one
                // rather than abandoning the record.
                c.u8();
                break;

            case bxml_token::value: {
                c.u8();
                const auto vt = c.u8();
                add_text(parent, read_text_value(c, vt));
                break;
            }

            case bxml_token::cdata_section: {
                c.u8();
                const auto char_count = c.u16();
                const auto text = c.bytes(static_cast<std::size_t>(char_count) * 2);
                add_text(parent, value(value_type::string_type, utf16le_to_utf8(text)));
                break;
            }

            case bxml_token::char_reference: {
                c.u8();
                const auto cp = c.u16();
                std::string s;
                append_utf8(s, cp);
                add_text(parent, value(value_type::string_type, std::move(s)));
                break;
            }

            case bxml_token::entity_reference: {
                c.u8();
                const auto entity_offset = c.u32();
                const std::string_view entity = resolve_name(c, entity_offset);
                const char* text = entity_text(entity);
                add_text(parent, value(value_type::string_type,
                                       text ? std::string(text) : ("&" + std::string(entity) + ";")));
                break;
            }

            case bxml_token::pi_target:
                c.u8();
                c.u32();  // target name offset; processing instructions are dropped
                break;

            case bxml_token::pi_data: {
                c.u8();
                const auto char_count = c.u16();
                c.skip(static_cast<std::size_t>(char_count) * 2);
                break;
            }

            case bxml_token::normal_substitution:
            case bxml_token::optional_substitution:
                apply_substitution(c, subs, parent,
                                   token_of(next) == bxml_token::optional_substitution,
                                   depth, false, {}, suppressed);
                break;

            case bxml_token::attribute:
            default:
                c.fail(errc::bad_token, "unexpected token 0x" + std::to_string(next));
        }
    }
}

// ----------------------------------------------------- prepared templates

bool binxml_parser::try_prepared(const record& r, dom_node& out) {
    if (window_lo_ != 0 || window_hi_ != kNoWindow || detached_.data() != nullptr) return false;

    cursor c(chunk_, chunk_base_);
    c.seek(r.payload_offset);

    struct reset_on_exit {
        bool& flag;
        ~reset_on_exit() { flag = false; }
    } reset{prepared_active_};
    nodes_ = 0;
    lenient_ = false;
    prepared_active_ = true;

    dom_node root{};
    root.name = "#document";
    try {
        parse_nodes(c, nullptr, root, 0);
    } catch (const parse_error&) {
        // Decoded again the original way, which gives the same error and,
        // when lenient, the same partial tree. Damaged records are rare.
        return false;
    }
    out = std::move(root);
    return true;
}

const binxml_parser::prepared_template* binxml_parser::prepared_for(const template_def& def) {
    if (!def.prepare_tried) {
        def.prepare_tried = true;
        def.prepared = prepared_template::build(*this, def);
    }
    return def.prepared.get();
}

std::shared_ptr<const binxml_parser::prepared_template>
binxml_parser::prepared_template::build(binxml_parser& p, const template_def& def) {
    auto t = std::make_shared<prepared_template>();
    try {
        // The same reads, in the same order, as the token walker makes over
        // the body -- from its first byte to its end-of-stream token.
        cursor c(def.chunk, def.chunk_base);
        c.seek(def.body_offset);
        if (!t->read_items(p, c, t->body, 0)) return nullptr;
    } catch (const parse_error&) {
        return nullptr;
    }
    return t;
}

bool binxml_parser::prepared_template::read_items(binxml_parser& p, cursor& c, std::vector<item>& out,
                                                  int nesting) {
    // Deeper than any record may nest: let the walker report it.
    if (nesting >= p.limits_.max_depth) return false;

    while (!c.eof()) {
        const auto next = c.peek<std::uint8_t>();
        item it;
        switch (token_of(next)) {
            case bxml_token::end_of_file:
            case bxml_token::end_element:
                c.u8();
                return true;

            case bxml_token::fragment_header:
                c.skip(4);
                continue;

            case bxml_token::open_start_element:
                it.what = item::kind::element;
                if (!read_element(p, c, it.element_index, nesting)) return false;
                break;

            case bxml_token::close_start_element:
            case bxml_token::close_empty_element:
                c.u8();  // a stray one, tolerated as the walker tolerates it
                continue;

            case bxml_token::value: {
                c.u8();
                const auto vt = c.u8();
                it.text = p.read_text_value(c, vt);
                break;
            }

            case bxml_token::cdata_section: {
                c.u8();
                const auto char_count = c.u16();
                const auto text = c.bytes(static_cast<std::size_t>(char_count) * 2);
                it.text = value(value_type::string_type, utf16le_to_utf8(text));
                break;
            }

            case bxml_token::char_reference: {
                c.u8();
                const auto cp = c.u16();
                std::string s;
                append_utf8(s, cp);
                it.text = value(value_type::string_type, std::move(s));
                break;
            }

            case bxml_token::entity_reference: {
                c.u8();
                const auto entity_offset = c.u32();
                const std::string_view entity = p.resolve_name(c, entity_offset);
                const char* text = entity_text(entity);
                it.text = value(value_type::string_type,
                                text ? std::string(text) : ("&" + std::string(entity) + ";"));
                break;
            }

            case bxml_token::pi_target:
                c.u8();
                c.u32();
                continue;

            case bxml_token::pi_data: {
                c.u8();
                const auto char_count = c.u16();
                c.skip(static_cast<std::size_t>(char_count) * 2);
                continue;
            }

            case bxml_token::normal_substitution:
            case bxml_token::optional_substitution:
                c.u8();
                it.what = item::kind::substitution;
                it.sub.optional = token_of(next) == bxml_token::optional_substitution;
                it.sub.index = c.u16();
                it.sub.declared_type = c.u8();
                break;

            default:  // a template instance in a body, an attribute out of place, ...
                return false;
        }
        out.push_back(std::move(it));
    }
    return true;
}

bool binxml_parser::prepared_template::read_element(binxml_parser& p, cursor& c, std::size_t& index,
                                                    int nesting) {
    const auto token_byte = c.u8();  // 0x01 or 0x41
    const bool has_attributes = token_has_more(token_byte);
    c.u16();                         // dependency identifier
    c.u32();                         // data size
    const auto name_offset = c.u32();

    element e;
    e.name = p.resolve_name(c, name_offset);

    if (has_attributes) {
        c.u32();                     // attribute list size
        bool more = true;
        while (more && !c.eof()) {
            if (token_of(c.peek<std::uint8_t>()) != bxml_token::attribute) break;
            const auto attribute_token = c.u8();
            const auto attribute_name = c.u32();
            attribute a;
            a.name = p.resolve_name(c, attribute_name);
            if (!c.eof()) {
                const auto next = c.peek<std::uint8_t>();
                const bxml_token t = token_of(next);
                if (t == bxml_token::value) {
                    if (token_has_more(next)) return false;  // a value in several parts
                    c.u8();
                    const auto vt = c.u8();
                    a.literal = p.read_text_value(c, vt);
                } else if (t == bxml_token::normal_substitution || t == bxml_token::optional_substitution) {
                    c.u8();
                    a.substituted = true;
                    a.sub.optional = t == bxml_token::optional_substitution;
                    a.sub.index = c.u16();
                    a.sub.declared_type = c.u8();
                } else if (t == bxml_token::char_reference || t == bxml_token::entity_reference) {
                    return false;  // a value built from references
                }
                // Anything else is not attribute data: the attribute stays
                // without a value, as the walker leaves it.
            }
            e.attributes.push_back(std::move(a));
            more = token_has_more(attribute_token);
        }
    }

    const auto close = c.u8();
    switch (token_of(close)) {
        case bxml_token::close_empty_element:
            e.self_closing = true;
            break;
        case bxml_token::close_start_element:
            if (!read_items(p, c, e.content, nesting + 1)) return false;
            for (const item& it : e.content)
                if (it.what == item::kind::element) ++e.child_elements;
            break;
        default:
            return false;  // the walker reports the bad token
    }

    index = elements.size();
    elements.push_back(std::move(e));
    return true;
}

void binxml_parser::prepared_template::instantiate_items(binxml_parser& p, const std::vector<item>& items,
                                                         subst_list* subs, dom_node& parent, int depth,
                                                         std::size_t* suppressed, const cursor& context) const {
    // What parse_nodes does with the same tokens.
    if (depth >= p.limits_.max_depth)
        context.fail(errc::recursion_limit, "nesting exceeds depth limit");
    for (const item& it : items) {
        switch (it.what) {
            case item::kind::element:
                instantiate_element(p, elements[it.element_index], subs, parent, depth, context);
                break;
            case item::kind::text:
                p.add_text(parent, it.text);
                break;
            case item::kind::substitution:
                p.apply_value(context, subs, parent, it.sub.optional, depth, false, {}, suppressed,
                              it.sub.index, it.sub.declared_type);
                break;
        }
    }
}

void binxml_parser::prepared_template::instantiate_element(binxml_parser& p, const element& e, subst_list* subs,
                                                           dom_node& parent, int depth,
                                                           const cursor& context) const {
    // What parse_element does with the same tokens.
    if (depth >= p.limits_.max_depth)
        context.fail(errc::recursion_limit, "element nesting exceeds depth limit");
    if (++p.nodes_ > p.limits_.max_nodes)
        context.fail(errc::recursion_limit, "record exceeds the element limit");

    dom_node node{};
    node.name = e.name;
    if (!e.attributes.empty()) {
        node.attributes.reserve(e.attributes.size());
        for (const attribute& a : e.attributes) {
            if (a.substituted)
                p.apply_value(context, subs, node, a.sub.optional, depth, true, a.name, nullptr, a.sub.index,
                              a.sub.declared_type);
            else
                node.attributes.emplace_back(a.name, a.literal);
        }
    }

    std::size_t suppressed_here = 0;
    if (e.self_closing) {
        node.self_closing = true;
    } else {
        node.children.reserve(e.child_elements);
        instantiate_items(p, e.content, subs, node, depth + 1, &suppressed_here, context);
    }
    p.finish_element(std::move(node), parent, !e.self_closing, suppressed_here);
}

} // namespace evtx
