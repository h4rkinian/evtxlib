// SPDX-License-Identifier: MIT
#include "evtx/writer.hpp"

#include "evtx/binxml.hpp"
#include "evtx/crc32.hpp"
#include "evtx/cursor.hpp"
#include "evtx/error.hpp"
#include "evtx/file.hpp"
#include "evtx/filter.hpp"
#include "evtx/format.hpp"
#include "evtx/messages.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace evtx {
namespace {

// kFileHeaderSize, kChunkSize and kChunkHeaderSize come from format.hpp.
constexpr std::size_t kMaxChunks       = 0xFFFF;  // the file header counts them in 16 bits
constexpr int kMaxNesting              = 64;      // as deep as the parser goes

/// Thrown, and caught inside the writer, when a record does not fit in what
/// is left of the current chunk.
struct chunk_full {};

/// The hash stored with every name, which also picks its string-table bucket.
std::uint16_t name_hash(std::span<const std::uint8_t> utf16) {
    std::uint32_t h = 0;
    for (std::size_t i = 0; i + 1 < utf16.size(); i += 2)
        h = h * 65599u + static_cast<std::uint32_t>(utf16[i] | (utf16[i + 1] << 8));
    return static_cast<std::uint16_t>(h);
}

std::uint16_t le16(std::span<const std::uint8_t> b) { return static_cast<std::uint16_t>(b[0] | (b[1] << 8)); }

std::uint32_t le32(std::span<const std::uint8_t> b) {
    return static_cast<std::uint32_t>(b[0]) | (static_cast<std::uint32_t>(b[1]) << 8) |
           (static_cast<std::uint32_t>(b[2]) << 16) | (static_cast<std::uint32_t>(b[3]) << 24);
}

void set32(std::vector<std::uint8_t>& d, std::size_t at, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) d[at + i] = static_cast<std::uint8_t>(v >> (8 * i));
}

void set64(std::vector<std::uint8_t>& d, std::size_t at, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) d[at + i] = static_cast<std::uint8_t>(v >> (8 * i));
}

/// A chunk being filled, and the names and template definitions it holds.
struct chunk_state {
    std::vector<std::uint8_t> data = std::vector<std::uint8_t>(kChunkSize, 0);
    std::size_t used = kChunkHeaderSize;
    std::array<std::uint32_t, 64> name_heads{};      // string table: newest name of each bucket
    std::array<std::uint32_t, 32> template_heads{};  // template table: newest definition of each bucket
    std::unordered_map<std::string, std::uint32_t> names;      // UTF-16 text -> offset
    std::unordered_map<std::string, std::uint32_t> templates;  // GUID and spelled-out body -> offset
    std::vector<std::string> names_added;                      // in order, so a record can be undone
    std::vector<std::string> templates_added;
    std::uint64_t first_id = 0;
    std::uint64_t last_id = 0;
    std::uint32_t last_record = 0;
    std::size_t record_count = 0;
};

/// Bytes going into the chunk. A name is written inline right after its
/// reference the first time the chunk needs it and referred to by offset
/// from then on, entered in the string table by its hash -- as Windows does.
class chunk_out {
public:
    explicit chunk_out(chunk_state& s) : s_(s) {}

    std::size_t pos() const noexcept { return s_.used; }
    chunk_state& state() noexcept { return s_; }

    void bytes(std::span<const std::uint8_t> b) {
        room(b.size());
        if (!b.empty()) std::memcpy(s_.data.data() + s_.used, b.data(), b.size());
        s_.used += b.size();
    }
    void u8(std::uint8_t v) {
        room(1);
        s_.data[s_.used++] = v;
    }
    void u16(std::uint16_t v) { u8(static_cast<std::uint8_t>(v)); u8(static_cast<std::uint8_t>(v >> 8)); }
    void u32(std::uint32_t v) { for (int i = 0; i < 4; ++i) u8(static_cast<std::uint8_t>(v >> (8 * i))); }
    void u64(std::uint64_t v) { for (int i = 0; i < 8; ++i) u8(static_cast<std::uint8_t>(v >> (8 * i))); }
    void patch16(std::size_t at, std::uint16_t v) {
        s_.data[at] = static_cast<std::uint8_t>(v);
        s_.data[at + 1] = static_cast<std::uint8_t>(v >> 8);
    }
    void patch32(std::size_t at, std::uint32_t v) { set32(s_.data, at, v); }

    void name(std::span<const std::uint8_t> text) {
        std::string key(reinterpret_cast<const char*>(text.data()), text.size());
        if (const auto it = s_.names.find(key); it != s_.names.end()) {
            u32(it->second);
            return;
        }
        const auto at = static_cast<std::uint32_t>(pos() + 4);
        u32(at);
        const std::uint16_t hash = name_hash(text);
        u32(s_.name_heads[hash % 64]);  // the bucket's chain: newest first
        u16(hash);
        u16(static_cast<std::uint16_t>(text.size() / 2));
        bytes(text);
        u16(0);
        s_.name_heads[hash % 64] = at;
        s_.names.emplace(key, at);
        s_.names_added.push_back(std::move(key));
    }

private:
    void room(std::size_t n) const {
        if (n > kChunkSize - s_.used) throw chunk_full{};
    }
    chunk_state& s_;
};

/// The same tokens with every name spelled out instead of referred to by
/// offset. Two template bodies are the same template exactly when these match,
/// whatever chunks their names happened to live in.
class spelled_out {
public:
    std::size_t pos() const noexcept { return text.size(); }
    void bytes(std::span<const std::uint8_t> b) { text.append(reinterpret_cast<const char*>(b.data()), b.size()); }
    void u8(std::uint8_t v) { text.push_back(static_cast<char>(v)); }
    void u16(std::uint16_t v) { u8(static_cast<std::uint8_t>(v)); u8(static_cast<std::uint8_t>(v >> 8)); }
    void u32(std::uint32_t v) { for (int i = 0; i < 4; ++i) u8(static_cast<std::uint8_t>(v >> (8 * i))); }
    void patch16(std::size_t at, std::uint16_t v) {
        text[at] = static_cast<char>(v & 0xFF);
        text[at + 1] = static_cast<char>(v >> 8);
    }
    void patch32(std::size_t at, std::uint32_t v) {
        for (int i = 0; i < 4; ++i) text[at + i] = static_cast<char>((v >> (8 * i)) & 0xFF);
    }
    void name(std::span<const std::uint8_t> utf16) {
        u8(0xFF);
        u32(static_cast<std::uint32_t>(utf16.size()));
        bytes(utf16);
    }

    std::string text;
};

/// Copies binary XML out of a source chunk into `Out`, token by token. What
/// refers to the chunk -- names, template definitions -- is written anew;
/// everything else is copied byte for byte, flags included. Element and
/// attribute-list sizes are worked out again, since a name written inline
/// takes room inside them that a reference does not; Windows counts an
/// element from its name field to its end, and an attribute list from after
/// its size field to the close token.
template <class Out>
class copier {
public:
    copier(std::span<const std::uint8_t> chunk, std::uint64_t chunk_base, Out& out)
        : chunk_(chunk), base_(chunk_base), out_(out) {}

    /// Tokens up to and including the end-of-stream token, which must come
    /// before `limit`.
    void stream(cursor& c, std::size_t limit, int depth) {
        nesting(c, depth);
        while (c.position() < limit) {
            const std::uint8_t token = c.peek<std::uint8_t>();
            switch (token & 0xBF) {
                case 0x00: out_.u8(c.u8()); return;          // end of stream
                case 0x0F: out_.bytes(c.bytes(4)); break;    // fragment header
                default:   item(c, depth); break;
            }
        }
        c.fail(errc::truncated, "binary XML ends without its end-of-stream token");
    }

private:
    void nesting(const cursor& c, int depth) const {
        if (depth > kMaxNesting) c.fail(errc::recursion_limit, "binary XML nested too deeply to copy");
    }

    /// One token of element content, or of a stream.
    void item(cursor& c, int depth) {
        const std::uint8_t token = c.peek<std::uint8_t>();
        switch (token & 0xBF) {
            case 0x01: element(c, depth); return;
            case 0x05: text(c); return;
            case 0x07:                                             // CDATA section
            case 0x0B: {                                           // processing instruction data
                out_.u8(c.u8());
                const std::uint16_t units = c.u16();
                out_.u16(units);
                out_.bytes(c.bytes(units * std::size_t{2}));
                return;
            }
            case 0x08: out_.u8(c.u8()); out_.u16(c.u16()); return;  // character reference
            case 0x09:                                             // entity reference
            case 0x0A: out_.u8(c.u8()); name(c); return;           // processing instruction target
            case 0x0C: instance(c, depth); return;
            case 0x0D:
            case 0x0E: out_.bytes(c.bytes(4)); return;             // substitutions
            case 0x02:
            case 0x03:
            case 0x04: out_.u8(c.u8()); return;                    // stray, as the parser tolerates them
            default:
                c.fail(errc::bad_token, "unexpected token " + std::to_string(token));
        }
    }

    /// A literal value: type, then 16-bit units, whatever the type -- read
    /// exactly as the parser reads it.
    void text(cursor& c) {
        out_.u8(c.u8());
        out_.u8(c.u8());
        const std::uint16_t units = c.u16();
        out_.u16(units);
        out_.bytes(c.bytes(units * std::size_t{2}));
    }

    /// A name reference, and the name itself when the source stores it right
    /// after the reference.
    void name(cursor& c) {
        const std::uint32_t offset = c.u32();
        const std::uint16_t units = le16(c.at(offset + std::size_t{6}, 2));
        const auto utf16 = c.at(offset + std::size_t{8}, units * std::size_t{2});
        if (offset == c.position()) c.skip(10 + units * std::size_t{2});
        out_.name(utf16);
    }

    void element(cursor& c, int depth) {
        nesting(c, depth);
        const std::size_t start = out_.pos();
        const std::uint8_t token = c.u8();
        out_.u8(token);
        out_.u16(c.u16());                    // dependency identifier
        c.u32();                              // data size, worked out again below
        const std::size_t size_at = out_.pos();
        out_.u32(0);
        name(c);

        if ((token & 0x40) != 0) {
            c.u32();                          // attribute list size, likewise
            const std::size_t list_at = out_.pos();
            out_.u32(0);
            while ((c.peek<std::uint8_t>() & 0xBF) == 0x06) {
                out_.u8(c.u8());
                name(c);
                // The value: literal text, a substitution or references, up
                // to the next attribute or the close token.
                for (;;) {
                    const std::uint8_t t = c.peek<std::uint8_t>() & 0xBF;
                    if (t == 0x05) {
                        text(c);
                    } else if (t == 0x0D || t == 0x0E) {
                        out_.bytes(c.bytes(4));
                    } else if (t == 0x08) {
                        out_.u8(c.u8());
                        out_.u16(c.u16());
                    } else if (t == 0x09) {
                        out_.u8(c.u8());
                        name(c);
                    } else {
                        break;
                    }
                }
            }
            out_.patch32(list_at, static_cast<std::uint32_t>(out_.pos() - list_at - 4));
        }

        const std::uint8_t close = c.u8();
        out_.u8(close);
        if ((close & 0xBF) == 0x02) {
            for (;;) {  // content, through the end-element token
                const std::uint8_t t = c.peek<std::uint8_t>() & 0xBF;
                if (t == 0x04 || t == 0x00) {  // the parser ends an element at either
                    out_.u8(c.u8());
                    break;
                }
                if (t == 0x0F) {
                    out_.bytes(c.bytes(4));
                    continue;
                }
                item(c, depth + 1);
            }
        } else if ((close & 0xBF) != 0x03) {
            c.fail(errc::bad_token, "expected the close of a start element, got token " + std::to_string(close));
        }
        out_.patch32(size_at, static_cast<std::uint32_t>(out_.pos() - (start + 7)));
    }

    void instance(cursor& c, int depth) {
        if constexpr (!std::is_same_v<Out, chunk_out>) {
            c.fail(errc::bad_token, "a template instance inside a template definition");
        } else {
            nesting(c, depth);
            c.u8();                                    // 0x0c
            const std::uint8_t version = c.u8();
            const std::uint32_t id = c.u32();          // the first four bytes of the GUID
            const std::uint32_t definition = c.u32();
            const auto header = c.at(definition, 24);  // next definition, GUID, body size
            const auto guid = header.subspan(4, 16);
            const std::uint32_t body_size = le32(header.subspan(20, 4));
            const std::size_t body = std::size_t{definition} + 24;
            (void)c.at(body, body_size);               // the whole body lies in the chunk
            if (definition == c.position()) c.seek(body + body_size);  // defined inline here

            // The template may already be in the new chunk, from this file or
            // another one: the same GUID and the same body, names spelled out.
            spelled_out spelled;
            spelled.bytes(guid);
            {
                copier<spelled_out> walk(chunk_, base_, spelled);
                cursor b(chunk_, base_);
                b.seek(body);
                walk.stream(b, body + body_size, 0);
            }

            chunk_state& s = out_.state();
            out_.u8(0x0C);
            out_.u8(version);
            out_.u32(id);
            if (const auto it = s.templates.find(spelled.text); it != s.templates.end()) {
                out_.u32(it->second);
            } else {
                // Defined inline, right after the reference, the first time.
                // Windows' rule for the template table's buckets is unknown --
                // no simple function of the GUID matches its files -- and
                // readers follow the offsets instead, so: id % 32, newest first.
                const auto at = static_cast<std::uint32_t>(out_.pos() + 4);
                out_.u32(at);
                out_.u32(s.template_heads[id % 32]);
                out_.bytes(guid);
                const std::size_t size_at = out_.pos();
                out_.u32(0);
                cursor b(chunk_, base_);
                b.seek(body);
                stream(b, body + body_size, depth + 1);
                out_.patch32(size_at, static_cast<std::uint32_t>(out_.pos() - size_at - 4));
                s.template_heads[id % 32] = at;
                s.templates.emplace(spelled.text, at);
                s.templates_added.push_back(std::move(spelled.text));
            }

            // The values, as they are -- except binary XML, which refers to
            // the chunk like everything else and is copied the same way, so
            // its size can change.
            const std::uint32_t count = c.u32();
            out_.u32(count);
            std::vector<std::pair<std::uint16_t, std::uint8_t>> items(count);
            const std::size_t table_at = out_.pos();
            for (auto& [size, type] : items) {
                size = c.u16();
                type = c.u8();
                out_.u16(size);
                out_.u8(type);
                out_.u8(c.u8());
            }
            for (std::uint32_t k = 0; k < count; ++k) {
                const auto [size, type] = items[k];
                if (type != 0x21 || size == 0) {
                    out_.bytes(c.bytes(size));
                    continue;
                }
                const std::size_t from = c.position();
                const std::size_t to = from + size;
                (void)c.at(from, size);
                const std::size_t start = out_.pos();
                cursor v(chunk_, base_);
                v.seek(from);
                stream(v, to, depth + 1);
                if (v.position() < to) out_.bytes(c.at(v.position(), to - v.position()));
                const std::size_t written = out_.pos() - start;
                if (written > 0xFFFF)
                    c.fail(errc::out_of_bounds, "a nested fragment outgrows its 16-bit size once copied");
                out_.patch16(table_at + 4 * std::size_t{k}, static_cast<std::uint16_t>(written));
                c.skip(size);
            }
        }
    }

    std::span<const std::uint8_t> chunk_;
    std::uint64_t base_;
    Out& out_;
};

} // namespace

struct evtx_writer::impl {
    std::filesystem::path path;
    bool in_memory = false;
    std::ofstream out;
    std::vector<std::uint8_t> memory;  // the log, for a writer in memory
    chunk_state chunk;
    std::size_t chunks_written = 0;
    std::uint64_t next_id = 1;
    std::size_t total = 0;
    bool finished = false;

    struct mark {
        std::size_t used;
        std::array<std::uint32_t, 64> name_heads;
        std::array<std::uint32_t, 32> template_heads;
        std::size_t names_added;
        std::size_t templates_added;
    };

    mark save() const {
        return {chunk.used, chunk.name_heads, chunk.template_heads, chunk.names_added.size(),
                chunk.templates_added.size()};
    }

    /// The log, as error messages name it: its path in UTF-8 (path::string()
    /// would throw for a name the code page cannot hold).
    std::string name() const {
        if (in_memory) return "evtx_writer (in memory)";
        const std::u8string u = path.u8string();
        return std::string(u.begin(), u.end());
    }

    /// Append a finished chunk to the log.
    void emit(const std::vector<std::uint8_t>& d) {
        if (in_memory) {
            memory.insert(memory.end(), d.begin(), d.end());
            return;
        }
        out.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
        if (!out) throw io_error(name() + ": write failed");
    }

    /// Undo whatever a record that failed or did not fit wrote into the chunk.
    void restore(const mark& m) {
        while (chunk.names_added.size() > m.names_added) {
            chunk.names.erase(chunk.names_added.back());
            chunk.names_added.pop_back();
        }
        while (chunk.templates_added.size() > m.templates_added) {
            chunk.templates.erase(chunk.templates_added.back());
            chunk.templates_added.pop_back();
        }
        chunk.used = m.used;
        chunk.name_heads = m.name_heads;
        chunk.template_heads = m.template_heads;
    }

    void encode(std::span<const std::uint8_t> source, const record& r) {
        chunk_out o(chunk);
        const std::size_t start = o.pos();
        o.u32(0x00002A2A);          // "**\0\0"
        const std::size_t size_at = o.pos();
        o.u32(0);
        o.u64(next_id);             // numbered afresh, as Windows' exports are
        o.u64(r.written_time);
        cursor c(source, r.chunk_offset);
        c.seek(r.payload_offset);
        copier<chunk_out> copy(source, r.chunk_offset, o);
        copy.stream(c, r.payload_offset + r.payload.size(), 0);
        while ((o.pos() - start + 4) % 8 != 0) o.u8(0);  // records are 8-byte multiples
        const auto size = static_cast<std::uint32_t>(o.pos() - start + 4);
        o.u32(size);
        o.patch32(size_at, size);

        if (chunk.record_count == 0) chunk.first_id = next_id;
        chunk.last_id = next_id;
        chunk.last_record = static_cast<std::uint32_t>(start);
        ++chunk.record_count;
        ++next_id;
        ++total;
    }

    /// Finish the current chunk -- header, tables, checksums -- and write it.
    void flush_chunk() {
        if (chunks_written >= kMaxChunks)
            throw io_error(name() + ": more chunks than an .evtx file can count");
        auto& d = chunk.data;
        std::fill(d.begin() + static_cast<std::ptrdiff_t>(chunk.used), d.end(), std::uint8_t{0});
        std::fill(d.begin(), d.begin() + kChunkHeaderSize, std::uint8_t{0});
        std::memcpy(d.data(), "ElfChnk", 8);
        // An empty chunk carries the numbers Windows gives one: 1 and all ones.
        const bool empty = chunk.record_count == 0;
        set64(d, 8, empty ? 1 : chunk.first_id);      // first record number
        set64(d, 16, empty ? ~0ull : chunk.last_id);  // last record number
        set64(d, 24, empty ? ~0ull : chunk.first_id); // first record identifier
        set64(d, 32, empty ? ~0ull : chunk.last_id);  // last record identifier
        set32(d, 40, 128);                            // header size
        set32(d, 44, chunk.last_record);
        set32(d, 48, static_cast<std::uint32_t>(chunk.used));  // free space starts here
        set32(d, 52, crc32(std::span<const std::uint8_t>(d.data() + kChunkHeaderSize, chunk.used - kChunkHeaderSize)));
        set32(d, 120, 1);                             // flags, as in Windows' files
        for (std::size_t i = 0; i < 64; ++i) set32(d, 128 + 4 * i, chunk.name_heads[i]);
        for (std::size_t i = 0; i < 32; ++i) set32(d, 384 + 4 * i, chunk.template_heads[i]);
        std::uint32_t state = crc32_begin();
        state = crc32_update(state, std::span<const std::uint8_t>(d.data(), 120));
        state = crc32_update(state, std::span<const std::uint8_t>(d.data() + 128, 384));
        set32(d, 124, crc32_final(state));

        emit(d);
        ++chunks_written;
        chunk = chunk_state{};
    }
};

evtx_writer::evtx_writer() : impl_(std::make_unique<impl>()) {
    impl_->in_memory = true;
    impl_->memory.assign(kFileHeaderSize, 0);  // the header is put in place last
}

evtx_writer::evtx_writer(const std::filesystem::path& path) : impl_(std::make_unique<impl>()) {
    impl_->path = path;
    std::error_code ec;
    if (std::filesystem::exists(path, ec))
        throw io_error(impl_->name() + ": already exists; not replacing it");
    impl_->out.open(path, std::ios::binary | std::ios::trunc);
    if (!impl_->out) throw io_error(impl_->name() + ": cannot create");
    const std::vector<char> placeholder(kFileHeaderSize, 0);  // the header is written last
    impl_->out.write(placeholder.data(), static_cast<std::streamsize>(placeholder.size()));
    if (!impl_->out) throw io_error(impl_->name() + ": write failed");
}

evtx_writer::~evtx_writer() {
    if (impl_ != nullptr && !impl_->finished && !impl_->in_memory) {
        impl_->out.close();
        std::error_code ec;
        std::filesystem::remove(impl_->path, ec);
    }
}

void evtx_writer::add(std::span<const std::uint8_t> chunk, const record& r) {
    impl& w = *impl_;
    if (w.finished) throw std::logic_error("evtx_writer: add() after finish()");
    for (;;) {
        const impl::mark m = w.save();
        try {
            w.encode(chunk, r);
            return;
        } catch (const chunk_full&) {
            w.restore(m);
            if (w.chunk.record_count == 0)
                throw parse_error(errc::out_of_bounds, r.file_offset,
                                  "record does not fit in an empty chunk once copied");
            w.flush_chunk();  // and again, in a fresh chunk
        } catch (...) {
            w.restore(m);
            throw;
        }
    }
}

std::size_t evtx_writer::finish() {
    impl& w = *impl_;
    if (w.finished) return w.total;
    // The last chunk -- or, for a log with no records, one empty chunk.
    if (w.chunk.record_count > 0 || w.chunks_written == 0) w.flush_chunk();

    std::vector<std::uint8_t> h(kFileHeaderSize, 0);
    std::memcpy(h.data(), "ElfFile", 8);
    set64(h, 8, 0);                                         // first chunk
    set64(h, 16, w.chunks_written - 1);                     // last chunk
    set64(h, 24, w.next_id);                                // next record identifier
    set32(h, 32, 128);                                      // header size
    h[36] = 2; h[37] = 0;                                   // minor version
    h[38] = 3; h[39] = 0;                                   // major version: 3.2, as Windows writes
    h[40] = 0x00; h[41] = 0x10;                             // header block size, 4096
    h[42] = static_cast<std::uint8_t>(w.chunks_written);    // chunk count
    h[43] = static_cast<std::uint8_t>(w.chunks_written >> 8);
    set32(h, 120, 0);                                       // flags: clean, not full
    set32(h, 124, crc32(std::span<const std::uint8_t>(h.data(), 120)));

    if (w.in_memory) {
        std::copy(h.begin(), h.end(), w.memory.begin());
    } else {
        w.out.seekp(0);
        w.out.write(reinterpret_cast<const char*>(h.data()), static_cast<std::streamsize>(h.size()));
        w.out.close();
        if (!w.out) throw io_error(w.name() + ": write failed");
    }
    w.finished = true;
    return w.total;
}

std::vector<std::uint8_t> evtx_writer::take() {
    impl& w = *impl_;
    if (!w.in_memory) throw std::logic_error("evtx_writer::take(): this writer writes to a file, not to memory");
    finish();
    std::vector<std::uint8_t> log;
    log.swap(w.memory);  // handed over once; the writer keeps nothing
    return log;
}

std::size_t evtx_writer::records() const noexcept { return impl_->total; }

std::size_t evtx_writer::chunks() const noexcept {
    return impl_->chunks_written + (impl_->chunk.record_count > 0 ? 1 : 0);
}

void evtx_writer::add(const file& source, const record& r) { add(source.chunk_bytes(r.chunk_index), r); }

write_result write_filtered(file& source, const event_filter& keep, const std::filesystem::path& path,
                            message_catalog* messages) {
    evtx_writer out(path);
    const write_result result = write_filtered(source, keep, out, messages);
    out.finish();
    return result;
}

write_result write_filtered(file& source, const event_filter& keep, evtx_writer& out, message_catalog* messages) {
    write_result result;
    binxml_parser parser;
    const bool need_message = messages != nullptr && keep.needs_message();
    for (std::size_t i = 0; i < source.chunks().size(); ++i) {
        const auto chunk = source.chunk_bytes(i);
        parser.set_chunk(chunk, source.chunks()[i].file_offset);
        source.for_each_record_in_chunk(i, [&](const record& r) {
            if (r.origin != record_origin::sequential) return;  // only records in their place
            if (!keep.empty()) {
                std::string error;
                const dom_node root = parser.parse_lenient(r, &error);
                if (!error.empty()) {
                    ++result.failed;  // cannot tell whether it matches
                    return;
                }
                filter_context ctx;
                ctx.rec = &r;
                std::optional<std::optional<std::string>> message;  // rendered once, however often asked for
                if (need_message)
                    ctx.message = [&]() {
                        if (!message) message = format_event_message(root, *messages);
                        return *message;
                    };
                if (!keep.matches(root, ctx)) {
                    ++result.filtered;
                    return;
                }
            }
            try {
                out.add(chunk, r);
                ++result.written;
            } catch (const parse_error&) {
                ++result.failed;
            }
        });
    }
    return result;
}

} // namespace evtx
