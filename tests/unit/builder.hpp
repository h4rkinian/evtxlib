// SPDX-License-Identifier: MIT
//
// Builds EVTX files byte by byte for the unit tests: real binary XML
// (fragment headers, inline names with their hashes, a template defined inline
// on first use and referenced after), real chunk and file headers with their
// CRCs. The event logs evtxlib was validated on are evidence and are not in
// the repository; these stand in for them.
#pragma once
#include "evtx/crc32.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace unit {

using bytes = std::vector<std::uint8_t>;

inline void put16(bytes& b, std::uint16_t v) { b.push_back(v & 0xFF); b.push_back(v >> 8); }
inline void put32(bytes& b, std::uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((v >> (8 * i)) & 0xFF); }
inline void put64(bytes& b, std::uint64_t v) { for (int i = 0; i < 8; ++i) b.push_back((v >> (8 * i)) & 0xFF); }
inline void set32(bytes& b, std::size_t at, std::uint32_t v) { std::memcpy(b.data() + at, &v, 4); }
inline void set64(bytes& b, std::size_t at, std::uint64_t v) { std::memcpy(b.data() + at, &v, 8); }

inline std::u16string u16(const std::string& ascii) { return std::u16string(ascii.begin(), ascii.end()); }

inline void put_utf16(bytes& b, const std::u16string& s) { for (char16_t c : s) put16(b, c); }

/// One substitution value.
struct sub {
    std::uint8_t type = 0;  ///< value type: 0x01 string, 0x06 uint16, 0x08 uint32, 0x0a uint64, 0x11 filetime
    bytes data;
    static sub string(const std::string& s) { sub v{0x01, {}}; put_utf16(v.data, u16(s)); return v; }
    static sub u16v(std::uint16_t x) { sub v{0x06, {}}; put16(v.data, x); return v; }
    static sub u32v(std::uint32_t x) { sub v{0x08, {}}; put32(v.data, x); return v; }
    static sub u64v(std::uint64_t x) { sub v{0x0a, {}}; put64(v.data, x); return v; }
    static sub filetime(std::uint64_t x) { sub v{0x11, {}}; put64(v.data, x); return v; }
};

/// The event every built record uses:
///   <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
///    <System><Provider Name='%0'/><EventID>%1</EventID>
///     <TimeCreated SystemTime='%2'/><EventRecordID>%3</EventRecordID>
///     <Channel>%4</Channel><Computer>%5</Computer></System>
///    <EventData><Data Name='A'>%6</Data><Data Name='B'>%7</Data></EventData></Event>
struct event_values {
    std::string provider = "Unit-Test-Provider";
    std::uint16_t event_id = 4242;
    std::uint64_t time = 133'801'632'000'000'000ULL;  // 2025-01-01T00:00:00Z
    std::uint64_t record_id = 1;
    std::string channel = "Application";
    std::string computer = "TESTBOX";
    std::string a = "value A";
    std::uint32_t b = 7;
};

/// Builds one chunk at a time; positions are chunk-relative.
class chunk_builder {
public:
    static constexpr std::uint32_t kTemplateId = 0x5EEDF00D;

    chunk_builder() : c_(512, 0) {}

    /// Append a record. The first record defines the template and every name
    /// inline; later ones refer back to them.
    void add(const event_values& v) {
        const std::size_t start = c_.size();
        bytes& b = c_;
        put32(b, 0x00002a2a);
        put32(b, 0);  // size, patched below
        put64(b, v.record_id);
        put64(b, v.time);
        if (first_id_ == 0) first_id_ = v.record_id;
        last_id_ = v.record_id;
        last_record_ = static_cast<std::uint32_t>(start);
        ++count_;

        // Payload: fragment header, template instance.
        b.insert(b.end(), {0x0f, 0x01, 0x01, 0x00});
        b.push_back(0x0c);
        b.push_back(0x01);
        put32(b, kTemplateId);
        const std::size_t def_field = b.size();
        put32(b, 0);
        if (template_at_ == 0) {
            template_at_ = static_cast<std::uint32_t>(b.size());
            set32(b, def_field, template_at_);
            put32(b, 0);  // next template
            std::array<std::uint8_t, 16> guid{0x0D, 0xF0, 0xED, 0x5E, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            b.insert(b.end(), guid.begin(), guid.end());
            const std::size_t size_field = b.size();
            put32(b, 0);
            const std::size_t body = b.size();
            write_template_body();
            set32(b, size_field, static_cast<std::uint32_t>(b.size() - body));
        } else {
            set32(b, def_field, template_at_);
        }

        // Substitution array.
        const std::vector<sub> subs = {sub::string(v.provider), sub::u16v(v.event_id), sub::filetime(v.time),
                                       sub::u64v(v.record_id), sub::string(v.channel), sub::string(v.computer),
                                       sub::string(v.a), sub::u32v(v.b)};
        put32(b, static_cast<std::uint32_t>(subs.size()));
        for (const sub& s : subs) {
            put16(b, static_cast<std::uint16_t>(s.data.size()));
            b.push_back(s.type);
            b.push_back(0);
        }
        for (const sub& s : subs) b.insert(b.end(), s.data.begin(), s.data.end());
        b.push_back(0x00);  // EOF

        // Pad to 8 bytes, then the trailing size.
        while ((b.size() - start + 4) % 8 != 0) b.push_back(0);
        put32(b, 0);
        const auto size = static_cast<std::uint32_t>(b.size() - start);
        set32(b, start + 4, size);
        set32(b, b.size() - 4, size);
    }

    /// The chunk, 64 KiB, header and CRCs filled in.
    bytes finish() const {
        bytes out = c_;
        const auto free_space = static_cast<std::uint32_t>(out.size());
        out.resize(65536, 0);
        std::memcpy(out.data(), "ElfChnk", 8);
        set64(out, 8, first_id_);
        set64(out, 16, last_id_);
        set64(out, 24, first_id_);
        set64(out, 32, last_id_);
        set32(out, 40, 128);
        set32(out, 44, last_record_);
        set32(out, 48, free_space);
        set32(out, 52, evtx::crc32(std::span<const std::uint8_t>(out.data() + 512, free_space - 512)));
        if (template_at_ != 0) set32(out, 384, template_at_);  // template table, bucket 0
        std::uint32_t state = evtx::crc32_begin();
        state = evtx::crc32_update(state, std::span<const std::uint8_t>(out.data(), 120));
        state = evtx::crc32_update(state, std::span<const std::uint8_t>(out.data() + 128, 384));
        set32(out, 124, evtx::crc32_final(state));
        return out;
    }

    std::size_t records() const { return count_; }

private:
    /// A name reference: inline (with its hash) on first use, by offset after.
    void name(const std::string& text) {
        bytes& b = c_;
        if (const auto it = names_.find(text); it != names_.end()) {
            put32(b, it->second);
            return;
        }
        const auto at = static_cast<std::uint32_t>(b.size() + 4);
        put32(b, at);
        names_[text] = at;
        std::uint32_t h = 0;
        for (char ch : text) h = h * 65599u + static_cast<unsigned char>(ch);
        put32(b, 0);
        put16(b, static_cast<std::uint16_t>(h));
        put16(b, static_cast<std::uint16_t>(text.size()));
        put_utf16(b, u16(text));
        put16(b, 0);
    }

    void open(const std::string& element, bool attributes) {
        c_.push_back(attributes ? 0x41 : 0x01);
        put16(c_, 0xFFFF);
        put32(c_, 0);  // data size, unused by readers
        name(element);
        if (attributes) put32(c_, 0);  // attribute list size, unused
    }
    void attr(const std::string& n, bool more) {
        c_.push_back(more ? 0x46 : 0x06);
        name(n);
    }
    void subst(std::uint16_t index, std::uint8_t type, bool optional = false) {
        c_.push_back(optional ? 0x0e : 0x0d);
        put16(c_, index);
        c_.push_back(type);
    }
    void text(const std::string& s) {
        c_.push_back(0x05);
        c_.push_back(0x01);
        put16(c_, static_cast<std::uint16_t>(s.size()));
        put_utf16(c_, u16(s));
    }
    void close_start() { c_.push_back(0x02); }
    void close_empty() { c_.push_back(0x03); }
    void end() { c_.push_back(0x04); }

    void write_template_body() {
        c_.insert(c_.end(), {0x0f, 0x01, 0x01, 0x00});
        open("Event", true);
        attr("xmlns", false);
        text("http://schemas.microsoft.com/win/2004/08/events/event");
        close_start();
          open("System", false); close_start();
            open("Provider", true); attr("Name", false); subst(0, 0x01); close_empty();
            open("EventID", false); close_start(); subst(1, 0x06); end();
            open("TimeCreated", true); attr("SystemTime", false); subst(2, 0x11); close_empty();
            open("EventRecordID", false); close_start(); subst(3, 0x0a); end();
            open("Channel", false); close_start(); subst(4, 0x01); end();
            open("Computer", false); close_start(); subst(5, 0x01); end();
          end();
          open("EventData", false); close_start();
            open("Data", true); attr("Name", false); text("A"); close_start(); subst(6, 0x01); end();
            open("Data", true); attr("Name", false); text("B"); close_start(); subst(7, 0x08); end();
          end();
        end();
        c_.push_back(0x00);  // EOF
    }

    bytes c_;
    std::map<std::string, std::uint32_t> names_;
    std::uint32_t template_at_ = 0;
    std::uint64_t first_id_ = 0, last_id_ = 0;
    std::uint32_t last_record_ = 0;
    std::size_t count_ = 0;
};

/// A whole file: header plus the given chunks.
inline bytes build_file(const std::vector<bytes>& chunks, std::uint64_t next_record) {
    bytes f(4096, 0);
    std::memcpy(f.data(), "ElfFile", 8);
    set64(f, 8, 0);
    set64(f, 16, chunks.empty() ? 0 : chunks.size() - 1);
    set64(f, 24, next_record);
    set32(f, 32, 128);
    f[36] = 1;  // minor
    f[38] = 3;  // major
    f[40] = 0x00;
    f[41] = 0x10;  // header block size 4096
    f[42] = static_cast<std::uint8_t>(chunks.size());
    f[43] = static_cast<std::uint8_t>(chunks.size() >> 8);
    set32(f, 124, evtx::crc32(std::span<const std::uint8_t>(f.data(), 120)));
    for (const bytes& c : chunks) f.insert(f.end(), c.begin(), c.end());
    return f;
}

/// A file of `n` records numbered from 1, `per_chunk` to a chunk.
inline bytes simple_file(std::size_t n, std::size_t per_chunk = 50) {
    std::vector<bytes> chunks;
    chunk_builder cb;
    for (std::size_t i = 1; i <= n; ++i) {
        event_values v;
        v.record_id = i;
        v.time += i * 10'000'000ULL;
        v.a = "value " + std::to_string(i);
        v.b = static_cast<std::uint32_t>(i * 3);
        cb.add(v);
        if (cb.records() == per_chunk) {
            chunks.push_back(cb.finish());
            cb = chunk_builder{};
        }
    }
    if (cb.records() != 0) chunks.push_back(cb.finish());
    return build_file(chunks, n + 1);
}

} // namespace unit
