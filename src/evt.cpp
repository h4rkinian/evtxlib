// SPDX-License-Identifier: MIT
#include "evtx/evt.hpp"
#include "evtx/unicode.hpp"
#include "evtx/value.hpp"

#include <algorithm>
#include <cstring>
#include <optional>

namespace evtx {
namespace {

constexpr std::uint32_t kEvtSignature    = 0x654C664C;  // "LfLe"
constexpr std::size_t   kEvtHeaderSize   = 0x30;
constexpr std::size_t   kEvtRecordFixed  = 0x38;         // EVENTLOGRECORD up to the source name
constexpr std::uint32_t kEofRecordSize   = 0x28;
constexpr std::uint32_t kEofMarkers[4]   = {0x11111111, 0x22222222, 0x33333333, 0x44444444};
constexpr std::uint32_t kPaddingFill     = 0x00000027;   // fills the end of a ring too short for a record

template <class T>
T load(std::span<const std::uint8_t> d, std::size_t off) {
    T v{};
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

/// Bytes of the ring: [header end, file end), wrapping back to the header end.
class ring {
public:
    explicit ring(std::span<const std::uint8_t> d) : d_(d) {}

    std::size_t size() const noexcept { return d_.size(); }
    bool valid(std::size_t pos) const noexcept { return pos >= kEvtHeaderSize && pos < d_.size(); }

    std::size_t advance(std::size_t pos, std::size_t n) const noexcept {
        const std::size_t span = d_.size() - kEvtHeaderSize;
        return kEvtHeaderSize + (pos - kEvtHeaderSize + n) % span;
    }

    void copy(std::size_t pos, std::size_t n, std::vector<std::uint8_t>& out) const {
        out.resize(n);
        for (std::size_t i = 0; i < n;) {
            const std::size_t run = std::min(n - i, d_.size() - pos);
            std::memcpy(out.data() + i, d_.data() + pos, run);
            i += run;
            pos = advance(pos, run);
        }
    }

    std::uint32_t u32(std::size_t pos) const {
        std::vector<std::uint8_t> b;
        copy(pos, 4, b);
        return load<std::uint32_t>(b, 0);
    }

private:
    std::span<const std::uint8_t> d_;
};

/// A NUL-terminated UTF-16 string at `off` within [off, end); the position
/// after its terminator in `next`. Nothing if it is not terminated in range.
std::optional<std::string> utf16z(std::span<const std::uint8_t> rec, std::size_t off, std::size_t end,
                                  std::size_t& next) {
    for (std::size_t p = off; p + 1 < end; p += 2) {
        if (rec[p] == 0 && rec[p + 1] == 0) {
            next = p + 2;
            return utf16le_to_utf8(rec.subspan(off, p - off));
        }
    }
    return std::nullopt;
}

/// Parse one whole record. `why` gets the reason on failure.
std::optional<evt_record> parse_record(std::span<const std::uint8_t> rec, std::string& why) {
    if (rec.size() < kEvtRecordFixed + 4) {
        why = "record shorter than its fixed part";
        return std::nullopt;
    }
    const auto length = load<std::uint32_t>(rec, 0);
    if (length != rec.size() || load<std::uint32_t>(rec, 4) != kEvtSignature ||
        load<std::uint32_t>(rec, length - 4) != length) {
        why = "record signature or size fields do not agree";
        return std::nullopt;
    }

    evt_record r{};
    r.size           = length;
    r.record_number  = load<std::uint32_t>(rec, 8);
    r.time_generated = load<std::uint32_t>(rec, 12);
    r.time_written   = load<std::uint32_t>(rec, 16);
    r.event_id       = load<std::uint32_t>(rec, 20);
    r.event_type     = load<std::uint16_t>(rec, 24);
    const auto string_count = load<std::uint16_t>(rec, 26);
    r.category       = load<std::uint16_t>(rec, 28);
    const auto string_offset = load<std::uint32_t>(rec, 36);
    const auto sid_length    = load<std::uint32_t>(rec, 40);
    const auto sid_offset    = load<std::uint32_t>(rec, 44);
    const auto data_length   = load<std::uint32_t>(rec, 48);
    const auto data_offset   = load<std::uint32_t>(rec, 52);
    const std::size_t end = length - 4;  // before the trailing size

    std::size_t next = 0;
    auto source = utf16z(rec, kEvtRecordFixed, end, next);
    if (!source) {
        why = "source name is not terminated";
        return std::nullopt;
    }
    r.source = std::move(*source);
    auto computer = utf16z(rec, next, end, next);
    if (!computer) {
        why = "computer name is not terminated";
        return std::nullopt;
    }
    r.computer = std::move(*computer);

    if (sid_length != 0) {
        if (sid_offset < kEvtRecordFixed || sid_offset > end || end - sid_offset < sid_length || sid_length < 8) {
            why = "user SID lies outside the record";
            return std::nullopt;
        }
        r.user_sid = value::format_sid(rec.subspan(sid_offset, sid_length));
    }

    if (string_count != 0) {
        if (string_offset < kEvtRecordFixed || string_offset > end) {
            why = "strings lie outside the record";
            return std::nullopt;
        }
        std::size_t at = string_offset;
        for (std::uint16_t i = 0; i < string_count; ++i) {
            auto s = utf16z(rec, at, end, at);
            if (!s) {
                why = "string " + std::to_string(i) + " is not terminated";
                return std::nullopt;
            }
            r.strings.push_back(std::move(*s));
        }
    }

    if (data_length != 0) {
        if (data_offset < kEvtRecordFixed || data_offset > end || end - data_offset < data_length) {
            why = "binary data lies outside the record";
            return std::nullopt;
        }
        r.data.assign(rec.begin() + data_offset, rec.begin() + data_offset + data_length);
    }
    return r;
}

template <class T>
value make(value_type t, T v) {
    std::uint8_t b[sizeof(T)];
    std::memcpy(b, &v, sizeof(T));
    return value::decode(static_cast<std::uint8_t>(t), b);
}

dom_node element(std::string_view name) {
    dom_node n{};
    n.name = name;
    return n;
}

dom_node text_element(std::string_view name, value v) {
    dom_node n = element(name);
    n.text = std::move(v);
    n.has_text = true;
    return n;
}

dom_node empty_element(std::string_view name) {
    dom_node n = element(name);
    n.self_closing = true;
    return n;
}

} // namespace

bool looks_like_evt(std::span<const std::uint8_t> data) noexcept {
    // The first 8 bytes decide; parse_header() insists on the whole header.
    return data.size() >= 8 && load<std::uint32_t>(data, 0) == kEvtHeaderSize &&
           load<std::uint32_t>(data, 4) == kEvtSignature;
}

void evt_file::open(const std::filesystem::path& path) {
    map_.open(path);
    data_ = map_.bytes();
    defects_.clear();
    parse_header();
}

void evt_file::adopt(std::span<const std::uint8_t> data) {
    map_ = mapped_file{};
    data_ = data;
    defects_.clear();
    parse_header();
}

void evt_file::parse_header() {
    if (!looks_like_evt(data_))
        throw parse_error(errc::bad_file_signature, 0, "not an .evt file: no \"LfLe\" header");
    if (data_.size() < kEvtHeaderSize)
        throw parse_error(errc::too_small, 0, "file is shorter than an .evt header");
    header_ = evt_header{};
    header_.header_size           = load<std::uint32_t>(data_, 0);
    header_.major_version         = load<std::uint32_t>(data_, 8);
    header_.minor_version         = load<std::uint32_t>(data_, 12);
    header_.start_offset          = load<std::uint32_t>(data_, 16);
    header_.end_offset            = load<std::uint32_t>(data_, 20);
    header_.current_record_number = load<std::uint32_t>(data_, 24);
    header_.oldest_record_number  = load<std::uint32_t>(data_, 28);
    header_.max_size              = load<std::uint32_t>(data_, 32);
    header_.flags                 = load<std::uint32_t>(data_, 36);
    header_.retention             = load<std::uint32_t>(data_, 40);
    if (load<std::uint32_t>(data_, 44) != kEvtHeaderSize)
        defects_.push_back(defect{errc::bad_header_size, 44, kNoChunk, "header's trailing size is not 0x30"});
    if (header_.major_version != 1 || header_.minor_version != 1)
        defects_.push_back(defect{errc::unsupported_version, 8, kNoChunk,
                                  "version " + std::to_string(header_.major_version) + "." +
                                      std::to_string(header_.minor_version) + ", expected 1.1"});
}

std::size_t evt_file::for_each_record(const std::function<void(const evt_record&)>& visit, bool recover) {
    const ring rg(data_);
    std::size_t count = 0;
    // Live byte ranges, possibly two per split record, to leave out of the
    // recovery scan.
    std::vector<std::pair<std::size_t, std::size_t>> live;

    if (data_.size() > kEvtHeaderSize && rg.valid(header_.start_offset)) {
        std::size_t pos = header_.start_offset;
        std::vector<std::uint8_t> buf;
        // No ring holds more records than this; a damaged one could loop.
        const std::size_t ceiling = (data_.size() - kEvtHeaderSize) / (kEvtRecordFixed + 4) + 2;
        for (std::size_t n = 0; n < ceiling; ++n) {
            const auto length = rg.u32(pos);
            if (length == kEofRecordSize && rg.u32(rg.advance(pos, 4)) == kEofMarkers[0]) break;  // EOF record
            if (length == kPaddingFill) {
                // The rest of the file was too short for the next record.
                pos = kEvtHeaderSize;
                continue;
            }
            if (length < kEvtRecordFixed + 4 || length > data_.size() - kEvtHeaderSize) {
                defects_.push_back(defect{errc::bad_record_size, pos, kNoChunk,
                                          "record size " + std::to_string(length) + " does not fit the file"});
                break;
            }
            rg.copy(pos, length, buf);
            std::string why;
            auto rec = parse_record(buf, why);
            if (!rec) {
                defects_.push_back(defect{errc::bad_record_signature, pos, kNoChunk, why});
                break;
            }
            rec->file_offset = pos;
            rec->split = pos + length > data_.size();
            if (rec->event_type != 0 && rec->event_type != 1 && rec->event_type != 2 && rec->event_type != 4 &&
                rec->event_type != 8 && rec->event_type != 16)
                // Windows' reader refuses such a record ("the data is
                // invalid") and stops; it is kept here, as level 0.
                defects_.push_back(defect{errc::bad_value_type, pos, kNoChunk,
                                          "record " + std::to_string(rec->record_number) + " has event type " +
                                              std::to_string(rec->event_type) +
                                              ", which Windows' reader rejects"});
            if (rec->split) {
                live.emplace_back(pos, data_.size());
                live.emplace_back(kEvtHeaderSize, kEvtHeaderSize + (pos + length - data_.size()));
            } else {
                live.emplace_back(pos, pos + length);
            }
            visit(*rec);
            ++count;
            pos = rg.advance(pos, length);
        }
    } else {
        defects_.push_back(defect{errc::out_of_bounds, 16, kNoChunk,
                                  "start offset " + std::to_string(header_.start_offset) + " lies outside the ring"});
    }

    if (!recover) return count;

    // Whole records outside the live part: overwritten ones the ring has not
    // reached yet. Each must clear the signature and agree on its size at
    // both ends, and parse.
    std::sort(live.begin(), live.end());
    const auto is_live = [&](std::size_t begin, std::size_t end) {
        return std::any_of(live.begin(), live.end(),
                           [&](const auto& r) { return begin < r.second && r.first < end; });
    };
    for (std::size_t pos = kEvtHeaderSize; pos + kEvtRecordFixed + 4 <= data_.size(); pos += 4) {
        if (load<std::uint32_t>(data_, pos + 4) != kEvtSignature) continue;
        const auto length = load<std::uint32_t>(data_, pos);
        if (length < kEvtRecordFixed + 4 || length > data_.size() - pos) continue;
        if (is_live(pos, pos + length)) continue;
        std::string why;
        auto rec = parse_record(data_.subspan(pos, length), why);
        if (!rec) continue;
        rec->file_offset = pos;
        rec->origin = record_origin::slack;
        visit(*rec);
        ++count;
        pos += length - 4;
    }
    return count;
}

dom_node to_dom(const evt_record& r, std::string_view channel) {
    // Shaped after Windows' rendering of a classic record, checked byte for
    // byte against EventLogRecord.ToXml() (tests/validate_evt.py).
    dom_node system = element("System");

    dom_node provider = empty_element("Provider");
    provider.attributes.emplace_back("Name", value(value_type::string_type, r.source));
    system.children.push_back(std::move(provider));

    dom_node event_id = text_element("EventID", make(value_type::uint16_type, static_cast<std::uint16_t>(r.event_id)));
    event_id.attributes.emplace_back("Qualifiers",
                                     make(value_type::uint16_type, static_cast<std::uint16_t>(r.event_id >> 16)));
    system.children.push_back(std::move(event_id));

    // Event type to level, and the audit types to keywords: 1 error -> 2,
    // 2 warning -> 3, 4 information -> 4, 0 success -> 0, 8 audit success
    // and 16 audit failure -> 0 with their keyword bits; everything carries
    // "classic". Each mapping as Windows renders it.
    std::uint8_t level = 0;
    std::uint64_t keywords = 0x0080000000000000ULL;
    switch (r.event_type) {
        case 1:  level = 2; break;
        case 2:  level = 3; break;
        case 4:  level = 4; break;
        case 8:  keywords |= 0x0020000000000000ULL; break;
        case 16: keywords |= 0x0010000000000000ULL; break;
        default: break;
    }
    system.children.push_back(text_element("Version", make(value_type::uint8_type, std::uint8_t{0})));
    system.children.push_back(text_element("Level", make(value_type::uint8_type, level)));
    system.children.push_back(text_element("Task", make(value_type::uint16_type, r.category)));
    system.children.push_back(text_element("Opcode", make(value_type::uint8_type, std::uint8_t{0})));
    system.children.push_back(text_element("Keywords", make(value_type::hex_int64_type, keywords)));

    dom_node created = empty_element("TimeCreated");
    created.attributes.emplace_back(
        "SystemTime",
        make(value_type::filetime_type, (std::uint64_t{r.time_generated} + 11'644'473'600ULL) * 10'000'000ULL));
    system.children.push_back(std::move(created));

    system.children.push_back(
        text_element("EventRecordID", make(value_type::uint64_type, std::uint64_t{r.record_number})));
    system.children.push_back(empty_element("Correlation"));

    dom_node execution = empty_element("Execution");
    execution.attributes.emplace_back("ProcessID", make(value_type::uint32_type, std::uint32_t{0}));
    execution.attributes.emplace_back("ThreadID", make(value_type::uint32_type, std::uint32_t{0}));
    system.children.push_back(std::move(execution));

    system.children.push_back(text_element("Channel", value(value_type::string_type, std::string(channel))));
    system.children.push_back(text_element("Computer", value(value_type::string_type, r.computer)));

    dom_node security = empty_element("Security");
    if (!r.user_sid.empty()) security.attributes.emplace_back("UserID", value(value_type::sid_type, r.user_sid));
    system.children.push_back(std::move(security));

    dom_node data = element("EventData");
    for (const std::string& s : r.strings)
        data.children.push_back(text_element("Data", value(value_type::string_type, s)));
    if (!r.data.empty())
        data.children.push_back(text_element("Binary", value(value_type::binary_type, value::binary(r.data))));

    dom_node event = element("Event");
    event.attributes.emplace_back(
        "xmlns", value(value_type::string_type, std::string("http://schemas.microsoft.com/win/2004/08/events/event")));
    event.children.push_back(std::move(system));
    event.children.push_back(std::move(data));

    dom_node root = element("#document");
    root.children.push_back(std::move(event));
    return root;
}

record to_record(const evt_record& r) {
    record out{};
    out.identifier = r.record_number;
    out.written_time = (std::uint64_t{r.time_written} + 11'644'473'600ULL) * 10'000'000ULL;
    out.file_offset = r.file_offset;
    out.size = r.size;
    out.chunk_index = kNoChunk;
    out.origin = r.origin;
    out.size_trailer_matches = true;
    return out;
}

} // namespace evtx
