// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/file.hpp"
#include "evtx/mapped_file.hpp"
#include "evtx/record.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace evtx {

/// Header of a legacy event log: the .evt format of Windows NT 3.1 through
/// Server 2003 (libyal libevt, "Windows Event Log (EVT) format").
struct evt_header {
    std::uint32_t header_size = 0;
    std::uint32_t major_version = 0;
    std::uint32_t minor_version = 0;
    std::uint32_t start_offset = 0;           ///< the oldest record
    std::uint32_t end_offset = 0;             ///< the EOF record
    std::uint32_t current_record_number = 0;  ///< the number the next record would get
    std::uint32_t oldest_record_number = 0;
    std::uint32_t max_size = 0;
    std::uint32_t flags = 0;
    std::uint32_t retention = 0;

    bool is_dirty() const noexcept { return (flags & 0x1) != 0; }
    bool is_wrapped() const noexcept { return (flags & 0x2) != 0; }
    bool is_full() const noexcept { return (flags & 0x4) != 0; }
    bool archive_set() const noexcept { return (flags & 0x8) != 0; }
};

/// One EVENTLOGRECORD.
struct evt_record {
    std::uint32_t record_number = 0;
    std::uint32_t time_generated = 0;  ///< seconds since 1970-01-01 UTC
    std::uint32_t time_written = 0;
    std::uint32_t event_id = 0;        ///< all 32 bits; the high word is the qualifiers
    std::uint16_t event_type = 0;      ///< 0 success, 1 error, 2 warning, 4 information, 8/16 audit success/failure
    std::uint16_t category = 0;
    std::string source;
    std::string computer;
    std::string user_sid;              ///< "S-1-..." or empty
    std::vector<std::string> strings;
    std::vector<std::uint8_t> data;

    std::uint64_t file_offset = 0;
    std::uint32_t size = 0;
    record_origin origin = record_origin::sequential;
    bool split = false;                ///< split across the end of the file, as a ring buffer does
};

/// A legacy .evt file. The file is a ring buffer: once full, records continue
/// just after the header and overwrite the oldest, and a record may be split
/// across the end of the file. Reading follows the ring from the oldest record
/// to the EOF record.
class evt_file {
public:
    evt_file() = default;
    evt_file(const evt_file&) = delete;
    evt_file& operator=(const evt_file&) = delete;
    evt_file(evt_file&&) noexcept = default;
    evt_file& operator=(evt_file&&) noexcept = default;

    /// Map a file. Throws parse_error when it is not an .evt file.
    void open(const std::filesystem::path& path);
    /// Read from memory the caller keeps alive.
    void adopt(std::span<const std::uint8_t> data);

    const evt_header& header() const noexcept { return header_; }
    const std::vector<defect>& defects() const noexcept { return defects_; }

    /// The records from the oldest to the newest. With `recover`, then the
    /// records found by signature outside the ring's live part: overwritten
    /// but still whole, with origin `slack`.
    std::size_t for_each_record(const std::function<void(const evt_record&)>& visit, bool recover = false);

private:
    void parse_header();

    mapped_file map_;
    std::span<const std::uint8_t> data_;
    evt_header header_{};
    std::vector<defect> defects_;
};

/// Whether `data` starts like an .evt file.
bool looks_like_evt(std::span<const std::uint8_t> data) noexcept;

/// The record as a DOM shaped the way Windows renders a classic record, so
/// the XML, JSON and CSV writers, the filters and message resolution work on
/// it unchanged: XML from this DOM is byte-identical to what Windows' own
/// reader gives (EventLogRecord.ToXml()). `channel` is what Windows puts in
/// System/Channel for a file it opens: the path it was given.
dom_node to_dom(const evt_record& r, std::string_view channel);

/// Header fields of `r` as an EVTX-style record, for the JSON metadata.
record to_record(const evt_record& r);

} // namespace evtx
