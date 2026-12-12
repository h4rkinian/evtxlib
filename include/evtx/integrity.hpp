// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/file.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace evtx {

/// How much a finding matters.
enum class finding_level : std::uint8_t {
    info,     ///< context worth knowing: a clock change, an unexpected shutdown
    warning,  ///< inconsistent, though innocent explanations exist
    alert,    ///< the log was cleared or altered, or records are missing
};

const char* to_string(finding_level level) noexcept;

struct finding {
    finding_level level = finding_level::info;
    std::string check;                    ///< stable name, e.g. "record_id_gap"
    std::uint64_t file_offset = 0;
    std::uint32_t chunk_index = kNoChunk;
    /// The record concerned -- for a gap, the first one missing. 0 when it
    /// concerns no single record.
    std::uint64_t record_id = 0;
    std::string detail;
};

struct integrity_options {
    /// Decode every record: look for events that bear on the log's integrity
    /// (cleared, audit policy changed, clock changed...) and check that
    /// EventRecordID runs on in step with the record numbers.
    bool examine_events = true;

    /// Compare the superseded copies of records left in chunk free space with
    /// the live records: a copy that differs shows a record altered in place,
    /// and a copy of a record missing from the log shows a deletion.
    bool examine_slack = true;

    /// A record written this much earlier than one before it is reported.
    /// Windows writes records in arrival order, but the clock can be changed
    /// under it; 100 ns units, default 10 minutes.
    std::uint64_t time_tolerance = 10ull * 60 * 10'000'000;

    /// At most this many findings per check; the rest are counted in one more.
    std::size_t max_per_check = 50;
};

struct integrity_report {
    std::vector<finding> findings;
    std::size_t records = 0;              ///< live records
    std::uint64_t first_record_id = 0;
    std::uint64_t last_record_id = 0;
    std::uint64_t missing_records = 0;    ///< identifiers absent from the sequence
    std::size_t slack_records = 0;
    std::size_t slack_stale_copies = 0;   ///< identical to the live record they once were
    std::size_t slack_older = 0;          ///< older than every live record: overwritten, normal
    std::size_t slack_foreign = 0;        ///< belonging to another log: the file's space was reused
    std::size_t slack_unreadable = 0;     ///< undecodable, so nothing can be said about them

    std::size_t count(finding_level level) const noexcept;
};

/// Check an opened EVTX file for corruption and tampering.
///
/// Structure: file and chunk CRCs, record-number continuity within and across
/// chunks, chunk headers against the records they hold, trailing sizes,
/// write-time order. Anti-forensic edits: a record deleted by enlarging the
/// one before it to swallow it (the deleted record survives inside, and is
/// reported with its content); records renumbered after a deletion (their
/// EventRecordID no longer runs in step); records altered or deleted whose
/// earlier copies survive in free space. Events: logs cleared (104, 1102),
/// security logging stopped (1100), events dropped (1101), audit policy
/// changed (4719), system time changed, unexpected shutdowns.
///
/// What it cannot see: an edit that rewrites a chunk consistently -- record
/// numbers, EventRecordIDs, both CRCs -- and leaves no older copy behind.
integrity_report check_integrity(file& f, const integrity_options& opts = {});

} // namespace evtx
