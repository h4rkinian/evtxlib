// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <span>
#include <string>

namespace evtx {

/// How a record was located. Anything other than `sequential` means the record
/// was not reachable by walking the chunk normally and should be treated as
/// forensic recovery output, not as authoritative log content.
enum class record_origin : std::uint8_t {
    sequential,   ///< reached by walking the chunk's record list
    slack,        ///< carved from chunk free space (deleted / superseded)
    carved,       ///< found by signature scan outside any valid chunk
    /// Found outside any chunk and decoded with template definitions taken
    /// from other chunks. The provider, channel and computer names are text
    /// in those templates, not in the record itself.
    reconstructed,
};

/// `record::chunk_index` of a record that belongs to no known chunk.
inline constexpr std::uint32_t kNoChunk = 0xFFFF'FFFF;

const char* to_string(record_origin o) noexcept;

/// A located event record. `payload` borrows from the mapped file; it stays
/// valid as long as the owning `file` object is alive.
struct record {
    std::uint64_t identifier      = 0;   ///< event record identifier
    std::uint64_t written_time    = 0;   ///< FILETIME, UTC, 100ns since 1601-01-01
    std::uint64_t file_offset     = 0;   ///< absolute offset of the record signature
    std::uint32_t size            = 0;   ///< declared record size
    std::uint32_t chunk_index     = 0;   ///< index of the containing chunk
    std::uint64_t chunk_offset    = 0;   ///< absolute offset of the containing chunk
    std::size_t   payload_offset  = 0;   ///< offset of the payload within its chunk
    record_origin origin          = record_origin::sequential;
    bool size_trailer_matches     = false; ///< declared size == trailing copy of size

    std::span<const std::uint8_t> payload{};  ///< binary XML, record_offsets::payload .. size-4
};

/// Whether a FILETIME is plausible for a record found by signature:
/// 1970-01-01 .. 2106-01-01. Outside that, a 4-byte "**\0\0" match is almost
/// certainly not a record.
inline constexpr bool plausible_record_time(std::uint64_t filetime) noexcept {
    return filetime >= 116'444'736'000'000'000ULL && filetime <= 159'725'808'000'000'000ULL;
}

/// FILETIME -> "YYYY-MM-DDTHH:MM:SS.fffffffZ".
///
/// 0 formats as "1601-01-01T00:00:00.0000000Z", the FILETIME epoch, matching
/// Windows. Test for 0 at the call site if it should mean "unset".
std::string filetime_to_iso8601(std::uint64_t filetime);
/// The same, replacing the contents of `out` and reusing its capacity.
void filetime_to_iso8601_into(std::string& out, std::uint64_t filetime);

} // namespace evtx
