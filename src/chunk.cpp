// SPDX-License-Identifier: MIT
//
// Chunk primitives shared by `file` (the regular grid of an EVTX file) and
// `carver` (chunks and records found in arbitrary data). Keeping one copy of
// each matters: the chunk-header CRC overflow found by fuzzing lived in exactly
// this kind of code, and a fix that lands in only one of two copies is a bug
// that waits.
#include "evtx/crc32.hpp"
#include "evtx/cursor.hpp"
#include "evtx/file.hpp"

#include <algorithm>
#include <cstring>

namespace evtx {
namespace {

/// Bounded subspan. std::span::subspan does not bounds check, and the CRC
/// ranges below are dictated by the format rather than by how much of the
/// chunk is actually present, so a truncated chunk would otherwise read past
/// the end of the mapping.
std::span<const std::uint8_t> clamp_range(std::span<const std::uint8_t> s,
                                          std::size_t offset, std::size_t length) {
    if (offset >= s.size()) return {};
    return s.subspan(offset, std::min(length, s.size() - offset));
}


template <class T>
T load(std::span<const std::uint8_t> d, std::size_t off) {
    T v{};
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

void report(const defect_sink& sink, errc code, std::uint64_t offset, std::uint32_t index,
            std::string detail) {
    if (sink) sink(code, offset, index, std::move(detail));
}

} // namespace

std::optional<chunk_header> read_chunk_header(std::span<const std::uint8_t> chunk,
                                              std::uint64_t file_offset, std::uint32_t index,
                                              const defect_sink& defects) {
    // Without a complete 512-byte header there is nothing to validate and no
    // record list to walk. A signature can legitimately sit within 8 bytes of
    // the end of a carved image.
    if (chunk.size() < kChunkHeaderSize) {
        report(defects, errc::truncated, file_offset, index,
               "chunk header is cut short: " + std::to_string(chunk.size()) + " of " +
                   std::to_string(kChunkHeaderSize) + " bytes");
        return std::nullopt;
    }

    chunk_header ch{};
    ch.index = index;
    ch.file_offset = file_offset;

    cursor c(chunk, file_offset);
    c.seek(chunk_offsets::first_event_record_number);
    ch.first_event_record_number     = c.u64();
    ch.last_event_record_number      = c.u64();
    ch.first_event_record_identifier = c.u64();
    ch.last_event_record_identifier  = c.u64();
    ch.header_size                   = c.u32();
    ch.last_event_record_data_offset = c.u32();
    ch.free_space_offset             = c.u32();
    ch.stored_records_checksum       = c.u32();

    c.seek(chunk_offsets::unknown_flags);
    ch.unknown_flags          = c.u32();
    ch.stored_header_checksum = c.u32();

    // Header CRC32 covers [0,120) and [128,512): it skips the flags field and
    // the checksum field itself, but includes both offset tables.
    std::uint32_t state = crc32_begin();
    state = crc32_update(state, clamp_range(chunk, kChunkChecksumPart1Begin,
                                            kChunkChecksumPart1End - kChunkChecksumPart1Begin));
    state = crc32_update(state, clamp_range(chunk, kChunkChecksumPart2Begin,
                                            kChunkChecksumPart2End - kChunkChecksumPart2Begin));
    ch.computed_header_checksum = crc32_final(state);

    // Records CRC32 covers the record data: [512, free_space_offset).
    if (ch.free_space_offset >= kChunkDataOffset && ch.free_space_offset <= chunk.size()) {
        ch.computed_records_checksum =
            crc32(clamp_range(chunk, kChunkDataOffset, ch.free_space_offset - kChunkDataOffset));
    } else {
        report(defects, errc::out_of_bounds, file_offset + chunk_offsets::free_space_offset, index,
               "free_space_offset " + std::to_string(ch.free_space_offset) + " outside chunk");
    }

    if (ch.header_size != kChunkHeaderDeclSize)
        report(defects, errc::bad_header_size, file_offset + chunk_offsets::header_size, index,
               "chunk header_size is " + std::to_string(ch.header_size) + ", expected 128");
    if (!ch.header_checksum_valid())
        report(defects, errc::io_error, file_offset + chunk_offsets::checksum, index,
               "chunk header CRC32 mismatch");
    if (!ch.records_checksum_valid())
        report(defects, errc::io_error, file_offset + chunk_offsets::event_records_checksum, index,
               "chunk records CRC32 mismatch");

    return ch;
}

std::size_t walk_chunk_records(std::span<const std::uint8_t> chunk, const chunk_header& ch,
                               const std::function<void(const record&)>& visit,
                               const defect_sink& defects) {
    // Stop at free_space_offset when it is sane; otherwise walk to the end of
    // the chunk and let the per-record checks decide where the data runs out.
    const std::size_t limit =
        (ch.free_space_offset >= kChunkDataOffset && ch.free_space_offset <= chunk.size())
            ? ch.free_space_offset
            : chunk.size();

    std::size_t count = 0;
    std::size_t pos = kChunkDataOffset;

    while (pos + kRecordMinSize <= limit) {
        cursor c(chunk, ch.file_offset);
        c.seek(pos);

        const std::uint32_t signature = c.u32();
        if (signature != kRecordSignature) {
            if (signature != 0)
                report(defects, errc::bad_record_signature, ch.file_offset + pos, ch.index,
                       "expected record signature, got 0x" + std::to_string(signature));
            break;  // end of the record list
        }

        const std::uint32_t size = c.u32();
        if (size < kRecordMinSize || size > kRecordMaxSize || pos + size > limit) {
            report(defects, errc::bad_record_size, ch.file_offset + pos + record_offsets::size, ch.index,
                   "record size " + std::to_string(size) + " does not fit the chunk");
            break;
        }

        record r{};
        r.identifier   = c.u64();
        r.written_time = c.u64();
        r.size         = size;
        r.file_offset  = ch.file_offset + pos;
        r.chunk_index  = ch.index;
        r.chunk_offset = ch.file_offset;
        r.origin       = record_origin::sequential;

        const auto trailer = load<std::uint32_t>(chunk, pos + size - kRecordTrailerSize);
        r.size_trailer_matches = (trailer == size);
        if (!r.size_trailer_matches)
            report(defects, errc::bad_record_size, ch.file_offset + pos + size - kRecordTrailerSize,
                   ch.index, "trailing size " + std::to_string(trailer) + " != " + std::to_string(size));

        r.payload_offset = pos + record_offsets::payload;
        r.payload = chunk.subspan(r.payload_offset, size - record_offsets::payload - kRecordTrailerSize);

        visit(r);
        ++count;
        pos += size;
    }

    return count;
}

bool probe_record(std::span<const std::uint8_t> data, std::size_t pos, std::uint64_t base, record& out) {
    if (pos > data.size() || data.size() - pos < kRecordMinSize) return false;
    if (load<std::uint32_t>(data, pos) != kRecordSignature) return false;

    const auto size = load<std::uint32_t>(data, pos + record_offsets::size);
    if (size < kRecordMinSize || size > kRecordMaxSize || size > data.size() - pos) return false;
    if (load<std::uint32_t>(data, pos + size - kRecordTrailerSize) != size) return false;

    const auto written = load<std::uint64_t>(data, pos + record_offsets::written_time);
    if (!plausible_record_time(written)) return false;

    out = record{};
    out.identifier           = load<std::uint64_t>(data, pos + record_offsets::identifier);
    out.written_time         = written;
    out.size                 = size;
    out.file_offset          = base + pos;
    out.size_trailer_matches = true;
    out.payload_offset       = pos + record_offsets::payload;
    out.payload = data.subspan(out.payload_offset, size - record_offsets::payload - kRecordTrailerSize);
    return true;
}

std::size_t carve_chunk_slack(std::span<const std::uint8_t> chunk, const chunk_header& ch,
                              const std::function<void(const record&)>& visit) {
    if (ch.free_space_offset < kChunkDataOffset || ch.free_space_offset >= chunk.size()) return 0;

    std::size_t count = 0;
    std::size_t pos = ch.free_space_offset;

    // Free space usually holds former versions of records that were
    // overwritten in place. Each candidate has to clear the signature, both
    // size fields agreeing, and a plausible timestamp before we hand it over.
    while (pos + kRecordMinSize <= chunk.size()) {
        record r{};
        if (!probe_record(chunk, pos, ch.file_offset, r)) {
            pos += 8;
            continue;
        }
        r.chunk_index  = ch.index;
        r.chunk_offset = ch.file_offset;
        r.origin       = record_origin::slack;

        visit(r);
        ++count;
        pos += r.size;
    }

    return count;
}

} // namespace evtx
