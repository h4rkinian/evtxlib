// SPDX-License-Identifier: MIT
#include "evtx/file.hpp"
#include "evtx/crc32.hpp"
#include "evtx/cursor.hpp"

#include <algorithm>
#include <cstring>
#include <unordered_set>

namespace evtx {
namespace {

bool signature_at(std::span<const std::uint8_t> data, std::size_t off, const std::uint8_t (&sig)[8]) {
    if (off > data.size() || data.size() - off < 8) return false;
    return std::memcmp(data.data() + off, sig, 8) == 0;
}



} // namespace

void file::open(const std::filesystem::path& path, const open_options& opts) {
    close();
    if (defects_mutex_ == nullptr) defects_mutex_ = std::make_unique<std::mutex>();
    path_ = path;
    map_.open(path);
    data_ = map_.bytes();
    parse(opts);
}

void file::adopt(std::span<const std::uint8_t> data, const open_options& opts) {
    close();
    if (defects_mutex_ == nullptr) defects_mutex_ = std::make_unique<std::mutex>();
    data_ = data;
    parse(opts);
}

void file::parse(const open_options& opts) {
    opts_ = opts;

    if (data_.size() < kFileHeaderSize)
        throw parse_error(errc::too_small, 0,
                          "image is " + std::to_string(data_.size()) + " bytes, need at least " +
                          std::to_string(kFileHeaderSize));

    parse_file_header();
    discover_chunks();
}

void file::close() noexcept {
    map_.close();
    data_ = {};
    chunks_.clear();
    defects_.clear();
    unallocated_chunks_ = 0;
    header_ = {};
    path_.clear();
}

defect_sink file::sink() {
    return [this](errc code, std::uint64_t offset, std::uint32_t chunk_index, std::string detail) {
        note(code, offset, chunk_index, std::move(detail));
    };
}

void file::note(errc code, std::uint64_t offset, std::uint32_t chunk_index, std::string detail) {
    // Called from whichever thread is walking the chunk.
    if (defects_mutex_ != nullptr) {
        const std::lock_guard<std::mutex> guard(*defects_mutex_);
        defects_.push_back(defect{code, offset, chunk_index, std::move(detail)});
        return;
    }
    defects_.push_back(defect{code, offset, chunk_index, std::move(detail)});
}

void file::parse_file_header() {
    const auto data = data_;

    if (!signature_at(data, file_offsets::signature, kFileSignature))
        throw parse_error(errc::bad_file_signature, 0, "missing \"ElfFile\\0\" signature");

    cursor c(data.subspan(0, kFileHeaderSize), 0);
    c.seek(file_offsets::first_chunk_number);

    header_.first_chunk_number     = c.u64();
    header_.last_chunk_number      = c.u64();
    header_.next_record_identifier = c.u64();
    header_.header_size            = c.u32();
    header_.minor_version          = c.u16();
    header_.major_version          = c.u16();
    header_.header_block_size      = c.u16();
    header_.number_of_chunks       = c.u32();

    c.seek(file_offsets::file_flags);
    header_.flags           = c.u32();
    header_.stored_checksum = c.u32();

    header_.computed_checksum = crc32(data.subspan(0, kFileChecksumRange));

    if (header_.header_size != kFileHeaderDeclSize)
        note(errc::bad_header_size, file_offsets::header_size, 0,
             "header_size is " + std::to_string(header_.header_size) + ", expected 128");

    if (!header_.checksum_valid())
        note(errc::io_error, file_offsets::checksum, 0, "file header CRC32 mismatch");

    // 3.1 = Vista and later, 3.2 = Windows 10 2004 and later. Anything else is
    // reported but still parsed -- the structures we rely on have not moved.
    if (header_.major_version != 3)
        note(errc::unsupported_version, file_offsets::major_version, 0,
             "major version " + std::to_string(header_.major_version) + "." +
             std::to_string(header_.minor_version));
}

void file::discover_chunks() {
    const auto data = data_;
    const std::size_t body = data_.size() - kFileHeaderSize;

    // What the file physically holds, regardless of what the header claims. A
    // dirty file routinely carries records in chunks past last_chunk_number, so
    // the declared count is a hint, not a limit.
    const std::size_t physical = body / kChunkSize;
    const std::size_t tail     = body % kChunkSize;

    if (tail != 0)
        note(errc::truncated, kFileHeaderSize + physical * kChunkSize, static_cast<std::uint32_t>(physical),
             "trailing " + std::to_string(tail) + " bytes do not form a whole chunk");

    if (header_.number_of_chunks != physical)
        note(errc::chunk_count_mismatch, file_offsets::number_of_chunks, 0,
             "header declares " + std::to_string(header_.number_of_chunks) +
             " chunks, file holds " + std::to_string(physical));

    if (opts_.scan_for_chunks) {
        // Signature scan: for truncated files, carved fragments, or anything
        // where the regular chunk grid does not hold.
        std::size_t off = 0;
        std::uint32_t index = 0;
        while (off + kChunkHeaderSize <= data.size()) {
            const auto* hit = static_cast<const std::uint8_t*>(
                std::memchr(data.data() + off, kChunkSignature[0], data.size() - off));
            if (hit == nullptr) break;
            const std::size_t at = static_cast<std::size_t>(hit - data.data());
            // signature_at only inspects 8 bytes, so require a whole header
            // before treating this as a chunk.
            if (signature_at(data, at, kChunkSignature) &&
                data.size() - at >= kChunkHeaderSize) {
                parse_chunk_header(index++, at);
                off = at + kChunkHeaderSize;
            } else {
                off = at + 1;
            }
        }
        return;
    }

    for (std::size_t i = 0; i < physical; ++i) {
        const std::uint64_t off = kFileHeaderSize + i * kChunkSize;
        if (!signature_at(data, static_cast<std::size_t>(off), kChunkSignature)) {
            // An all-zero chunk is pre-allocated space the service has not
            // reached yet -- expected, not damage. A non-zero chunk with a bad
            // signature is real corruption and worth reporting.
            const auto view = data.subspan(static_cast<std::size_t>(off), kChunkHeaderSize);
            const bool blank = std::all_of(view.begin(), view.end(), [](std::uint8_t b) { return b == 0; });
            if (blank) {
                ++unallocated_chunks_;
            } else {
                note(errc::bad_chunk_signature, off, static_cast<std::uint32_t>(i),
                     "missing \"ElfChnk\\0\" signature");
            }
            continue;
        }
        // Indexed by position in chunks_, not by physical number: everything
        // downstream -- chunk_bytes(), the walk, a record's chunk_index --
        // looks chunks up by position. A blank or damaged chunk earlier in the
        // file used to shift every later chunk onto the wrong bytes.
        parse_chunk_header(chunks_.size(), off);
    }
}

void file::parse_chunk_header(std::size_t index, std::uint64_t offset) {
    const std::size_t avail = data_.size() - static_cast<std::size_t>(offset);
    const auto chunk = data_.subspan(static_cast<std::size_t>(offset), std::min<std::size_t>(avail, kChunkSize));
    if (auto ch = read_chunk_header(chunk, offset, static_cast<std::uint32_t>(index), sink()))
        chunks_.push_back(*ch);
}

std::span<const std::uint8_t> file::chunk_bytes(std::size_t index) const {
    if (index >= chunks_.size())
        throw parse_error(errc::out_of_bounds, 0, "chunk index " + std::to_string(index) + " out of range");
    const auto data = data_;
    const auto off = static_cast<std::size_t>(chunks_[index].file_offset);
    return data.subspan(off, std::min<std::size_t>(data.size() - off, kChunkSize));
}

std::size_t file::walk_chunk_records(const chunk_header& ch, const record_visitor& fn) {
    return evtx::walk_chunk_records(chunk_bytes(ch.index), ch, fn, sink());
}

std::size_t file::carve_chunk_slack(const chunk_header& ch, const record_visitor& fn) {
    return evtx::carve_chunk_slack(chunk_bytes(ch.index), ch, fn);
}

std::size_t file::for_each_record_in_chunk(std::size_t index, const record_visitor& fn) {
    if (index >= chunks_.size())
        throw parse_error(errc::out_of_bounds, 0, "chunk index " + std::to_string(index) + " out of range");

    const chunk_header& ch = chunks_[index];
    if (!ch.header_checksum_valid() && !opts_.tolerate_bad_checksums) {
        note(errc::io_error, ch.file_offset, ch.index, "chunk skipped: header CRC32 mismatch");
        return 0;
    }

    std::size_t count = 0;
    try {
        count += walk_chunk_records(ch, fn);
    } catch (const parse_error& e) {
        note(e.code(), e.offset(), ch.index, e.what());
    }

    if (opts_.recover_slack_records) {
        try {
            count += carve_chunk_slack(ch, fn);
        } catch (const parse_error& e) {
            note(e.code(), e.offset(), ch.index, e.what());
        }
    }

    return count;
}

std::size_t file::for_each_record(const record_visitor& fn) {
    std::size_t total = 0;
    for (std::size_t i = 0; i < chunks_.size(); ++i)
        total += for_each_record_in_chunk(i, fn);
    return total;
}

} // namespace evtx
