// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/error.hpp"
#include "evtx/format.hpp"
#include "evtx/mapped_file.hpp"
#include "evtx/record.hpp"
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <mutex>
#include <span>
#include <vector>

namespace evtx {

/// Parsed EVTX file header.
struct file_header {
    std::uint64_t first_chunk_number     = 0;
    std::uint64_t last_chunk_number      = 0;
    std::uint64_t next_record_identifier = 0;
    std::uint32_t header_size            = 0;
    std::uint16_t minor_version          = 0;
    std::uint16_t major_version          = 0;
    std::uint16_t header_block_size      = 0;
    std::uint32_t number_of_chunks       = 0;  ///< as declared in the header
    std::uint32_t flags                  = 0;
    std::uint32_t stored_checksum        = 0;
    std::uint32_t computed_checksum      = 0;

    bool is_dirty() const noexcept { return (flags & static_cast<std::uint32_t>(file_flags::is_dirty)) != 0; }
    bool is_full()  const noexcept { return (flags & static_cast<std::uint32_t>(file_flags::is_full))  != 0; }
    bool checksum_valid() const noexcept { return stored_checksum == computed_checksum; }
};

/// Parsed chunk header plus the validation verdict for that chunk.
struct chunk_header {
    /// Position in file::chunks() -- what chunk_bytes() and
    /// for_each_record_in_chunk() take, and what a record's chunk_index holds.
    /// Not the physical chunk number when blank or damaged chunks precede
    /// it; that is (file_offset - 4096) / 65536.
    std::uint32_t index                        = 0;
    std::uint64_t file_offset                  = 0;
    std::uint64_t first_event_record_number     = 0;
    std::uint64_t last_event_record_number      = 0;
    std::uint64_t first_event_record_identifier = 0;
    std::uint64_t last_event_record_identifier  = 0;
    std::uint32_t header_size                   = 0;
    std::uint32_t last_event_record_data_offset = 0;
    std::uint32_t free_space_offset             = 0;
    std::uint32_t stored_records_checksum       = 0;
    std::uint32_t computed_records_checksum     = 0;
    std::uint32_t unknown_flags                 = 0;
    std::uint32_t stored_header_checksum        = 0;
    std::uint32_t computed_header_checksum      = 0;

    bool header_checksum_valid()  const noexcept { return stored_header_checksum == computed_header_checksum; }
    bool records_checksum_valid() const noexcept { return stored_records_checksum == computed_records_checksum; }
    /// An allocated chunk that was never written to. Such a chunk stores
    /// 0xFFFFFFFFFFFFFFFF in its record number/identifier fields, so those
    /// cannot be tested against 0 -- the absence of record data is the only
    /// reliable signal.
    bool is_empty() const noexcept { return free_space_offset <= kChunkDataOffset; }
};

/// Non-fatal problem found while scanning. Collected rather than thrown so a
/// damaged file still yields every record it can.
struct defect {
    errc code = errc::ok;
    std::uint64_t offset = 0;
    std::uint32_t chunk_index = 0;
    std::string detail;
};

/// Receives non-fatal problems found while reading a chunk.
using defect_sink = std::function<void(errc code, std::uint64_t offset, std::uint32_t chunk_index,
                                       std::string detail)>;

// ---------------------------------------------------------------------------
// Chunk primitives. These work on any byte span holding a chunk -- the regular
// grid of an EVTX file, or a chunk carved out of a memory dump or disk image --
// and `file` is built on them. Offsets in the results are `file_offset`-based,
// so pass the chunk's position in whatever you are scanning.
// ---------------------------------------------------------------------------

/// Parse a chunk header and compute both CRC32s. `chunk` holds the chunk's
/// bytes: 65536 normally, fewer when truncated, but at least 512. Returns
/// nothing when the header itself is incomplete.
std::optional<chunk_header> read_chunk_header(std::span<const std::uint8_t> chunk,
                                              std::uint64_t file_offset, std::uint32_t index,
                                              const defect_sink& defects = {});

/// Walk a chunk's record list from offset 512 up to its free-space offset.
/// Returns the number of records visited.
std::size_t walk_chunk_records(std::span<const std::uint8_t> chunk, const chunk_header& header,
                               const std::function<void(const record&)>& visit,
                               const defect_sink& defects = {});

/// Carve the free space after the record list for superseded records.
std::size_t carve_chunk_slack(std::span<const std::uint8_t> chunk, const chunk_header& header,
                              const std::function<void(const record&)>& visit);

/// Whether a plausible record starts at `pos` in `data`: the signature, a size
/// that fits, a trailing size copy that agrees, and a timestamp between 1970
/// and 2106. On success fills the header fields of `out`; `file_offset` is
/// `base + pos` and the payload borrows from `data`.
bool probe_record(std::span<const std::uint8_t> data, std::size_t pos, std::uint64_t base, record& out);

struct open_options {
    /// Carve chunk free space for deleted or superseded records.
    bool recover_slack_records = false;
    /// Walk chunks whose header CRC32 does not match instead of skipping them.
    bool tolerate_bad_checksums = true;
    /// Scan the whole file for chunk signatures rather than trusting the
    /// declared chunk count. Needed for truncated or hand-carved files.
    bool scan_for_chunks = false;
};

/// An opened EVTX file. Records borrow from the memory map, so this object must
/// outlive any `record` taken from it.
///
/// **Threading.** After `open()` returns, `for_each_record_in_chunk` may be
/// called concurrently for *different* chunk indices: everything it reads --
/// the mapping, the chunk table, the options -- is fixed at open time, and the
/// one piece of mutable state, the defect list, is guarded. Two threads must
/// not walk the same chunk at once, and `open()`/`close()` are not concurrent
/// with anything. `for_each_chunk_parallel` in `parallel.hpp` is built on
/// exactly this guarantee.
class file {
public:
    file() = default;
    explicit file(const std::filesystem::path& path, const open_options& opts = {}) { open(path, opts); }

    void open(const std::filesystem::path& path, const open_options& opts = {});

    /// Parse an EVTX image that is already in memory -- carved out of a disk
    /// or memory image, pulled from an archive, or handed over by a fuzzer.
    /// Nothing is copied: `data` must outlive this object.
    void adopt(std::span<const std::uint8_t> data, const open_options& opts = {});

    void close() noexcept;
    bool is_open() const noexcept { return !data_.empty(); }

    const file_header& header() const noexcept { return header_; }
    const std::vector<chunk_header>& chunks() const noexcept { return chunks_; }
    const std::vector<defect>& defects() const noexcept { return defects_; }
    /// Chunks that are present but never were written to. Normal in a log that
    /// pre-allocates its full configured size, so these are not defects.
    std::size_t unallocated_chunks() const noexcept { return unallocated_chunks_; }
    std::size_t size() const noexcept { return data_.size(); }
    const std::filesystem::path& path() const noexcept { return path_; }

    /// Raw bytes of a chunk, including its 512-byte header.
    std::span<const std::uint8_t> chunk_bytes(std::size_t index) const;

    using record_visitor = std::function<void(const record&)>;

    /// Walk every record in the file in chunk order. Per-record parse failures
    /// are recorded as defects and do not stop the walk. Returns the number of
    /// records visited.
    std::size_t for_each_record(const record_visitor& fn);

    /// Walk only the records of one chunk.
    std::size_t for_each_record_in_chunk(std::size_t index, const record_visitor& fn);

    /// The records of the file in chunk order, for a range-based for:
    ///
    ///     for (const evtx::record& r : f.records()) ...
    ///
    /// Walked lazily, one chunk at a time, with the same defects noted as
    /// for_each_record(); a chunk's slack records follow its own when the file
    /// was opened with recover_slack_records.
    class record_iterator {
    public:
        using iterator_category = std::input_iterator_tag;
        using value_type = record;
        using difference_type = std::ptrdiff_t;
        using pointer = const record*;
        using reference = const record&;

        record_iterator() = default;
        explicit record_iterator(file* f) : file_(f) { fill(); }
        reference operator*() const { return buffer_[at_]; }
        pointer operator->() const { return &buffer_[at_]; }
        record_iterator& operator++() {
            if (++at_ >= buffer_.size()) fill();
            return *this;
        }
        void operator++(int) { ++*this; }
        bool operator==(const record_iterator& o) const { return done() == o.done() && (done() || at_ == o.at_); }
        bool operator!=(const record_iterator& o) const { return !(*this == o); }

    private:
        bool done() const { return file_ == nullptr || at_ >= buffer_.size(); }
        void fill() {
            buffer_.clear();
            at_ = 0;
            while (file_ != nullptr && buffer_.empty() && chunk_ < file_->chunks().size())
                file_->for_each_record_in_chunk(chunk_++, [this](const record& r) { buffer_.push_back(r); });
        }
        file* file_ = nullptr;
        std::size_t chunk_ = 0;
        std::vector<record> buffer_;
        std::size_t at_ = 0;
    };

    struct record_range {
        file* f;
        record_iterator begin() const { return record_iterator(f); }
        record_iterator end() const { return record_iterator(); }
    };
    record_range records() { return record_range{this}; }

private:
    void parse(const open_options& opts);
    void parse_file_header();
    void discover_chunks();
    void parse_chunk_header(std::size_t index, std::uint64_t offset);
    void note(errc code, std::uint64_t offset, std::uint32_t chunk_index, std::string detail);
    defect_sink sink();
    std::size_t walk_chunk_records(const chunk_header& ch, const record_visitor& fn);
    std::size_t carve_chunk_slack(const chunk_header& ch, const record_visitor& fn);

    std::filesystem::path path_;
    mapped_file map_;                        ///< empty when adopt() was used
    std::span<const std::uint8_t> data_{};   ///< the image being parsed
    open_options opts_{};
    file_header header_{};
    std::vector<chunk_header> chunks_;
    std::vector<defect> defects_;
    std::size_t unallocated_chunks_ = 0;

    /// Guards `defects_` so chunks can be walked concurrently. Held through a
    /// pointer rather than inline so a `file` stays movable; a defect is rare
    /// enough that the indirection costs nothing.
    std::unique_ptr<std::mutex> defects_mutex_ = std::make_unique<std::mutex>();
};

} // namespace evtx
