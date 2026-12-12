// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/record.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <vector>

namespace evtx {

class file;
class message_catalog;
struct event_filter;

/// Writes a new .evtx log from records of existing ones -- a filtered copy,
/// say -- that Event Viewer, Get-WinEvent and wevtutil open like a log
/// Windows exported itself.
///
/// A record is not rebuilt from its decoded tree. Its binary XML is carried
/// over as it is -- template, values, nested fragments -- and only what ties
/// it to its old chunk changes: the names and template definitions it uses
/// are written into the new chunk, inline at first use, as Windows writes
/// them, and the offsets that point at them are rewritten. So every record
/// renders to exactly the XML it did in the file it came from. As in Windows'
/// own exports, records are numbered from 1 in the new file, while the
/// EventRecordID inside each event keeps its original value.
///
/// The layout follows Windows' (measured on its exports): format version
/// 3.2, name table buckets by name hash, records padded to 8 bytes, an empty
/// log written as one empty chunk.
///
/// The log goes to a file, or -- for a writer made without a path -- into
/// memory, as the same bytes, for you to keep, send or store as you like:
///
///     evtx::evtx_writer out;                       // in memory
///     evtx::write_filtered(source, keep, out);
///     std::vector<std::uint8_t> log = out.take();  // the whole .evtx
class evtx_writer {
public:
    /// Builds the log in memory, touching no file; take() hands it over.
    evtx_writer();
    /// Creates the file at `path`. Refuses to replace a file that exists.
    explicit evtx_writer(const std::filesystem::path& path);
    /// A file that was never finished is removed: it has no valid header.
    ~evtx_writer();
    evtx_writer(const evtx_writer&) = delete;
    evtx_writer& operator=(const evtx_writer&) = delete;

    /// Append `r`, read from `chunk` -- the whole 64 KiB chunk the record lies
    /// in, whose names and templates it refers to (file::chunk_bytes). Throws
    /// parse_error when the record's binary XML cannot be walked, leaving the
    /// file as it was before the call.
    void add(std::span<const std::uint8_t> chunk, const record& r);

    /// Append `r`, a record of `source` -- for choosing records yourself:
    ///
    ///     evtx::evtx_writer out("chosen.evtx");
    ///     for (const evtx::event& e : evtx::events(source))
    ///         if (my_test(e)) out.add(source, *e.rec);
    ///     out.finish();
    void add(const file& source, const record& r);

    /// Write the file header and close the file -- or, in memory, put the
    /// header in place. Returns the number of records written.
    std::size_t finish();

    /// For a writer in memory: the finished log -- the whole .evtx, byte for
    /// byte what the same records would make on disk -- handed over to you,
    /// after finishing it if that was not done yet. Handed over once: the
    /// writer keeps nothing, and a second call returns nothing. A writer to a
    /// file has nothing to take, and throws std::logic_error.
    std::vector<std::uint8_t> take();

    std::size_t records() const noexcept;
    std::size_t chunks() const noexcept;

private:
    struct impl;
    std::unique_ptr<impl> impl_;
};

struct write_result {
    std::size_t written = 0;   ///< records in the new file
    std::size_t filtered = 0;  ///< records the filter left out
    std::size_t failed = 0;    ///< records that could not be decoded (to filter them) or copied
};

/// Copy the records of `source` that `keep` accepts -- all of them when it is
/// empty -- into a new log at `path`. Only records in their place are copied:
/// a record recovered from a chunk's free space is not. A filter that looks
/// at the rendered message (a `Message` condition) gets it from `messages`;
/// without one, such a condition sees no message. `keep.custom` is called
/// with each record in filter_context::rec.
write_result write_filtered(file& source, const event_filter& keep, const std::filesystem::path& path,
                            message_catalog* messages = nullptr);

/// The same, into `out` -- a writer in memory or to a file, which may already
/// hold records of other logs -- leaving it unfinished, so that more can
/// follow before finish() or take(). `written` counts the records this call
/// added.
write_result write_filtered(file& source, const event_filter& keep, evtx_writer& out,
                            message_catalog* messages = nullptr);

} // namespace evtx
