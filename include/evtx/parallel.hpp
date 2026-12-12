// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/binxml.hpp"
#include "evtx/file.hpp"
#include "evtx/record.hpp"

#include <cstdint>
#include <functional>
#include <string>

namespace evtx {

/// Default worker count when `parallel_options::threads` is 0.
///
/// Deliberately not `hardware_concurrency()`. Measured on a 28-core machine
/// over a 45,597-record log, the rendering paths flatten at four to eight
/// workers and are no better -- sometimes slightly worse -- at sixteen,
/// because every chunk still funnels through one writer thread. Message
/// resolution peaks at four and degrades beyond it, serialised by the
/// catalog's lock. A caller who knows its workload can pass a number;
/// `threads = 0` should not pick one that measurement says is worse.
inline constexpr unsigned kDefaultParallelism = 8;

struct parallel_options {
    /// Worker threads. 0 means `min(hardware_concurrency, kDefaultParallelism)`,
    /// and the count is capped at the number of chunks.
    unsigned threads = 0;

    /// How many finished chunks may be buffered ahead of the writer. This is
    /// what bounds memory: without it, fast workers would render an entire
    /// multi-gigabyte log into RAM while the writer trickled it out.
    /// 0 means `threads * 4`.
    std::size_t queue_depth = 0;

    /// Give each worker's parser deferred values (see
    /// binxml_parser::set_deferred_values): strings, GUIDs, SIDs and
    /// FILETIMEs become text only when read or written. Safe when the
    /// renderer finishes with each record inside its call, as the chunk's
    /// bytes are only borrowed.
    bool deferred_values = false;
};

/// What a worker thread hands to the renderer.
struct worker {
    /// Private to this worker and already pointed at the record's chunk, so its
    /// name and template caches stay hot and are never shared.
    binxml_parser& parser;

    /// 0 .. `parallel_thread_count() - 1`, stable for the worker's lifetime.
    /// Index per-worker state with it -- a cloned `message_catalog` per worker
    /// is the case it exists for -- instead of reaching for `thread_local`.
    unsigned index;
};

/// Called on a worker thread, once per record, to append that record's output.
/// Anything it touches beyond `out` and `w` is the caller's to synchronise.
using record_renderer = std::function<void(std::string& out, worker& w, const record& r)>;

/// Called on the thread that invoked `for_each_chunk_parallel`, once per chunk,
/// **in chunk order**. Output is therefore byte-identical to a single-threaded
/// run, whatever order the workers actually finished in.
using chunk_emitter = std::function<void(std::size_t chunk_index, const std::string& rendered)>;

/// The number of workers `for_each_chunk_parallel` will use for this file and
/// these options, so per-worker state can be sized before the run.
unsigned parallel_thread_count(const file& f, const parallel_options& opts);

/// Parse and render every record, one chunk per worker thread.
///
/// A chunk is the natural unit: name and template offsets are chunk-relative,
/// so a chunk is self-contained and needs no state from any other. Returns the
/// number of records visited.
///
/// An exception escaping a worker stops the run and is rethrown here, after the
/// pool has been joined.
std::size_t for_each_chunk_parallel(file& f, const record_renderer& render,
                                    const chunk_emitter& emit,
                                    const parallel_options& opts = {});

} // namespace evtx
