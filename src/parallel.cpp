// SPDX-License-Identifier: MIT
#include "evtx/parallel.hpp"

#include <algorithm>
#include <condition_variable>
#include <exception>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

namespace evtx {
namespace {

/// Initial capacity for a chunk's rendered output. A chunk holds 64 KiB of
/// records and renders to roughly twice that, so one allocation of this size
/// replaces about a dozen doublings.
///
/// This was added on the theory that allocator contention explained why the
/// rendering paths stop scaling past four to eight workers. It did not: the
/// measured curve is unchanged. The plateau is the single writer thread and
/// the memory bandwidth of funnelling every chunk through it. The reserve is
/// kept because one right-sized allocation beats a dozen regrowths on
/// principle, not because it bought anything here.
constexpr std::size_t kRenderReserve = 192 * 1024;

} // namespace

unsigned parallel_thread_count(const file& f, const parallel_options& opts) {
    const std::size_t chunk_count = f.chunks().size();
    if (chunk_count == 0) return 1;

    unsigned threads = opts.threads;
    if (threads == 0) {
        const unsigned cores = std::thread::hardware_concurrency();
        threads = std::min(cores != 0 ? cores : 1u, kDefaultParallelism);
    }
    if (threads == 0) threads = 1;
    return static_cast<unsigned>(std::min<std::size_t>(threads, chunk_count));
}

std::size_t for_each_chunk_parallel(file& f, const record_renderer& render,
                                    const chunk_emitter& emit,
                                    const parallel_options& opts) {
    const std::size_t chunk_count = f.chunks().size();
    if (chunk_count == 0) return 0;

    const unsigned threads = parallel_thread_count(f, opts);

    // Single-threaded path: no pool, no queue, no locking.
    if (threads == 1) {
        std::size_t total = 0;
        std::string out;
        out.reserve(kRenderReserve);
        binxml_parser parser;
        parser.set_deferred_values(opts.deferred_values);
        worker w{parser, 0};
        for (std::size_t i = 0; i < chunk_count; ++i) {
            parser.set_chunk(f.chunk_bytes(i), f.chunks()[i].file_offset);
            out.clear();
            total += f.for_each_record_in_chunk(i, [&](const record& r) { render(out, w, r); });
            emit(i, out);
        }
        return total;
    }

    const std::size_t depth =
        opts.queue_depth != 0 ? opts.queue_depth : static_cast<std::size_t>(threads) * 4;

    std::mutex mutex;
    std::condition_variable work_done;   // a chunk finished rendering
    std::condition_variable slot_free;   // the writer consumed one

    std::size_t next_to_claim = 0;
    std::size_t next_to_emit = 0;
    std::size_t total = 0;
    std::map<std::size_t, std::string> finished;
    std::exception_ptr failure;

    const auto fail = [&](std::exception_ptr e) {
        std::lock_guard<std::mutex> guard(mutex);
        if (!failure) failure = std::move(e);
        work_done.notify_all();
        slot_free.notify_all();
    };

    const auto run_worker = [&](unsigned worker_index) {
        binxml_parser parser;  // private to this thread, so its caches are too
        parser.set_deferred_values(opts.deferred_values);
        worker w{parser, worker_index};

        for (;;) {
            std::size_t index = 0;
            {
                std::unique_lock<std::mutex> lock(mutex);
                // Stay within `depth` chunks of the writer so a fast pool
                // cannot buffer the whole file.
                slot_free.wait(lock, [&] {
                    return failure || next_to_claim >= chunk_count ||
                           next_to_claim < next_to_emit + depth;
                });
                if (failure || next_to_claim >= chunk_count) return;
                index = next_to_claim++;
            }

            std::string out;
            out.reserve(kRenderReserve);
            std::size_t count = 0;
            try {
                parser.set_chunk(f.chunk_bytes(index), f.chunks()[index].file_offset);
                count = f.for_each_record_in_chunk(
                    index, [&](const record& r) { render(out, w, r); });
            } catch (...) {
                fail(std::current_exception());
                return;
            }

            {
                std::lock_guard<std::mutex> guard(mutex);
                finished.emplace(index, std::move(out));
                total += count;
            }
            work_done.notify_all();
        }
    };

    std::vector<std::thread> pool;
    pool.reserve(threads);
    for (unsigned i = 0; i < threads; ++i) pool.emplace_back(run_worker, i);

    // The writer runs on the calling thread and emits in chunk order, so the
    // output does not depend on which worker finished first.
    while (true) {
        std::size_t index = 0;
        std::string rendered;
        {
            std::unique_lock<std::mutex> lock(mutex);
            work_done.wait(lock, [&] {
                return failure || next_to_emit >= chunk_count ||
                       finished.find(next_to_emit) != finished.end();
            });
            if (failure || next_to_emit >= chunk_count) break;

            const auto it = finished.find(next_to_emit);
            index = next_to_emit;
            rendered = std::move(it->second);
            finished.erase(it);
            ++next_to_emit;
        }
        slot_free.notify_all();

        try {
            emit(index, rendered);
        } catch (...) {
            fail(std::current_exception());
            break;
        }
    }

    for (std::thread& t : pool) t.join();
    if (failure) std::rethrow_exception(failure);
    return total;
}

} // namespace evtx
