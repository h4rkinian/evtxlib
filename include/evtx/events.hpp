// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/binxml.hpp"
#include "evtx/file.hpp"

#include <iterator>
#include <memory>
#include <string>

namespace evtx {

/// A record and its decoded tree.
struct event {
    const record* rec = nullptr;
    dom_node root;
    std::string error;  ///< why decoding stopped early; empty when it did not
};

/// The decoded events of a file, for a range-based for:
///
///     evtx::file f;
///     f.open("System.evtx");
///     for (const evtx::event& e : evtx::events(f))
///         std::cout << evtx::read_system_properties(e.root).event_id << '\n';
///
/// Records are decoded leniently as the loop reaches them, slack records with
/// strict substitution types. `e.root` and `e.rec` stay valid until the next
/// step. For speed on large files use for_each_chunk_parallel instead.
class event_range {
public:
    explicit event_range(file& f) : file_(&f) {}

    class iterator {
    public:
        using iterator_category = std::input_iterator_tag;
        using value_type = event;
        using difference_type = std::ptrdiff_t;
        using pointer = const event*;
        using reference = const event&;

        iterator() = default;
        iterator(file* f, file::record_iterator it) : state_(std::make_shared<state>()) {
            state_->file_ = f;
            state_->it = std::move(it);
            decode();
        }
        reference operator*() const { return state_->current; }
        pointer operator->() const { return &state_->current; }
        iterator& operator++() {
            ++state_->it;
            decode();
            return *this;
        }
        void operator++(int) { ++*this; }
        bool operator==(const iterator& o) const { return done() == o.done(); }
        bool operator!=(const iterator& o) const { return !(*this == o); }

    private:
        struct state {
            file* file_ = nullptr;
            file::record_iterator it;
            binxml_parser parser;
            event current;
        };
        bool done() const { return !state_ || state_->it == file::record_iterator(); }
        void decode() {
            if (done()) return;
            state& s = *state_;
            const record& r = *s.it;
            s.parser.set_chunk(s.file_->chunk_bytes(r.chunk_index), s.file_->chunks()[r.chunk_index].file_offset);
            s.parser.set_strict_types(r.origin != record_origin::sequential);
            s.current.rec = &r;
            s.current.error.clear();
            s.current.root = s.parser.parse_lenient(r, &s.current.error);
            s.parser.set_strict_types(false);
        }
        std::shared_ptr<state> state_;
    };

    iterator begin() const { return iterator(file_, file_->records().begin()); }
    iterator end() const { return iterator(); }

private:
    file* file_;
};

inline event_range events(file& f) {
    return event_range(f);
}

} // namespace evtx
