// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/value.hpp"
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace evtx {

/// One element of a decoded event record.
///
/// `name` and attribute names are string_views borrowed from the parser's
/// per-chunk name cache -- the format stores each name once per chunk and
/// references it by offset, so copying them per record would dominate the cost
/// of parsing. The views stay valid as long as the `binxml_parser` that
/// produced the tree is alive and has not moved on to another chunk. Values
/// own their data.
struct dom_node {
    std::string_view name;
    std::vector<std::pair<std::string_view, value>> attributes;
    std::vector<dom_node> children;
    value text;
    bool has_text = false;

    /// The element was closed with CloseEmptyElement (0x03) in the binary XML
    /// rather than CloseStartElement + EndElement.
    ///
    /// This is not cosmetic. Windows preserves the distinction when it renders
    /// XML -- `<Correlation/>` for an element empty in the template,
    /// `<EventData></EventData>` for one that was opened and closed with
    /// nothing in between -- so an XML renderer that collapses both to one
    /// form does not reproduce Event Viewer's output.
    bool self_closing = false;

    const dom_node* child(std::string_view n) const noexcept {
        for (const auto& c : children)
            if (c.name == n) return &c;
        return nullptr;
    }

    const value* attribute(std::string_view n) const noexcept {
        for (const auto& a : attributes)
            if (a.first == n) return &a.second;
        return nullptr;
    }
};

} // namespace evtx
