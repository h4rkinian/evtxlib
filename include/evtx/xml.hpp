// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/record.hpp"
#include <string>
#include <string_view>

namespace evtx {

struct xml_options {
    /// Indent the output, one element per line. Readable, but no longer
    /// byte-identical to Windows, which emits a single unbroken line.
    bool pretty = false;
    int  indent = 2;

    /// Prepend `<?xml version="1.0" encoding="utf-8"?>`. Off by default:
    /// Event Viewer and wevtutil do not emit one per event.
    bool declaration = false;
};

/// Render a decoded record as XML in Windows' own form.
///
/// The target is `EvtRender`'s output -- what Event Viewer's XML view,
/// `wevtutil qe /f:xml` and `Get-WinEvent`'s `ToXml()` produce -- byte for
/// byte. The conventions that matters are easy to get subtly wrong:
///
///   - attribute values are single-quoted, not double-quoted;
///   - `&`, `<` and `>` are escaped in text, and `'` additionally in
///     attribute values; `"` is left alone, as Windows leaves it;
///   - an element empty in the template self-closes (`<Correlation/>`) while
///     one opened and closed with no content renders as a pair
///     (`<EventData></EventData>`);
///   - there is no XML declaration and no whitespace between elements.
void write_xml(std::string& out, const dom_node& root, const xml_options& opts = {});

std::string to_xml(const dom_node& root, const xml_options& opts = {});

/// Escape text content: `&`, `<`, `>`.
void write_xml_text(std::string& out, std::string_view text);

/// Escape an attribute value: `&`, `<`, `>`, `'`.
void write_xml_attribute(std::string& out, std::string_view value);

} // namespace evtx
