// SPDX-License-Identifier: MIT
#include "evtx/xml.hpp"

#include <variant>

namespace evtx {
namespace {

void indent_to(std::string& out, const xml_options& o, int level) {
    if (!o.pretty) return;
    out.push_back('\n');
    out.append(static_cast<std::size_t>(level * o.indent), ' ');
}

/// Element text, as Windows renders it. Values decoded from the record
/// already carry their canonical textual form, so this is `to_string()` plus
/// escaping -- except that an empty value must produce nothing rather than
/// the word "null".
/// A value's text, which is to_string()'s, without copying it where that can
/// be avoided: a deferred value formatted into a reused buffer, a string value
/// read where it lies.
std::string_view text_of(const value& v, std::string& scratch) {
    if (v.is_deferred()) return v.deferred_text(scratch);
    if (const auto* s = std::get_if<std::string>(&v.data()); s != nullptr) return *s;
    scratch = v.to_string();
    return scratch;
}

void write_value(std::string& out, const value& v) {
    if (v.is_null()) return;
    thread_local std::string scratch;
    write_xml_text(out, text_of(v, scratch));
}

void write_element(std::string& out, const dom_node& node, const xml_options& o, int level) {
    out.push_back('<');
    out.append(node.name);

    for (const auto& [name, attribute] : node.attributes) {
        out.push_back(' ');
        out.append(name);
        out += "='";
        if (!attribute.is_null()) {
            thread_local std::string scratch;
            write_xml_attribute(out, text_of(attribute, scratch));
        }
        out += "'";
    }

    const bool has_children = !node.children.empty();
    const bool has_text = node.has_text && !node.text.is_null();

    if (!has_children && !has_text) {
        // Windows keeps the distinction the binary XML makes between an
        // element that was empty in the template and one that was opened and
        // closed with nothing inside.
        if (node.self_closing) {
            out += "/>";
        } else {
            out += "></";
            out.append(node.name);
            out.push_back('>');
        }
        return;
    }

    out.push_back('>');
    if (has_text) write_value(out, node.text);
    for (const dom_node& child : node.children) {
        indent_to(out, o, level + 1);
        write_element(out, child, o, level + 1);
    }
    if (has_children) indent_to(out, o, level);

    out += "</";
    out.append(node.name);
    out.push_back('>');
}

} // namespace

namespace {

/// Append `text`, replacing each character `entity_for` maps to an entity.
/// The characters in between -- nearly all of them -- go in a run at a time.
template <class EntityFor>
void append_escaped(std::string& out, std::string_view text, EntityFor entity_for) {
    std::size_t run = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char* entity = entity_for(text[i]);
        if (entity == nullptr) continue;
        out.append(text.data() + run, i - run);
        out += entity;
        run = i + 1;
    }
    out.append(text.data() + run, text.size() - run);
}

} // namespace

void write_xml_text(std::string& out, std::string_view text) {
    append_escaped(out, text, [](char c) -> const char* {
        switch (c) {
            case '&': return "&amp;";
            case '<': return "&lt;";
            case '>': return "&gt;";
            default:  return nullptr;
        }
    });
}

void write_xml_attribute(std::string& out, std::string_view value) {
    append_escaped(out, value, [](char c) -> const char* {
        switch (c) {
            case '&':  return "&amp;";
            case '<':  return "&lt;";
            case '>':  return "&gt;";
            // Attribute values are single-quoted, so an apostrophe has to go.
            // A double quote does not, and Windows leaves it alone.
            case '\'': return "&apos;";
            default:   return nullptr;
        }
    });
}

void write_xml(std::string& out, const dom_node& root, const xml_options& opts) {
    if (opts.declaration) out += R"(<?xml version="1.0" encoding="utf-8"?>)";

    // The document root is a container for the record's top-level element.
    for (const dom_node& child : root.children) {
        if (opts.declaration || !out.empty()) indent_to(out, opts, 0);
        write_element(out, child, opts, 0);
    }
}

std::string to_xml(const dom_node& root, const xml_options& opts) {
    std::string out;
    write_xml(out, root, opts);
    return out;
}

} // namespace evtx
