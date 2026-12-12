// SPDX-License-Identifier: MIT
#include "evtx/json.hpp"

#include <charconv>
#include <cmath>
#include <cstdio>
#include <string_view>
#include <vector>

namespace evtx {
namespace {

void indent_to(std::string& out, const json_options& o, int level) {
    if (!o.pretty) return;
    out.push_back('\n');
    out.append(static_cast<std::size_t>(level * o.indent), ' ');
}

void write_number(std::string& out, double v) {
    if (!std::isfinite(v)) {  // JSON has no infinity or NaN
        write_json_string(out, value::format_real(v));
        return;
    }
    char buf[40];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    out.append(buf, static_cast<std::size_t>(res.ptr - buf));
}

void write_value(std::string& out, const value& v, const json_options& o, int level);

void write_array(std::string& out, const value::array& items, const json_options& o, int level) {
    out.push_back('[');
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i) out.push_back(',');
        indent_to(out, o, level + 1);
        write_value(out, items[i], o, level + 1);
    }
    if (!items.empty()) indent_to(out, o, level);
    out.push_back(']');
}

void write_value(std::string& out, const value& v, const json_options& o, int level) {
    if (v.is_deferred()) {
        // A deferred value always decodes to a string, written as one: its
        // text, formatted into a reused buffer instead of a string of its own.
        thread_local std::string scratch;
        write_json_string(out, v.deferred_text(scratch));
        return;
    }
    struct writer {
        std::string& out;
        const json_options& o;
        int level;
        void operator()(std::monostate) const { out += "null"; }
        void operator()(bool b) const { out += b ? "true" : "false"; }
        void operator()(std::int64_t i) const { out += std::to_string(i); }
        void operator()(std::uint64_t u) const { out += std::to_string(u); }
        void operator()(double d) const { write_number(out, d); }
        void operator()(const std::string& s) const { write_json_string(out, s); }
        void operator()(const value::binary& b) const { write_json_string(out, value::format_binary(b)); }
        void operator()(const value::array& a) const { write_array(out, a, o, level); }
    };
    std::visit(writer{out, o, level}, v.data());
}

bool is_named_data_container(std::string_view name) {
    return name == "EventData" || name == "UserData";
}

/// A `<Data Name="X">v</Data>` child whose Name can serve as a JSON key.
std::string_view named_data_key(const dom_node& child) {
    if (child.name != "Data") return {};
    const value* n = child.attribute("Name");
    if (n == nullptr) return {};
    if (const auto* s = std::get_if<std::string>(&n->data()); s != nullptr && !s->empty())
        return *s;
    return {};
}

void write_node_body(std::string& out, const dom_node& node, const json_options& o, int level);

/// Write a node as a JSON value: a scalar when it only carries text, an object
/// when it has attributes or children, null when it is empty.
void write_node_value(std::string& out, const dom_node& node, const json_options& o, int level) {
    const bool has_children = !node.children.empty();
    const bool has_attrs = !node.attributes.empty();

    if (!has_children && !has_attrs) {
        if (node.has_text) write_value(out, node.text, o, level);
        else out += "null";
        return;
    }
    write_node_body(out, node, o, level);
}

void write_node_body(std::string& out, const dom_node& node, const json_options& o, int level) {
    out.push_back('{');
    bool first = true;

    const auto comma = [&] {
        if (!first) out.push_back(',');
        first = false;
        indent_to(out, o, level + 1);
    };

    if (!node.attributes.empty()) {
        comma();
        out += "\"#attributes\":";
        if (o.pretty) out.push_back(' ');
        out.push_back('{');
        bool afirst = true;
        for (const auto& [name, val] : node.attributes) {
            if (!afirst) out.push_back(',');
            afirst = false;
            indent_to(out, o, level + 2);
            write_json_string(out, name);
            out.push_back(':');
            if (o.pretty) out.push_back(' ');
            write_value(out, val, o, level + 2);
        }
        if (!afirst) indent_to(out, o, level + 1);
        out.push_back('}');
    }

    if (node.has_text) {
        comma();
        out += "\"#text\":";
        if (o.pretty) out.push_back(' ');
        write_value(out, node.text, o, level + 1);
    }

    // Group children by key, so a repeated element becomes a JSON array
    // instead of a duplicate object member.
    const bool flatten = o.flatten_named_data && is_named_data_container(node.name);
    const auto key_of = [&](const dom_node& child) -> std::string_view {
        if (flatten) {
            const auto named = named_data_key(child);
            if (!named.empty()) return named;
        }
        return child.name;
    };
    const auto write_key = [&](std::string_view key) {
        comma();
        write_json_string(out, key);
        out.push_back(':');
        if (o.pretty) out.push_back(' ');
    };
    // One child under its own key.
    const auto write_single = [&](std::string_view key, const dom_node& d) {
        write_key(key);
        const bool flattened_here = flatten && key != "Data" && !named_data_key(d).empty();
        if (flattened_here && d.children.empty() && d.attributes.size() == 1) {
            // Drop the Name attribute wrapper: the key already carries it.
            if (d.has_text) write_value(out, d.text, o, level + 1);
            else out += "null";
        } else {
            write_node_value(out, d, o, level + 1);
        }
    };

    // Most elements repeat no child name. Check that with the keys on the
    // stack and write the children straight through, in order -- which is
    // what the grouping below produces when every group has one member --
    // instead of allocating a list per child.
    constexpr std::size_t kStackKeys = 48;
    if (const std::size_t n = node.children.size(); n <= kStackKeys) {
        std::string_view keys[kStackKeys];
        bool unique = true;
        for (std::size_t i = 0; i < n && unique; ++i) {
            keys[i] = key_of(node.children[i]);
            for (std::size_t j = 0; j < i; ++j)
                if (keys[j] == keys[i]) { unique = false; break; }
        }
        if (unique) {
            for (std::size_t i = 0; i < n; ++i) write_single(keys[i], node.children[i]);
            if (!first) indent_to(out, o, level);
            out.push_back('}');
            return;
        }
    }

    std::vector<std::pair<std::string_view, std::vector<const dom_node*>>> groups;
    for (const auto& child : node.children) {
        const std::string_view key = key_of(child);
        auto it = groups.end();
        for (auto g = groups.begin(); g != groups.end(); ++g)
            if (g->first == key) { it = g; break; }
        if (it == groups.end()) {
            groups.emplace_back(key, std::vector<const dom_node*>{&child});
        } else {
            it->second.push_back(&child);
        }
    }

    for (const auto& [key, nodes] : groups) {
        if (nodes.size() == 1) {
            write_single(key, *nodes.front());
        } else {
            write_key(key);
            out.push_back('[');
            for (std::size_t i = 0; i < nodes.size(); ++i) {
                if (i) out.push_back(',');
                indent_to(out, o, level + 2);
                const dom_node& d = *nodes[i];
                const bool flat_i = flatten && !named_data_key(d).empty() &&
                                    d.children.empty() && d.attributes.size() == 1;
                if (flat_i) {
                    if (d.has_text) write_value(out, d.text, o, level + 2);
                    else out += "null";
                } else {
                    write_node_value(out, d, o, level + 2);
                }
            }
            indent_to(out, o, level + 1);
            out.push_back(']');
        }
    }

    if (!first) indent_to(out, o, level);
    out.push_back('}');
}

} // namespace

void write_json_string(std::string& out, std::string_view s) {
    static const char* kHex = "0123456789abcdef";
    out.push_back('"');
    // Characters that need no escaping -- nearly all of them -- are appended
    // a run at a time rather than one by one.
    std::size_t run = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c >= 0x20 && c != '"' && c != '\\') continue;
        out.append(s.data() + run, i - run);
        run = i + 1;
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            default:  // the remaining control characters
                out += "\\u00";
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0x0F]);
        }
    }
    out.append(s.data() + run, s.size() - run);
    out.push_back('"');
}

void write_json(std::string& out, const dom_node& root, const json_options& opts) {
    write_node_body(out, root, opts, 0);
}

void write_json(std::string& out, const dom_node& root, const record& r, const json_options& opts) {
    write_json(out, root, r, opts, std::string_view{});
}

void write_json(std::string& out, const dom_node& root, const record& r, const json_options& opts,
                std::string_view rendered_message, std::string_view decode_error) {
    if (!opts.include_metadata) {
        write_node_body(out, root, opts, 0);
        return;
    }

    // Splice an _evtx object in ahead of the document's own members.
    std::string body;
    write_node_body(body, root, opts, 0);

    out.push_back('{');
    indent_to(out, opts, 1);
    out += "\"_evtx\":";
    if (opts.pretty) out.push_back(' ');
    out.push_back('{');
    indent_to(out, opts, 2);
    out += "\"record_id\":" + std::to_string(r.identifier) + ",";
    indent_to(out, opts, 2);
    out += "\"timestamp\":";
    write_json_string(out, filetime_to_iso8601(r.written_time));
    out.push_back(',');
    indent_to(out, opts, 2);
    out += "\"origin\":";
    write_json_string(out, to_string(r.origin));
    out.push_back(',');
    indent_to(out, opts, 2);
    out += "\"file_offset\":" + std::to_string(r.file_offset) + ",";
    indent_to(out, opts, 2);
    out += "\"chunk\":" + (r.chunk_index == kNoChunk ? std::string("null") : std::to_string(r.chunk_index));
    if (!rendered_message.empty()) {
        out.push_back(',');
        indent_to(out, opts, 2);
        out += "\"message\":";
        if (opts.pretty) out.push_back(' ');
        write_json_string(out, rendered_message);
    }
    if (!decode_error.empty()) {
        out.push_back(',');
        indent_to(out, opts, 2);
        out += "\"decode_error\":";
        if (opts.pretty) out.push_back(' ');
        write_json_string(out, decode_error);
    }
    indent_to(out, opts, 1);
    out.push_back('}');

    // body is "{...}"; append its members after the metadata.
    if (body.size() > 2) {
        out.push_back(',');
        out.append(body, 1, body.size() - 2);
    }
    indent_to(out, opts, 0);
    out.push_back('}');
}

std::string to_json(const dom_node& root, const json_options& opts) {
    std::string out;
    write_json(out, root, opts);
    return out;
}

} // namespace evtx
