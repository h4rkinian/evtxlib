// SPDX-License-Identifier: MIT
// evtxlib's filter language: fields, operators, and/or/not. docs/FILTERS.md
// is the reference; the comments here say why, not what.
#include "evtx/query.hpp"
#include "evtx/value.hpp"
#include "query_common.hpp"

#include <algorithm>
#include <cctype>
#include <regex>
#include <utility>
#include <variant>

namespace evtx {
namespace {

using detail::iequals;
using detail::number;

enum class sys_field {
    event_id, version, level, task, opcode, keywords, time_created, record_id, process_id, thread_id,
    provider, provider_guid, channel, computer, user_id, activity_id, related_activity_id, qualifiers
};

struct sys_name {
    std::string_view name;
    sys_field field;
};

constexpr sys_name kSystemFields[] = {
    {"EventID", sys_field::event_id},         {"Version", sys_field::version},
    {"Level", sys_field::level},              {"Task", sys_field::task},
    {"Opcode", sys_field::opcode},            {"Keywords", sys_field::keywords},
    {"TimeCreated", sys_field::time_created}, {"EventRecordID", sys_field::record_id},
    {"RecordID", sys_field::record_id},       {"ProcessID", sys_field::process_id},
    {"ThreadID", sys_field::thread_id},       {"Provider", sys_field::provider},
    {"ProviderName", sys_field::provider},    {"ProviderGuid", sys_field::provider_guid},
    {"Channel", sys_field::channel},          {"Computer", sys_field::computer},
    {"UserID", sys_field::user_id},           {"ActivityID", sys_field::activity_id},
    {"RelatedActivityID", sys_field::related_activity_id},
    {"Qualifiers", sys_field::qualifiers},
};

std::optional<sys_field> system_field(std::string_view name) {
    for (const auto& [n, f] : kSystemFields)
        if (iequals(n, name)) return f;
    return std::nullopt;
}

enum class field_kind {
    automatic,  // a data field when the event has one by that name, else the System field
    system,
    data,
    path,
    message,
    any,
};

struct field_ref {
    field_kind kind = field_kind::automatic;
    std::string name;
    std::optional<sys_field> sys;
    std::vector<std::string> path;  // under Event; the last may be "@attribute"
};

enum class op {
    eq, eq_exact, ne, contains, not_contains, starts, ends, regex,
    lt, le, gt, ge, in, not_in, exists, missing, has_all, has_any
};

struct literal {
    std::string text;
    std::optional<number> num;
    std::optional<number> high;            // "a..b": num is a, high is b
    std::optional<std::uint64_t> time;     // FILETIME
    std::vector<std::uint64_t> levels;     // a level name, for Level
};

struct field_value {
    std::string text;
    std::optional<number> num;
    std::optional<std::uint64_t> time;
};

} // namespace

struct filter_expression::node {
    enum class kind { all, any, negate, test };
    kind what = kind::test;
    std::vector<std::shared_ptr<const node>> parts;
    field_ref field;
    op operation = op::eq;
    std::vector<literal> values;
    std::optional<std::regex> pattern;
};

namespace {

using node = filter_expression::node;

// ------------------------------------------------------------- values

field_value value_of(const value& v) {
    field_value out;
    out.text = v.to_string();
    const auto& d = v.data();
    if (const auto* u = std::get_if<std::uint64_t>(&d)) out.num = number::of(*u);
    else if (const auto* i = std::get_if<std::int64_t>(&d)) out.num = number::of_signed(*i);
    else if (const auto* f = std::get_if<double>(&d)) out.num = number::of_double(*f);
    else out.num = detail::parse_number(out.text);
    if (!out.num && out.text.size() >= 10 && out.text[4] == '-' && out.text[7] == '-') out.time = parse_time(out.text);
    return out;
}

field_value value_of(std::string text) {
    field_value out;
    out.text = std::move(text);
    out.num = detail::parse_number(out.text);
    if (!out.num && out.text.size() >= 10 && out.text[4] == '-' && out.text[7] == '-') out.time = parse_time(out.text);
    return out;
}

/// An element, present, gives a value even when it is empty: `exists` holds.
void add_element(const dom_node& n, std::vector<field_value>& out) {
    if (!n.children.empty()) out.push_back(value_of(detail::text_of(n)));
    else if (n.has_text && !n.text.is_null()) out.push_back(value_of(n.text));
    else out.push_back(field_value{});
}

void add_attribute(const dom_node* n, std::string_view name, std::vector<field_value>& out) {
    if (n == nullptr) return;
    if (const value* v = n->attribute(name); v != nullptr) out.push_back(value_of(*v));
}

void descend(const dom_node& n, std::string_view name, std::vector<field_value>& out) {
    for (const dom_node& c : n.children) {
        if (iequals(c.name, name)) add_element(c, out);
        else descend(c, name, out);
    }
}

/// `<Data Name="X">` in EventData, another EventData element named X, or any
/// element named X under UserData. `Data` alone is every Data element.
void data_values(const dom_node& event, std::string_view name, std::vector<field_value>& out) {
    if (const dom_node* data = event.child("EventData"); data != nullptr) {
        const bool every = iequals(name, "Data");
        for (const dom_node& d : data->children) {
            if (d.name == "Data") {
                const value* n = d.attribute("Name");
                if (every || (n != nullptr && iequals(n->to_string(), name))) add_element(d, out);
            } else if (iequals(d.name, name)) {
                add_element(d, out);
            }
        }
    }
    if (const dom_node* user = event.child("UserData"); user != nullptr) descend(*user, name, out);
}

void system_values(const dom_node& event, sys_field f, std::vector<field_value>& out) {
    const dom_node* sys = event.child("System");
    if (sys == nullptr) return;
    const auto element = [&](const char* name) {
        if (const dom_node* c = sys->child(name); c != nullptr) add_element(*c, out);
    };
    switch (f) {
        case sys_field::event_id:     element("EventID"); break;
        case sys_field::version:      element("Version"); break;
        case sys_field::level:        element("Level"); break;
        case sys_field::task:         element("Task"); break;
        case sys_field::opcode:       element("Opcode"); break;
        case sys_field::keywords:     element("Keywords"); break;
        case sys_field::record_id:    element("EventRecordID"); break;
        case sys_field::channel:      element("Channel"); break;
        case sys_field::computer:     element("Computer"); break;
        case sys_field::time_created: add_attribute(sys->child("TimeCreated"), "SystemTime", out); break;
        case sys_field::process_id:   add_attribute(sys->child("Execution"), "ProcessID", out); break;
        case sys_field::thread_id:    add_attribute(sys->child("Execution"), "ThreadID", out); break;
        case sys_field::provider:
            add_attribute(sys->child("Provider"), "Name", out);
            add_attribute(sys->child("Provider"), "EventSourceName", out);
            break;
        case sys_field::provider_guid: add_attribute(sys->child("Provider"), "Guid", out); break;
        case sys_field::user_id:       add_attribute(sys->child("Security"), "UserID", out); break;
        case sys_field::activity_id:   add_attribute(sys->child("Correlation"), "ActivityID", out); break;
        case sys_field::related_activity_id:
            add_attribute(sys->child("Correlation"), "RelatedActivityID", out);
            break;
        case sys_field::qualifiers: add_attribute(sys->child("EventID"), "Qualifiers", out); break;
    }
}

void path_values(const dom_node& event, const std::vector<std::string>& path, std::vector<field_value>& out) {
    std::vector<const dom_node*> current{&event};
    for (const std::string& step : path) {
        if (step.front() == '@') {
            const std::string_view attribute = std::string_view(step).substr(1);
            for (const dom_node* n : current)
                for (const auto& [name, v] : n->attributes)
                    if (attribute == "*" || iequals(name, attribute)) out.push_back(value_of(v));
            return;
        }
        std::vector<const dom_node*> next;
        for (const dom_node* n : current)
            for (const dom_node& c : n->children)
                if (step == "*" || iequals(c.name, step)) next.push_back(&c);
        current = std::move(next);
    }
    for (const dom_node* n : current) add_element(*n, out);
}

void every_value(const dom_node& n, std::vector<field_value>& out) {
    for (const auto& [name, v] : n.attributes)
        if (!v.is_null()) out.push_back(value_of(v));
    if (n.has_text && !n.text.is_null()) out.push_back(value_of(n.text));
    for (const dom_node& c : n.children) every_value(c, out);
}

void collect(const field_ref& f, const dom_node& root, const filter_context& ctx, std::vector<field_value>& out) {
    if (f.kind == field_kind::message) {
        if (ctx.message)
            if (auto m = ctx.message(); m) out.push_back(value_of(std::move(*m)));
        return;
    }
    const dom_node* event = root.child("Event");
    if (event == nullptr) return;
    switch (f.kind) {
        case field_kind::system: system_values(*event, *f.sys, out); break;
        case field_kind::data:   data_values(*event, f.name, out); break;
        case field_kind::path:   path_values(*event, f.path, out); break;
        case field_kind::any:    every_value(*event, out); break;
        case field_kind::automatic:
            data_values(*event, f.name, out);
            if (out.empty() && f.sys) system_values(*event, *f.sys, out);
            break;
        case field_kind::message: break;
    }
}

// --------------------------------------------------------- comparisons

bool equal(const field_value& v, const literal& l) {
    if (!l.levels.empty())
        return v.num && std::any_of(l.levels.begin(), l.levels.end(), [&](std::uint64_t level) {
                   return detail::compare(*v.num, number::of(level)) == 0;
               });
    if (l.high) return v.num && detail::compare(*v.num, *l.num) >= 0 && detail::compare(*v.num, *l.high) <= 0;
    if (l.num && v.num) return detail::compare(*v.num, *l.num) == 0;
    if (l.time && v.time) return *v.time == *l.time;
    return iequals(v.text, l.text);
}

/// Order of a value against a literal: numbers, then times, then text. A
/// number or time against text that is neither does not order at all.
std::optional<int> order(const field_value& v, const literal& l) {
    if (l.num && v.num) return detail::compare(*v.num, *l.num);
    if (l.time && v.time) return *v.time < *l.time ? -1 : (*v.time > *l.time ? 1 : 0);
    if (l.num || l.time) return std::nullopt;
    return detail::icompare(v.text, l.text);
}

bool holds(const node& n, const field_value& v) {
    const literal& l = n.values.front();
    switch (n.operation) {
        case op::eq:
        case op::ne:           return equal(v, l);
        case op::eq_exact:     return v.text == l.text;
        case op::contains:
        case op::not_contains: return detail::icontains(v.text, l.text);
        case op::starts:       return detail::istarts(v.text, l.text);
        case op::ends:         return detail::iends(v.text, l.text);
        case op::regex:  // icase covers A-Z; accented letters are folded on both sides (see the parser)
            return detail::is_ascii(v.text) ? std::regex_search(v.text, *n.pattern)
                                            : std::regex_search(detail::fold(v.text, false), *n.pattern);
        case op::lt: { const auto o = order(v, l); return o && *o < 0; }
        case op::le: { const auto o = order(v, l); return o && *o <= 0; }
        case op::gt: { const auto o = order(v, l); return o && *o > 0; }
        case op::ge: { const auto o = order(v, l); return o && *o >= 0; }
        case op::in:
        case op::not_in:
            return std::any_of(n.values.begin(), n.values.end(), [&](const literal& x) { return equal(v, x); });
        case op::has_all:
        case op::has_any: {
            const auto mask = detail::as_unsigned(*l.num);
            const auto bits = v.num ? detail::as_unsigned(*v.num) : std::nullopt;
            if (!mask || !bits) return false;
            return n.operation == op::has_all ? (*bits & *mask) == *mask : (*bits & *mask) != 0;
        }
        case op::exists:
        case op::missing: return true;
    }
    return false;
}

bool test(const node& n, const dom_node& root, const filter_context& ctx) {
    std::vector<field_value> values;
    collect(n.field, root, ctx, values);
    const auto pred = [&](const field_value& v) { return holds(n, v); };
    switch (n.operation) {
        case op::exists:  return !values.empty();
        case op::missing: return values.empty();
        // The negative forms hold when no value matches -- a field the event
        // does not have included.
        case op::ne:
        case op::not_contains:
        case op::not_in:  return std::none_of(values.begin(), values.end(), pred);
        default:          return std::any_of(values.begin(), values.end(), pred);
    }
}

bool evaluate(const node& n, const dom_node& root, const filter_context& ctx) {
    switch (n.what) {
        case node::kind::all:
            return std::all_of(n.parts.begin(), n.parts.end(), [&](const auto& p) { return evaluate(*p, root, ctx); });
        case node::kind::any:
            return std::any_of(n.parts.begin(), n.parts.end(), [&](const auto& p) { return evaluate(*p, root, ctx); });
        case node::kind::negate: return !evaluate(*n.parts.front(), root, ctx);
        case node::kind::test:   return test(n, root, ctx);
    }
    return false;
}

// -------------------------------------------------------------- parsing

struct token {
    enum class kind { end, lparen, rparen, comma, op, word, string };
    kind what = kind::end;
    std::string text;
    std::size_t pos = 0;
};

bool word_char(char c) {
    switch (c) {
        case '(': case ')': case ',': case '\'': case '"': case '=': case '!': case '<': case '>':
        case '~': case '^': case '$': case '&': case '|':
            return false;
        default:
            return !std::isspace(static_cast<unsigned char>(c));
    }
}

std::vector<token> tokenize(std::string_view s) {
    static constexpr std::string_view kOps[] = {"==", "!=", "!~", "<=", ">=", "^=", "$=", "&&", "||",
                                                "=", "~", "<", ">", "!"};
    std::vector<token> out;
    std::size_t i = 0;
    while (i < s.size()) {
        const char c = s[i];
        if (std::isspace(static_cast<unsigned char>(c))) {
            ++i;
            continue;
        }
        const std::size_t start = i;
        if (c == '(' || c == ')' || c == ',') {
            out.push_back({c == '(' ? token::kind::lparen : c == ')' ? token::kind::rparen : token::kind::comma,
                           std::string(1, c), i});
            ++i;
            continue;
        }
        if (c == '\'' || c == '"') {
            // Quoted text: the quote doubled stands for itself, and nothing
            // else is special -- so Windows paths need no escaping.
            std::string text;
            ++i;
            for (;;) {
                if (i >= s.size()) throw query_error("unterminated quote at position " + std::to_string(start + 1), start);
                if (s[i] == c) {
                    if (i + 1 < s.size() && s[i + 1] == c) {
                        text += c;
                        i += 2;
                        continue;
                    }
                    ++i;
                    break;
                }
                text += s[i++];
            }
            out.push_back({token::kind::string, std::move(text), start});
            continue;
        }
        bool matched = false;
        for (const std::string_view o : kOps) {
            if (s.substr(i, o.size()) == o) {
                out.push_back({token::kind::op, std::string(o), i});
                i += o.size();
                matched = true;
                break;
            }
        }
        if (matched) continue;
        if (!word_char(c))
            throw query_error(std::string("unexpected '") + c + "' at position " + std::to_string(i + 1), i);
        while (i < s.size() && word_char(s[i])) ++i;
        out.push_back({token::kind::word, std::string(s.substr(start, i - start)), start});
    }
    out.push_back({token::kind::end, "", s.size()});
    return out;
}

/// "now", "now-24h", "now+2d": relative to when the filter was made.
std::optional<std::uint64_t> relative_time(std::string_view text, std::uint64_t now) {
    if (!detail::istarts(text, "now")) return std::nullopt;
    text.remove_prefix(3);
    if (text.empty()) return now;
    const bool back = text.front() == '-';
    if (!back && text.front() != '+') return std::nullopt;
    text.remove_prefix(1);
    if (text.size() < 2) return std::nullopt;
    const char unit = detail::lower(text.back());
    const auto amount = detail::parse_number(text.substr(0, text.size() - 1));
    const auto n = amount ? detail::as_unsigned(*amount) : std::nullopt;
    if (!n) return std::nullopt;
    std::uint64_t seconds = 0;
    switch (unit) {
        case 's': seconds = *n; break;
        case 'm': seconds = *n * 60; break;
        case 'h': seconds = *n * 3600; break;
        case 'd': seconds = *n * 86400; break;
        case 'w': seconds = *n * 604800; break;
        default: return std::nullopt;
    }
    const std::uint64_t delta = seconds * 10'000'000ULL;
    return back ? (delta > now ? 0 : now - delta) : now + delta;
}

literal make_literal(std::string text, bool level_field, std::uint64_t now) {
    literal l;
    l.text = std::move(text);
    if (const auto dots = l.text.find(".."); dots != std::string::npos) {
        const auto lo = detail::parse_number(std::string_view(l.text).substr(0, dots));
        const auto hi = detail::parse_number(std::string_view(l.text).substr(dots + 2));
        if (lo && hi) {
            l.num = lo;
            l.high = hi;
            return l;
        }
    }
    l.num = detail::parse_number(l.text);
    l.time = relative_time(l.text, now);
    if (!l.time && !l.num) l.time = parse_time(l.text);
    if (level_field && !l.num) {
        struct level_name {
            std::string_view name;
            std::uint64_t level;
        };
        static constexpr level_name kLevels[] = {
            {"critical", 1}, {"error", 2}, {"warning", 3}, {"information", 4}, {"info", 4}, {"verbose", 5}};
        for (const auto& [name, level] : kLevels)
            if (iequals(l.text, name)) {
                l.num = number::of(level);
                l.levels.push_back(level);
                if (level == 4) l.levels.push_back(0);  // Event Viewer shows LogAlways as information
            }
    }
    return l;
}

class parser {
public:
    parser(std::string_view text, std::uint64_t now) : tokens_(tokenize(text)), now_(now) {}

    std::shared_ptr<const node> parse() {
        auto n = or_expr();
        if (peek().what != token::kind::end) fail("unexpected '" + peek().text + "'");
        return n;
    }

    bool uses_message = false;

private:
    const token& peek() const { return tokens_[at_]; }
    const token& advance() { return tokens_[at_++]; }
    bool is_keyword(std::string_view k) const { return peek().what == token::kind::word && iequals(peek().text, k); }
    bool is_op(std::string_view o) const { return peek().what == token::kind::op && peek().text == o; }

    [[noreturn]] void fail(const std::string& what) const {
        throw query_error(what + " at position " + std::to_string(peek().pos + 1), peek().pos);
    }

    std::shared_ptr<const node> or_expr() {
        auto first = and_expr();
        if (!is_keyword("or") && !is_op("||")) return first;
        auto n = std::make_shared<node>();
        n->what = node::kind::any;
        n->parts.push_back(std::move(first));
        while (is_keyword("or") || is_op("||")) {
            advance();
            n->parts.push_back(and_expr());
        }
        return n;
    }

    std::shared_ptr<const node> and_expr() {
        auto first = factor();
        if (!is_keyword("and") && !is_op("&&")) return first;
        auto n = std::make_shared<node>();
        n->what = node::kind::all;
        n->parts.push_back(std::move(first));
        while (is_keyword("and") || is_op("&&")) {
            advance();
            n->parts.push_back(factor());
        }
        return n;
    }

    std::shared_ptr<const node> factor() {
        if (is_keyword("not") || is_op("!")) {
            advance();
            auto n = std::make_shared<node>();
            n->what = node::kind::negate;
            n->parts.push_back(factor());
            return n;
        }
        if (peek().what == token::kind::lparen) {
            advance();
            auto n = or_expr();
            if (peek().what != token::kind::rparen) fail("expected ')'");
            advance();
            return n;
        }
        return test();
    }

    field_ref field_of(const token& t) {
        field_ref f;
        if (t.what == token::kind::string) {  // a quoted name is a data field, spaces and all
            f.kind = field_kind::data;
            f.name = t.text;
            return f;
        }
        const std::string_view text = t.text;
        if (text == "*") {
            f.kind = field_kind::any;
        } else if (iequals(text, "Message")) {
            f.kind = field_kind::message;
            uses_message = true;
        } else if (detail::istarts(text, "System.")) {
            f.kind = field_kind::system;
            f.sys = system_field(text.substr(7));
            if (!f.sys) fail("no System field is called '" + std::string(text.substr(7)) + "'");
        } else if (detail::istarts(text, "Data.")) {
            f.kind = field_kind::data;
            f.name = std::string(text.substr(5));
            if (f.name.empty()) fail("expected a field name after 'Data.'");
        } else if (text.find('/') != std::string_view::npos) {
            f.kind = field_kind::path;
            std::string_view rest = text;
            while (!rest.empty()) {
                const auto slash = rest.find('/');
                const std::string_view step = rest.substr(0, slash);
                rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash + 1);
                if (step.empty()) {
                    if (f.path.empty()) continue;  // a leading '/'
                    fail("empty step in the path '" + t.text + "'");
                }
                if (!f.path.empty() && f.path.back().front() == '@') fail("an attribute ends a path: '" + t.text + "'");
                f.path.emplace_back(step);
            }
            if (!f.path.empty() && iequals(f.path.front(), "Event")) f.path.erase(f.path.begin());
            if (f.path.empty()) fail("'" + t.text + "' names no field");
        } else {
            f.kind = field_kind::automatic;
            f.name = t.text;
            f.sys = system_field(text);
        }
        return f;
    }

    literal value_literal(bool level_field) {
        const token& t = peek();
        if (t.what != token::kind::word && t.what != token::kind::string) fail("expected a value");
        advance();
        return make_literal(t.text, level_field, now_);
    }

    std::shared_ptr<const node> test() {
        const token& name = peek();
        if (name.what != token::kind::word && name.what != token::kind::string) fail("expected a field name");
        advance();
        auto n = std::make_shared<node>();
        n->what = node::kind::test;
        n->field = field_of(name);
        const bool level_field = n->field.sys == sys_field::level &&
                                 (n->field.kind == field_kind::system || n->field.kind == field_kind::automatic);

        if (is_keyword("exists")) {
            advance();
            n->operation = op::exists;
            return n;
        }
        if (is_keyword("missing")) {
            advance();
            n->operation = op::missing;
            return n;
        }
        bool negated = false;
        if (is_keyword("not")) {
            advance();
            if (!is_keyword("in")) fail("expected 'in' after 'not'");
            negated = true;
        }
        if (is_keyword("in")) {
            advance();
            n->operation = negated ? op::not_in : op::in;
            if (peek().what != token::kind::lparen) fail("expected '(' after 'in'");
            advance();
            for (;;) {
                n->values.push_back(value_literal(level_field));
                if (peek().what == token::kind::comma) {
                    advance();
                    continue;
                }
                if (peek().what == token::kind::rparen) {
                    advance();
                    break;
                }
                fail("expected ',' or ')' in the list");
            }
            return n;
        }

        static constexpr std::pair<std::string_view, op> kSymbols[] = {
            {"=", op::eq},     {"==", op::eq_exact}, {"!=", op::ne}, {"~", op::contains}, {"!~", op::not_contains},
            {"^=", op::starts}, {"$=", op::ends},     {"<", op::lt},  {"<=", op::le},       {">", op::gt},
            {">=", op::ge}};
        static constexpr std::pair<std::string_view, op> kWords[] = {
            {"contains", op::contains}, {"startswith", op::starts}, {"endswith", op::ends},
            {"matches", op::regex},     {"has", op::has_all},       {"hasany", op::has_any}};
        bool found = false;
        if (peek().what == token::kind::op)
            for (const auto& [symbol, o] : kSymbols)
                if (peek().text == symbol) {
                    n->operation = o;
                    found = true;
                }
        if (peek().what == token::kind::word)
            for (const auto& [word, o] : kWords)
                if (iequals(peek().text, word)) {
                    n->operation = o;
                    found = true;
                }
        if (!found) fail("expected an operator after '" + name.text + "'");
        advance();
        n->values.push_back(value_literal(level_field));

        if (n->operation == op::regex) {
            try {
                n->pattern.emplace(detail::fold(n->values.front().text, false),
                                   std::regex::ECMAScript | std::regex::icase);
            } catch (const std::regex_error& e) {
                throw query_error("bad regular expression '" + n->values.front().text + "': " + e.what(), name.pos);
            }
        }
        if ((n->operation == op::has_all || n->operation == op::has_any) &&
            !(n->values.front().num && detail::as_unsigned(*n->values.front().num)))
            throw query_error("'has' and 'hasany' take a number, such as 0x8020000000000000", name.pos);
        return n;
    }

    std::vector<token> tokens_;
    std::size_t at_ = 0;
    std::uint64_t now_;
};

} // namespace

filter_expression::filter_expression(std::string_view text) : text_(text) {
    parser p(text, detail::now_filetime());
    root_ = p.parse();
    uses_message_ = p.uses_message;
}

bool filter_expression::matches(const dom_node& root, const filter_context& ctx) const {
    return evaluate(*root_, root, ctx);
}

} // namespace evtx
