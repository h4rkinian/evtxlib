// SPDX-License-Identifier: MIT
// The XPath subset Windows' event log understands, with the rules measured
// against Windows itself (tests/validate_queries.py), and Event Viewer's
// query XML.
#include "evtx/query.hpp"
#include "evtx/unicode.hpp"
#include "evtx/value.hpp"
#include "query_common.hpp"

#include <algorithm>
#include <cctype>
#include <span>
#include <utility>

namespace evtx {

struct xpath_query::node {
    enum class kind { either, both, compare, path, text, number, band, timediff };
    kind what = kind::path;
    std::vector<std::shared_ptr<const node>> parts;  // either/both: operands; compare: left, right; functions: arguments
    std::string op;                                  // compare
    std::string text;                                // text literal
    detail::number num;                              // number literal

    struct step {
        bool attribute = false;
        std::string name;  // "*": any
        std::vector<std::shared_ptr<const node>> predicates;
    };
    bool absolute = false;
    std::vector<step> steps;
};

namespace {

using xnode = xpath_query::node;
using detail::iequals;

// ------------------------------------------------------------ tokens

struct xtoken {
    enum class kind { end, lparen, rparen, lbracket, rbracket, comma, at, slash, star, op, name, text, number };
    kind what = kind::end;
    std::string text;
    std::size_t pos = 0;
};

[[noreturn]] void refuse(const std::string& what, std::size_t pos) {
    throw query_error(what + " at position " + std::to_string(pos + 1), pos);
}

bool name_start(char c) { return std::isalpha(static_cast<unsigned char>(c)) || c == '_'; }
bool name_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.' || c == ':';
}

std::vector<xtoken> tokenize(std::string_view s) {
    std::vector<xtoken> out;
    std::size_t i = 0;
    while (i < s.size()) {
        const char c = s[i];
        if (std::isspace(static_cast<unsigned char>(c))) {
            ++i;
            continue;
        }
        const std::size_t start = i;
        switch (c) {
            case '(': out.push_back({xtoken::kind::lparen, "(", i++}); continue;
            case ')': out.push_back({xtoken::kind::rparen, ")", i++}); continue;
            case '[': out.push_back({xtoken::kind::lbracket, "[", i++}); continue;
            case ']': out.push_back({xtoken::kind::rbracket, "]", i++}); continue;
            case ',': out.push_back({xtoken::kind::comma, ",", i++}); continue;
            case '@': out.push_back({xtoken::kind::at, "@", i++}); continue;
            case '*': out.push_back({xtoken::kind::star, "*", i++}); continue;
            case '/':
                if (i + 1 < s.size() && s[i + 1] == '/')
                    refuse("'//' is not supported by Windows' event log; name each step", i);
                out.push_back({xtoken::kind::slash, "/", i++});
                continue;
            default: break;
        }
        if (c == '!' || c == '<' || c == '>' || c == '=') {
            const bool two = i + 1 < s.size() && s[i + 1] == '=' && c != '=';
            if (c == '!' && !two) refuse("expected '!='", i);
            out.push_back({xtoken::kind::op, std::string(s.substr(i, two ? 2 : 1)), i});
            i += two ? 2 : 1;
            continue;
        }
        if (c == '\'' || c == '"') {
            const auto close = s.find(c, i + 1);
            if (close == std::string_view::npos) refuse("unterminated quote", i);
            out.push_back({xtoken::kind::text, std::string(s.substr(i + 1, close - i - 1)), start});
            i = close + 1;
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c)) ||
            (c == '.' && i + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[i + 1])))) {
            while (i < s.size() && (std::isdigit(static_cast<unsigned char>(s[i])) || s[i] == '.')) ++i;
            out.push_back({xtoken::kind::number, std::string(s.substr(start, i - start)), start});
            continue;
        }
        if (name_start(c)) {
            while (i < s.size() && name_char(s[i])) ++i;
            out.push_back({xtoken::kind::name, std::string(s.substr(start, i - start)), start});
            continue;
        }
        refuse(std::string("unexpected '") + c + "'", i);
    }
    out.push_back({xtoken::kind::end, "", s.size()});
    return out;
}

// ------------------------------------------------------------ parsing

class xparser {
public:
    explicit xparser(std::string_view text) : tokens_(tokenize(text)) {}

    std::shared_ptr<const xnode> parse() {
        if (peek().what == xtoken::kind::end) refuse("empty query", 0);
        auto n = either();
        if (peek().what != xtoken::kind::end) refuse("unexpected '" + peek().text + "'", peek().pos);
        return n;
    }

private:
    const xtoken& peek(std::size_t ahead = 0) const { return tokens_[std::min(at_ + ahead, tokens_.size() - 1)]; }
    const xtoken& advance() { return tokens_[at_++]; }
    bool is_name(std::string_view n) const { return peek().what == xtoken::kind::name && peek().text == n; }
    void expect(xtoken::kind k, const char* what) {
        if (peek().what != k) refuse(std::string("expected ") + what, peek().pos);
        advance();
    }

    std::shared_ptr<const xnode> either() {
        auto first = both();
        if (!is_name("or")) return first;
        auto n = std::make_shared<xnode>();
        n->what = xnode::kind::either;
        n->parts.push_back(std::move(first));
        while (is_name("or")) {
            advance();
            n->parts.push_back(both());
        }
        return n;
    }

    std::shared_ptr<const xnode> both() {
        auto first = comparison();
        if (!is_name("and")) return first;
        auto n = std::make_shared<xnode>();
        n->what = xnode::kind::both;
        n->parts.push_back(std::move(first));
        while (is_name("and")) {
            advance();
            n->parts.push_back(comparison());
        }
        return n;
    }

    std::shared_ptr<const xnode> comparison() {
        auto left = operand();
        if (peek().what != xtoken::kind::op) return left;
        const xtoken op = advance();
        auto right = operand();
        // Windows takes band() only as a test of its own.
        if (left->what == xnode::kind::band || right->what == xnode::kind::band)
            refuse("band() cannot be compared in Windows' event log; use it on its own, as a test", op.pos);
        auto n = std::make_shared<xnode>();
        n->what = xnode::kind::compare;
        n->op = op.text;
        n->parts = {std::move(left), std::move(right)};
        if (peek().what == xtoken::kind::op) refuse("one comparison at a time", peek().pos);
        return n;
    }

    std::shared_ptr<const xnode> operand() {
        const xtoken& t = peek();
        if (t.what == xtoken::kind::lparen) {
            advance();
            auto n = either();
            expect(xtoken::kind::rparen, "')'");
            return n;
        }
        if (t.what == xtoken::kind::text) {
            auto n = std::make_shared<xnode>();
            n->what = xnode::kind::text;
            n->text = advance().text;
            return n;
        }
        if (t.what == xtoken::kind::number) {
            auto n = std::make_shared<xnode>();
            n->what = xnode::kind::number;
            const auto num = detail::parse_number(t.text);
            if (!num) refuse("bad number '" + t.text + "'", t.pos);
            n->num = *num;
            advance();
            return n;
        }
        if (t.what == xtoken::kind::name && peek(1).what == xtoken::kind::lparen) return function();
        return path();
    }

    std::shared_ptr<const xnode> function() {
        const xtoken name = advance();
        advance();  // '('
        auto n = std::make_shared<xnode>();
        std::size_t arity = 0;
        if (name.text == "band") {
            n->what = xnode::kind::band;
            arity = 2;
        } else if (name.text == "timediff") {
            n->what = xnode::kind::timediff;
            arity = 1;
        } else {
            refuse(name.text + "() is not supported by Windows' event log (it has band() and timediff()); "
                               "evtxlib's --where language has contains, startswith, not and more",
                   name.pos);
        }
        if (peek().what != xtoken::kind::rparen) {
            n->parts.push_back(either());
            while (peek().what == xtoken::kind::comma) {
                advance();
                n->parts.push_back(either());
            }
        }
        expect(xtoken::kind::rparen, "')'");
        if (n->parts.size() != arity)
            refuse(name.text + "() takes " + std::to_string(arity) + " argument(s)", name.pos);
        return n;
    }

    std::shared_ptr<const xnode> path() {
        auto n = std::make_shared<xnode>();
        n->what = xnode::kind::path;
        if (peek().what == xtoken::kind::slash) {
            n->absolute = true;
            advance();
        }
        for (;;) {
            xnode::step step;
            if (peek().what == xtoken::kind::at) {
                advance();
                step.attribute = true;
            }
            if (peek().what == xtoken::kind::star) {
                step.name = "*";
                advance();
            } else if (peek().what == xtoken::kind::name) {
                step.name = advance().text;
            } else {
                refuse("expected a name", peek().pos);
            }
            while (peek().what == xtoken::kind::lbracket) {
                if (step.attribute) refuse("an attribute takes no predicate", peek().pos);
                const std::size_t pos = advance().pos;
                auto predicate = either();
                if (predicate->what == xnode::kind::number)
                    refuse("positional predicates are not supported; Windows' event log matches on content", pos);
                step.predicates.push_back(std::move(predicate));
                expect(xtoken::kind::rbracket, "']'");
            }
            const bool attribute = step.attribute;
            n->steps.push_back(std::move(step));
            if (peek().what != xtoken::kind::slash) break;
            if (attribute) refuse("an attribute ends a path", peek().pos);
            advance();
        }
        return n;
    }

    std::vector<xtoken> tokens_;
    std::size_t at_ = 0;
};

// --------------------------------------------------------- evaluation

/// A node of the event: an element, or one of its attributes.
struct item {
    const dom_node* element = nullptr;
    const value* attribute = nullptr;
};

struct result {
    enum class kind { nodes, text, number, truth };
    kind what = kind::truth;
    std::vector<item> nodes;
    std::string text;
    std::optional<detail::number> num;  // empty: not a number
    bool truth = false;
};

std::string text_of(const item& i) {
    return i.attribute != nullptr ? i.attribute->to_string() : detail::text_of(*i.element);
}

bool truth_of(const result& r) {
    switch (r.what) {
        case result::kind::nodes:  return !r.nodes.empty();
        case result::kind::text:   return !r.text.empty();
        case result::kind::number: return r.num && !(r.num->exact ? r.num->magnitude == 0 : r.num->approx == 0);
        case result::kind::truth:  return r.truth;
    }
    return false;
}

/// One side of a comparison, made comparable.
struct operand_value {
    std::string text;
    std::optional<detail::number> num;
    bool is_number = false;  // a number in its own right: a literal or a function result
};

std::vector<operand_value> operands(const result& r) {
    std::vector<operand_value> out;
    switch (r.what) {
        case result::kind::nodes:
            for (const item& i : r.nodes) out.push_back({text_of(i), std::nullopt, false});
            break;
        case result::kind::text:   out.push_back({r.text, std::nullopt, false}); break;
        case result::kind::number: out.push_back({std::string{}, r.num, true}); break;
        case result::kind::truth:  out.push_back({std::string{}, detail::number::of(r.truth ? 1 : 0), true}); break;
    }
    return out;
}

int sign_of(int c) { return c < 0 ? -1 : (c > 0 ? 1 : 0); }

bool satisfies(std::string_view op, int c) {
    if (op == "=") return c == 0;
    if (op == "!=") return c != 0;
    if (op == "<") return c < 0;
    if (op == "<=") return c <= 0;
    if (op == ">") return c > 0;
    return c >= 0;  // ">="
}

/// Windows' rules, as measured: a number on either side makes it a numeric
/// comparison (hex text counts: Keywords='0x80000000000000' and
/// Keywords=36028797018963968 select the same events); two full timestamps
/// compare as times; otherwise `=` and `!=` compare text without regard to
/// case, and `<` and the like are false.
bool compare_pair(std::string_view op, const operand_value& a, const operand_value& b) {
    const bool equality = op == "=" || op == "!=";
    if (a.is_number || b.is_number) {
        const auto x = a.is_number ? a.num : detail::parse_number(a.text);
        const auto y = b.is_number ? b.num : detail::parse_number(b.text);
        if (!x || !y) return false;
        return satisfies(op, detail::compare(*x, *y));
    }
    if (const auto ta = detail::parse_strict_time(a.text); ta)
        if (const auto tb = detail::parse_strict_time(b.text); tb) {
            // Windows compares times to the millisecond, cutting off the rest:
            // to it, an event at .9935188 is at .993, as is .9935189.
            const std::uint64_t ma = *ta / 10'000, mb = *tb / 10'000;
            return satisfies(op, ma < mb ? -1 : (ma > mb ? 1 : 0));
        }
    if (equality) {
        if (const auto x = detail::parse_number(a.text); x)
            if (const auto y = detail::parse_number(b.text); y) return satisfies(op, detail::compare(*x, *y));
        // Windows ignores the case of A-Z only: 'josé' matches 'José', but
        // 'JOSÉ' does not.
        return satisfies(op, detail::ascii_iequals(a.text, b.text) ? 0 : 1);
    }
    return false;
}

struct evaluator {
    std::uint64_t now = 0;
    const dom_node* document = nullptr;  // where an absolute path starts, wherever it is written

    result eval(const xnode& n, const item& context) const {
        result r;
        switch (n.what) {
            case xnode::kind::either:
                r.truth = std::any_of(n.parts.begin(), n.parts.end(),
                                      [&](const auto& p) { return truth_of(eval(*p, context)); });
                return r;
            case xnode::kind::both:
                r.truth = std::all_of(n.parts.begin(), n.parts.end(),
                                      [&](const auto& p) { return truth_of(eval(*p, context)); });
                return r;
            case xnode::kind::compare: {
                const auto left = operands(eval(*n.parts[0], context));
                const auto right = operands(eval(*n.parts[1], context));
                for (const auto& a : left)
                    for (const auto& b : right)
                        if (compare_pair(n.op, a, b)) {
                            r.truth = true;
                            return r;
                        }
                return r;
            }
            case xnode::kind::text:
                r.what = result::kind::text;
                r.text = n.text;
                return r;
            case xnode::kind::number:
                r.what = result::kind::number;
                r.num = n.num;
                return r;
            case xnode::kind::band: {
                r.what = result::kind::number;
                const auto a = unsigned_of(eval(*n.parts[0], context));
                const auto b = unsigned_of(eval(*n.parts[1], context));
                if (a && b) r.num = detail::number::of(*a & *b);
                return r;
            }
            case xnode::kind::timediff: {
                r.what = result::kind::number;
                const auto arg = eval(*n.parts[0], context);
                const auto values = operands(arg);
                if (values.empty()) return r;
                const auto t = detail::parse_strict_time(values.front().text);
                if (!t) return r;
                // Milliseconds from then to the moment the query was made.
                const auto delta = static_cast<std::int64_t>(now) - static_cast<std::int64_t>(*t);
                r.num = detail::number::of_signed(delta / 10'000);
                return r;
            }
            case xnode::kind::path:
                r.what = result::kind::nodes;
                r.nodes = walk(n, context);
                return r;
        }
        return r;
    }

    std::optional<std::uint64_t> unsigned_of(const result& r) const {
        const auto values = operands(r);
        if (values.empty()) return std::nullopt;
        const auto num = values.front().is_number ? values.front().num : detail::parse_number(values.front().text);
        return num ? detail::as_unsigned(*num) : std::nullopt;
    }

    std::vector<item> walk(const xnode& path, const item& context) const {
        std::vector<item> current;
        current.push_back(path.absolute ? item{document, nullptr} : context);
        for (const xnode::step& step : path.steps) {
            std::vector<item> next;
            for (const item& at : current) {
                if (at.attribute != nullptr) continue;
                if (step.attribute) {
                    for (const auto& [name, v] : at.element->attributes)
                        if (step.name == "*" || name == step.name) next.push_back({at.element, &v});
                    continue;
                }
                for (const dom_node& child : at.element->children) {
                    if (step.name != "*" && child.name != step.name) continue;
                    const item candidate{&child, nullptr};
                    const bool keep = std::all_of(step.predicates.begin(), step.predicates.end(),
                                                  [&](const auto& p) { return truth_of(eval(*p, candidate)); });
                    if (keep) next.push_back(candidate);
                }
            }
            current = std::move(next);
        }
        return current;
    }
};

// ------------------------------------------------------------ query XML

struct xml_element {
    std::string name;
    std::vector<std::pair<std::string, std::string>> attributes;
    std::vector<xml_element> children;
    std::string text;

    const std::string* attribute(std::string_view n) const {
        for (const auto& [k, v] : attributes)
            if (k == n) return &v;
        return nullptr;
    }
};

/// Just enough XML for Event Viewer's query files: elements, attributes,
/// text, the five entities and character references, comments, CDATA.
class xml_reader {
public:
    explicit xml_reader(std::string_view s) : s_(s) {}

    xml_element document() {
        skip_misc();
        if (!at("<")) fail("expected an element");
        xml_element root = element();
        skip_misc();
        if (i_ != s_.size()) fail("unexpected text after the document");
        return root;
    }

private:
    [[noreturn]] void fail(const std::string& what) const {
        throw query_error("query XML: " + what + " at position " + std::to_string(i_ + 1), i_);
    }
    bool at(std::string_view t) const { return s_.substr(i_, t.size()) == t; }
    void skip_space() {
        while (i_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[i_]))) ++i_;
    }
    void skip_past(std::string_view end) {
        const auto p = s_.find(end, i_);
        if (p == std::string_view::npos) fail("unterminated markup");
        i_ = p + end.size();
    }
    void skip_misc() {
        for (;;) {
            skip_space();
            if (at("\xEF\xBB\xBF")) i_ += 3;  // byte order mark
            else if (at("<?")) skip_past("?>");
            else if (at("<!--")) skip_past("-->");
            else if (at("<!DOCTYPE")) skip_past(">");
            else return;
        }
    }
    std::string name() {
        const std::size_t start = i_;
        while (i_ < s_.size() && (name_char(s_[i_]) || s_[i_] == ':')) ++i_;
        if (i_ == start) fail("expected a name");
        return std::string(s_.substr(start, i_ - start));
    }
    void decode(std::string_view raw, std::string& out) const {
        for (std::size_t k = 0; k < raw.size(); ++k) {
            if (raw[k] != '&') {
                out += raw[k];
                continue;
            }
            const auto semi = raw.find(';', k);
            if (semi == std::string_view::npos) {
                out += raw[k];
                continue;
            }
            const std::string_view entity = raw.substr(k + 1, semi - k - 1);
            if (entity == "lt") out += '<';
            else if (entity == "gt") out += '>';
            else if (entity == "amp") out += '&';
            else if (entity == "quot") out += '"';
            else if (entity == "apos") out += '\'';
            else if (!entity.empty() && entity[0] == '#') {
                const bool hex = entity.size() > 1 && (entity[1] == 'x' || entity[1] == 'X');
                const auto n = detail::parse_number(hex ? "0" + std::string(entity.substr(1)) : std::string(entity.substr(1)));
                const auto cp = n ? detail::as_unsigned(*n) : std::nullopt;
                if (!cp || *cp > 0x10FFFF) {
                    out += raw.substr(k, semi - k + 1);
                } else if (*cp < 0x80) {
                    out += static_cast<char>(*cp);
                } else if (*cp < 0x800) {
                    out += static_cast<char>(0xC0 | (*cp >> 6));
                    out += static_cast<char>(0x80 | (*cp & 0x3F));
                } else if (*cp < 0x10000) {
                    out += static_cast<char>(0xE0 | (*cp >> 12));
                    out += static_cast<char>(0x80 | ((*cp >> 6) & 0x3F));
                    out += static_cast<char>(0x80 | (*cp & 0x3F));
                } else {
                    out += static_cast<char>(0xF0 | (*cp >> 18));
                    out += static_cast<char>(0x80 | ((*cp >> 12) & 0x3F));
                    out += static_cast<char>(0x80 | ((*cp >> 6) & 0x3F));
                    out += static_cast<char>(0x80 | (*cp & 0x3F));
                }
            } else {
                out += raw.substr(k, semi - k + 1);
            }
            k = semi;
        }
    }
    xml_element element() {
        ++i_;  // '<'
        xml_element e;
        e.name = name();
        for (;;) {
            skip_space();
            if (at("/>")) {
                i_ += 2;
                return e;
            }
            if (at(">")) {
                ++i_;
                break;
            }
            std::string key = name();
            skip_space();
            if (!at("=")) fail("expected '=' after an attribute name");
            ++i_;
            skip_space();
            if (i_ >= s_.size() || (s_[i_] != '"' && s_[i_] != '\'')) fail("expected a quoted attribute value");
            const char quote = s_[i_++];
            const auto close = s_.find(quote, i_);
            if (close == std::string_view::npos) fail("unterminated attribute value");
            std::string v;
            decode(s_.substr(i_, close - i_), v);
            i_ = close + 1;
            e.attributes.emplace_back(std::move(key), std::move(v));
        }
        for (;;) {
            if (i_ >= s_.size()) fail("unclosed <" + e.name + ">");
            if (at("</")) {
                i_ += 2;
                if (name() != e.name) fail("mismatched closing tag for <" + e.name + ">");
                skip_space();
                if (!at(">")) fail("expected '>'");
                ++i_;
                return e;
            }
            if (at("<!--")) {
                skip_past("-->");
            } else if (at("<![CDATA[")) {
                i_ += 9;
                const auto end = s_.find("]]>", i_);
                if (end == std::string_view::npos) fail("unterminated CDATA");
                e.text.append(s_.substr(i_, end - i_));
                i_ = end + 3;
            } else if (at("<")) {
                e.children.push_back(element());
            } else {
                const auto next = s_.find('<', i_);
                const std::size_t end = next == std::string_view::npos ? s_.size() : next;
                decode(s_.substr(i_, end - i_), e.text);
                i_ = end;
            }
        }
    }

    std::string_view s_;
    std::size_t i_ = 0;
};

std::string trimmed(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return std::string(s);
}

/// Query text as UTF-8. A file saved as UTF-16 -- which is what `>` and
/// Out-File write in Windows PowerShell 5.1 -- starts with a byte order mark,
/// and so may one in UTF-8.
std::string as_utf8(std::string_view s) {
    const auto bytes = [](std::string_view t) {
        return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(t.data()), t.size());
    };
    if (s.starts_with("\xFF\xFE")) return utf16le_to_utf8(bytes(s.substr(2)));
    if (s.starts_with("\xFE\xFF")) {
        std::string swapped(s.substr(2));
        for (std::size_t i = 0; i + 1 < swapped.size(); i += 2) std::swap(swapped[i], swapped[i + 1]);
        return utf16le_to_utf8(bytes(swapped));
    }
    if (s.starts_with("\xEF\xBB\xBF")) s.remove_prefix(3);
    return std::string(s);
}

/// The <QueryList> element: the document itself, or the first one inside it,
/// as in a custom view exported from Event Viewer, where it sits in
/// <ViewerConfig><QueryConfig><QueryNode>.
const xml_element* find_query_list(const xml_element& e) {
    if (e.name == "QueryList") return &e;
    for (const xml_element& c : e.children)
        if (const xml_element* found = find_query_list(c)) return found;
    return nullptr;
}

std::string channel_of(const dom_node& root) {
    const dom_node* event = root.child("Event");
    const dom_node* system = event != nullptr ? event->child("System") : nullptr;
    const dom_node* channel = system != nullptr ? system->child("Channel") : nullptr;
    return channel != nullptr ? detail::text_of(*channel) : std::string{};
}

} // namespace

xpath_query::xpath_query(std::string_view text) : text_(text) {
    xparser p(text);
    root_ = p.parse();
    now_ = detail::now_filetime();
}

bool xpath_query::matches(const dom_node& root) const {
    evaluator e;
    e.now = now_;
    e.document = &root;
    return truth_of(e.eval(*root_, item{&root, nullptr}));
}

query_list::query_list(std::string_view xml) {
    const std::string text = as_utf8(xml);
    xml_reader reader(text);
    const xml_element document = reader.document();
    const xml_element* top = find_query_list(document);
    if (top == nullptr) throw query_error("query XML: no <QueryList> in <" + document.name + ">", 0);
    for (const xml_element& query : top->children) {
        if (query.name != "Query") continue;
        const std::string* query_path = query.attribute("Path");
        for (const xml_element& part : query.children) {
            const bool suppress = part.name == "Suppress";
            if (!suppress && part.name != "Select") continue;
            const std::string* own = part.attribute("Path");
            const std::string* path = own != nullptr ? own : query_path;
            try {
                entries_.push_back({path != nullptr ? *path : std::string{}, suppress, xpath_query(trimmed(part.text))});
            } catch (const query_error& e) {
                throw query_error(std::string("query XML, <") + part.name + ">: " + e.what(), e.position());
            }
        }
    }
    if (std::none_of(entries_.begin(), entries_.end(), [](const entry& e) { return !e.suppress; }))
        throw query_error("query XML: no <Select>", 0);
}

bool query_list::matches(const dom_node& root) const {
    const std::string channel = channel_of(root);
    // A file -- "file://...", or a plain path, which Windows takes as well --
    // means the events being filtered, all of them. A channel name means that
    // channel's events. (Windows itself would read the live channel instead.)
    const auto names_a_file = [](std::string_view p) {
        return detail::istarts(p, "file://") || p.find('\\') != std::string_view::npos ||
               (p.size() > 1 && p[1] == ':') || detail::iends(p, ".evtx") || detail::iends(p, ".evt");
    };
    const auto applies = [&](const entry& e) {
        return e.path.empty() || names_a_file(e.path) || iequals(e.path, channel);
    };
    bool selected = false;
    for (const entry& e : entries_)
        if (!e.suppress && applies(e) && e.query.matches(root)) {
            selected = true;
            break;
        }
    if (!selected) return false;
    for (const entry& e : entries_)
        if (e.suppress && applies(e) && e.query.matches(root)) return false;
    return true;
}

std::function<bool(const dom_node&)> parse_windows_query(std::string_view text) {
    const std::string t = trimmed(as_utf8(text));
    if (!t.empty() && t.front() == '<') {
        auto list = std::make_shared<query_list>(t);
        return [list](const dom_node& root) { return list->matches(root); };
    }
    auto query = std::make_shared<xpath_query>(t);
    return [query](const dom_node& root) { return query->matches(root); };
}

} // namespace evtx
