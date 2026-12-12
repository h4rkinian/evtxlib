// SPDX-License-Identifier: MIT
#include "evtx/pe.hpp"
#include "evtx/error.hpp"
#include "evtx/unicode.hpp"

#include <algorithm>
#include <map>
#include <cstring>
#include <cwchar>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace evtx {
namespace {

template <class T>
T load(std::span<const std::uint8_t> d, std::size_t off) {
    T v{};
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

bool keys_equal(const resource_key& a, const resource_key& b) {
    if (a.is_named() != b.is_named()) return false;
    if (!a.is_named()) return a.id == b.id;
    if (a.name.size() != b.name.size()) return false;
    // Resource names are compared without regard to ASCII case, as the loader does.
    for (std::size_t i = 0; i < a.name.size(); ++i) {
        auto x = a.name[i], y = b.name[i];
        if (x >= u'a' && x <= u'z') x = static_cast<char16_t>(x - 32);
        if (y >= u'a' && y <= u'z') y = static_cast<char16_t>(y - 32);
        if (x != y) return false;
    }
    return true;
}

/// Same trimming as message_catalog applies to FormatMessage output.
std::string trim(std::string_view s) {
    std::size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return std::string(s.substr(b, e - b));
}

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

/// Windows-1252 bytes 0x80-0x9F; the rest of the code page is Latin-1.
constexpr std::uint16_t kCp1252High[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
    0x2039, 0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
    0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178};

/// Text of one message entry: Unicode (flags bit 0), UTF-8 (flags 2), or
/// ANSI, each up to its NUL.
std::string entry_text(std::uint16_t flags, std::span<const std::uint8_t> bytes) {
    if ((flags & 0x1) != 0) {
        std::size_t n = 0;
        while (n + 1 < bytes.size() && (bytes[n] != 0 || bytes[n + 1] != 0)) n += 2;
        return utf16le_to_utf8(bytes.first(n));
    }
    std::size_t n = 0;
    while (n < bytes.size() && bytes[n] != 0) ++n;
    if ((flags & 0x2) != 0) return std::string(reinterpret_cast<const char*>(bytes.data()), n);
    std::string out;
    out.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        const std::uint8_t c = bytes[i];
        append_utf8(out, c >= 0x80 && c < 0xA0 ? kCp1252High[c - 0x80] : c);
    }
    return out;
}

/// Walk a message table: visit(id, flags, bytes) for every entry; stops when
/// visit returns false.
template <class Fn>
void walk_messages(std::span<const std::uint8_t> r, Fn&& visit) {
    if (r.size() < 4) return;
    const auto blocks = load<std::uint32_t>(r, 0);
    if (blocks > (r.size() - 4) / 12) return;
    for (std::uint32_t b = 0; b < blocks; ++b) {
        const auto low  = load<std::uint32_t>(r, 4 + 12 * std::size_t{b});
        const auto high = load<std::uint32_t>(r, 8 + 12 * std::size_t{b});
        std::size_t pos = load<std::uint32_t>(r, 12 + 12 * std::size_t{b});
        if (high < low || high - low > 0x100000) continue;
        for (std::uint64_t id = low; id <= high; ++id) {
            if (pos > r.size() || r.size() - pos < 4) break;
            const auto length = load<std::uint16_t>(r, pos);
            const auto flags  = load<std::uint16_t>(r, pos + 2);
            if (length < 4 || length > r.size() - pos) break;
            if (!visit(static_cast<std::uint32_t>(id), flags, r.subspan(pos + 4, length - 4u))) return;
            pos += length;
        }
    }
}

struct locale_entry {
    const char* name;
    std::uint16_t id;
};

/// Windows display languages, for picking among the language variants of one
/// resource where the OS cannot be asked.
constexpr locale_entry kLocales[] = {
    {"ar-SA", 0x0401}, {"bg-BG", 0x0402}, {"ca-ES", 0x0403}, {"zh-TW", 0x0404}, {"cs-CZ", 0x0405},
    {"da-DK", 0x0406}, {"de-DE", 0x0407}, {"el-GR", 0x0408}, {"en-US", 0x0409}, {"fi-FI", 0x040b},
    {"fr-FR", 0x040c}, {"he-IL", 0x040d}, {"hu-HU", 0x040e}, {"it-IT", 0x0410}, {"ja-JP", 0x0411},
    {"ko-KR", 0x0412}, {"nl-NL", 0x0413}, {"nb-NO", 0x0414}, {"pl-PL", 0x0415}, {"pt-BR", 0x0416},
    {"ro-RO", 0x0418}, {"ru-RU", 0x0419}, {"hr-HR", 0x041a}, {"sk-SK", 0x041b}, {"sv-SE", 0x041d},
    {"th-TH", 0x041e}, {"tr-TR", 0x041f}, {"uk-UA", 0x0422}, {"sl-SI", 0x0424}, {"et-EE", 0x0425},
    {"lv-LV", 0x0426}, {"lt-LT", 0x0427}, {"vi-VN", 0x042a}, {"eu-ES", 0x042d}, {"hi-IN", 0x0439},
    {"zh-CN", 0x0804}, {"en-GB", 0x0809}, {"es-MX", 0x080a}, {"pt-PT", 0x0816}, {"sr-Latn-RS", 0x241a},
    {"zh-HK", 0x0c04}, {"es-ES", 0x0c0a}, {"fr-CA", 0x0c0c}, {"gl-ES", 0x0456}, {"id-ID", 0x0421},
};

/// What FormatMessageW(FORMAT_MESSAGE_IGNORE_INSERTS) does to message text,
/// worked out by feeding it strings through FORMAT_MESSAGE_FROM_STRING:
///   %n -> CR LF, %r -> CR, %t -> tab, %b -> space, %0 ends the message;
///   %% and every other %x pass through untouched, as do inserts %1..%99 --
///   except that an insert's spec "!s!" is dropped (%1!s! -> %1) while any
///   other spec stays verbatim;
///   a bare CR or LF becomes CR LF.
/// It fails, and so does this, on a trailing lone %, on an insert whose spec
/// is never closed, and when nothing at all comes out (FormatMessage returns
/// 0 characters as failure: an empty message, or one that starts with %0).
std::optional<std::string> format_ignore_inserts_impl(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    std::size_t i = 0;
    while (i < s.size()) {
        const char c = s[i];
        if (c == '\r' || c == '\n') {
            out += "\r\n";
            i += (c == '\r' && i + 1 < s.size() && s[i + 1] == '\n') ? 2 : 1;
            continue;
        }
        if (c != '%') {
            out.push_back(c);
            ++i;
            continue;
        }
        if (i + 1 >= s.size()) return std::nullopt;  // a lone % at the end
        const char d = s[i + 1];
        switch (d) {
            case 'n': out += "\r\n"; i += 2; continue;
            case 'r': out += "\r"; i += 2; continue;
            case 't': out += "\t"; i += 2; continue;
            case 'b': out += " "; i += 2; continue;
            case '0':
                // %0: end of message, without the trailing line break -- also
                // in "0x%08lx", printf-style text some system messages carry.
                if (out.empty()) return std::nullopt;
                return out;
            default: break;
        }
        if (d >= '1' && d <= '9') {
            std::size_t j = i + 2;
            if (j < s.size() && s[j] >= '0' && s[j] <= '9') ++j;  // inserts go up to %99
            const std::string_view insert = s.substr(i, j - i);
            if (j < s.size() && s[j] == '!') {
                const std::size_t close = s.find('!', j + 1);
                if (close == std::string_view::npos) return std::nullopt;  // spec never closed
                const std::string_view spec = s.substr(j + 1, close - j - 1);
                out += insert;
                if (spec != "s") {
                    out.push_back('!');
                    out += spec;
                    out.push_back('!');
                }
                i = close + 1;
            } else {
                out += insert;
                i = j;
            }
            continue;
        }
        out.push_back('%');  // %%, %., %!, %\ and anything else: as is
        out.push_back(d);
        i += 2;
    }
    if (out.empty()) return std::nullopt;
    return out;
}

/// UTF-8 text to a path, and back. A std::string given to std::filesystem::path
/// is read in the ANSI code page on Windows, which garbles non-ASCII paths.
std::filesystem::path to_path(const std::string& utf8) {
    return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
}

std::string from_path(const std::filesystem::path& p) {
    const std::u8string u = p.u8string();
    return std::string(u.begin(), u.end());
}

/// `p` itself when it exists; on a case-sensitive file system, the entry
/// that matches it ignoring case (an image of a Windows volume examined on
/// Linux names SystemResources\rastls.dll.mun what the registry calls RasTls.dll).
std::optional<std::filesystem::path> existing(const std::filesystem::path& p) {
    std::error_code ec;
    if (std::filesystem::exists(p, ec)) return p;
#ifndef _WIN32
    std::filesystem::path at = p.root_path();
    for (const std::filesystem::path& part : p.relative_path()) {
        std::filesystem::path next = at / part;
        if (!std::filesystem::exists(next, ec)) {
            bool found = false;
            const std::u8string want = part.u8string();
            for (std::filesystem::directory_iterator it(at.empty() ? "." : at, ec), end; !ec && it != end;
                 it.increment(ec)) {
                const std::u8string have = it->path().filename().u8string();
                if (have.size() == want.size() &&
                    std::equal(have.begin(), have.end(), want.begin(), [](char8_t x, char8_t y) {
                        return (x >= u8'A' && x <= u8'Z' ? x + 32 : x) == (y >= u8'A' && y <= u8'Z' ? y + 32 : y);
                    })) {
                    next = it->path();
                    found = true;
                    break;
                }
            }
            if (!found) return std::nullopt;
        }
        at = next;
    }
    return at;
#else
    return std::nullopt;
#endif
}

/// Whether `p` lies under `dir`, ignoring ASCII case.
bool within(const std::filesystem::path& p, const std::filesystem::path& dir) {
    std::string a = from_path(p.lexically_normal()), b = from_path(dir.lexically_normal());
    for (char& c : a) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    for (char& c : b) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    if (!b.empty() && (b.back() == '/' || b.back() == '\\')) b.pop_back();
    return a.size() > b.size() && a.compare(0, b.size(), b) == 0 && (a[b.size()] == '/' || a[b.size()] == '\\');
}

std::string lower_ascii(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return s;
}

/// Compare the versions in two package full names, "<name>_<a.b.c.d>_...".
bool newer_package(const std::string& a, const std::string& b) {
    const auto version = [](const std::string& s) {
        std::vector<unsigned long> parts;
        const auto first = s.find('_');
        if (first == std::string::npos) return parts;
        std::size_t at = first + 1;
        while (at < s.size() && s[at] != '_') {
            unsigned long n = 0;
            while (at < s.size() && s[at] >= '0' && s[at] <= '9') n = n * 10 + static_cast<unsigned long>(s[at++] - '0');
            parts.push_back(n);
            if (at < s.size() && s[at] == '.') ++at;
            else break;
        }
        return parts;
    };
    return version(a) > version(b);
}

bool iequal(std::string_view a, std::string_view b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return (x >= 'A' && x <= 'Z' ? x + 32 : x) == (y >= 'A' && y <= 'Z' ? y + 32 : y);
           });
}

} // namespace

// ---------------------------------------------------------------------------
// pe_resources
// ---------------------------------------------------------------------------

pe_resources::pe_resources(std::span<const std::uint8_t> file) : file_(file) {
    if (file.size() < 0x40 || file[0] != 'M' || file[1] != 'Z')
        throw parse_error(errc::bad_file_signature, 0, "not a PE file: no MZ header");
    const auto pe = load<std::uint32_t>(file, 0x3c);
    if (pe > file.size() || file.size() - pe < 24 || std::memcmp(file.data() + pe, "PE\0\0", 4) != 0)
        throw parse_error(errc::bad_file_signature, pe, "not a PE file: no PE signature");

    const std::size_t coff = pe + 4;
    const auto section_count = load<std::uint16_t>(file, coff + 2);
    const auto optional_size = load<std::uint16_t>(file, coff + 16);
    const std::size_t optional = coff + 20;
    if (optional_size < 2 || optional > file.size() || file.size() - optional < optional_size)
        throw parse_error(errc::truncated, optional, "PE optional header is cut short");

    const auto magic = load<std::uint16_t>(file, optional);
    std::size_t count_at = 0, directories = 0;
    if (magic == 0x10b) {         // PE32
        count_at = optional + 92;
        directories = optional + 96;
    } else if (magic == 0x20b) {  // PE32+
        count_at = optional + 108;
        directories = optional + 112;
    } else {
        throw parse_error(errc::unsupported_version, optional, "unknown PE optional header magic");
    }

    const std::size_t sections = optional + optional_size;
    for (std::size_t i = 0; i < section_count; ++i) {
        const std::size_t at = sections + i * 40;
        if (at > file.size() || file.size() - at < 40) break;
        sections_.push_back(section{load<std::uint32_t>(file, at + 12), load<std::uint32_t>(file, at + 8),
                                    load<std::uint32_t>(file, at + 20), load<std::uint32_t>(file, at + 16)});
    }

    // Data directory 2 is the resource table.
    const std::size_t end = optional + optional_size;
    if (count_at + 4 > end || load<std::uint32_t>(file, count_at) < 3 || directories + 3 * 8 > end) return;
    const auto rva = load<std::uint32_t>(file, directories + 2 * 8);
    if (rva != 0 && rva_to_offset(rva, 16)) root_ = rva;  // resource offsets are relative to this RVA
}

std::optional<std::size_t> pe_resources::rva_to_offset(std::uint32_t rva, std::uint32_t size) const {
    for (const section& s : sections_) {
        if (rva < s.virtual_address) continue;
        const std::uint32_t into = rva - s.virtual_address;
        if (into >= std::max(s.virtual_size, s.raw_size)) continue;
        // Only bytes present in the file can be read.
        if (into > s.raw_size || s.raw_size - into < size) return std::nullopt;
        const std::uint64_t off = std::uint64_t{s.raw_offset} + into;
        if (off > file_.size() || file_.size() - off < size) return std::nullopt;
        return static_cast<std::size_t>(off);
    }
    return std::nullopt;
}

std::vector<std::pair<resource_key, std::uint32_t>> pe_resources::directory(std::size_t relative) const {
    std::vector<std::pair<resource_key, std::uint32_t>> out;
    if (root_ == 0 || relative > 0x7FFFFFFF) return out;
    const auto rva = static_cast<std::uint32_t>(root_ + relative);
    const auto head = rva_to_offset(rva, 16);
    if (!head) return out;
    const std::size_t count = std::size_t{load<std::uint16_t>(file_, *head + 12)} + load<std::uint16_t>(file_, *head + 14);
    if (count == 0 || count > 65536) return out;
    const auto entries = rva_to_offset(rva + 16, static_cast<std::uint32_t>(count * 8));
    if (!entries) return out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto name = load<std::uint32_t>(file_, *entries + i * 8);
        const auto data = load<std::uint32_t>(file_, *entries + i * 8 + 4);
        resource_key key;
        if ((name & 0x80000000u) != 0) {
            const auto at = rva_to_offset(static_cast<std::uint32_t>(root_ + (name & 0x7FFFFFFFu)), 2);
            if (!at) continue;
            const auto length = load<std::uint16_t>(file_, *at);
            const auto text = rva_to_offset(static_cast<std::uint32_t>(root_ + (name & 0x7FFFFFFFu) + 2), length * 2u);
            if (!text || length == 0) continue;
            key.name.resize(length);
            for (std::size_t c = 0; c < length; ++c) key.name[c] = load<char16_t>(file_, *text + c * 2);
        } else {
            key.id = name & 0xFFFFu;
        }
        out.emplace_back(std::move(key), data);
    }
    return out;
}

std::vector<pe_resources::entry> pe_resources::find(const resource_key& type, const resource_key& name) const {
    std::vector<entry> out;
    const auto subdirectory = [](std::uint32_t data) -> std::optional<std::size_t> {
        if ((data & 0x80000000u) == 0) return std::nullopt;
        return data & 0x7FFFFFFFu;
    };
    for (const auto& [t, t_data] : directory(0)) {
        if (!keys_equal(t, type)) continue;
        const auto names_at = subdirectory(t_data);
        if (!names_at) continue;
        for (const auto& [n, n_data] : directory(*names_at)) {
            if (!keys_equal(n, name)) continue;
            const auto languages_at = subdirectory(n_data);
            if (!languages_at) continue;
            for (const auto& [lang, l_data] : directory(*languages_at)) {
                if ((l_data & 0x80000000u) != 0) continue;  // a data entry is expected here
                const auto entry_at = rva_to_offset(static_cast<std::uint32_t>(root_ + l_data), 16);
                if (!entry_at) continue;
                const auto data_rva = load<std::uint32_t>(file_, *entry_at);
                const auto size = load<std::uint32_t>(file_, *entry_at + 4);
                const auto codepage = load<std::uint32_t>(file_, *entry_at + 8);
                const auto at = rva_to_offset(data_rva, size);
                if (!at) continue;
                out.push_back(entry{file_.subspan(*at, size), static_cast<std::uint16_t>(lang.id), codepage});
            }
            return out;
        }
    }
    return out;
}

std::vector<resource_key> pe_resources::names(const resource_key& type) const {
    std::vector<resource_key> out;
    for (const auto& [t, t_data] : directory(0)) {
        if (!keys_equal(t, type) || (t_data & 0x80000000u) == 0) continue;
        for (auto& [n, n_data] : directory(t_data & 0x7FFFFFFFu)) out.push_back(n);
    }
    return out;
}

std::optional<pe_resources::entry> pe_resources::find(const resource_key& type, const resource_key& name,
                                                      std::span<const std::uint16_t> languages) const {
    const std::vector<entry> all = find(type, name);
    if (all.empty()) return std::nullopt;
    if (all.size() == 1) return all.front();
    for (std::uint16_t want : languages)
        for (const entry& e : all)
            if (e.language == want) return e;
    for (std::uint16_t want : languages)  // same primary language, other region
        for (const entry& e : all)
            if ((e.language & 0x3FF) == (want & 0x3FF)) return e;
    for (const entry& e : all)
        if (e.language == 0) return e;   // neutral
    for (const entry& e : all)
        if (e.language == 0x0409) return e;
    return all.front();
}

// ---------------------------------------------------------------------------
// message tables
// ---------------------------------------------------------------------------

std::optional<std::string> format_ignore_inserts(std::string_view text) {
    return format_ignore_inserts_impl(text);
}

std::optional<std::string> message_table_text(std::span<const std::uint8_t> resource, std::uint32_t id) {
    std::optional<std::string> out;
    walk_messages(resource, [&](std::uint32_t at, std::uint16_t flags, std::span<const std::uint8_t> bytes) {
        if (at != id) return true;
        out = entry_text(flags, bytes);
        return false;
    });
    return out;
}

void for_each_message(std::span<const std::uint8_t> resource,
                      const std::function<void(std::uint32_t id, std::string_view text)>& visit) {
    walk_messages(resource, [&](std::uint32_t id, std::uint16_t flags, std::span<const std::uint8_t> bytes) {
        visit(id, entry_text(flags, bytes));
        return true;
    });
}

// ---------------------------------------------------------------------------
// languages
// ---------------------------------------------------------------------------

std::uint16_t language_id(std::string_view name) {
    for (const locale_entry& l : kLocales)
        if (iequal(name, l.name)) return l.id;
#ifdef _WIN32
    std::wstring wide(name.begin(), name.end());
    const LCID lcid = ::LocaleNameToLCID(wide.c_str(), 0);
    if (lcid != 0) return LANGIDFROMLCID(lcid);
#endif
    return 0;
}

std::string locale_name(std::uint16_t language) {
    for (const locale_entry& l : kLocales)
        if (l.id == language) return l.name;
    return {};
}

std::vector<std::string> default_ui_languages() {
    std::vector<std::string> out;
    const auto add = [&out](std::string name) {
        if (name.empty()) return;
        for (const std::string& have : out)
            if (iequal(have, name)) return;
        out.push_back(std::move(name));
    };
#ifdef _WIN32
    const auto collect = [&](BOOL (WINAPI *query)(DWORD, PULONG, PZZWSTR, PULONG)) {
        ULONG count = 0, size = 0;
        if (!query(MUI_LANGUAGE_NAME, &count, nullptr, &size) || size == 0) return;
        std::wstring buffer(size, L'\0');
        if (!query(MUI_LANGUAGE_NAME, &count, buffer.data(), &size)) return;
        for (const wchar_t* p = buffer.c_str(); *p != L'\0'; p += std::wcslen(p) + 1) {
            std::string name;
            for (const wchar_t* c = p; *c != L'\0'; ++c) name.push_back(static_cast<char>(*c));
            add(std::move(name));
        }
    };
    collect(&::GetUserPreferredUILanguages);
    collect(&::GetSystemPreferredUILanguages);
#endif
    add("en-US");
    return out;
}

// ---------------------------------------------------------------------------
// resource_library
// ---------------------------------------------------------------------------

resource_library::resource_library(std::vector<std::string> ui_languages, bool this_machine)
    : languages_(std::move(ui_languages)) {
    for (const std::string& l : languages_)
        if (const auto id = language_id(l); id != 0) language_ids_.push_back(id);
    (void)this_machine;  // nothing of this machine's to start from off Windows
#ifdef _WIN32
    if (!this_machine) return;
    wchar_t buf[MAX_PATH];
    const UINT n = ::GetWindowsDirectoryW(buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) system_root_ = std::filesystem::path(std::wstring(buf, n));

    // Installed language packs. WindowsApps itself is closed to listing for a
    // normal user, but the package repository names each package's root.
    HKEY key = nullptr;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER,
                        L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages",
                        0, KEY_READ, &key) == ERROR_SUCCESS) {
        static constexpr std::wstring_view prefix = L"Microsoft.LanguageExperiencePack";
        std::map<std::string, std::string> chosen;
        for (DWORD i = 0;; ++i) {
            wchar_t name[512];
            DWORD length = static_cast<DWORD>(std::size(name));
            const LSTATUS status = ::RegEnumKeyExW(key, i, name, &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) continue;
            const std::wstring package(name, length);
            if (package.size() <= prefix.size() || package.compare(0, prefix.size(), prefix) != 0) continue;
            const auto underscore = package.find(L'_', prefix.size());
            if (underscore == std::wstring::npos) continue;
            std::string lang, full;
            for (std::size_t c = prefix.size(); c < underscore; ++c) lang.push_back(static_cast<char>(package[c]));
            for (wchar_t c : package) full.push_back(static_cast<char>(c));
            lang = lower_ascii(lang);
            wchar_t root[1024];
            DWORD bytes = sizeof(root);
            if (::RegGetValueW(key, package.c_str(), L"PackageRootFolder", RRF_RT_REG_SZ, nullptr, root, &bytes) !=
                ERROR_SUCCESS)
                continue;
            if (const auto it = chosen.find(lang); it != chosen.end() && !newer_package(full, it->second)) continue;
            chosen[lang] = full;
            language_packs_[lang] = std::filesystem::path(std::wstring(root));
        }
        ::RegCloseKey(key);
    }
#endif
}

void resource_library::set_system_root(std::filesystem::path root) {
    const std::lock_guard<std::mutex> guard(mutex_);
    system_root_ = std::move(root);
}

void resource_library::set_path_mapper(std::function<std::filesystem::path(const std::string&)> mapper) {
    const std::lock_guard<std::mutex> guard(mutex_);
    mapper_ = std::move(mapper);
}

const resource_library::loaded* resource_library::open(const std::filesystem::path& path) {
    const std::string key = from_path(path);
    if (const auto it = files_.find(key); it != files_.end()) return it->second.get();
    auto l = std::make_unique<loaded>();
    try {
        l->map.open(path);
        l->pe = std::make_unique<pe_resources>(l->map.bytes());
    } catch (const std::exception&) {
        l->pe.reset();
    }
    return files_.emplace(key, std::move(l)).first->second.get();
}

resource_library::sources resource_library::candidates(const std::string& binary) const {
    const std::filesystem::path registered = to_path(binary);
    sources out;
    out.main = mapper_ ? mapper_(binary) : registered;
    // Where, inside a language pack, the satellites of this binary lie: the
    // binary's own directory, relative to its drive -- Windows\System32.
    std::filesystem::path pack_dir = registered.parent_path().relative_path();
    // A bare file name ("APHostRes.dll" is how many providers register their
    // resource file) is found by the loader on the DLL search path; for a
    // provider binary that means the system directory, then the Windows one.
    if (!registered.has_parent_path() && !system_root_.empty()) {
        const std::filesystem::path in_system = system_root_ / "System32" / out.main.filename();
        const bool system32 = existing(in_system).has_value();
        out.main = system32 ? in_system : system_root_ / out.main.filename();
        pack_dir = system32 ? system_root_.filename() / "System32" : system_root_.filename();
    }

    // Binaries of Windows itself may keep their language-neutral resources in
    // <Windows>\SystemResources\<name>.mun (crypt32.dll's WEVT_TEMPLATE, for one).
    if (!system_root_.empty() && within(out.main, system_root_)) {
        std::filesystem::path mun = out.main.filename();
        mun += ".mun";
        if (const auto found = existing(system_root_ / "SystemResources" / mun)) out.neutral = *found;
    }

    const std::filesystem::path dir = out.main.parent_path();
    std::filesystem::path satellite = out.main.filename();
    satellite += ".mui";
    for (const std::string& lang : languages_) {
        // A language pack's translation comes before the in-box one.
        if (const auto pack = language_packs_.find(lower_ascii(lang)); pack != language_packs_.end())
            out.satellites.push_back(pack->second / pack_dir / to_path(lang) / satellite);
        out.satellites.push_back(dir / to_path(lang) / satellite);
    }
    return out;
}

bool resource_library::satellite_matches(const loaded& main, const loaded& satellite) const {
    // Both carry an RT "MUI" resource; the loader only takes a satellite whose
    // two checksums equal the binary's. A language pack's satellite built for
    // another revision of the binary shares the main checksum but not the
    // service one -- LocationFramework.dll's, where Windows uses the in-box
    // translation instead, whose message ids are one apart from the pack's.
    const auto mui = [](const loaded& l) -> std::span<const std::uint8_t> {
        if (!l.pe) return {};
        const auto e = l.pe->find(resource_key::named(u"MUI"), resource_key::number(1));
        if (e.empty() || e.front().data.size() < 60 || load<std::uint32_t>(e.front().data, 0) != 0xFECDFECDu) return {};
        return e.front().data;
    };
    const auto m = mui(main);
    if (m.empty()) return true;  // not a MUI binary: nothing to check against
    const auto s = mui(satellite);
    return !s.empty() && std::equal(m.begin() + 28, m.begin() + 60, s.begin() + 28);
}

void resource_library::clear_language_packs() {
    const std::lock_guard<std::mutex> guard(mutex_);
    language_packs_.clear();
}

std::size_t resource_library::language_pack_count() const {
    return language_packs_.size();
}

void resource_library::add_language_pack(const std::string& language, std::filesystem::path root) {
    const std::lock_guard<std::mutex> guard(mutex_);
    language_packs_[lower_ascii(language)] = std::move(root);
}

void resource_library::find_language_packs(const std::filesystem::path& program_files) {
    // Package directories are named Microsoft.LanguageExperiencePack<lang>_<version>_...;
    // with several versions of one language, the latest wins.
    static constexpr std::string_view prefix = "Microsoft.LanguageExperiencePack";
    std::map<std::string, std::pair<std::string, std::filesystem::path>> best;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(program_files / "WindowsApps", ec), end; !ec && it != end;
         it.increment(ec)) {
        const std::string name = from_path(it->path().filename());
        if (name.size() <= prefix.size() || name.compare(0, prefix.size(), prefix) != 0) continue;
        const auto underscore = name.find('_', prefix.size());
        if (underscore == std::string::npos) continue;
        const std::string lang = lower_ascii(name.substr(prefix.size(), underscore - prefix.size()));
        auto& slot = best[lang];
        if (slot.first.empty() || newer_package(name, slot.first)) slot = {name, it->path()};
    }
    const std::lock_guard<std::mutex> guard(mutex_);
    for (const auto& [lang, chosen] : best) language_packs_[lang] = chosen.second;
}

std::optional<resource_library::table> resource_library::find_message_table(const std::string& binary) {
    const sources where = candidates(binary);
    const loaded* main = open(where.main);
    const auto table_of = [&](const std::filesystem::path& file) -> std::optional<table> {
        const loaded* l = open(file);
        if (l == nullptr || !l->pe) return std::nullopt;
        if (const auto e = l->pe->find(resource_key::number(kResourceMessageTable), resource_key::number(1),
                                       language_ids_))
            return table{file, e->data};
        return std::nullopt;
    };
    // The localised satellites first, in UI-language order -- each only if it
    // was built for this revision of the binary -- then the neutral resources,
    // then the binary: where the loader looks. The first file holding a
    // message table is the one used; a message missing from it is missing, as
    // for FormatMessage.
    for (const std::filesystem::path& file : where.satellites) {
        const loaded* l = open(file);
        if (l == nullptr || !l->pe || (main != nullptr && !satellite_matches(*main, *l))) continue;
        if (auto t = table_of(file)) return t;
    }
    if (!where.neutral.empty())
        if (auto t = table_of(where.neutral)) return t;
    return table_of(where.main);
}

std::optional<resource_library::table> resource_library::message_table(const std::string& binary) {
    return indexed(binary)->source;
}

std::shared_ptr<const resource_library::indexed_table> resource_library::indexed(const std::string& binary) {
    const std::lock_guard<std::mutex> guard(mutex_);
    if (const auto it = tables_.find(binary); it != tables_.end()) return it->second;
    auto built = std::make_shared<indexed_table>();
    built->source = find_message_table(binary);
    if (built->source)
        walk_messages(built->source->resource,
                      [&](std::uint32_t id, std::uint16_t flags, std::span<const std::uint8_t> bytes) {
                          // The first entry for an id wins, as in a lookup.
                          built->entries.emplace(id, std::make_pair(flags, bytes));
                          return true;
                      });
    return tables_.emplace(binary, std::move(built)).first->second;
}

std::optional<std::string> resource_library::message(const std::string& binary, std::uint32_t id) {
    const auto t = indexed(binary);  // the lock is held only while resolving
    const auto it = t->entries.find(id);
    if (it == t->entries.end()) return std::nullopt;
    const auto formatted = format_ignore_inserts_impl(entry_text(it->second.first, it->second.second));
    if (!formatted) return std::nullopt;  // FormatMessage refuses this text too
    return trim(*formatted);
}

std::vector<std::uint8_t> resource_library::wevt_template(const std::string& binary) {
    const std::lock_guard<std::mutex> guard(mutex_);
    const sources where = candidates(binary);
    // The manifest is language-neutral: in SystemResources when the binary
    // has its resources there, else in the binary; satellites are a fallback.
    std::vector<std::filesystem::path> order;
    if (!where.neutral.empty()) order.push_back(where.neutral);
    order.push_back(where.main);
    order.insert(order.end(), where.satellites.begin(), where.satellites.end());
    for (const std::filesystem::path& file : order) {
        const loaded* l = open(file);
        if (l == nullptr || !l->pe) continue;
        if (const auto e = l->pe->find(resource_key::named(u"WEVT_TEMPLATE"), resource_key::number(1), language_ids_))
            return std::vector<std::uint8_t>(e->data.begin(), e->data.end());
    }
    return {};
}

} // namespace evtx
