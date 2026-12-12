// SPDX-License-Identifier: MIT
//
// Registry hive (regf) reader, after libyal's "Windows NT Registry File (REGF)
// format": a 4 KiB base block, then hive bins of cells. Every structure refers
// to others by cell offset, relative to the first bin.
#include "evtx/registry.hpp"
#include "evtx/error.hpp"
#include "evtx/unicode.hpp"

#include <algorithm>
#include <cstring>

namespace evtx {
namespace {

constexpr std::size_t   kBaseBlock         = 4096;
constexpr std::size_t   kKeyNodeFixed      = 76;     // "nk" up to the name
constexpr std::size_t   kValueKeyFixed     = 20;     // "vk" up to the name
constexpr std::uint32_t kBigDataSegment    = 16344;  // larger values are split ("db"), hive 1.4+
constexpr std::size_t   kMaxListEntries    = 1u << 20;
constexpr int           kMaxIndexDepth     = 4;      // "ri" of "ri" of ...
constexpr std::uint16_t kKeyCompressedName = 0x0020; // key name stored as Latin-1
constexpr std::uint16_t kValueAsciiName    = 0x0001; // value name stored as Latin-1

template <class T>
T load(std::span<const std::uint8_t> d, std::size_t off) {
    T v{};
    std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

bool tag(std::span<const std::uint8_t> c, const char (&sig)[3]) {
    return c.size() >= 2 && c[0] == static_cast<std::uint8_t>(sig[0]) && c[1] == static_cast<std::uint8_t>(sig[1]);
}

/// A stored name as UTF-16: Latin-1 bytes when compressed, else UTF-16LE.
std::u16string stored_name(std::span<const std::uint8_t> bytes, bool latin1) {
    std::u16string out;
    if (latin1) {
        out.reserve(bytes.size());
        for (std::uint8_t b : bytes) out.push_back(static_cast<char16_t>(b));
    } else {
        out.reserve(bytes.size() / 2);
        for (std::size_t i = 0; i + 1 < bytes.size(); i += 2)
            out.push_back(static_cast<char16_t>(bytes[i] | (bytes[i + 1] << 8)));
    }
    return out;
}

std::string to_utf8(const std::u16string& s) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(s.size() * 2);
    for (char16_t c : s) {
        bytes.push_back(static_cast<std::uint8_t>(c & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>(c >> 8));
    }
    return utf16le_to_utf8(bytes);
}

std::u16string from_utf8(std::string_view s) {
    std::u16string out;
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        std::uint32_t cp = c;
        std::size_t n = 1;
        if (c >= 0xF0 && i + 3 < s.size()) {
            cp = ((c & 0x07u) << 18) | ((s[i + 1] & 0x3Fu) << 12) | ((s[i + 2] & 0x3Fu) << 6) | (s[i + 3] & 0x3Fu);
            n = 4;
        } else if (c >= 0xE0 && i + 2 < s.size()) {
            cp = ((c & 0x0Fu) << 12) | ((s[i + 1] & 0x3Fu) << 6) | (s[i + 2] & 0x3Fu);
            n = 3;
        } else if (c >= 0xC0 && i + 1 < s.size()) {
            cp = ((c & 0x1Fu) << 6) | (s[i + 1] & 0x3Fu);
            n = 2;
        }
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(cp));
        }
        i += n;
    }
    return out;
}

/// Registry names compare without regard to case. ASCII and Latin-1 cover
/// the names that matter here; anything else compares exactly.
char16_t fold(char16_t c) {
    if (c >= u'a' && c <= u'z') return static_cast<char16_t>(c - 32);
    if (c >= 0xE0 && c <= 0xFE && c != 0xF7) return static_cast<char16_t>(c - 32);
    return c;
}

bool same_name(const std::u16string& a, const std::u16string& b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char16_t x, char16_t y) {
               return fold(x) == fold(y);
           });
}

} // namespace

// ---------------------------------------------------------------------------
// values
// ---------------------------------------------------------------------------

std::optional<std::string> registry_value::as_string() const {
    if (type != kRegSz && type != kRegExpandSz) return std::nullopt;
    std::size_t n = 0;
    while (n + 1 < data.size() && (data[n] != 0 || data[n + 1] != 0)) n += 2;
    return utf16le_to_utf8(std::span<const std::uint8_t>(data.data(), n));
}

std::vector<std::string> registry_value::as_strings() const {
    std::vector<std::string> out;
    if (type != kRegMultiSz) return out;
    std::size_t start = 0;
    for (std::size_t i = 0; i + 1 < data.size(); i += 2) {
        if (data[i] != 0 || data[i + 1] != 0) continue;
        if (i == start) break;  // the empty string that ends the list
        out.push_back(utf16le_to_utf8(std::span<const std::uint8_t>(data.data() + start, i - start)));
        start = i + 2;
    }
    return out;
}

std::optional<std::uint32_t> registry_value::as_dword() const {
    if (data.size() < 4 || (type != kRegDword && type != kRegBinary)) return std::nullopt;
    return load<std::uint32_t>(data, 0);
}

// ---------------------------------------------------------------------------
// hive
// ---------------------------------------------------------------------------

void registry_hive::open(const std::filesystem::path& path) {
    map_.open(path);
    data_ = map_.bytes();
    parse();
}

void registry_hive::adopt(std::span<const std::uint8_t> data) {
    map_ = mapped_file{};
    data_ = data;
    parse();
}

void registry_hive::parse() {
    if (data_.size() < kBaseBlock + 32 || std::memcmp(data_.data(), "regf", 4) != 0)
        throw parse_error(errc::bad_file_signature, 0, "not a registry hive: no \"regf\" base block");
    dirty_ = load<std::uint32_t>(data_, 4) != load<std::uint32_t>(data_, 8);
    minor_version_ = load<std::uint32_t>(data_, 24);
    root_ = load<std::uint32_t>(data_, 36);
    const auto declared = load<std::uint32_t>(data_, 40);
    bins_ = data_.subspan(kBaseBlock, std::min<std::size_t>(declared, data_.size() - kBaseBlock));
    if (bins_.size() < 32 || std::memcmp(bins_.data(), "hbin", 4) != 0)
        throw parse_error(errc::bad_file_signature, kBaseBlock, "registry hive has no \"hbin\" after its base block");
}

std::span<const std::uint8_t> registry_hive::cell(std::uint32_t offset) const {
    if (offset == 0xFFFFFFFFu || offset > bins_.size() || bins_.size() - offset < 4) return {};
    const auto size = load<std::int32_t>(bins_, offset);
    if (size >= 0) return {};  // a free cell holds nothing
    const std::uint64_t n = static_cast<std::uint64_t>(-static_cast<std::int64_t>(size));
    if (n < 4 || n > bins_.size() - offset) return {};
    return bins_.subspan(offset + 4, static_cast<std::size_t>(n - 4));
}

registry_hive::key registry_hive::root() const {
    const auto nk = cell(root_);
    if (nk.size() < kKeyNodeFixed || !tag(nk, "nk"))
        throw parse_error(errc::out_of_bounds, kBaseBlock + root_, "registry hive's root key cell is not a key");
    return key(this, root_);
}

// ---------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------

std::string registry_hive::key::name() const {
    const auto nk = hive_->cell(cell_);
    if (nk.size() < kKeyNodeFixed) return {};
    const auto flags = load<std::uint16_t>(nk, 2);
    const auto length = load<std::uint16_t>(nk, 72);
    if (kKeyNodeFixed + length > nk.size()) return {};
    return to_utf8(stored_name(nk.subspan(kKeyNodeFixed, length), (flags & kKeyCompressedName) != 0));
}

std::uint64_t registry_hive::key::last_written() const {
    const auto nk = hive_->cell(cell_);
    return nk.size() >= kKeyNodeFixed ? load<std::uint64_t>(nk, 4) : 0;
}

std::vector<registry_hive::key> registry_hive::key::subkeys() const {
    std::vector<key> out;
    const auto nk = hive_->cell(cell_);
    if (nk.size() < kKeyNodeFixed || load<std::uint32_t>(nk, 20) == 0) return out;

    // A subkey list is "lf" or "lh" (offset + hash per entry), "li" (offset
    // per entry), or "ri", an index of such lists.
    std::vector<std::uint32_t> offsets;
    const auto collect = [&](auto&& self, std::uint32_t list, int depth) -> void {
        if (depth > kMaxIndexDepth || offsets.size() >= kMaxListEntries) return;
        const auto l = hive_->cell(list);
        if (l.size() < 4) return;
        const std::size_t count = load<std::uint16_t>(l, 2);
        if (tag(l, "lf") || tag(l, "lh")) {
            for (std::size_t i = 0; i < count && 4 + 8 * (i + 1) <= l.size(); ++i)
                offsets.push_back(load<std::uint32_t>(l, 4 + 8 * i));
        } else if (tag(l, "li")) {
            for (std::size_t i = 0; i < count && 4 + 4 * (i + 1) <= l.size(); ++i)
                offsets.push_back(load<std::uint32_t>(l, 4 + 4 * i));
        } else if (tag(l, "ri")) {
            for (std::size_t i = 0; i < count && 4 + 4 * (i + 1) <= l.size(); ++i)
                self(self, load<std::uint32_t>(l, 4 + 4 * i), depth + 1);
        }
    };
    collect(collect, load<std::uint32_t>(nk, 28), 0);

    out.reserve(offsets.size());
    for (std::uint32_t o : offsets) {
        const auto child = hive_->cell(o);
        if (child.size() >= kKeyNodeFixed && tag(child, "nk") && o != cell_) out.push_back(key(hive_, o));
    }
    return out;
}

std::optional<registry_hive::key> registry_hive::key::subkey(std::string_view wanted) const {
    const std::u16string want = from_utf8(wanted);
    for (const key& k : subkeys()) {
        const auto nk = hive_->cell(k.cell_);
        const auto flags = load<std::uint16_t>(nk, 2);
        const auto length = load<std::uint16_t>(nk, 72);
        if (kKeyNodeFixed + length > nk.size()) continue;
        if (same_name(stored_name(nk.subspan(kKeyNodeFixed, length), (flags & kKeyCompressedName) != 0), want))
            return k;
    }
    return std::nullopt;
}

std::optional<registry_hive::key> registry_hive::key::find(std::string_view path) const {
    std::optional<key> at = *this;
    while (at && !path.empty()) {
        const auto sep = path.find_first_of("\\/");
        const std::string_view part = path.substr(0, sep);
        path = sep == std::string_view::npos ? std::string_view{} : path.substr(sep + 1);
        if (part.empty()) continue;
        at = at->subkey(part);
    }
    return at;
}

namespace {

/// The "vk" cells of a key.
template <class Cell>
std::vector<std::span<const std::uint8_t>> value_cells(const Cell& cell, std::span<const std::uint8_t> nk) {
    std::vector<std::span<const std::uint8_t>> out;
    if (nk.size() < kKeyNodeFixed) return out;
    const auto count = load<std::uint32_t>(nk, 36);
    if (count == 0) return out;
    const auto list = cell(load<std::uint32_t>(nk, 40));
    for (std::size_t i = 0; i < count && 4 * (i + 1) <= list.size() && i < kMaxListEntries; ++i) {
        const auto vk = cell(load<std::uint32_t>(list, 4 * i));
        if (vk.size() >= kValueKeyFixed && tag(vk, "vk")) out.push_back(vk);
    }
    return out;
}

std::u16string value_name(std::span<const std::uint8_t> vk) {
    const auto length = load<std::uint16_t>(vk, 2);
    if (kValueKeyFixed + length > vk.size()) return {};
    return stored_name(vk.subspan(kValueKeyFixed, length), (load<std::uint16_t>(vk, 16) & kValueAsciiName) != 0);
}

} // namespace

std::vector<std::string> registry_hive::key::value_names() const {
    std::vector<std::string> out;
    const auto cell = [this](std::uint32_t o) { return hive_->cell(o); };
    for (const auto& vk : value_cells(cell, hive_->cell(cell_))) out.push_back(to_utf8(value_name(vk)));
    return out;
}

std::optional<registry_value> registry_hive::key::value(std::string_view wanted) const {
    const std::u16string want = from_utf8(wanted);
    const auto cell = [this](std::uint32_t o) { return hive_->cell(o); };
    for (const auto& vk : value_cells(cell, hive_->cell(cell_))) {
        if (!same_name(value_name(vk), want)) continue;

        registry_value v;
        v.type = load<std::uint32_t>(vk, 12);
        const auto raw_size = load<std::uint32_t>(vk, 4);
        const auto data_offset = load<std::uint32_t>(vk, 8);
        const std::uint32_t size = raw_size & 0x7FFFFFFFu;

        if ((raw_size & 0x80000000u) != 0) {
            // Up to four bytes live in the offset field itself.
            v.data.assign(vk.begin() + 8, vk.begin() + 8 + std::min<std::uint32_t>(size, 4));
            return v;
        }
        const auto c = hive_->cell(data_offset);
        if (size > kBigDataSegment && hive_->minor_version_ >= 4 && tag(c, "db") && c.size() >= 8) {
            // Big data: a list of segments of up to 16344 bytes each.
            const std::size_t segments = load<std::uint16_t>(c, 2);
            const auto list = hive_->cell(load<std::uint32_t>(c, 4));
            for (std::size_t i = 0; i < segments && 4 * (i + 1) <= list.size() && v.data.size() < size; ++i) {
                const auto seg = hive_->cell(load<std::uint32_t>(list, 4 * i));
                const std::size_t take = std::min<std::size_t>({seg.size(), kBigDataSegment, size - v.data.size()});
                v.data.insert(v.data.end(), seg.begin(), seg.begin() + take);
            }
            return v;
        }
        v.data.assign(c.begin(), c.begin() + std::min<std::size_t>(c.size(), size));
        return v;
    }
    return std::nullopt;
}

} // namespace evtx
