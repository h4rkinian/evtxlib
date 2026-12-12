// SPDX-License-Identifier: MIT
#include "evtx/wevt.hpp"
#include "evtx/value.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#endif

namespace evtx {
namespace {

/// Checked little-endian load. Returns false rather than reading out of range:
/// the input is a resource from a third-party binary, so every field offset is
/// treated as untrusted.
template <class T>
bool load(std::span<const std::uint8_t> d, std::size_t off, T& out) {
    if (off > d.size() || d.size() - off < sizeof(T)) return false;
    std::memcpy(&out, d.data() + off, sizeof(T));
    return true;
}

/// Remaining work allowance for one manifest. Shared across every provider
/// and block so the ceilings cannot be multiplied by nesting.
struct parse_budget {
    std::size_t providers   = kMaxProviders;
    std::size_t descriptors = kMaxDescriptors;
    std::size_t events      = kMaxEvents;
    std::size_t items       = kMaxTemplateItemsTotal;
    std::size_t maps        = kMaxValueMaps;

    /// Spend up to `want` from `pool`, returning what was granted.
    static std::size_t spend(std::size_t& pool, std::size_t want) {
        const std::size_t granted = std::min(pool, want);
        pool -= granted;
        return granted;
    }
};

bool signature_at(std::span<const std::uint8_t> d, std::size_t off, const std::uint8_t (&sig)[4]) {
    if (off > d.size() || d.size() - off < 4) return false;
    return std::memcmp(d.data() + off, sig, 4) == 0;
}

/// Parse an EVNT block at `off` into `provider`.
void parse_events(std::span<const std::uint8_t> d, std::size_t off, wevt_provider& provider,
                  parse_budget& budget) {
    if (!signature_at(d, off, kEvntSignature)) return;

    std::uint32_t block_size = 0, event_count = 0;
    if (!load(d, off + 4, block_size)) return;
    if (!load(d, off + 8, event_count)) return;

    // The block's declared size is advisory. Bound the count by the bytes that
    // actually exist so a bogus count cannot drive a long loop.
    const std::size_t available = d.size() - off;
    const std::size_t capacity =
        available > kEvntHeaderSize ? (available - kEvntHeaderSize) / kEvntEventSize : 0;
    std::size_t count = std::min<std::size_t>(event_count, capacity);
    count = parse_budget::spend(budget.events, count);
    if (count == 0) return;

    provider.events.reserve(provider.events.size() + count);

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t base = off + kEvntHeaderSize + i * kEvntEventSize;

        wevt_event e{};
        if (!load(d, base + 0, e.identifier)) break;
        if (!load(d, base + 2, e.version))    break;
        if (!load(d, base + 3, e.channel))    break;
        if (!load(d, base + 4, e.level))      break;
        if (!load(d, base + 5, e.opcode))     break;
        if (!load(d, base + 6, e.task))       break;
        if (!load(d, base + 8, e.keywords))   break;
        if (!load(d, base + 16, e.message_identifier)) break;
        if (!load(d, base + 20, e.template_offset))    break;

        provider.events.push_back(e);
    }
}

/// Read the value-map offsets and types of an event's template items.
///
/// The TEMP block header is 40 bytes (signature, size, descriptor count, name
/// count, items offset, unknown, template GUID); the item descriptors live at
/// the items offset, 20 bytes each.
std::vector<wevt_template_item> parse_template_items(std::span<const std::uint8_t> d, std::size_t off,
                                                     parse_budget& budget) {
    std::vector<wevt_template_item> items;
    if (!signature_at(d, off, kTempSignature)) return items;

    // Header: +0 signature, +4 size, +8 descriptor count, +12 name count,
    // +16 template items offset, +20 unknown, +24 template GUID.
    std::uint32_t descriptor_count = 0, items_offset = 0;
    if (!load(d, off + 8, descriptor_count)) return items;
    if (!load(d, off + 16, items_offset)) return items;
    if (items_offset == 0 || items_offset >= d.size()) return items;

    const std::size_t available = d.size() - items_offset;
    std::size_t count = std::min<std::size_t>(descriptor_count, available / kTempItemSize);
    count = std::min<std::size_t>(count, kMaxTemplateItems);
    count = parse_budget::spend(budget.items, count);
    if (count == 0) return items;

    // Item descriptor: +0 unknown, +4 input type, +5 output type,
    // +6 unknown, +8 value map offset, +12 count, +14 length, +16 name offset.
    items.assign(count, wevt_template_item{});
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t base = items_offset + i * kTempItemSize;
        wevt_template_item item{};
        if (!load(d, base + 4, item.in_type))    break;
        if (!load(d, base + 5, item.out_type))   break;
        if (!load(d, base + 8, item.map_offset)) break;
        items[i] = item;
    }
    return items;
}

/// Parse a VMAP or BMAP block at `off`. The two share one layout.
///
/// Layout: signature, size, name offset, unknown, entry count, then entries of
/// {value, message identifier}. The declared size covers the header and the
/// entries but not the trailing name string: `size == 20 + 8 * count` holds
/// exactly on every real map examined, for both kinds.
///
/// The name offset does *not* reliably sit at the end of the entries -- it
/// does when a manifest holds one map, and does not when several share a
/// pooled string region -- so only the size and count are relied upon.
bool parse_value_map(std::span<const std::uint8_t> d, std::size_t off, wevt_value_map& out) {
    const bool is_vmap = signature_at(d, off, kVmapSignature);
    const bool is_bmap = signature_at(d, off, kBmapSignature);
    if (!is_vmap && !is_bmap) return false;
    out.is_bitmap = is_bmap;

    std::uint32_t entry_count = 0;
    if (!load(d, off + 16, entry_count)) return false;

    const std::size_t available = d.size() - off;
    const std::size_t capacity =
        available > kVmapHeaderSize ? (available - kVmapHeaderSize) / kVmapEntrySize : 0;
    std::size_t count = std::min<std::size_t>(entry_count, capacity);
    count = std::min<std::size_t>(count, kMaxValueMapEntries);

    out.offset = static_cast<std::uint32_t>(off);
    out.entries.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        std::uint32_t value = 0, message_identifier = 0;
        if (!load(d, off + kVmapHeaderSize + i * kVmapEntrySize, value)) break;
        if (!load(d, off + kVmapHeaderSize + i * kVmapEntrySize + 4, message_identifier)) break;
        out.entries.emplace_back(value, message_identifier);
    }
    return !out.entries.empty();
}

/// Parse a WEVT provider block at `off`.
void parse_provider_block(std::span<const std::uint8_t> d, std::size_t off, wevt_provider& provider,
                          parse_budget& budget) {
    if (!signature_at(d, off, kWevtSignature)) return;

    std::uint32_t descriptor_count = 0;
    if (!load(d, off + 8, provider.message_identifier)) return;
    if (!load(d, off + 12, descriptor_count)) return;

    const std::size_t available = d.size() - off;
    const std::size_t capacity =
        available > kWevtHeaderSize ? (available - kWevtHeaderSize) / kWevtDescriptorSize : 0;
    std::size_t count = std::min<std::size_t>(descriptor_count, capacity);
    count = parse_budget::spend(budget.descriptors, count);

    // Each descriptor is 8 bytes, of which only the leading offset is used.
    // The trailing field of the last descriptor overlaps the first typed
    // block in real resources, so it must not be relied upon -- libfwevt
    // reads the offset and strides 8 for the same reason.
    //
    // Nothing stops a manifest from pointing several descriptors at the same
    // block, so each one is parsed at most once; without that, the event list
    // multiplies.
    std::unordered_set<std::uint32_t> parsed_blocks;

    for (std::size_t i = 0; i < count; ++i) {
        std::uint32_t block_offset = 0;
        if (!load(d, off + kWevtHeaderSize + i * kWevtDescriptorSize, block_offset)) break;
        if (block_offset == 0 || block_offset >= d.size()) continue;
        if (!parsed_blocks.insert(block_offset).second) continue;

        // Only EVNT carries the event-to-message mapping. The other typed
        // blocks (CHAN, TTBL, TEMP, OPCO, LEVL, TASK, KEYW, MAPS, PRVA) hold
        // channel names, templates and friendly names for levels and opcodes,
        // none of which are needed to render a message.
        if (signature_at(d, block_offset, kEvntSignature))
            parse_events(d, block_offset, provider, budget);
    }

    // Each event names a template; each template item may name a value map.
    // Maps are resolved by the offset the item gives, so the MAPS block's own
    // layout -- whose per-map array is ambiguous and which libfwevt leaves
    // unparsed -- never has to be walked.
    //
    // Templates are shared across events, so each distinct one is parsed once
    // and the result handed to every event that names it. A crafted manifest
    // that points thousands of events at one large template would otherwise
    // re-walk it thousands of times.
    std::unordered_map<std::uint32_t, std::vector<wevt_template_item>> templates;
    std::unordered_set<std::uint32_t> seen_maps;

    for (wevt_event& e : provider.events) {
        if (e.template_offset == 0 || e.template_offset >= d.size()) continue;

        const auto cached = templates.find(e.template_offset);
        if (cached != templates.end()) {
            e.items = cached->second;
            continue;
        }
        auto items = parse_template_items(d, e.template_offset, budget);
        e.items = items;
        templates.emplace(e.template_offset, std::move(items));
    }

    for (const auto& [template_offset, items] : templates) {
        for (const wevt_template_item& item : items) {
            if (item.map_offset == 0 || item.map_offset >= d.size()) continue;
            if (!seen_maps.insert(item.map_offset).second) continue;
            if (parse_budget::spend(budget.maps, 1) == 0) return;

            wevt_value_map map{};
            if (parse_value_map(d, item.map_offset, map)) provider.value_maps.push_back(std::move(map));
        }
    }
}

} // namespace

const wevt_event* wevt_provider::find(std::uint16_t identifier, std::uint8_t version) const {
    const wevt_event* fallback = nullptr;
    for (const wevt_event& e : events) {
        if (e.identifier != identifier) continue;
        if (e.version == version) return &e;
        if (fallback == nullptr) fallback = &e;
    }
    return fallback;
}

std::vector<wevt_provider> parse_wevt_template(std::span<const std::uint8_t> data) {
    std::vector<wevt_provider> providers;

    if (!signature_at(data, 0, kCrimSignature)) return providers;

    std::uint32_t provider_count = 0;
    if (!load(data, 12, provider_count)) return providers;

    const std::size_t capacity = data.size() > kCrimHeaderSize
                                     ? (data.size() - kCrimHeaderSize) / kCrimProviderEntrySize
                                     : 0;
    std::size_t count = std::min<std::size_t>(provider_count, capacity);

    parse_budget budget{};
    count = parse_budget::spend(budget.providers, count);

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t entry = kCrimHeaderSize + i * kCrimProviderEntrySize;

        std::uint32_t data_offset = 0;
        if (!load(data, entry + 16, data_offset)) break;
        if (data_offset == 0 || data_offset >= data.size()) continue;

        wevt_provider provider{};
        provider.guid = value::format_guid(data.subspan(entry, 16));
        std::transform(provider.guid.begin(), provider.guid.end(), provider.guid.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        parse_provider_block(data, data_offset, provider, budget);
        if (!provider.events.empty() || provider.message_identifier != 0)
            providers.push_back(std::move(provider));
    }

    return providers;
}

#ifdef _WIN32

std::vector<std::uint8_t> read_wevt_template_resource(const std::string& binary_path) {
    std::vector<std::uint8_t> out;
    if (binary_path.empty()) return out;

    const int wide_len = ::MultiByteToWideChar(CP_UTF8, 0, binary_path.data(),
                                               static_cast<int>(binary_path.size()), nullptr, 0);
    if (wide_len <= 0) return out;
    std::wstring wide(static_cast<std::size_t>(wide_len), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, binary_path.data(), static_cast<int>(binary_path.size()),
                          wide.data(), wide_len);

    HMODULE module = ::LoadLibraryExW(wide.c_str(), nullptr,
                                      LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (module == nullptr) return out;

    HRSRC resource = ::FindResourceW(module, MAKEINTRESOURCEW(1), L"WEVT_TEMPLATE");
    if (resource != nullptr) {
        const DWORD size = ::SizeofResource(module, resource);
        HGLOBAL handle = ::LoadResource(module, resource);
        const void* bytes = handle != nullptr ? ::LockResource(handle) : nullptr;
        if (bytes != nullptr && size > 0) {
            const auto* first = static_cast<const std::uint8_t*>(bytes);
            out.assign(first, first + size);
        }
    }

    ::FreeLibrary(module);
    return out;
}

#else

std::vector<std::uint8_t> read_wevt_template_resource(const std::string&) { return {}; }

#endif

} // namespace evtx
