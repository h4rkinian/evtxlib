// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

// Windows Event manifest binary format -- the WEVT_TEMPLATE resource carried
// by event provider binaries. Layout per Joachim Metz's "Windows Event
// manifest binary format" documentation (libyal/libfwevt), verified against
// real resources; see docs/WEVT.md.
//
// This is what maps an event in a record to a message id. An EVTX record
// carries EventID, Version, Level, Opcode, Task and Keywords, but not the
// message id, so a modern ETW provider's event text is unreachable without
// parsing this resource.

namespace evtx {

inline constexpr std::uint8_t kCrimSignature[4] = {'C','R','I','M'};
inline constexpr std::uint8_t kWevtSignature[4] = {'W','E','V','T'};
inline constexpr std::uint8_t kEvntSignature[4] = {'E','V','N','T'};

inline constexpr std::size_t kCrimHeaderSize        = 16;
inline constexpr std::size_t kCrimProviderEntrySize = 20;  // GUID + u32 offset
inline constexpr std::size_t kWevtHeaderSize        = 20;
inline constexpr std::size_t kWevtDescriptorSize    = 8;   // u32 offset + u32 unknown
inline constexpr std::size_t kEvntHeaderSize        = 16;
inline constexpr std::size_t kEvntEventSize         = 48;
inline constexpr std::size_t kTempHeaderSize        = 40;  // incl. the template GUID
inline constexpr std::size_t kTempItemSize          = 20;
inline constexpr std::size_t kVmapHeaderSize        = 20;
inline constexpr std::size_t kVmapEntrySize         = 8;   // u32 value + u32 message id

inline constexpr std::uint8_t kTempSignature[4] = {'T','E','M','P'};
inline constexpr std::uint8_t kVmapSignature[4] = {'V','M','A','P'};
inline constexpr std::uint8_t kBmapSignature[4] = {'B','M','A','P'};

// Work ceilings. A manifest comes out of a third-party binary and nothing in
// it is signed or checksummed, so a crafted one must not be able to make the
// parser do unbounded work.
//
// These are *totals for one manifest*, not per-provider limits. Per-provider
// caps do not compose: a 240 KiB input can declare ~12,000 providers each
// scanning ~30,000 descriptors, and bounding each one separately still leaves
// a product of 360 million. Measured against 153 real manifests from a stock
// Windows install, the worst case is 42 providers, 331 descriptors and 2,438
// events -- so every ceiling below has at least 20x headroom over anything
// genuine.
inline constexpr std::size_t kMaxProviders          = 1024;
inline constexpr std::size_t kMaxDescriptors        = 65536;
inline constexpr std::size_t kMaxEvents             = 65536;  // event ids are 16-bit
inline constexpr std::size_t kMaxTemplateItems      = 1024;   // per template
inline constexpr std::size_t kMaxTemplateItemsTotal = 262144;
inline constexpr std::size_t kMaxValueMaps          = 4096;
inline constexpr std::size_t kMaxValueMapEntries    = 65536;  // per map

/// Output type of a template item -- the `win:`/`xs:` type the manifest
/// declares for it, which decides how its value is rendered in a message.
/// Only the ones that change rendering are named.
/// Positions follow the manifest schema's output-type enumeration. The three
/// status types were established empirically rather than assumed, because
/// guessing them wrong is silent:
///
///   - `0x1f` is NTSTATUS: `Parsec Virtual Display Driver` event 1 has
///     `Status` typed `0x1f`, and Windows renders its `0` as `STATUS_SUCCESS`,
///     which is what ntdll's message table holds for id 0.
///   - `0x20` is Win32Error: `Microsoft-Windows-TPM-WMI` event 1801 has an
///     item *named* `HResult` but typed `0x20`, and Windows renders its `0` as
///     the system table's "The operation completed successfully."
///   - `0x1d` / `0x1e` are the string types, not status types. An earlier
///     guess put the status types there and hex-formatted them.
enum class wevt_out_type : std::uint8_t {
    none           = 0x00,
    string         = 0x01,
    date_time      = 0x02,  ///< xs:dateTime: a FILETIME rendered as a timestamp
    guid           = 0x0e,
    hex_binary     = 0x0f,
    hex_int8       = 0x10,
    hex_int16      = 0x11,
    hex_int32      = 0x12,  ///< win:HexInt32 -- renders as 0x1, uppercase digits
    hex_int64      = 0x13,  ///< upper case too, but lower for a win:Pointer input
    pid            = 0x14,
    tid            = 0x15,
    unicode_string = 0x1d,
    ansi_string    = 0x1e,
    ntstatus       = 0x1f,  ///< symbolic/descriptive text from ntdll
    win32_error    = 0x20,  ///< descriptive text from the system table
    hresult        = 0x21,  ///< descriptive text from the system table
};

/// One template item: what the value is, how to render it, and the value map
/// it goes through if it has one.
///
/// The map turns a raw `5000` into `Absent`; the output type turns `1` into
/// `0x1` and a FILETIME into a timestamp. Without either, a rendered message
/// shows the numbers the record carries rather than the text Windows displays.
struct wevt_template_item {
    std::uint8_t  in_type    = 0;
    std::uint8_t  out_type   = 0;
    std::uint32_t map_offset = 0;   ///< manifest-relative; 0 if none
};

/// One event definition.
struct wevt_event {
    std::uint16_t identifier         = 0;
    std::uint8_t  version            = 0;
    std::uint8_t  channel            = 0;
    std::uint8_t  level              = 0;
    std::uint8_t  opcode             = 0;
    std::uint16_t task               = 0;
    std::uint64_t keywords           = 0;
    std::uint32_t message_identifier = 0;
    std::uint32_t template_offset    = 0;  ///< manifest-relative; 0 if unset

    /// The event's template items, in order. Item i corresponds to message
    /// insert %(i+1).
    std::vector<wevt_template_item> items;
};

/// A value map (`VMAP`) or bit map (`BMAP`): numeric value -> message
/// identifier. Identified by its offset in the manifest, which is how a
/// template item references it. Both share the same layout; only the
/// interpretation differs -- a value map matches one entry exactly, a bit map
/// combines every entry whose bits are set.
struct wevt_value_map {
    std::uint32_t offset = 0;
    bool is_bitmap = false;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> entries;

    const std::uint32_t* find(std::uint32_t value) const {
        for (const auto& [key, message_id] : entries)
            if (key == value) return &message_id;
        return nullptr;
    }
};

/// Event definitions for one provider GUID.
struct wevt_provider {
    std::string   guid;                      ///< "{...}", lower case
    std::uint32_t message_identifier = 0;    ///< the provider's own name
    std::vector<wevt_event> events;

    /// Every value map referenced by an item of any event in this provider.
    std::vector<wevt_value_map> value_maps;

    const wevt_value_map* map_at(std::uint32_t offset) const {
        if (offset == 0) return nullptr;
        for (const wevt_value_map& m : value_maps)
            if (m.offset == offset) return &m;
        return nullptr;
    }

    /// Exact (identifier, version) match if there is one, otherwise the first
    /// definition with a matching identifier.
    ///
    /// libfwevt matches on identifier alone. Preferring an exact version match
    /// matters because a provider may define several versions of one event
    /// with different message ids, and a record always carries its version.
    const wevt_event* find(std::uint16_t identifier, std::uint8_t version) const;
};

/// Parse a WEVT_TEMPLATE resource. Returns one entry per provider in the
/// manifest. Malformed or truncated input yields whatever parsed cleanly
/// rather than throwing: these resources come from third-party binaries.
std::vector<wevt_provider> parse_wevt_template(std::span<const std::uint8_t> data);

/// Read the WEVT_TEMPLATE resource (type "WEVT_TEMPLATE", name #1) out of a
/// PE binary. Empty on failure or on non-Windows builds. The binary is mapped
/// for resources only; no code from it is executed.
std::vector<std::uint8_t> read_wevt_template_resource(const std::string& binary_path);

} // namespace evtx
