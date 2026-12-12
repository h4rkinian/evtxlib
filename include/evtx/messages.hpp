// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/dom.hpp"
#include "evtx/wevt.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace evtx {

/// Where a provider keeps its strings.
///
/// Modern (ETW) providers are registered under
/// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{guid}`;
/// classic ones under
/// `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\<channel>\<provider>`.
/// Paths are stored with environment variables and are expanded on load.
struct provider_info {
    std::string name;
    std::string guid;            ///< "{...}", lower case; empty for classic providers
    std::string message_file;    ///< MessageFileName / EventMessageFile
    std::string parameter_file;  ///< ParameterFileName / ParameterMessageFile
    std::string resource_file;   ///< ResourceFileName -- holds WEVT_TEMPLATE
    std::string channel;         ///< classic providers only
    bool classic = false;

    /// id -> message template, with %1 style inserts left in place.
    /// Filled lazily from the OS and persisted by message_catalog::save.
    std::unordered_map<std::uint32_t, std::string> messages;
    std::unordered_map<std::uint32_t, std::string> parameters;

    /// Event -> message identifier, from the provider's WEVT_TEMPLATE
    /// resource. Keyed by `wevt_event_key(identifier, version)`, because a
    /// provider may define several versions of one event with different
    /// message ids. Loaded lazily and persisted with the catalog.
    std::unordered_map<std::uint32_t, std::uint32_t> event_messages;

    /// Per event, its template items in order. Item i drives message insert
    /// %(i+1): its output type decides the formatting and its map offset, when
    /// set, the text. Same key scheme as `event_messages`.
    std::unordered_map<std::uint32_t, std::vector<wevt_template_item>> event_items;

    /// Value map offset -> the map. This is what renders a raw `5000` as
    /// `Absent`.
    struct cached_map {
        bool is_bitmap = false;

        /// Entries in the order the manifest declares them. Order is not
        /// cosmetic: a bit map renders its set bits' names in declaration
        /// order -- verified against TdhFormatProperty, where entries declared
        /// C, B, A render a full mask as "C|B|A" -- so a hash map would
        /// scramble the output.
        std::vector<std::pair<std::uint32_t, std::uint32_t>> entries;

        const std::uint32_t* find(std::uint32_t value) const {
            for (const auto& [v, message_id] : entries)
                if (v == value) return &message_id;
            return nullptr;
        }
    };
    std::unordered_map<std::uint32_t, cached_map> value_maps;

    bool wevt_loaded = false;   ///< the resource was read (or failed to read)
};

/// Key for `provider_info::event_messages`.
inline constexpr std::uint32_t wevt_event_key(std::uint16_t identifier, std::uint8_t version) noexcept {
    return (static_cast<std::uint32_t>(identifier) << 8) | version;
}

/// Provider catalog plus a cache of the message strings resolved from it.
///
/// **Threading.** One catalog can serve several worker threads: every public
/// entry point takes an internal lock. The lock is held for the whole of a
/// resolution, because a lookup mutates the caches it reads, so message
/// resolution is effectively serialised across threads -- parallel parsing
/// still pays off, but less so with `--resolve` than without it. Giving each
/// thread its own catalog would avoid the lock at the cost of loading the
/// provider registry once per thread and sharing no cached strings.
///
///
/// The cache is the offline story: resolving a log from an image acquired
/// elsewhere does not need that machine's binaries, only a catalog exported
/// from it. Build one with `load_from_registry()` + `save()` on the source
/// host, then `load()` it beside the evidence.
class resource_library;
class registry_hive;

class message_catalog {
public:
    message_catalog() = default;
    message_catalog(message_catalog&&) noexcept = default;
    message_catalog& operator=(message_catalog&&) noexcept = default;

    /// An independent copy -- providers, every cached string and map -- with
    /// its own lock.
    ///
    /// This is how parallel resolution avoids the lock convoy: one catalog
    /// holds its lock for a whole resolution, so sixteen workers sharing one
    /// were measured slower than a single thread. A clone per worker costs one
    /// registry load in total (the original's) and a copy of 1,123 small
    /// provider entries per worker, and the workers never contend again.
    message_catalog clone() const;

    /// Absorb everything another catalog resolved that this one has not: the
    /// strings, event-to-message mappings, template items, value maps and
    /// status texts. A resolved string wins over a cached miss. Used to fold
    /// per-worker clones back together so `save()` sees all of it.
    void merge_from(const message_catalog& other);

    /// Read providers from this machine's registry. Returns the number found.
    /// Returns 0 on non-Windows builds.
    std::size_t load_from_registry();

    /// Read providers from another machine's SOFTWARE and SYSTEM hives -- a
    /// mounted image, or hive files copied off it -- by the same rules as
    /// load_from_registry(), on any operating system. Paths stay as that
    /// machine names them ("C:\Windows\System32\..."), expanded with its own
    /// environment (%SystemRoot% from its SOFTWARE hive, the Session Manager
    /// variables of its current control set). Pair with a resource_library
    /// whose path mapper points those paths into the image. `system` may be
    /// null; classic providers then come from nowhere.
    std::size_t load_from_hives(const registry_hive& software, const registry_hive* system);

    /// Persist providers and every string resolved so far.
    bool save(const std::filesystem::path& path) const;

    /// Merge a saved catalog into this one. Returns providers read.
    std::size_t load(const std::filesystem::path& path);

    /// Look up by provider name, or by GUID (with or without braces).
    provider_info* find(std::string_view name_or_guid);
    const provider_info* find(std::string_view name_or_guid) const;

    /// Message template for `id`. Consults the cache, then the live OS when
    /// `allow_live()`. `from_parameter_file` selects the parameter message
    /// table, which is what `%%N` references resolve against.
    std::optional<std::string> message(provider_info& p, std::uint32_t id, bool from_parameter_file);

    /// Message identifier for an event of a modern (ETW) provider, taken from
    /// its WEVT_TEMPLATE resource. The resource is read once per provider and
    /// cached; with `allow_live()` off, only what the loaded catalog already
    /// holds is consulted.
    std::optional<std::uint32_t> event_message_identifier(provider_info& p,
                                                          std::uint16_t identifier,
                                                          std::uint8_t version);

    /// Render insert `insert_index` (1-based) of an event the way the
    /// provider's manifest says to: through the template item's value map when
    /// it has one, otherwise formatted per the item's output type (hex
    /// integers, timestamps). `raw_value` is the value as the record carries
    /// it. Returns nothing when the manifest says nothing useful, in which
    /// case the caller should use the raw value rather than invent one.
    std::optional<std::string> render_insert(provider_info& p, std::uint16_t identifier,
                                             std::uint8_t version, std::size_t insert_index,
                                             std::string_view raw_value);

    /// Text for a system status code: NTSTATUS from ntdll's message table,
    /// Win32 errors and HRESULTs from the system table. This is where
    /// `STATUS_SUCCESS` comes from -- ntdll's message for id 0 is literally
    /// that string. Cached and persisted with the catalog, so a log can be
    /// rendered offline on a host with different system messages.
    std::optional<std::string> status_message(std::uint32_t code, bool from_ntdll);

    std::size_t wevt_providers_loaded() const noexcept { return wevt_loaded_; }

    /// The lock guarding every mutable cache. Recursive because the public
    /// entry points call one another -- resolving a parameter looks up a
    /// message, rendering an insert looks up a value map and then a message.
    std::recursive_mutex& lock() const { return *mutex_; }

    /// Whether the live OS may be consulted for strings not in the cache.
    /// Turn this off when working on evidence from another machine, so a
    /// local provider of the same name cannot silently supply the text.
    void set_allow_live(bool v) noexcept {
        allow_live_ = v;
        prepared_.clear();
    }
    bool allow_live() const noexcept { return allow_live_; }

    /// Read message tables and manifests with evtxlib's own PE reader rather
    /// than the Windows loader: it works on any operating system, on the
    /// binaries of another machine (see resource_library's path mapper), and
    /// maps nothing as an image. On the test machine's 1,123 providers it gives
    /// FormatMessage's text exactly -- 363,378 of 363,378 messages, the same
    /// 53 refused -- and the same WEVT_TEMPLATE bytes (tests/pe_check.cpp).
    /// Null goes back to the loader, which only exists on Windows. Shared by
    /// clone()s; the library is thread-safe.
    void use_resources(std::shared_ptr<resource_library> library) {
        resources_ = std::move(library);
        prepared_.clear();
    }
    const std::shared_ptr<resource_library>& resources() const noexcept { return resources_; }

    std::size_t provider_count() const noexcept { return providers_.size(); }
    const std::vector<provider_info>& providers() const noexcept { return providers_; }
    std::size_t cached_string_count() const noexcept;
    std::size_t miss_count() const noexcept { return misses_; }

private:
    std::vector<provider_info> providers_;
    std::unordered_map<std::string, std::size_t> by_name_;
    std::unordered_map<std::string, std::size_t> by_guid_;
    /// Status-code text, cached separately from any provider because it comes
    /// from the OS rather than from a provider binary.
    std::unordered_map<std::uint32_t, std::string> ntstatus_messages_;
    std::unordered_map<std::uint32_t, std::string> system_messages_;

    bool allow_live_ = true;
    std::shared_ptr<resource_library> resources_;
    std::size_t misses_ = 0;
    std::size_t wevt_loaded_ = 0;

    /// Held through a pointer so a catalog stays movable.
    std::unique_ptr<std::recursive_mutex> mutex_ = std::make_unique<std::recursive_mutex>();

    void index(std::size_t position);

    // ---- prepared message formats (a cache; never saved, merged or cloned)
    //
    // A format is split once into literal text and inserts, with its escapes
    // already applied, so each event of that type is assembled from the
    // pieces instead of rescanning and copying the format every time. The
    // event's template items are looked up once, on first need, exactly as
    // render_insert looks them up for every insert. Anything that can change
    // a provider's strings or items -- merge_from, the loaders, the two
    // setters above -- clears the cache.
    struct prepared_message {
        struct piece {
            std::size_t insert = 0;  ///< 0: literal text; otherwise the insert number
            std::string text;        ///< the literal, or the insert as written ("%3!s!")
        };
        std::vector<piece> pieces;
        std::size_t format_size = 0;
        bool items_resolved = false;
        bool has_items = false;
        std::vector<wevt_template_item> items;
    };
    struct prepared_key {
        std::size_t provider = 0;  ///< position in providers_, which never changes
        std::uint32_t message_id = 0;
        std::uint16_t event_identifier = 0;
        std::uint8_t version = 0;
        bool operator==(const prepared_key&) const = default;
    };
    struct prepared_key_hash {
        std::size_t operator()(const prepared_key& k) const noexcept {
            const std::uint64_t packed = (static_cast<std::uint64_t>(k.message_id) << 24) ^
                                         (static_cast<std::uint64_t>(k.event_identifier) << 8) ^ k.version;
            return std::hash<std::uint64_t>{}(packed ^ (static_cast<std::uint64_t>(k.provider) * 0x9E3779B97F4A7C15ull));
        }
    };
    std::unordered_map<prepared_key, prepared_message, prepared_key_hash> prepared_;

    static prepared_message prepare_format(const std::string& format);
    std::optional<std::string> render_item(provider_info& p, const wevt_template_item& item,
                                           std::string_view raw_value);
    std::optional<std::string> render_prepared_insert(provider_info& p, prepared_message& m,
                                                      std::uint16_t identifier, std::uint8_t version,
                                                      std::size_t insert_index, std::string_view raw_value);

    friend std::optional<std::string> format_event_message(const dom_node& root, message_catalog& catalog);
};

/// Expand `%%N` references in `text` against the provider's parameter message
/// table. A reference that cannot be resolved is left exactly as it was.
std::string expand_parameter_refs(std::string_view text, message_catalog& catalog, provider_info& provider);

struct resolve_stats {
    std::size_t parameters_expanded = 0;
    std::size_t parameters_unresolved = 0;
    bool provider_known = false;
};

/// Walk a decoded record and expand `%%N` in every string value, in both
/// element text and attributes. The provider is taken from
/// Event/System/Provider.
resolve_stats resolve_parameters(dom_node& root, message_catalog& catalog);

/// Best-effort human-readable message for a record.
///
/// For classic (EventLog) providers the message id is
/// `(Qualifiers << 16) | EventID` in the provider's message file; modern ETW
/// providers map event and version to a message id in their `WEVT_TEMPLATE`
/// resource. Either way the `%1`..`%n` inserts come from the EventData values
/// in order (or the children of UserData's single wrapper element).
std::optional<std::string> format_event_message(const dom_node& root, message_catalog& catalog);

} // namespace evtx
