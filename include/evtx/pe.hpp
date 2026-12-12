// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/mapped_file.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace evtx {

/// A resource type or name: a number, or a string.
struct resource_key {
    std::uint32_t id = 0;
    std::u16string name;  ///< empty for a numeric key

    static resource_key number(std::uint32_t id) { return {id, {}}; }
    static resource_key named(std::u16string_view name) { return {0, std::u16string(name)}; }
    bool is_named() const noexcept { return !name.empty(); }
};

inline constexpr std::uint32_t kResourceMessageTable = 11;  ///< RT_MESSAGETABLE

/// The resources of a PE file, read straight from its bytes.
///
/// No loader is involved: this works on any operating system, on binaries
/// copied from another machine, and nothing in the file is mapped as an image
/// or executed. Every offset is bounds-checked; a hostile file can only yield
/// fewer resources, never a read outside the data.
class pe_resources {
public:
    /// Parse a PE file. Throws parse_error if it is not one; a PE file without
    /// resources is fine and simply has none.
    explicit pe_resources(std::span<const std::uint8_t> file);

    struct entry {
        std::span<const std::uint8_t> data;
        std::uint16_t language = 0;
        std::uint32_t codepage = 0;
    };

    /// Every language of resource (type, name).
    std::vector<entry> find(const resource_key& type, const resource_key& name) const;

    /// Every name under a type.
    std::vector<resource_key> names(const resource_key& type) const;

    /// The language variant the Windows resource loader would pick for a user
    /// whose UI languages are `languages` (most preferred first): the first of
    /// those present, then neutral, then US English, then whatever there is.
    std::optional<entry> find(const resource_key& type, const resource_key& name,
                              std::span<const std::uint16_t> languages) const;

private:
    std::span<const std::uint8_t> file_;
    std::size_t root_ = 0;       ///< RVA of the resource directory; 0 when there is none
    struct section {
        std::uint32_t virtual_address, virtual_size, raw_offset, raw_size;
    };
    std::vector<section> sections_;

    std::optional<std::size_t> rva_to_offset(std::uint32_t rva, std::uint32_t size) const;
    std::vector<std::pair<resource_key, std::uint32_t>> directory(std::size_t offset) const;
};

/// One message of a message-table resource (RT_MESSAGETABLE) as UTF-8, with
/// trailing line breaks removed. Unicode, UTF-8 and ANSI entries are handled;
/// ANSI text is read as Windows-1252.
std::optional<std::string> message_table_text(std::span<const std::uint8_t> resource, std::uint32_t id);

/// What FormatMessage(FORMAT_MESSAGE_IGNORE_INSERTS) makes of message text:
/// %n, %r, %t, %b and %0 processed, inserts and every other escape left, a
/// bare CR or LF made CR LF; nothing when FormatMessage would fail.
std::optional<std::string> format_ignore_inserts(std::string_view text);

/// Every message of a message-table resource, in id order.
void for_each_message(std::span<const std::uint8_t> resource,
                      const std::function<void(std::uint32_t id, std::string_view text)>& visit);

/// Locale name ("pt-BR") to LANGID, and back. 0 / empty when unknown.
std::uint16_t language_id(std::string_view locale_name);
std::string locale_name(std::uint16_t language);

/// The user's UI languages, most preferred first, ending in "en-US". On
/// Windows from the OS (user, then system preference); elsewhere just
/// "en-US".
std::vector<std::string> default_ui_languages();

/// Message tables and WEVT_TEMPLATE resources from provider binaries,
/// without the Windows loader.
///
/// Follows the MUI scheme the loader uses: the localised resources of
/// `dir\name.dll` live in `dir\<locale>\name.dll.mui`, tried in UI-language
/// order before the binary itself. Files are mapped once and cached; safe to
/// share between threads.
class resource_library {
public:
    /// `this_machine`: start from this machine's Windows directory and its
    /// installed language packs (Windows only). Turn it off for another
    /// machine's image, which must be read with its own.
    explicit resource_library(std::vector<std::string> ui_languages = default_ui_languages(),
                              bool this_machine = true);

    /// Map paths before opening them -- point "C:\Windows\..." at a mounted
    /// image's copy, say. The default opens paths as given.
    void set_path_mapper(std::function<std::filesystem::path(const std::string&)> mapper);

    /// The Windows directory that bare binary names ("APHostRes.dll") are
    /// looked for in, under System32 and then directly, as the loader's search
    /// path does. Defaults to this machine's on Windows, to none elsewhere.
    void set_system_root(std::filesystem::path root);

    /// A Language Experience Pack: Windows 10 and later take a language's
    /// translations from its pack before the in-box satellites -- for a binary
    /// at C:\Windows\System32\x.dll, from <root>\Windows\System32\<lang>\x.dll.mui.
    /// Without this the in-box text is returned where Windows shows the
    /// pack's. On Windows the installed packs are found in the registry; for a
    /// mounted image, `find_language_packs` looks in its Program Files.
    void add_language_pack(const std::string& language, std::filesystem::path root);
    void find_language_packs(const std::filesystem::path& program_files);
    void clear_language_packs();
    std::size_t language_pack_count() const;

    /// Message `id` of `binary`, as FormatMessage with IGNORE_INSERTS gives it.
    std::optional<std::string> message(const std::string& binary, std::uint32_t id);

    /// The message table `message()` reads for `binary`: the file it is in,
    /// and the resource. Empty when there is none.
    struct table {
        std::filesystem::path file;
        std::span<const std::uint8_t> resource;
    };
    std::optional<table> message_table(const std::string& binary);

    /// The WEVT_TEMPLATE resource (type "WEVT_TEMPLATE", name 1) of `binary`.
    std::vector<std::uint8_t> wevt_template(const std::string& binary);

    const std::vector<std::string>& ui_languages() const noexcept { return languages_; }

private:
    struct loaded {
        mapped_file map;
        std::unique_ptr<pe_resources> pe;  ///< null when not a readable PE file
    };
    /// Where a binary's resources may be, in the loader's order.
    struct sources {
        std::filesystem::path main;
        std::filesystem::path neutral;                  ///< SystemResources\x.dll.mun, when it exists
        std::vector<std::filesystem::path> satellites;  ///< language packs and in-box .mui, by UI language
    };
    const loaded* open(const std::filesystem::path& path);
    sources candidates(const std::string& binary) const;
    bool satellite_matches(const loaded& main, const loaded& satellite) const;

    std::vector<std::string> languages_;
    std::vector<std::uint16_t> language_ids_;
    std::function<std::filesystem::path(const std::string&)> mapper_;
    std::filesystem::path system_root_;
    std::unordered_map<std::string, std::filesystem::path> language_packs_;  ///< language -> package root
    std::unordered_map<std::string, std::unique_ptr<loaded>> files_;

    /// A binary's message table, resolved once and indexed by id; immutable
    /// afterwards, so lookups need no lock.
    struct indexed_table {
        std::optional<table> source;
        std::unordered_map<std::uint32_t, std::pair<std::uint16_t, std::span<const std::uint8_t>>> entries;
    };
    std::unordered_map<std::string, std::shared_ptr<const indexed_table>> tables_;
    std::shared_ptr<const indexed_table> indexed(const std::string& binary);
    std::optional<table> find_message_table(const std::string& binary);  ///< caller holds mutex_
    std::mutex mutex_;
};

} // namespace evtx
