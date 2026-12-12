// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/mapped_file.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace evtx {

inline constexpr std::uint32_t kRegSz         = 1;
inline constexpr std::uint32_t kRegExpandSz   = 2;
inline constexpr std::uint32_t kRegBinary     = 3;
inline constexpr std::uint32_t kRegDword      = 4;
inline constexpr std::uint32_t kRegMultiSz    = 7;
inline constexpr std::uint32_t kRegQword      = 11;

/// A registry value read from a hive.
struct registry_value {
    std::uint32_t type = 0;
    std::vector<std::uint8_t> data;

    /// REG_SZ / REG_EXPAND_SZ as UTF-8, up to the first NUL. Nothing for other types.
    std::optional<std::string> as_string() const;
    /// REG_MULTI_SZ as UTF-8 strings.
    std::vector<std::string> as_strings() const;
    /// REG_DWORD (or a 4-byte binary).
    std::optional<std::uint32_t> as_dword() const;
};

/// A registry hive file -- SOFTWARE, SYSTEM, NTUSER.DAT, an application hive --
/// read without the Windows registry: any operating system, any hive copied
/// off a machine, nothing loaded into the system.
///
/// Every cell offset is bounds-checked and every list walk is depth- and
/// count-limited, so a damaged or hostile hive yields fewer keys, never a read
/// outside the file or a loop. Names compare case-insensitively, as in the
/// registry. A hive whose two sequence numbers differ was not flushed cleanly;
/// recent changes may then sit in its .LOG1/.LOG2 files, which are not
/// replayed here.
class registry_hive {
public:
    registry_hive() = default;
    registry_hive(const registry_hive&) = delete;
    registry_hive& operator=(const registry_hive&) = delete;
    registry_hive(registry_hive&&) noexcept = default;
    registry_hive& operator=(registry_hive&&) noexcept = default;

    /// Map a hive file. Throws parse_error when it is not one.
    void open(const std::filesystem::path& path);
    /// Read a hive from memory the caller keeps alive.
    void adopt(std::span<const std::uint8_t> data);

    bool dirty() const noexcept { return dirty_; }

    class key {
    public:
        std::string name() const;
        std::uint64_t last_written() const;  ///< FILETIME

        /// Subkeys, in the hive's order -- the order RegEnumKeyEx returns.
        std::vector<key> subkeys() const;
        std::optional<key> subkey(std::string_view name) const;
        /// A descendant by backslash-separated path, e.g. "Microsoft\\Windows".
        std::optional<key> find(std::string_view path) const;

        std::vector<std::string> value_names() const;
        /// A value by name; "" is the default value.
        std::optional<registry_value> value(std::string_view name) const;

    private:
        friend class registry_hive;
        key(const registry_hive* hive, std::uint32_t cell) : hive_(hive), cell_(cell) {}
        const registry_hive* hive_ = nullptr;
        std::uint32_t cell_ = 0;
    };

    /// The root key. Throws parse_error when the hive has none.
    key root() const;

private:
    friend class key;
    /// Data of the allocated cell at `offset` (relative to the first bin).
    std::span<const std::uint8_t> cell(std::uint32_t offset) const;
    void parse();

    mapped_file map_;
    std::span<const std::uint8_t> data_;
    std::span<const std::uint8_t> bins_;
    std::uint32_t root_ = 0;
    std::uint32_t minor_version_ = 0;
    bool dirty_ = false;
};

} // namespace evtx
