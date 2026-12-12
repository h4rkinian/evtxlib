// SPDX-License-Identifier: MIT
#pragma once
#include "evtx/format.hpp"
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace evtx {

/// A decoded binary-XML value.
///
/// The variant keeps the natural C++ type so a renderer can pick the right
/// JSON type instead of stringifying everything. Types whose canonical
/// rendering is textual -- GUID, SID, FILETIME, SYSTEMTIME, HexInt -- are
/// decoded into that text form and stored as strings, because that is the
/// only representation consumers want and it keeps the variant small. A
/// value can also be deferred (see deferred()): held as its raw bytes and
/// decoded the first time it is read, which callers do not see.
class value {
public:
    using binary = std::vector<std::uint8_t>;
    using array  = std::vector<value>;
    using storage = std::variant<std::monostate,     // null
                                 bool,
                                 std::int64_t,
                                 std::uint64_t,
                                 double,
                                 std::string,
                                 binary,
                                 array>;

    value() = default;
    value(value_type t, storage s) : type_(t), data_(std::move(s)) {}

    value_type type() const noexcept { return type_; }
    const storage& data() const {
        materialize();
        return data_;
    }
    // A deferred value always decodes to a string, so these need not decode it.
    bool is_null() const noexcept { return !pending_ && std::holds_alternative<std::monostate>(data_); }
    bool is_array() const noexcept { return !pending_ && std::holds_alternative<array>(data_); }
    const array* as_array() const noexcept { return pending_ ? nullptr : std::get_if<array>(&data_); }

    /// Rendering as Event Viewer's XML export would show it.
    std::string to_string() const;

    /// Mutable access, for passes that rewrite values after decoding --
    /// message resolution expands %%N references in place.
    storage& mutable_data() {
        materialize();
        return data_;
    }
    void assign_string(std::string s) {
        type_ = value_type::string_type;
        data_ = std::move(s);
        pending_ = false;
    }

    /// A value kept as its raw bytes and decoded the first time anything
    /// reads it: data(), to_string(), mutable_data(). Until then it costs no
    /// text at all, and a writer can format it straight into its output (see
    /// deferred_text). Only for the types can_defer() accepts -- UTF-16
    /// strings, GUIDs, SIDs and FILETIMEs, not arrays -- whose decoded form is
    /// always a string. The bytes are borrowed and must outlive the value;
    /// decoding on first read also means a deferred value must not be read
    /// from two threads at once. See binxml_parser::set_deferred_values.
    static value deferred(std::uint8_t raw_type, std::span<const std::uint8_t> bytes);
    static bool can_defer(std::uint8_t raw_type) noexcept;
    bool is_deferred() const noexcept { return pending_; }

    /// For a deferred value: its text, exactly what to_string() would return,
    /// written into `scratch` (reusing its capacity) without decoding the
    /// value itself. Any other value: to_string(), also through `scratch`.
    std::string_view deferred_text(std::string& scratch) const;

    /// Decode one value of `type` from `bytes`. `bytes` must be exactly the
    /// value's data as sized by its template descriptor. Handles the 0x80
    /// array flag. BinXml (0x21) is not decoded here -- the binary-XML parser
    /// intercepts it, since it needs the chunk context; it arrives as `binary`.
    static value decode(std::uint8_t raw_type, std::span<const std::uint8_t> bytes);

    // Formatters, exposed because the renderers and typed accessors reuse them.
    static std::string format_guid(std::span<const std::uint8_t> bytes);
    static std::string format_sid(std::span<const std::uint8_t> bytes);
    static std::string format_systemtime(std::span<const std::uint8_t> bytes);
    static std::string format_hex(std::uint64_t v, int bytes);
    static std::string format_binary(std::span<const std::uint8_t> bytes);
    static std::string format_real(double v);

private:
    static value decode_base(value_type t, std::span<const std::uint8_t> bytes);
    static value decode_array(value_type base, std::span<const std::uint8_t> bytes);

    void materialize() const {
        if (pending_) decode_pending();
    }
    void decode_pending() const;

    value_type type_ = value_type::null_type;
    mutable storage data_{};
    // A deferred value: its bytes and raw type, until first read.
    mutable bool pending_ = false;
    std::uint8_t raw_type_ = 0;
    std::span<const std::uint8_t> raw_{};
};

} // namespace evtx
